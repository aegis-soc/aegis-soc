"""配置项密文信封：AES-256-GCM，主密钥只从环境变量读。

为什么不用哈希：这些值要**还原**后拿去调外部接口（AI Key、Graylog token），
哈希不可逆，存了也用不了。哈希只适合口令校验，不适合凭据存储。

为什么信封带 ``enc:v1:`` 前缀，而不是裸密文：

1. 老库里的凭据是明文（``patrol_setting.mcp_token`` 一直是明文），读取时看
   前缀决定要不要解密，能平滑兼容，不需要一次性刷数据；
2. 将来轮换主密钥，可以按版本号认出哪一批密文需要重加密，而不是全部重来。

主密钥有两个来源，按优先级：

1. 环境变量 ``AEGIS_MASTER_KEY``（``.env`` / 安装脚本写入，进程启动时固定）；
2. 主密钥文件 ``AEGIS_MASTER_KEY_FILE``，默认 ``/app/secrets/master.key``
   （compose 把命名卷挂在这里）。

**都不落库**：主密钥放进配置表，等于把锁和钥匙塞进同一个抽屉，数据库备份
泄露时密文和密钥一起走，加密就白做了。

两个来源的差别不只是位置，而是**能否热生效**：环境变量在进程启动时就被读走，
改了必须重建容器；文件是每次调用现读，写完下一条保存就能用。页面上的
「生成主密钥」因此走的文件这条——它不需要重启，而 ``.env`` 需要。

一个刻意的取舍：**没有主密钥时拒绝加密，而不是退回明文**。退回明文会在
用户不知情的情况下把凭据写成可读的，比报错危险得多。
"""
from __future__ import annotations

import base64
import binascii
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENV_MASTER_KEY = "AEGIS_MASTER_KEY"
ENV_KEY_FILE = "AEGIS_MASTER_KEY_FILE"
# 容器里由 docker-compose 的命名卷初始化；本地跑源码时该路径通常不存在，
# 读不到就回落到「未配置」，不影响启动。
DEFAULT_KEY_FILE = "/app/secrets/master.key"
PREFIX = "enc:v1:"
_KEY_LEN = 32      # AES-256
_NONCE_LEN = 12    # GCM 推荐值；随机化后同一明文每次密文都不同


class MasterKeyMissing(RuntimeError):
    """没有可用主密钥：拒绝把凭据写成密文（更不能写明文）。"""


class DecryptError(RuntimeError):
    """密文解不开：主密钥换了、写错了，或库里的值被改过。"""


def _parse(raw: str, where: str) -> bytes:
    """把两种合法写法解析成 32 字节；格式不对抛 :class:`MasterKeyMissing`。

    ``where`` 只用于报错措辞（是环境变量还是文件里的值坏了），因为两者
    修法完全不同：一个改 ``.env``，一个改文件或直接重新生成。
    """
    text = (raw or "").strip()
    # 十六进制优先：openssl rand -hex 32 与页面生成的提示都用这个格式
    if len(text) == 64:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    # base64：openssl rand -base64 32，末尾可能有 = 或换行
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        data = b""
    if len(data) == _KEY_LEN:
        return data
    raise MasterKeyMissing(
        f"{where}格式不正确：需要 64 位十六进制，"
        f"或 base64 编码的 32 字节随机数"
    )


def key_file() -> str:
    """主密钥文件路径；compose 通过 ``AEGIS_MASTER_KEY_FILE`` 覆盖。"""
    return (os.getenv(ENV_KEY_FILE) or "").strip() or DEFAULT_KEY_FILE


def _read_file() -> str:
    """读文件里的主密钥；文件不存在/不可读一律当空（等同未配置）。"""
    try:
        with open(key_file(), "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def source() -> str:
    """当前主密钥来自哪里：``env`` / ``file`` / 空串（没有）。

    顺序即优先级。两者都在时**文件被忽略**——这点必须让页面说清楚，
    否则运维点了「生成」，值落在文件里却不生效，又是「改了没反应」。
    """
    if (os.getenv(ENV_MASTER_KEY) or "").strip():
        return "env"
    return "file" if _read_file() else ""


def master_key() -> bytes:
    """解析主密钥；每次调用现读，所以写文件后立即生效。"""
    raw = (os.getenv(ENV_MASTER_KEY) or "").strip()
    if raw:
        return _parse(raw, ENV_MASTER_KEY + " ")
    raw = _read_file()
    if raw:
        return _parse(raw, f"主密钥文件 {key_file()} ")
    raise MasterKeyMissing(
        "未配置主密钥，无法保存密钥类配置。"
        "可在「系统 → 运行配置」点「生成主密钥」（写文件、立即生效）；"
        f"或手工 openssl rand -hex 32 后写进 .env 的 {ENV_MASTER_KEY} 并重启后端。"
    )


def write_key(raw: str | None = None) -> str:
    """写入主密钥文件（页面「生成」调用），返回文件路径。

    三步都是必须的：

    - **环境变量有值时直接拒绝**。env 优先级高于文件，这时写进去也不生效，
      而调用方看到「成功」会以为配好了——正是要避免的那种假成功。
    - **先验格式再落盘**：不写一个自己都读不了的值，否则下次保存才发现。
    - **临时文件 + ``os.replace`` 原子替换**：api 起 2 个 worker 进程，
      另一个进程可能正好在读，绝不能让它看到半个密钥。
    """
    if (os.getenv(ENV_MASTER_KEY) or "").strip():
        raise ValueError(
            f"{ENV_MASTER_KEY} 已在环境变量中设置（来自 .env），写文件不会生效。"
            "要改由页面管理，先从 .env 删掉那一行，再 docker compose up -d api worker。"
        )
    text = (raw or "").strip() or secrets.token_hex(_KEY_LEN)
    _parse(text, "主密钥")
    path = key_file()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)   # Windows 上是 no-op，不阻断；容器内是 root，仍收紧
    except OSError:
        pass
    return path


def configured() -> bool:
    """主密钥是否可用；页面用来解释「为什么存不了密钥」。"""
    try:
        master_key()
        return True
    except MasterKeyMissing:
        return False


def is_encrypted(value: str | None) -> bool:
    return bool(value) and str(value).startswith(PREFIX)


def encrypt(plain: str) -> str:
    """明文 → ``enc:v1:<base64(nonce||ciphertext)>``；空值保持空。"""
    text = plain or ""
    if not text:
        return ""
    key = master_key()
    nonce = os.urandom(_NONCE_LEN)
    blob = AESGCM(key).encrypt(nonce, text.encode("utf-8"), PREFIX.encode("utf-8"))
    return PREFIX + base64.b64encode(nonce + blob).decode("ascii")


def decrypt(value: str | None) -> str:
    """密文 → 明文。**非密文原样返回**，用于兼容历史明文行。"""
    text = value or ""
    if not is_encrypted(text):
        return text
    try:
        raw = base64.b64decode(text[len(PREFIX):], validate=True)
    except (binascii.Error, ValueError):
        raise DecryptError("密文格式损坏，无法解码") from None
    if len(raw) <= _NONCE_LEN:
        raise DecryptError("密文长度不足")
    nonce, blob = raw[:_NONCE_LEN], raw[_NONCE_LEN:]
    try:
        plain = AESGCM(master_key()).decrypt(nonce, blob, PREFIX.encode("utf-8"))
    except MasterKeyMissing:
        raise
    except InvalidTag:
        raise DecryptError("主密钥不匹配，无法解密") from None
    return plain.decode("utf-8", "replace")


def tail(value: str | None, size: int = 4) -> str:
    """取尾号用于页面识别（Key 换了没换一眼能看出）。

    密文要先解密才能取尾，解不开就返回空——页面上显示「已配置」但没有尾号，
    这本身就说明主密钥不对。
    """
    try:
        text = decrypt(value)
    except (DecryptError, MasterKeyMissing):
        return ""
    return text[-size:] if len(text) >= size else text
