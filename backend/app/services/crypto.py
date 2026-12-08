"""配置项密文信封：AES-256-GCM，主密钥只从环境变量读。

为什么不用哈希：这些值要**还原**后拿去调外部接口（AI Key、Graylog token），
哈希不可逆，存了也用不了。哈希只适合口令校验，不适合凭据存储。

为什么信封带 ``enc:v1:`` 前缀，而不是裸密文：

1. 老库里的凭据是明文（``patrol_setting.mcp_token`` 一直是明文），读取时看
   前缀决定要不要解密，能平滑兼容，不需要一次性刷数据；
2. 将来轮换主密钥，可以按版本号认出哪一批密文需要重加密，而不是全部重来。

主密钥只有环境变量这一个来源（``AEGIS_MASTER_KEY``）。它是「密钥的密钥」，
必须落在文件系统上：放进库等于把锁和钥匙塞进同一个抽屉，加密就白做了。

一个刻意的取舍：**没有主密钥时拒绝加密，而不是退回明文**。退回明文会在
用户不知情的情况下把凭据写成可读的，比报错危险得多。
"""
from __future__ import annotations

import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENV_MASTER_KEY = "AEGIS_MASTER_KEY"
PREFIX = "enc:v1:"
_KEY_LEN = 32      # AES-256
_NONCE_LEN = 12    # GCM 推荐值；随机化后同一明文每次密文都不同


class MasterKeyMissing(RuntimeError):
    """没有可用主密钥：拒绝把凭据写成密文（更不能写明文）。"""


class DecryptError(RuntimeError):
    """密文解不开：主密钥换了、写错了，或库里的值被改过。"""


def master_key() -> bytes:
    """解析主密钥；格式不对与缺失同等对待（都要人改 .env）。"""
    raw = (os.getenv(ENV_MASTER_KEY) or "").strip()
    if not raw:
        raise MasterKeyMissing(
            f"未配置 {ENV_MASTER_KEY}，无法保存密钥类配置。"
            f"生成方法：openssl rand -hex 32"
        )
    # 十六进制优先：openssl rand -hex 32 与页面生成的提示都用这个格式
    if len(raw) == 64:
        try:
            return bytes.fromhex(raw)
        except ValueError:
            pass
    # base64：openssl rand -base64 32，末尾可能有 = 或换行
    try:
        data = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        data = b""
    if len(data) == _KEY_LEN:
        return data
    raise MasterKeyMissing(
        f"{ENV_MASTER_KEY} 格式不正确：需要 64 位十六进制，"
        f"或 base64 编码的 32 字节随机数"
    )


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
