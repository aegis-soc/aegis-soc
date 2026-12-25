#!/usr/bin/env python3
"""把 MySQL 的 root / 业务账号口令重置为当前 .env 里的值。

背景
----
api 启动日志出现::

    (pymysql.err.OperationalError) (1045, "Access denied for user 'aegis'@'...'")

通常不是代码问题，而是 mysql 数据卷里保存的账号口令与当前 ``.env``
（``MYSQL_PASSWORD`` / ``DATABASE_URL``）不一致。MySQL 官方镜像只在数据卷
**首次初始化**时设置口令，之后改 .env 或重建 mysql 容器都不会更新旧卷。

本脚本做三件事
--------------
1. 读取 ``.env``；若带 CRLF 或 ``DATABASE_URL`` 里的口令与 ``MYSQL_PASSWORD``
   不一致，先备份（``.env.bak-时间``）并修正；
2. 重置 MySQL 的 ``root@localhost`` 与业务账号（默认 ``aegis@%``）口令：
   - 优先用当前 .env 的 root 口令直连现有 mysql 容器执行 ALTER USER；
   - 若 root 也登录不了，则停掉 mysql，挂同一个数据卷起一个
     ``--skip-grant-tables --skip-networking`` 临时实例来重置，再清理临时容器；
   **不改表结构、不动业务数据**；
3. 用当前 .env 重建 mysql 容器并重启 api / worker / beat / frontend，
   最后验证 root、业务账号与 /api/healthz。

用法（在部署目录执行）
----------------------
    python3 scripts/reset_mysql_password.py          # 交互确认
    python3 scripts/reset_mysql_password.py --yes    # 非交互（推荐用于远程运维）

只依赖 Python 3 标准库与 docker / docker compose；不需要 pip 包。
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_PATH = REPO_ROOT / ".env"
TEMP_CONTAINER = "aegis-mysql-reset"
APP_SERVICES = ("api", "worker", "beat", "frontend")


class StepError(RuntimeError):
    """可读的步骤失败（main 捕获后只打印 message，不打印 traceback）。"""


def log(msg: str) -> None:
    print(f"[reset-mysql] {msg}", flush=True)


def warn(msg: str) -> None:
    print(f"[reset-mysql] ! {msg}", flush=True)


def run(
    cmd: list[str],
    *,
    input_text: str | None = None,
    check: bool = True,
    timeout: int | None = None,
    redact: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    """执行命令并合并 stderr；错误信息里的敏感串用 redact 替换。"""
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=str(REPO_ROOT),
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise StepError(f"找不到命令：{cmd[0]}（请确认在部署机且已装 Docker）") from exc
    except subprocess.TimeoutExpired as exc:
        raise StepError(f"命令超时（{timeout}s）：{' '.join(cmd)}") from exc

    out = proc.stdout or ""
    for secret in redact:
        if secret:
            out = out.replace(secret, "***")
    proc.stdout = out

    if check and proc.returncode != 0:
        shown = " ".join(cmd)
        for secret in redact:
            if secret:
                shown = shown.replace(secret, "***")
        raise StepError(f"命令失败（退出码 {proc.returncode}）：{shown}\n{out.strip()[-1200:]}")
    return proc


def detect_compose() -> list[str]:
    for base in (["docker", "compose"], ["docker-compose"]):
        try:
            proc = subprocess.run(
                base + ["version"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(REPO_ROOT),
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode == 0:
            return base
    raise StepError("找不到 docker compose（docker compose 或 docker-compose 都不可用）")


def compose(dc: list[str], *args: str, **kwargs):
    return run(dc + list(args), **kwargs)


# ---------------------------------------------------------------- .env 解析与修正
def parse_env_text(text: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        env[key] = value
    return env


def normalize_env_text(text: str) -> tuple[str, list[str]]:
    """去掉 CRLF / BOM；若 DATABASE_URL 里的口令与 MYSQL_PASSWORD 不一致则同步。"""
    reasons: list[str] = []
    if text.startswith("\ufeff"):
        text = text.lstrip("\ufeff")
        reasons.append("去掉 .env 的 UTF-8 BOM")
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        reasons.append("去掉 .env 行尾 CR（Windows 换行会让口令带 \\r 导致连不上库）")

    env = parse_env_text(text)
    password = env.get("MYSQL_PASSWORD", "")
    database_url = env.get("DATABASE_URL", "")
    if password and database_url:
        parts = urllib.parse.urlsplit(database_url)
        if parts.scheme.startswith("mysql"):
            current = urllib.parse.unquote(parts.password or "")
            if current != password:
                user = parts.username or env.get("MYSQL_USER", "aegis")
                host = parts.hostname or "mysql"
                port = parts.port
                netloc = (
                    f"{urllib.parse.quote(user, safe='')}:"
                    f"{urllib.parse.quote(password, safe='')}@{host}"
                )
                if port:
                    netloc += f":{port}"
                new_url = urllib.parse.urlunsplit(
                    (parts.scheme, netloc, parts.path, parts.query, parts.fragment)
                )
                lines = text.splitlines(keepends=True)
                for idx, line in enumerate(lines):
                    if re.match(r"^[ \t]*(?:export[ \t]+)?DATABASE_URL=", line):
                        ending = "\n" if line.endswith("\n") else ""
                        prefix = "export " if line.lstrip().startswith("export ") else ""
                        lines[idx] = f"{prefix}DATABASE_URL={new_url}{ending}"
                        text = "".join(lines)
                        reasons.append(
                            "把 DATABASE_URL 里的口令同步为 MYSQL_PASSWORD（URL 编码）"
                        )
                        break
    return text, reasons


def write_env_with_backup(text: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = ENV_PATH.with_name(f".env.bak-{stamp}")
    backup.write_bytes(ENV_PATH.read_bytes())
    try:
        os.chmod(backup, 0o600)
    except OSError:
        pass
    mode = ENV_PATH.stat().st_mode & 0o777
    with open(ENV_PATH, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    try:
        os.chmod(ENV_PATH, mode)
    except OSError:
        pass
    return backup


def read_env() -> dict[str, str]:
    if not ENV_PATH.is_file():
        raise StepError(f"找不到 {ENV_PATH}：请在部署目录（有 docker-compose.yml 与 .env 的那层）执行")
    raw = ENV_PATH.read_bytes().decode("utf-8")
    fixed, reasons = normalize_env_text(raw)
    if reasons:
        backup = write_env_with_backup(fixed)
        log(f"已修正 .env（备份：{backup.name}）：" + "；".join(reasons))
    env = parse_env_text(fixed)
    for key in ("MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD", "DATABASE_URL"):
        if not env.get(key):
            raise StepError(f".env 缺少 {key}，无法重置")
    parts = urllib.parse.urlsplit(env["DATABASE_URL"])
    if parts.scheme.startswith("mysql"):
        embedded = urllib.parse.unquote(parts.password or "")
        if embedded != env["MYSQL_PASSWORD"]:
            raise StepError("DATABASE_URL 里的口令与 MYSQL_PASSWORD 仍不一致，请检查 .env")
    return env


# ---------------------------------------------------------------- MySQL / Docker
def sql_quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "''")


def build_reset_sql(env: dict[str, str]) -> str:
    root_pw = env["MYSQL_ROOT_PASSWORD"]
    app_pw = env["MYSQL_PASSWORD"]
    user = env.get("MYSQL_USER") or "aegis"
    db = env.get("MYSQL_DATABASE") or "aegis_soc"
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", user):
        raise StepError(f"MYSQL_USER 含不支持的字符：{user!r}")
    if not re.fullmatch(r"[A-Za-z0-9_]+", db):
        raise StepError(f"MYSQL_DATABASE 含不支持的字符：{db!r}")
    q_root, q_app = sql_quote(root_pw), sql_quote(app_pw)
    return "\n".join(
        [
            "FLUSH PRIVILEGES;",
            f"CREATE USER IF NOT EXISTS '{user}'@'%' IDENTIFIED BY '{q_app}';",
            f"ALTER USER '{user}'@'%' IDENTIFIED BY '{q_app}';",
            f"GRANT ALL PRIVILEGES ON `{db}`.* TO '{user}'@'%';",
            "CREATE USER IF NOT EXISTS 'root'@'localhost' IDENTIFIED BY '%s';" % q_root,
            f"ALTER USER 'root'@'localhost' IDENTIFIED BY '{q_root}';",
            "FLUSH PRIVILEGES;",
        ]
    ) + "\n"


def mysql_container_info(dc: list[str]) -> tuple[str, str, str]:
    """返回 (container_id, 数据卷名/绑定目录, 镜像名)。"""
    proc = compose(dc, "ps", "-a", "-q", "mysql", check=False)
    cids = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
    cid = cids[0] if cids else ""
    volume = ""
    image = "mysql:8.0"
    if cid:
        proc = run(["docker", "inspect", "-f", "{{.Config.Image}}", cid], check=False)
        if proc.returncode == 0 and (proc.stdout or "").strip():
            image = proc.stdout.strip()
        proc = run(
            [
                "docker",
                "inspect",
                "-f",
                '{{range .Mounts}}{{if eq .Destination "/var/lib/mysql"}}'
                "{{.Type}}|{{.Name}}|{{.Source}}{{end}}{{end}}",
                cid,
            ],
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if proc.returncode == 0 and raw:
            parts = (raw.split("|", 2) + ["", "", ""])[:3]
            typ, name, source = parts
            volume = name if typ == "volume" and name else source
    if not volume:
        proc = run(["docker", "volume", "ls", "--format", "{{.Name}}"], check=False)
        names = [
            line.strip()
            for line in (proc.stdout or "").splitlines()
            if line.strip().endswith("mysql-data")
        ]
        if len(names) == 1:
            volume = names[0]
    if not volume:
        raise StepError("找不到 MySQL 数据卷；请确认 docker compose ps -a mysql 有记录")
    return cid, volume, image


def compose_mysql_exec(
    dc: list[str], password: str, sql: str, *, timeout: int = 20
) -> subprocess.CompletedProcess[str]:
    cmd = list(dc) + [
        "exec",
        "-T",
        "-e",
        f"MYSQL_PWD={password}",
        "mysql",
        "mysql",
        "-uroot",
        "-N",
        "-B",
    ]
    return run(cmd, input_text=sql, check=False, timeout=timeout, redact=(password,))


def app_can_connect(dc: list[str], env: dict[str, str], *, timeout: int = 15) -> tuple[bool, str]:
    user = env.get("MYSQL_USER") or "aegis"
    password = env["MYSQL_PASSWORD"]
    db = env.get("MYSQL_DATABASE") or "aegis_soc"
    cmd = list(dc) + [
        "exec",
        "-T",
        "-e",
        f"MYSQL_PWD={password}",
        "mysql",
        "mysql",
        f"-u{user}",
        "-h",
        "127.0.0.1",
        "-N",
        "-B",
        db,
        "-e",
        "SELECT 1;",
    ]
    proc = run(cmd, check=False, timeout=timeout, redact=(password,))
    return proc.returncode == 0, (proc.stdout or "").strip()


def wait_temp_ready(timeout: int = 90) -> None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        proc = run(["docker", "logs", "--tail=40", TEMP_CONTAINER], check=False, timeout=15)
        last = proc.stdout or ""
        if "ready for connections" in last:
            return
        time.sleep(1)
    raise StepError(f"临时 MySQL 未在 {timeout}s 内就绪：\n{last[-900:]}")


def reset_via_skip_grant(
    dc: list[str], volume: str, image: str, sql: str
) -> None:
    """停止 mysql，挂同一数据卷用 --skip-grant-tables 重置，随后清理临时容器。"""
    for svc in ("api", "worker", "beat"):
        compose(dc, "stop", svc, check=False)
    compose(dc, "stop", "mysql")
    run(["docker", "rm", "-f", TEMP_CONTAINER], check=False)
    try:
        log(f"启动临时 MySQL（{image}，--skip-grant-tables，卷 {volume}）...")
        run(
            [
                "docker",
                "run",
                "--rm",
                "-d",
                "--name",
                TEMP_CONTAINER,
                "-v",
                f"{volume}:/var/lib/mysql",
                image,
                "--skip-grant-tables",
                "--skip-networking",
            ]
        )
        wait_temp_ready()
        proc = run(
            ["docker", "exec", "-i", TEMP_CONTAINER, "mysql", "-uroot"],
            input_text=sql,
            check=False,
            timeout=60,
        )
        if proc.returncode != 0:
            raise StepError("临时 MySQL 重置失败：\n" + (proc.stdout or "").strip()[-1200:])
    finally:
        run(["docker", "rm", "-f", TEMP_CONTAINER], check=False)


def wait_db(dc: list[str], env: dict[str, str], timeout: int = 180) -> None:
    """同时验证 root 与业务账号，避免 mysqladmin ping 的「密码错也 healthy」假阳性。"""
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        proc = compose_mysql_exec(
            dc, env["MYSQL_ROOT_PASSWORD"], "SELECT 1;", timeout=8
        )
        if proc.returncode == 0:
            ok, out = app_can_connect(dc, env, timeout=8)
            if ok:
                return
            last = f"root 可连，但业务账号仍连不上：{out[-300:]}"
        else:
            last = (proc.stdout or "").strip()[-400:]
        time.sleep(2)
    raise StepError("等待 MySQL 就绪/账号验证超时：" + last)


def wait_api(env: dict[str, str], timeout: int = 150) -> bool:
    port = (env.get("FRONTEND_PORT") or "8080").strip().strip('"').strip("'") or "8080"
    url = f"http://127.0.0.1:{port}/api/healthz"
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:  # noqa: S310 - 本机地址
                if resp.status == 200:
                    body = resp.read().decode("utf-8", "replace")
                    log(f"API 已就绪：{url} -> {body[:180]}")
                    return True
        except Exception as exc:  # noqa: BLE001 - 启动期连接失败属预期
            last = str(exc)
        time.sleep(2)
    warn(f"API 在 {timeout}s 内未就绪（{last}）。数据库已重置，请查看 logs：")
    warn("  docker compose logs --tail=80 api")
    warn("  docker compose restart nginx    # 若 api IP 变化导致 nginx 502")
    return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description="把 MySQL 的 root / 业务账号口令重置为当前 .env 中的值（不动业务数据）"
    )
    parser.add_argument("--yes", "-y", action="store_true", help="不交互确认，直接执行")
    args = parser.parse_args()

    dc: list[str] | None = None
    try:
        env = read_env()
        dc = detect_compose()
        root_pw = env["MYSQL_ROOT_PASSWORD"]
        app_pw = env["MYSQL_PASSWORD"]
        user = env.get("MYSQL_USER") or "aegis"

        if not args.yes:
            print("将要执行：")
            print("  1) 必要时备份并修正 .env（CRLF、DATABASE_URL 口令不一致）")
            print(f"  2) 把 MySQL 的 root@localhost 与 {user}@% 口令重置为当前 .env 的值")
            print("  3) 用当前 .env 重建 mysql 并重启 api / worker / beat / frontend")
            print("  * 只改账号口令与容器环境，不执行 DROP/TRUNCATE，不动业务数据")
            if not sys.stdin.isatty():
                raise StepError("当前不是交互终端；确认后请加 --yes 再运行")
            if input("继续？[y/N] ").strip().lower() not in ("y", "yes"):
                print("已取消")
                return 0

        cid, volume, image = mysql_container_info(dc)
        log(f"MySQL 容器：{cid or '（不存在）'}；数据卷：{volume}；镜像：{image}")

        sql = build_reset_sql(env)
        direct_ok = False
        if cid:
            state = run(
                ["docker", "inspect", "-f", "{{.State.Running}}", cid], check=False
            )
            if (state.stdout or "").strip() == "true":
                log("尝试用当前 .env 的 root 口令直连 mysql ...")
                direct_ok = compose_mysql_exec(dc, root_pw, "SELECT 1;", timeout=15).returncode == 0

        if direct_ok:
            log("root 可直连；直接执行 ALTER USER ...")
            proc = compose_mysql_exec(dc, root_pw, sql, timeout=60)
            if proc.returncode != 0:
                raise StepError("ALTER USER 失败：\n" + (proc.stdout or "").strip()[-1200:])
        else:
            warn("当前 root 口令连不上 MySQL，改用临时实例（--skip-grant-tables）重置 ...")
            reset_via_skip_grant(dc, volume, image, sql)

        log("用当前 .env 重建 mysql 并重启 api / worker / beat / frontend ...")
        compose(
            dc,
            "up",
            "-d",
            "--force-recreate",
            "mysql",
            *APP_SERVICES,
            timeout=300,
        )

        log("验证 root 与业务账号均可登录 ...")
        wait_db(dc, env)
        log(f"MySQL 账号已与 .env 对齐（用户 {user}，密码长度 {len(app_pw)}）")

        ok = wait_api(env)
        if not ok:
            return 1
        print()
        log("完成。若之前 deploy.sh 卡在自证，可再执行：bash scripts/deploy.sh --no-pull")
        return 0
    except StepError as exc:
        print(f"\n[reset-mysql] 失败：{exc}", file=sys.stderr)
        if dc is not None:
            restored = compose(dc, "start", check=False, timeout=90)
            if restored.returncode == 0:
                print("[reset-mysql] 已尝试恢复原有容器；再确认：docker compose ps", file=sys.stderr)
            else:
                print("[reset-mysql] 恢复容器失败，请执行：docker compose up -d", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[reset-mysql] 已中断；如临时容器仍在，执行：docker rm -f " + TEMP_CONTAINER)
        return 130


if __name__ == "__main__":
    sys.exit(main())
