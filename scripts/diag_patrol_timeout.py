#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""首页 / 日志巡检 timeout 现场诊断脚本（只读，仅用标准库）。

用途：
    在部署机（有 docker compose 与生产数据的那台）上跑一遍，把「首页 /dashboard、
    日志巡检页各接口」的真实耗时，连同 Redis 缓存、MySQL 指标/索引/慢 SQL、
    nginx 499 与容器日志打成一个 txt 报告发回即可，不用在工作电脑上装任何东西。

在部署目录执行（Python 3.7+；宿主机太老就用下方容器内方式）：
    git pull
    python3 scripts/diag_patrol_timeout.py

    # 管理员口令默认取 .env 的 BOOTSTRAP_ADMIN_PASSWORD；若已改过口令，显式传入：
    DIAG_PASSWORD='当前 admin 口令' python3 scripts/diag_patrol_timeout.py
    python3 scripts/diag_patrol_timeout.py --password '当前 admin 口令'
    # 入口不是 8080 / 用户不是 admin：
    python3 scripts/diag_patrol_timeout.py --base http://127.0.0.1:8080 --user admin

    # 宿主机没有 python3 时，借用后端容器里的 python（此时只测 api:8000，测不到 nginx）：
    docker compose exec -T api python /app/scripts/diag_patrol_timeout.py --no-docker \
        --base http://127.0.0.1:8000
    # 容器内没有 .env 文件时可显式带口令：docker compose exec -T -e DIAG_PASSWORD='口令' api ...

说明：
    - 只读：不触发巡检、不写库、不删缓存、不改任何配置；HTTP 只发 GET 与登录 POST。
    - 为复现「打开首页」的冷路径，若 Redis 里 dashboard:overview 还没过期且 TTL ≤ 35s，
      会等它自然过期后再测一次（最多等 30 多秒，会在报告里写明）。
    - 报告默认写到仓库根目录 diag_timeout_report_<主机>_<时间>.txt（已加入 .gitignore），
      把整个 txt 发回即可；报告里不含口令和 token。
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parent.parent

# 关键性能索引：缺任一个都会让首页/巡检在大表上退化（见 sql/migrate_20261219_*.sql）
EXPECTED_INDEXES = {
    "alert_event": ("idx_alert_created", "idx_alert_status_created"),
    "lba_user_hourly": ("idx_lba_user_hour_scan",),
    "patrol_candidate": ("idx_patrol_run", "idx_patrol_decision_created"),
    "patrol_run": ("idx_patrol_time",),
    "ioc_indicator": ("idx_ioc_type_created",),
    "patrol_rule_whitelist": ("uk_patrol_rule_wl",),
}

MYSQL_SH = (
    'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" --batch --raw '
    '--default-character-set=utf8mb4 "$MYSQL_DATABASE"'
)

PS_SQL = (
    "SELECT REPLACE(REPLACE(IFNULL(DIGEST_TEXT,''),'\\t',' '),'\\n',' ') AS q, "
    "COUNT_STAR AS n, ROUND(SUM_TIMER_WAIT/1000000000,1) AS total_ms, "
    "ROUND(AVG_TIMER_WAIT/1000000000,1) AS avg_ms, ROUND(MAX_TIMER_WAIT/1000000000,1) AS max_ms, "
    "SUM_ROWS_EXAMINED AS rows_exam, SUM_NO_INDEX_USED AS no_idx "
    "FROM performance_schema.events_statements_summary_by_digest "
    "WHERE SCHEMA_NAME = DATABASE() AND DIGEST_TEXT IS NOT NULL "
    "ORDER BY SUM_TIMER_WAIT DESC LIMIT 500;"
)

MARKER_PY = r'''
import json, pathlib
targets = [
    ("/app/app/api/v1/patrols.py", ["CANDIDATE_SCAN_LIMIT", "/rule-whitelist/items"]),
    ("/app/app/api/v1/dashboard.py", ["patrol_overview"]),
    ("/app/app/services/patrol.py", ["auth_redirect_scan"]),
    ("/app/app/services/ban_layers.py", ["CACHE_PREFIX"]),
]
res = {}
for path, needles in targets:
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8", errors="ignore")
    except Exception as exc:
        for n in needles:
            res[n] = "unreadable:" + type(exc).__name__
        continue
    for n in needles:
        res[n] = n in text
print("@@MARK@@ " + json.dumps(res, ensure_ascii=False))
'''

DIRECT_PY = r'''
import json, os, time, urllib.request
base = os.environ.get("DIAG_URL", "http://127.0.0.1:8000").rstrip("/")
user = os.environ.get("DIAG_USER", "admin")
pwd = os.environ.get("DIAG_PASS", "")

def call(method, path, token=None, body=None, timeout=45):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            ms = int(round((time.perf_counter() - t0) * 1000))
            parsed = None
            try:
                parsed = json.loads(raw)
            except Exception:
                pass
            return {"status": resp.status, "ms": ms, "parsed": parsed}
    except Exception as exc:
        return {"status": None, "ms": int(round((time.perf_counter() - t0) * 1000)),
                "error": type(exc).__name__ + ": " + str(exc)}

login = call("POST", "/api/v1/auth/login", body={"username": user, "password": pwd})
token = ((login.get("parsed") or {}).get("data") or {}).get("access_token")
out = [{
    "label": "容器内直连 · 登录", "path": "/api/v1/auth/login",
    "status": login.get("status"), "ms": login.get("ms"), "ok": bool(token),
    "error": login.get("error") or ("" if token else str((login.get("parsed") or {}).get("msg", ""))),
}]
if token:
    for label, path in [
        ("容器内直连 · 最近一轮轻量头", "/api/v1/patrols/latest?candidates=false"),
        ("容器内直连 · 历史候选 24h", "/api/v1/patrols/candidates/recent?hours=24&limit=100"),
        ("容器内直连 · 历史候选 3d", "/api/v1/patrols/candidates/recent?hours=72&limit=100"),
        ("容器内直连 · 历史候选 2h", "/api/v1/patrols/candidates/recent?hours=2&limit=100"),
    ]:
        r = call("GET", path, token=token)
        parsed = r.get("parsed") or {}
        out.append({
            "label": label, "path": path, "status": r.get("status"), "ms": r.get("ms"),
            "ok": r.get("status") == 200 and parsed.get("code") == 0,
            "error": r.get("error") or ("" if parsed.get("code") == 0 else str(parsed.get("msg", ""))),
        })
print("@@DIAG@@" + json.dumps(out, ensure_ascii=False))
'''


# --------------------------------------------------------------------------- 基础工具
def read_dotenv(path: Path) -> dict:
    env = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return env


def fmt_size(n) -> str:
    if n is None:
        return "-"
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "-"
    if n < 1024:
        return f"{n}B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f}KB"
    return f"{n / 1024 / 1024:.2f}MB"


def _num(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _secs(ms) -> str:
    try:
        return f"{ms / 1000:.2f}s"
    except (TypeError, ValueError):
        return "-"


class CmdResult:
    __slots__ = ("ok", "rc", "out", "err", "ms")

    def __init__(self, ok: bool, rc: int, out: str, err: str, ms: int):
        self.ok, self.rc, self.out, self.err, self.ms = ok, rc, out, err, ms


class Docker:
    def __init__(self, root: Path):
        self.root = root
        self.available = False
        self.compose: list[str] = []
        self.reason = ""
        if os.path.exists("/.dockerenv"):
            self.reason = "脚本运行在容器内（/.dockerenv 存在），跳过宿主机 docker 采集"
            return
        if shutil.which("docker") is None:
            self.reason = "未找到 docker 命令"
            return
        for cand in (["docker", "compose"], ["docker-compose"]):
            try:
                cp = subprocess.run(cand + ["version"], capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", timeout=15)
            except Exception:
                continue
            if cp.returncode == 0:
                self.compose = cand
                self.available = True
                return
        self.reason = "docker compose 不可用"

    def run(self, args: list[str], timeout: int = 30, input_text: str | None = None) -> CmdResult:
        t0 = time.perf_counter()
        if not self.available:
            return CmdResult(False, -1, "", self.reason, 0)
        try:
            cp = subprocess.run(args, cwd=str(self.root), input=input_text, capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=timeout)
            elapsed = int(round((time.perf_counter() - t0) * 1000))
            return CmdResult(cp.returncode == 0, cp.returncode, cp.stdout or "", cp.stderr or "", elapsed)
        except subprocess.TimeoutExpired:
            elapsed = int(round((time.perf_counter() - t0) * 1000))
            return CmdResult(False, -2, "", f"执行超过 {timeout}s", elapsed)
        except Exception as exc:
            elapsed = int(round((time.perf_counter() - t0) * 1000))
            return CmdResult(False, -3, "", f"{type(exc).__name__}: {exc}", elapsed)

    def svc_exec(self, service: str, cmd: list[str], timeout: int = 30,
                 input_text: str | None = None, env: dict | None = None) -> CmdResult:
        argv = list(self.compose) + ["exec", "-T"]
        if env:
            for key, value in env.items():
                argv += ["-e", f"{key}={value}"]
        argv += [service] + list(cmd)
        return self.run(argv, timeout=timeout, input_text=input_text)

    def logs(self, service: str, tail: int = 400, timeout: int = 25) -> CmdResult:
        return self.run(list(self.compose) + ["logs", f"--tail={tail}", service],
                        timeout=timeout)


# --------------------------------------------------------------------------- HTTP 实测
def http_call(base: str, method: str, path: str, token: str | None = None,
              body: dict | None = None, timeout: int = 45) -> dict:
    url = base.rstrip("/") + path
    parts = urlsplit(url)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    target = parts.path + (("?" + parts.query) if parts.query else "")
    headers = {
        "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
        "Accept-Encoding": "identity",
        "Connection": "close",
        "User-Agent": "AegisSoc-Diag/1.0",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    res = {
        "path": path, "method": method, "status": None, "elapsed_ms": 0, "ttfb_ms": None,
        "size": 0, "ok": False, "timed_out": False, "error": "", "summary": "",
        "limit_s": timeout, "_parsed": None, "api_code": None, "api_msg": "",
    }
    started = time.perf_counter()
    conn = None
    try:
        if parts.scheme == "https":
            ctx = ssl._create_unverified_context()
            conn = HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = HTTPConnection(host, port, timeout=timeout)
        conn.request(method, target, body=payload, headers=headers)
        resp = conn.getresponse()
        res["ttfb_ms"] = int(round((time.perf_counter() - started) * 1000))
        raw = resp.read()
        res["elapsed_ms"] = int(round((time.perf_counter() - started) * 1000))
        res["status"] = resp.status
        res["size"] = len(raw)
        ctype = (resp.getheader("Content-Type") or "").lower()
        parsed = None
        if "json" in ctype or raw[:1] in (b"{", b"["):
            try:
                parsed = json.loads(raw.decode("utf-8", "replace"))
            except (ValueError, UnicodeDecodeError):
                parsed = None
        if isinstance(parsed, dict):
            res["_parsed"] = parsed
            res["api_code"] = parsed.get("code")
            res["api_msg"] = str(parsed.get("msg") or "")
            res["summary"] = summarize(parsed)
        elif res["status"] == 200 and path == "/":
            title = re.search(r"<title>([^<]{0,80})</title>", raw.decode("utf-8", "replace"), re.I)
            res["summary"] = "HTML" + (f" title={title.group(1)}" if title else "")
        res["ok"] = res["status"] == 200 and (not isinstance(parsed, dict) or parsed.get("code") == 0)
        if res["status"] == 200 and isinstance(parsed, dict) and parsed.get("code") != 0:
            res["error"] = f"业务码 {parsed.get('code')}: {res['api_msg'][:120]}"
    except (socket.timeout, TimeoutError):
        res["timed_out"] = True
        res["elapsed_ms"] = int(round((time.perf_counter() - started) * 1000))
        res["ttfb_ms"] = None
        res["error"] = f"等待超过 {timeout}s 仍未返回（客户端主动放弃）"
    except Exception as exc:
        res["elapsed_ms"] = int(round((time.perf_counter() - started) * 1000))
        res["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return res


def summarize(parsed: dict) -> str:
    data = parsed.get("data")
    if not isinstance(data, dict):
        return ""
    bits: list[str] = []
    po = data.get("patrol_overview")
    if isinstance(po, dict):
        runs = po.get("runs") if isinstance(po.get("runs"), dict) else {}
        bits.append(
            f"巡检态势: 轮次={runs.get('total')} 命中={po.get('candidate_hits')} "
            f"可封禁IP={po.get('would_block_ips')} 规则Top={len(po.get('rules_top') or [])}"
        )
    if "second_layer_unique_ips" in data:
        first = data.get("first_layer") if isinstance(data.get("first_layer"), dict) else {}
        second = data.get("second_layer") if isinstance(data.get("second_layer"), dict) else {}
        bits.append(
            f"分层: 一层IP={first.get('ips')} 二层IP={second.get('ips')} "
            f"未生效={data.get('ineffective_ip_count')}"
        )
    for key in ("total", "returned", "scanned", "truncated", "runs_in_window"):
        if key in data and not isinstance(data[key], (dict, list)):
            bits.append(f"{key}={data[key]}")
    if isinstance(data.get("items"), list):
        bits.append(f"items={len(data['items'])}")
    if isinstance(data.get("candidates"), list):
        bits.append(f"candidates={len(data['candidates'])}")
    if isinstance(data.get("rules"), list):
        bits.append(f"rules={len(data['rules'])}")
    for key in ("id", "status", "candidate_count", "would_block", "fetched", "duration_ms"):
        if key in data and not isinstance(data.get(key), (dict, list)):
            bits.append(f"{key}={data.get(key)}")
    if not bits and isinstance(data.get("ip_value"), str):
        bits.append(f"ip={data.get('ip_value')} rounds={len(data.get('rounds') or [])}")
    return " ".join(bits)[:220]


def run_http_suite(ctx: dict) -> None:
    base, timeout, results = ctx["base"], ctx["timeout"], ctx["results"]

    def rec(group: str, label: str, method: str, path: str, *, auth: bool = True,
            body: dict | None = None, tmo: int | None = None) -> dict:
        token = ctx.get("token") if auth else None
        res = http_call(base, method, path, token=token, body=body, timeout=tmo or timeout)
        res.update({"group": group, "label": label, "method": method, "path": path})
        print(f"  · [{group}] {label} → {res.get('status') or 'ERR'} {res['elapsed_ms']}ms", flush=True)
        results.append(res)
        return res

    # --- 连通 & 登录 ---
    rec("连通", "前端首页 HTML", "GET", "/", auth=False)
    hz = rec("连通", "健康检查", "GET", "/api/healthz", auth=False)
    parsed = hz.get("_parsed")
    if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict):
        ctx["healthz"] = parsed["data"]
        h = ctx["healthz"]
        hz["summary"] = (f"status={h.get('status')} cache={h.get('cache')} "
                         f"commit={h.get('commit')} started={h.get('started_at')}")
    login = rec("连通", "管理员登录", "POST", "/api/v1/auth/login", auth=False,
                body={"username": ctx["user"], "password": ctx.get("password") or ""})
    lp = login.get("_parsed") or {}
    ldata = lp.get("data") if isinstance(lp.get("data"), dict) else {}
    token = ldata.get("access_token") or ldata.get("token")
    if not token:
        login["ok"] = False
        login["summary"] = ("登录失败：若已改过口令，用 --password 或 DIAG_PASSWORD "
                            "传当前登录口令后重跑（只读）")
        return
    ctx["token"] = token
    login["summary"] = f"role={ldata.get('role_code') or ldata.get('role') or '-'}"

    # --- 首页 /dashboard：等 30s 缓存自然过期后测冷重建，再测热缓存 ---
    key = next((k for k in (ctx.get("redis_before") or {}).get("keys", [])
                if k.get("key") == "dashboard:overview"), None)
    ttl = None
    if key:
        try:
            ttl = int(key.get("ttl"))
        except (TypeError, ValueError):
            ttl = None
    waited = 0.0
    if ttl is not None and 0 < ttl <= 35:
        waited = ttl + 0.8
        print(f"  · 等待首页缓存 dashboard:overview 自然过期（{waited:.1f}s），复现首次打开…", flush=True)
        time.sleep(waited)
    ctx["dash_wait_s"] = round(waited, 1)
    rec("首页大盘", "首次打开（缓存过期后重建）", "GET", "/api/v1/dashboard")
    time.sleep(0.3)
    rec("首页大盘", "再次打开（30s 缓存命中）", "GET", "/api/v1/dashboard")

    # --- 行为分析（LBA）：首页 /dashboard 内嵌调用同一个 lba.login_overview，
    #     历史 nginx 499 也大量集中在 lba 两个接口；单独实测便于定位 ---
    rec("行为分析(LBA)", "登录概览 24h（首页内嵌同一计算）", "GET",
        "/api/v1/lba/login/overview?range=24h")
    rec("行为分析(LBA)", "异常用户 24h", "GET",
        "/api/v1/lba/login/anomaly-users?range=24h&page=1&page_size=20")

    # --- 巡检页首屏（逐条串行，识别单个慢接口）---
    latest = rec("巡检页首屏", "最近一轮轻量头", "GET", "/api/v1/patrols/latest?candidates=false")
    rec("巡检页首屏", "历史批次列表", "GET", "/api/v1/patrols?page=1&page_size=10")
    rec("巡检页首屏", "规则说明目录", "GET", "/api/v1/patrols/rules")
    rec("巡检页首屏", "巡检配置", "GET", "/api/v1/patrols/config")
    rec("巡检页首屏", "规则白名单（聚合）", "GET", "/api/v1/patrols/rule-whitelist")
    rec("巡检页首屏", "规则白名单明细", "GET", "/api/v1/patrols/rule-whitelist/items")
    rec("巡检页首屏", "规则白名单明细（按规则筛选）", "GET",
        "/api/v1/patrols/rule-whitelist/items?rule_key=auth_redirect_scan")

    run_id = None
    llp = latest.get("_parsed") or {}
    if isinstance(llp.get("data"), dict):
        raw_id = llp["data"].get("id")
        if isinstance(raw_id, int) or (isinstance(raw_id, str) and raw_id.isdigit()):
            run_id = str(raw_id)
    ctx["run_id"] = run_id

    def par(group: str, jobs: list[tuple[str, str]]) -> list[dict]:
        token = ctx.get("token")

        def one(job):
            label, path = job
            res = http_call(base, "GET", path, token=token, timeout=timeout)
            res.update({"group": group, "label": label, "method": "GET", "path": path})
            return res

        with ThreadPoolExecutor(max_workers=max(1, len(jobs))) as pool:
            outs = list(pool.map(one, jobs))
        for res in outs:
            print(f"  · [{group}] {res['label']} → {res.get('status') or 'ERR'} {res['elapsed_ms']}ms",
                  flush=True)
            results.append(res)
        return outs

    # --- 首屏并发（Patrol.vue onMounted 的 Promise.allSettled 三接口）---
    par("首屏并发(3接口)", [
        ("并发·最近一轮轻量头", "/api/v1/patrols/latest?candidates=false"),
        ("并发·历史批次列表", "/api/v1/patrols?page=1&page_size=10"),
        ("并发·规则说明目录", "/api/v1/patrols/rules"),
    ])

    # --- 首帧后异步加载（layers + recent 24h + 白名单 + 候选明细，页面同时发出）---
    if run_id:
        detail_job = ("并发·最近一轮候选明细", f"/api/v1/patrols/{run_id}")
    else:
        detail_job = ("并发·规则白名单明细", "/api/v1/patrols/rule-whitelist/items")
    after = par("首帧后异步加载(并发)", [
        ("并发·封禁分层账本 7d", "/api/v1/ioc/stats/ban-layers?days=7"),
        ("并发·历史候选 24h", "/api/v1/patrols/candidates/recent?hours=24&limit=100"),
        ("并发·规则白名单", "/api/v1/patrols/rule-whitelist"),
        detail_job,
    ])

    # --- 历史候选 IP：3d / 2h / 7d / 24h 复测（用户点选的时间范围）---
    r3d = rec("历史候选(时间切换)", "历史候选 3d（hours=72）", "GET",
              "/api/v1/patrols/candidates/recent?hours=72&limit=100")
    rec("历史候选(时间切换)", "历史候选 2h（hours=2）", "GET",
        "/api/v1/patrols/candidates/recent?hours=2&limit=100")
    rec("历史候选(时间切换)", "历史候选 7d（hours=168）", "GET",
        "/api/v1/patrols/candidates/recent?hours=168&limit=100")
    rec("历史候选(时间切换)", "历史候选 24h 再查一次（无缓存复测）", "GET",
        "/api/v1/patrols/candidates/recent?hours=24&limit=100")

    # --- 封禁分层：其它窗口 + 7d 再看一次（30s 缓存命中）---
    rec("封禁分层", "封禁分层 30d", "GET", "/api/v1/ioc/stats/ban-layers?days=30")
    rec("封禁分层", "封禁分层 1d", "GET", "/api/v1/ioc/stats/ban-layers?days=1")
    rec("封禁分层", "封禁分层 7d 再查（30s 缓存）", "GET", "/api/v1/ioc/stats/ban-layers?days=7")

    # --- 单个 IP 逐轮历史（取 3d 或 24h 候选第一条）---
    def first_ip(res: dict) -> str:
        p = res.get("_parsed") or {}
        d = p.get("data") if isinstance(p, dict) else None
        items = d.get("items") if isinstance(d, dict) else None
        if isinstance(items, list) and items and isinstance(items[0], dict):
            return str(items[0].get("ip_value") or "").strip()
        return ""

    r24 = next((r for r in after if r.get("path", "").startswith(
        "/api/v1/patrols/candidates/recent?hours=24")), None)
    ip = first_ip(r3d) or (first_ip(r24) if r24 else "")
    if ip:
        rec("其它接口", "单个 IP 逐轮历史（来自候选首行）", "GET",
            f"/api/v1/patrols/ip/{quote(ip, safe='')}/history?hours=24")
    else:
        ctx["notes"].append("3d / 24h 历史候选中没有 IP，跳过「单个 IP 逐轮历史」接口实测。")


# --------------------------------------------------------------------------- Docker 采集
def collect_docker_basic(docker: Docker) -> tuple[str, str]:
    if not docker.available:
        return "", f"跳过：{docker.reason}"
    ps = docker.run(list(docker.compose) + ["ps"], timeout=20)
    ps_text = "\n".join((ps.out or "").splitlines()[:14]) if ps.ok else f"docker compose ps 失败：{ps.err[:160]}"
    st = docker.run(["docker", "stats", "--no-stream", "--format",
                     "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}"], timeout=45)
    stats_text = "\n".join((st.out or "").splitlines()[:12]) if st.ok else f"docker stats 失败：{st.err[:160]}"
    return ps_text, stats_text


def redis_snapshot(docker: Docker) -> dict:
    snap = {"reachable": False, "keys": [], "info": {}, "dbsize": None,
            "err": "", "ping_ms": None}
    if not docker.available:
        snap["err"] = docker.reason
        return snap
    t0 = time.perf_counter()
    cp = docker.svc_exec("redis", ["redis-cli", "--raw", "PING"], timeout=10)
    snap["ping_ms"] = int(round((time.perf_counter() - t0) * 1000))
    if not cp.ok or "PONG" not in (cp.out or ""):
        snap["err"] = (cp.err or cp.out or "PING 失败").strip()[:200]
        return snap
    snap["reachable"] = True
    cp = docker.svc_exec("redis", ["redis-cli", "--raw", "INFO"], timeout=15)
    info = {}
    for line in (cp.out or "").splitlines():
        if ":" in line and not line.startswith("#"):
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    keep = ["redis_version", "used_memory_human", "used_memory_peak_human", "maxmemory_human",
            "maxmemory_policy", "keyspace_hits", "keyspace_misses", "evicted_keys",
            "expired_keys", "instantaneous_ops_per_sec", "total_commands_processed",
            "connected_clients"]
    snap["info"] = {k: info[k] for k in keep if k in info}
    cp = docker.svc_exec("redis", ["redis-cli", "--raw", "DBSIZE"], timeout=10)
    try:
        snap["dbsize"] = int((cp.out or "").strip().splitlines()[0])
    except Exception:
        snap["dbsize"] = None
    seen: list[str] = []
    for pattern in ("dashboard:*", "ban_layers:*", "lba:overview:*", "edge:overview:*",
                    "aegis:system:*"):
        cp = docker.svc_exec("redis", ["redis-cli", "--raw", "--scan", "--pattern", pattern],
                             timeout=10)
        names = [x.strip() for x in (cp.out or "").splitlines() if x.strip()][:10]
        for name in names:
            if name in seen or len(seen) >= 30:
                continue
            seen.append(name)
            cp_t = docker.svc_exec("redis", ["redis-cli", "--raw", "TTL", name], timeout=10)
            ttl = (cp_t.out or "").strip().splitlines()
            cp_s = docker.svc_exec("redis", ["redis-cli", "--raw", "STRLEN", name], timeout=10)
            size = (cp_s.out or "").strip().splitlines()
            snap["keys"].append({"key": name, "ttl": ttl[0] if ttl else "?",
                                 "size": size[0] if size else "?"})
    return snap


def collect_nginx(docker: Docker) -> dict:
    data = {"access_total": 0, "counts": {}, "api_status": {}, "top_499": [],
            "top_499_time": {}, "recent_499": [], "recent_api": [],
            "error_lines": [], "err": ""}
    if not docker.available:
        data["err"] = docker.reason
        return data
    cp = docker.svc_exec("nginx", ["sh", "-c",
                                   "tail -n 8000 /var/log/nginx/aegis_access.log 2>/dev/null || true"],
                         timeout=25)
    lines = (cp.out or "").splitlines()
    data["access_total"] = len(lines)
    rx = re.compile(r'"([A-Z]+) (\S+) HTTP/[^"]+" (\d{3}) ')
    ts_rx = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]")
    counts: dict[str, int] = {}
    top: dict[str, int] = {}
    top_499_time: dict[str, dict[str, str]] = {}
    api_status: dict[str, int] = {}
    recent_499: list[str] = []
    recent_api: list[str] = []
    for ln in lines:
        m = rx.search(ln)
        if not m:
            continue
        path, status = m.group(2), m.group(3)
        if status.startswith(("4", "5")):
            counts[status] = counts.get(status, 0) + 1
        base_path = path.split("?")[0]
        if "/api/v1/dashboard" in base_path or "/api/v1/patrols" in base_path \
                or "/api/v1/ioc/stats/ban-layers" in base_path \
                or "/api/v1/lba/login" in base_path:
            api_status[status] = api_status.get(status, 0) + 1
            recent_api.append(ln[:260])
        if status == "499":
            top[base_path] = top.get(base_path, 0) + 1
            m_ts = ts_rx.search(ln)
            if m_ts:
                try:
                    stamp = datetime.strptime(
                        m_ts.group(1), "%d/%b/%Y:%H:%M:%S %z"
                    ).astimezone(timezone(timedelta(hours=8))).strftime("%m-%d %H:%M")
                    slot = top_499_time.setdefault(base_path, {"first": "", "last": ""})
                    if not slot["first"]:
                        slot["first"] = stamp
                    slot["last"] = stamp
                except ValueError:
                    pass
            recent_499.append(ln[:260])
    data["counts"] = counts
    data["api_status"] = api_status
    data["top_499"] = sorted(top.items(), key=lambda kv: -kv[1])[:8]
    data["top_499_time"] = top_499_time
    data["recent_499"] = recent_499[-8:]
    data["recent_api"] = recent_api[-8:]
    cp = docker.svc_exec("nginx", ["sh", "-c",
                                   "tail -n 30 /var/log/nginx/aegis_error.log 2>/dev/null || true"],
                         timeout=15)
    data["error_lines"] = [ln[:260] for ln in (cp.out or "").splitlines()[-12:]]
    return data


def collect_docker_logs(docker: Docker, service: str, tail: int, pattern: str,
                        limit: int = 22) -> list[str]:
    if not docker.available:
        return []
    cp = docker.logs(service, tail=tail, timeout=25)
    if not cp.ok:
        return [f"日志读取失败：{cp.err[:200]}"]
    rx = re.compile(pattern, re.I)
    hits = [ln[:250] for ln in (cp.out or "").splitlines() if rx.search(ln)]
    return hits[-limit:]


def mysql_run(docker: Docker, sql: str, timeout: int = 90) -> tuple[int, str, str, int]:
    if not docker.available:
        return -1, "", docker.reason, 0
    cp = docker.svc_exec("mysql", ["sh", "-c", MYSQL_SH], timeout=timeout, input_text=sql)
    err = "\n".join(ln for ln in (cp.err or "").splitlines()
                    if "Using a password" not in ln)[:600]
    out = "\n".join(ln for ln in (cp.out or "").splitlines()
                    if not ln.startswith("mysql: "))
    return cp.rc, out, err, cp.ms


def tsv_rows(text: str) -> tuple[list[str], list[list[str]]]:
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return [], []
    return lines[0].split("\t"), [ln.split("\t") for ln in lines[1:]]


def kv_rows(text: str) -> dict:
    _, rows = tsv_rows(text)
    return {r[0]: (r[1] if len(r) > 1 else "") for r in rows if r}


def ps_snapshot(docker: Docker) -> tuple[dict | None, str]:
    rc, out, err, _ = mysql_run(docker, PS_SQL, timeout=60)
    if rc != 0:
        return None, (err or out or "performance_schema 查询失败")[:260]
    _, rows = tsv_rows(out)
    snap: dict[str, dict] = {}
    for r in rows:
        if len(r) < 7:
            continue
        q = r[0]
        if "events_statements_summary_by_digest" in q:
            continue
        try:
            snap[q] = {
                "n": int(r[1]), "total_ms": float(r[2] or 0), "avg_ms": float(r[3] or 0),
                "max_ms": float(r[4] or 0), "rows_exam": int(r[5] or 0),
                "no_idx": int(r[6] or 0),
            }
        except (TypeError, ValueError):
            continue
    return snap, ""


def mysql_pre(docker: Docker) -> dict:
    data = {"available": docker.available, "probe_ms": None, "probe_err": "",
            "variables": {}, "status": {}, "ps": None, "ps_err": ""}
    if not docker.available:
        data["ps_err"] = docker.reason
        return data
    rc, out, err, ms = mysql_run(docker, "SELECT 1 AS ok;", timeout=20)
    data["probe_ms"] = ms
    if rc != 0:
        data["probe_err"] = (err or out)[:200]
        return data
    rc, out, _, _ = mysql_run(
        docker,
        "SHOW VARIABLES WHERE Variable_name IN ('version','innodb_buffer_pool_size',"
        "'max_connections','slow_query_log','long_query_time','log_output');", timeout=20)
    data["variables"] = kv_rows(out) if rc == 0 else {}
    rc, out, _, _ = mysql_run(
        docker,
        "SHOW GLOBAL STATUS WHERE Variable_name IN ('Uptime','Threads_connected',"
        "'Threads_running','Slow_queries','Questions','Com_select',"
        "'Innodb_buffer_pool_read_requests','Innodb_buffer_pool_reads',"
        "'Innodb_row_lock_waits','Innodb_row_lock_time_avg','Created_tmp_disk_tables',"
        "'Created_tmp_tables');", timeout=20)
    data["status"] = kv_rows(out) if rc == 0 else {}
    data["ps"], data["ps_err"] = ps_snapshot(docker)
    return data


def mysql_post(docker: Docker, pre: dict) -> dict:
    data = {"status2": {}, "ps2": None, "ps_err": "", "tables": [], "indexes": [],
            "counts": [], "long_queries": [], "process_total": None, "err": ""}
    if not docker.available:
        data["err"] = docker.reason
        return data
    rc, out, err, _ = mysql_run(
        docker,
        "SHOW GLOBAL STATUS WHERE Variable_name IN ('Uptime','Threads_connected',"
        "'Threads_running','Slow_queries','Questions','Com_select',"
        "'Innodb_buffer_pool_read_requests','Innodb_buffer_pool_reads',"
        "'Innodb_row_lock_waits','Innodb_row_lock_time_avg');", timeout=20)
    data["status2"] = kv_rows(out) if rc == 0 else {}
    data["ps2"], data["ps_err"] = ps_snapshot(docker)
    rc, out, err, _ = mysql_run(
        docker,
        "SELECT TABLE_NAME, TABLE_ROWS, ROUND((DATA_LENGTH+INDEX_LENGTH)/1048576,1) AS size_mb "
        "FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() "
        "ORDER BY (DATA_LENGTH+INDEX_LENGTH) DESC LIMIT 12;", timeout=30)
    if rc == 0:
        _, data["tables"] = tsv_rows(out)
    rc, out, err, _ = mysql_run(
        docker,
        "SELECT TABLE_NAME, INDEX_NAME, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) "
        "FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN "
        "('alert_event','lba_user_hourly','patrol_run','patrol_candidate',"
        "'patrol_rule_whitelist','ioc_indicator','patrol_ip_round','device_task','ioc_source') "
        "GROUP BY TABLE_NAME, INDEX_NAME ORDER BY TABLE_NAME, INDEX_NAME;", timeout=30)
    if rc == 0:
        _, data["indexes"] = tsv_rows(out)
    for tbl in ("patrol_run", "patrol_candidate", "patrol_rule_whitelist", "patrol_ip_round"):
        rc, out, err, ms = mysql_run(docker, f"SELECT COUNT(*) AS n FROM `{tbl}`;", timeout=30)
        if rc == 0:
            _, rows = tsv_rows(out)
            n = rows[0][0] if rows and rows[0] else "?"
            data["counts"].append({"table": tbl, "n": n, "ms": ms, "err": ""})
        else:
            data["counts"].append({"table": tbl, "n": "-", "ms": ms,
                                   "err": (err or out)[:120]})
    rc, out, err, _ = mysql_run(docker, "SHOW FULL PROCESSLIST;", timeout=20)
    if rc == 0:
        _, rows = tsv_rows(out)
        data["process_total"] = len(rows)
        for r in rows:
            if len(r) < 8:
                continue
            try:
                tm = int(r[5])
            except ValueError:
                tm = 0
            if tm >= 1 and r[4] != "Sleep":
                data["long_queries"].append({
                    "time": tm, "cmd": r[4], "state": r[6], "info": (r[7] or "")[:240],
                })
        data["long_queries"].sort(key=lambda x: -x["time"])
        data["long_queries"] = data["long_queries"][:8]
    return data


def ps_delta(before: dict | None, after: dict | None) -> list[dict]:
    if not before or not after:
        return []
    items = []
    for q, a in after.items():
        b = before.get(q)
        dn = a["n"] - (b["n"] if b else 0)
        if dn <= 0:
            continue
        items.append({
            "q": q, "n": dn,
            "total_ms": round(a["total_ms"] - (b["total_ms"] if b else 0.0), 1),
            "avg_ms": a["avg_ms"], "max_ms": a["max_ms"],
            "rows_exam": a["rows_exam"] - (b["rows_exam"] if b else 0),
            "no_idx": a["no_idx"] - (b["no_idx"] if b else 0),
        })
    items.sort(key=lambda x: -x["total_ms"])
    return items


def collect_markers(docker: Docker) -> dict:
    markers = {"backend": {}, "frontend": "", "err": ""}
    if not docker.available:
        markers["err"] = docker.reason
        return markers
    cp = docker.svc_exec("api", ["python", "-"], timeout=30, input_text=MARKER_PY)
    line = next((ln for ln in (cp.out or "").splitlines() if ln.startswith("@@MARK@@")), "")
    if line:
        try:
            markers["backend"] = json.loads(line[len("@@MARK@@"):].strip())
        except ValueError:
            markers["err"] = "容器内代码标记 JSON 解析失败"
    else:
        markers["err"] = (cp.err or cp.out or "读取 api 容器代码失败").strip()[:200]
    cp = docker.svc_exec(
        "frontend",
        ["sh", "-c", "grep -l 'rule-whitelist/items' /usr/share/nginx/html/assets/*.js "
                     "2>/dev/null | head -1"], timeout=20)
    markers["frontend"] = (cp.out or "").strip()
    return markers


def collect_direct(docker: Docker, ctx: dict) -> list[dict]:
    if not docker.available or not ctx.get("password"):
        return []
    cp = docker.svc_exec(
        "api", ["python", "-"], timeout=140, input_text=DIRECT_PY,
        env={"DIAG_URL": "http://127.0.0.1:8000", "DIAG_USER": ctx["user"],
             "DIAG_PASS": ctx["password"]})
    for ln in (cp.out or "").splitlines():
        if ln.startswith("@@DIAG@@"):
            try:
                return json.loads(ln[len("@@DIAG@@"):].strip())
            except ValueError:
                return []
    detail = (cp.err or cp.out or "容器内直连脚本无输出").strip()[:200]
    return [{"label": "容器内直连", "path": "-", "status": None, "ms": 0, "ok": False,
             "error": detail}]


# --------------------------------------------------------------------------- 报告
def render_http_rows(lines: list[str], results: list[dict]) -> None:
    current = None
    idx = 0
    for r in results:
        group = r.get("group", "")
        if group != current:
            current = group
            lines.append(f"  ── {group} ──")
        idx += 1
        flags = []
        if r.get("timed_out"):
            flags.append(f"超时>{r.get('limit_s')}s")
        elif r["elapsed_ms"] > 30000:
            flags.append(">30s")
        elif r["elapsed_ms"] > 15000:
            flags.append(">15s")
        elif r["elapsed_ms"] > 3000:
            flags.append("慢")
        if not r.get("ok"):
            flags.append("失败")
        flag = " ".join(flags) or "ok"
        ttfb = r.get("ttfb_ms")
        lines.append(
            f"  {idx:>2} | {r['elapsed_ms']:>6}ms | {str(ttfb if ttfb is not None else '-'):>6} | "
            f"{str(r.get('status') or '-'):>3} | {fmt_size(r.get('size')):>8} | {flag:<10} | "
            f"{r.get('label')}  [{r.get('method')} {r.get('path')}]"
        )
        parts = []
        if r.get("summary"):
            parts.append(r["summary"])
        if r.get("error"):
            parts.append("错误: " + r["error"])
        if r.get("note"):
            parts.append("备注: " + r["note"])
        if parts:
            lines.append("       " + " | ".join(parts)[:260])


def compute_findings(ctx: dict) -> list[str]:
    out: list[str] = []
    res = ctx.get("results") or []
    docker_ok = ctx.get("docker_available")

    login = next((r for r in res if r.get("path") == "/api/v1/auth/login"), None)
    if login is not None and not ctx.get("token"):
        reason = (login.get("error")
                  or str((login.get("_parsed") or {}).get("msg") or "")
                  or f"HTTP {login.get('status')}").strip()
        if login.get("timed_out") or login.get("status") is None:
            out.append(f"[!!] 登录接口未返回（{reason[:100]}）：检查 --base={ctx['base']} 入口是否可达"
                       f"（nginx / api 容器）；地址无误则用 --password 提供当前 admin 口令重跑。")
        else:
            out.append(f"[!!] 管理员登录失败（{reason[:100]}）：业务接口未实测；"
                       f".env 的 BOOTSTRAP_ADMIN_PASSWORD 通常只是首次启动初始口令，改过即失效；"
                       f"请用 --password '当前登录口令' 或 DIAG_PASSWORD 重跑。")

    dash = [r for r in res if r.get("path") == "/api/v1/dashboard"]
    if dash:
        cold = dash[0]
        hot = dash[1] if len(dash) > 1 else None
        if cold.get("timed_out"):
            out.append(f"[!!] 首页 /api/v1/dashboard 超过 {ctx['timeout']}s 仍未返回；"
                       f"前端 axios 默认 15s，打开首页必弹 timeout。")
        elif cold.get("elapsed_ms", 0) > 15000:
            out.append(f"[!!] 首页 /api/v1/dashboard 缓存过期后重建耗时 {_secs(cold['elapsed_ms'])}，"
                       f"超过前端 axios 默认 15s —— 这就是打开首页/首页的日志巡检态势弹 timeout 的直接原因。")
        elif cold.get("elapsed_ms", 0) > 3000:
            out.append(f"[慢] 首页 /api/v1/dashboard 缓存过期后重建耗时 {_secs(cold['elapsed_ms'])}"
                       f"（未超 15s，但偏慢）。")
        else:
            out.append(f"[OK] 首页 /api/v1/dashboard 缓存过期后重建 {cold.get('elapsed_ms')}ms，未超 15s。")
        if hot and hot.get("ok"):
            if hot.get("elapsed_ms", 0) > 15000:
                out.append(f"[!!] 首页即使命中 30s 缓存也要 {_secs(hot.get('elapsed_ms'))}（>15s），"
                           f"缓存可能没生效或读缓存之外仍有重计算。")
            elif hot.get("elapsed_ms", 0) > 3000:
                out.append(f"[慢] 首页命中 30s 缓存也要 {_secs(hot.get('elapsed_ms'))}，偏慢（正常应为几十~几百 ms）。")
            else:
                out.append(f"[OK] 首页 30s 缓存命中时 {hot.get('elapsed_ms')}ms。")

    lba = [r for r in res if str(r.get("group", "")) == "行为分析(LBA)"]
    if lba:
        bad_lba = [r for r in lba if r.get("timed_out") or r.get("elapsed_ms", 0) > 15000]
        for r in bad_lba[:2]:
            out.append(f"[!!] 行为分析接口 {r['label']} 耗时 {_secs(r.get('elapsed_ms'))}（>15s）："
                       f"首页 /dashboard 内嵌同一个 lba.login_overview，冷缓存会一起拖慢首页。")
        if not bad_lba:
            worst = max(lba, key=lambda r: r.get("elapsed_ms", 0))
            out.append(f"[OK] 行为分析接口实测最慢 {worst.get('elapsed_ms')}ms（{worst.get('label')}）。")

    patrol_groups = ("巡检页", "首屏并发", "首帧后", "历史候选", "封禁分层", "其它接口")
    patrol = [r for r in res if str(r.get("group", "")).startswith(patrol_groups)]
    slow = sorted([r for r in patrol if r.get("elapsed_ms", 0) > 3000],
                  key=lambda r: -r.get("elapsed_ms", 0))
    hard = [r for r in slow if r.get("timed_out") or r.get("elapsed_ms", 0) > 30000]
    for r in hard[:4]:
        out.append(f"[!!] 巡检接口超时风险：{r['label']} {_secs(r.get('elapsed_ms'))}"
                   f"（前端巡检接口超时 30s，>30s 会弹 timeout）。")
    soft = [r for r in slow if r not in hard]
    if soft:
        out.append("[慢] 巡检页较慢接口（>3s）：" +
                   "；".join(f"{r['label']} {r.get('elapsed_ms')}ms" for r in soft[:5]))
    if patrol and not slow:
        out.append("[OK] 巡检页实测接口均在 3s 内返回。")

    # 不在巡检/首页范围但慢的接口
    other_slow = [r for r in res if r.get("elapsed_ms", 0) > 15000 and r not in dash
                  and r not in patrol and not r.get("timed_out")]
    if other_slow:
        out.append("[慢] 其它超过 15s 的接口：" +
                   "；".join(f"{r.get('label')} {r.get('elapsed_ms')}ms" for r in other_slow[:4]))

    hz = ctx.get("healthz") or {}
    if hz:
        if hz.get("cache") != "redis":
            out.append(f"[!!] 健康检查显示后端缓存为 {hz.get('cache')}（不是 redis）："
                       f"多 worker 不共享缓存，首页/巡检可能每次重算。")
        else:
            out.append("[OK] 后端缓存为 redis。")
    redis_after = ctx.get("redis_after") or {}
    keys_after = {k.get("key"): k for k in redis_after.get("keys", [])}
    if hz.get("cache") == "redis" and docker_ok:
        if not redis_after.get("reachable"):
            out.append(f"[!!] Redis 探测不可达：{redis_after.get('err') or '未知原因'}")
        elif "dashboard:overview" in keys_after:
            k = keys_after["dashboard:overview"]
            out.append(f"[OK] 请求后 Redis 已写入 dashboard:overview（TTL {k.get('ttl')}s，{k.get('size')} 字节）。")
        elif dash and dash[0].get("ok"):
            out.append("[!!] dashboard 返回成功但 Redis 里没有 dashboard:overview（缓存写入可能失败，看 api 日志）。")

    # MySQL 索引 / buffer pool
    ma = ctx.get("mysql_after") or {}
    idx_pairs = {(row[0], row[1]) for row in (ma.get("indexes") or []) if len(row) >= 2}
    if idx_pairs:
        missing = [f"{tbl}.{idx}" for tbl, names in EXPECTED_INDEXES.items()
                   for idx in names if (tbl, idx) not in idx_pairs]
        if missing:
            out.append("[!!] MySQL 缺少关键性能索引：" + ", ".join(missing) +
                       "（执行 sql/migrate_*.sql，或 bash scripts/deploy.sh 会自动迁移）。")
        else:
            out.append("[OK] MySQL 关键性能索引齐全（2026-12-19 两项迁移已生效）。")

    mb = ctx.get("mysql_before") or {}
    env_vars = mb.get("variables") or {}
    st = mb.get("status") or {}
    rr, rd = _num(st.get("Innodb_buffer_pool_read_requests")), _num(st.get("Innodb_buffer_pool_reads"))
    if rr > 0:
        hit = 1 - rd / rr
        if hit < 0.99:
            out.append(f"[慢] InnoDB buffer pool 命中率 {hit * 100:.1f}%（物理读 {int(rd)} / {int(rr)}），"
                       f"当前 buffer pool = {_num(env_vars.get('innodb_buffer_pool_size')) / 1048576:.0f}MB。")
        else:
            out.append(f"[OK] InnoDB buffer pool 命中率 {hit * 100:.2f}%。")

    delta = ctx.get("ps_delta") or []
    if delta:
        top = delta[0]
        if top["total_ms"] >= 1000:
            out.append(f"[慢] 测试期间最耗时 SQL 合计 {top['total_ms']}ms（{top['n']} 次，单次最大 "
                       f"{top['max_ms']}ms）：{top['q'][:110]}")
        noidx = sorted([d for d in delta if d["no_idx"] > 0 and d["total_ms"] >= 200],
                       key=lambda d: -d["total_ms"])[:2]
        for d in noidx:
            out.append(f"[慢] 有全表扫描迹象：{d['q'][:90]}（{d['total_ms']}ms，"
                       f"无索引使用 {d['no_idx']}）")

    ng = ctx.get("nginx") or {}
    counts = ng.get("counts") or {}
    if counts.get("499"):
        tmap = ng.get("top_499_time") or {}
        detail = []
        for p, n in (ng.get("top_499") or [])[:4]:
            last_seen = (tmap.get(p) or {}).get("last", "")
            detail.append(f"{p}×{n}" + (f"（最近 {last_seen}）" if last_seen else ""))
        out.append(f"[!!] nginx 最近 {ng.get('access_total', 0)} 条访问日志有 {counts['499']} 条 499"
                   f"（浏览器主动断开，通常就是前端 15s/30s/60s 超时）：" + "；".join(detail))
    if ng.get("api_status"):
        bad = {k: v for k, v in ng["api_status"].items() if k in ("499", "500", "502", "503", "504")}
        if bad:
            out.append(f"[i] nginx 中 /dashboard、/patrols、ban-layers、lba/login 的状态分布："
                       f"{ng['api_status']}")

    # 部署是否对齐
    mk = ctx.get("markers") or {}
    bm = mk.get("backend") or {}
    missing_marks = [k for k, v in bm.items() if v is False]
    if missing_marks:
        out.append("[!!] api 容器内代码缺少新版本标记：" + ", ".join(missing_marks) +
                   " —— git pull 后可能没重建镜像，执行 bash scripts/deploy.sh。")
    elif bm:
        out.append("[OK] api 容器内已包含巡检轻量头 / 规则白名单 / 巡检态势 / 认证重定向扫描等最新代码标记。")
    local_index = ROOT / "frontend/src/api/index.js"
    local_has_wl = local_index.exists() and "rule-whitelist/items" in \
        local_index.read_text(encoding="utf-8", errors="ignore")
    if docker_ok and local_has_wl:
        if mk.get("frontend"):
            out.append("[OK] frontend 容器构建产物含规则白名单接口（前端资源是新的）。")
        else:
            out.append("[!!] frontend 容器产物未找到 rule-whitelist/items —— 前端可能是旧构建，"
                       "执行 bash scripts/deploy.sh 重建。")

    # nginx / 容器内直连 对照
    r3d = next((r for r in res if r.get("path") ==
                "/api/v1/patrols/candidates/recent?hours=72&limit=100"), None)
    direct = ctx.get("direct") or []
    d3d = next((d for d in direct if "3d" in str(d.get("label", ""))), None)
    if r3d and d3d and d3d.get("ok"):
        a, b = r3d.get("elapsed_ms", 0), d3d.get("ms", 0)
        if a > 3000 and b < a / 2:
            out.append(f"[i] 同一「历史候选 3d」接口：经 nginx {a}ms，后端容器内直连 {b}ms "
                       f"—— 时间花在入口链路（nginx / 网络 / 宿主机），不是 SQL。")
        elif a > 3000 and b > 3000:
            out.append(f"[i] 同一「历史候选 3d」接口：经 nginx {a}ms，后端容器内直连 {b}ms "
                       f"—— 直连同样慢，瓶颈在后端 / MySQL。")

    if not any(x.startswith("[!!]") for x in out):
        out.append("[i] 本次实测没有接口超过前端超时阈值；若浏览器仍弹 timeout，"
                   "请在复现后 1 分钟内立刻重跑本脚本，并保留上方 nginx 499 / 慢 SQL / 缓存现场。")
    return out


def build_report(ctx: dict, meta: dict, git: dict, out_path: Path) -> str:
    findings = compute_findings(ctx)
    ctx["findings"] = findings
    lines: list[str] = []
    add = lines.append

    add("=" * 92)
    add(" 宙斯盾 AegisSoc — 首页 / 日志巡检 timeout 诊断报告（只读脚本自动生成）")
    add(f" 生成时间: {meta['time']}    主机: {meta['host']}")
    add(f" 部署目录: {meta['root']}")
    add(f" git: {git.get('head') or '-'} ({(git.get('branch') or '-')}, {git.get('when') or '-'})"
        f" 未提交: {git.get('dirty')}")
    add(f" 访问入口: {ctx['base']}    单请求等待上限: {ctx['timeout']}s")
    add("=" * 92)
    add("")
    add("【先看这里：自动判定】")
    for item in findings:
        add("  " + item)
    add("")

    # 1 环境
    add("【1. 环境与版本】")
    add(f"  主机 / 平台   : {meta['host']} / {meta['platform']}")
    add(f"  CPU / 负载    : {meta['cpu']} 核 / load {meta.get('loadavg', '-')}")
    if meta.get("disk_total_gb"):
        add(f"  磁盘剩余      : {meta.get('disk_free_gb')} GB / 共 {meta.get('disk_total_gb')} GB")
    add(f"  Python        : {meta['python']} / 脚本 {Path(__file__).name}")
    add(f"  运行位置      : {'容器内' if meta.get('in_container') else '宿主机'}")
    add("")

    # 2 docker
    add("【2. 容器状态与资源】")
    if not ctx.get("docker_available"):
        add("  " + (ctx.get("docker_reason") or "docker 不可用，已跳过"))
    else:
        add("  -- docker compose ps --")
        for ln in (ctx.get("docker_ps") or "-").splitlines():
            add("  " + ln[:200])
        add("  -- docker stats --no-stream --")
        for ln in (ctx.get("docker_stats") or "-").splitlines():
            add("  " + ln[:200])
    add("")

    # 3 健康检查与缓存
    add("【3. 健康检查与缓存】")
    hz = ctx.get("healthz") or {}
    if hz:
        add(f"  /api/healthz : cache={hz.get('cache')} commit={hz.get('commit')} "
            f"started_at={hz.get('started_at')} status={hz.get('status')} db={hz.get('database')}")
    else:
        add("  /api/healthz : 未取得（见第 4 节连通结果）")
    rb = ctx.get("redis_before") or {}
    ra = ctx.get("redis_after") or {}
    if rb.get("reachable"):
        info = rb.get("info") or {}
        add(f"  Redis        : 可达（docker exec PING {rb.get('ping_ms')}ms，含 exec 开销）；"
            f"{info.get('redis_version', '')}")
        add(f"                 内存 {info.get('used_memory_human', '?')}（峰值 "
            f"{info.get('used_memory_peak_human', '?')}，maxmemory "
            f"{info.get('maxmemory_human', '?')}）；DBSIZE={rb.get('dbsize')}")
        add(f"                 命中 hits={info.get('keyspace_hits', '?')} misses="
            f"{info.get('keyspace_misses', '?')} evicted={info.get('evicted_keys', '?')} "
            f"ops/s={info.get('instantaneous_ops_per_sec', '?')}")
        add(f"  测试前缓存键（{len(rb.get('keys') or [])} 个）：")
        for k in (rb.get("keys") or []):
            add(f"                 {k.get('key')}  TTL={k.get('ttl')}s  size={k.get('size')} 字节")
        if not rb.get("keys"):
            add("                 （无匹配的 dashboard/ban_layers/lba/edge 缓存键）")
    else:
        add(f"  Redis        : 不可达 / 未检查：{rb.get('err') or '-'}")
    if ctx.get("dash_wait_s"):
        add(f"  首页缓存等待 : 为复现首次打开，等待 dashboard:overview 自然过期 {ctx['dash_wait_s']}s 后实测")
    if ra.get("reachable"):
        add(f"  测试后缓存键（{len(ra.get('keys') or [])} 个）：")
        for k in (ra.get("keys") or []):
            add(f"                 {k.get('key')}  TTL={k.get('ttl')}s  size={k.get('size')} 字节")
    add("")

    # 4 HTTP
    add("【4. HTTP 接口实测（经前端入口，与浏览器同一路径）】")
    add("  说明：耗时=完整响应耗时；首字节=收到响应头耗时；首页接口前端超时 15s，巡检接口 30s，行为分析 60s。")
    if ctx.get("results"):
        render_http_rows(lines, ctx["results"])
    else:
        add("  未执行（登录失败或脚本提前退出）")
    add("")

    # 5 直连
    add("【5. api 容器内直连对照（不经 nginx；相似接口此前已被测过，缓存可能已热）】")
    direct = ctx.get("direct") or []
    if not direct:
        add("  未执行：" + ("docker 不可用 / 容器内运行" if not ctx.get("docker_available")
                          else "无可用口令，跳过"))
    else:
        for d in direct:
            state = "OK" if d.get("ok") else ("错误: " + str(d.get("error") or "")[:100])
            add(f"  {d.get('ms', 0):>6}ms | HTTP {str(d.get('status') or '-'):>3} | "
                f"{d.get('label')}  [{d.get('path')}]  {state}")
    add("")

    # 6 MySQL 状态
    add("【6. MySQL 状态】")
    mb = ctx.get("mysql_before") or {}
    ma = ctx.get("mysql_after") or {}
    if not mb.get("available"):
        add(f"  未检查：{mb.get('ps_err') or 'docker 不可用'}")
    elif mb.get("probe_err"):
        add(f"  MySQL 连接/查询失败：{mb.get('probe_err')}")
    else:
        v = mb.get("variables") or {}
        s = mb.get("status") or {}
        s2 = ma.get("status2") or {}
        add(f"  版本 {v.get('version', '?')}；SELECT 1 往返 {mb.get('probe_ms')}ms（含 docker exec 开销）")
        add(f"  buffer_pool={_num(v.get('innodb_buffer_pool_size')) / 1048576:.0f}MB  "
            f"max_connections={v.get('max_connections', '?')}  "
            f"slow_query_log={v.get('slow_query_log', '?')}  "
            f"long_query_time={v.get('long_query_time', '?')}s  log_output={v.get('log_output', '?')}")
        uptime = _num(s.get("Uptime")) or 1
        add(f"  Uptime={int(_num(s.get('Uptime')))}s  Threads_connected={s.get('Threads_connected', '?')}  "
            f"Threads_running={s.get('Threads_running', '?')}")
        add(f"  Questions={s.get('Questions', '?')}（均值 {_num(s.get('Questions')) / uptime:.1f} QPS）；"
            f"Com_select 测试前后 {s.get('Com_select', '?')} → {s2.get('Com_select', '?')}")
        add(f"  Slow_queries {s.get('Slow_queries', '?')} → {s2.get('Slow_queries', '?')}；"
            f"行锁等待 {s.get('Innodb_row_lock_waits', '?')} 次 / 平均 "
            f"{s.get('Innodb_row_lock_time_avg', '?')}ms；临时磁盘表 {s.get('Created_tmp_disk_tables', '?')}")
        rr = _num(s.get("Innodb_buffer_pool_read_requests"))
        rd = _num(s.get("Innodb_buffer_pool_reads"))
        if rr > 0:
            add(f"  InnoDB buffer pool 命中率：{(1 - rd / rr) * 100:.2f}%（物理读 {int(rd)} / 请求 {int(rr)}）")
    add("")

    # 7 表规模与索引
    add("【7. MySQL 表规模、真实行数与关键索引】")
    if not mb.get("available") or mb.get("probe_err"):
        add("  未检查（MySQL 不可用，见第 6 节）")
    else:
        add("  -- 表规模 Top12（information_schema 估算行数）--")
        add("  表名                          估算行数       大小")
        for row in ma.get("tables") or []:
            if len(row) >= 3:
                add(f"  {row[0]:<28} {row[1]:>12}  {row[2]:>8} MB")
        add("  -- 真实 COUNT(*)（仅巡检相关表）--")
        for c in ma.get("counts") or []:
            if c.get("err"):
                add(f"  {c['table']:<24} 失败：{c['err']}")
            else:
                add(f"  {c['table']:<24} {c['n']:>12} 行  （{c['ms']}ms）")
        add("  -- 关键表索引 --")
        grouped: dict[str, list[str]] = {}
        for row in ma.get("indexes") or []:
            if len(row) >= 3:
                grouped.setdefault(row[0], []).append(f"{row[1]}({row[2]})")
        idx_pairs = {(row[0], row[1]) for row in (ma.get("indexes") or []) if len(row) >= 2}
        for tbl in ("alert_event", "lba_user_hourly", "patrol_run", "patrol_candidate",
                    "patrol_rule_whitelist", "ioc_indicator", "patrol_ip_round",
                    "device_task", "ioc_source"):
            names = grouped.get(tbl)
            add(f"  {tbl}: {', '.join(names) if names else '（无索引记录/表不存在）'}")
        missing = [f"{tbl}.{idx}" for tbl, names in EXPECTED_INDEXES.items()
                   for idx in names if (tbl, idx) not in idx_pairs] if idx_pairs else []
        if missing:
            add("  !! 缺失关键索引: " + ", ".join(missing))
    add("")

    # 8 慢 SQL
    add("【8. 测试期间慢 SQL（performance_schema 增量）】")
    delta = ctx.get("ps_delta") or []
    ps_err = mb.get("ps_err") or ma.get("ps_err") or ""
    if ps_err:
        add(f"  performance_schema 不可读：{ps_err}")
    elif not delta:
        add("  测试期间未捕获到新的 SQL 统计（或统计表为空）")
    else:
        add("  -- 测试期间增量 Top（按累计耗时）--")
        add("   合计ms   次数  平均ms  最大ms   扫描行  无索引  语句")
        for d in delta[:10]:
            add(f"  {d['total_ms']:>7} {d['n']:>6} {d['avg_ms']:>7} {d['max_ms']:>7} "
                f"{d['rows_exam']:>8} {d['no_idx']:>6}  {d['q'][:150]}")
        if ma.get("ps2"):
            by_max = sorted(ma["ps2"].items(), key=lambda kv: -kv[1]["max_ms"])
            add("  -- 累计单次最慢 Top5（服务进程启动以来）--")
            add("   最大ms  次数  合计ms  语句")
            for q, m in by_max[:5]:
                add(f"  {m['max_ms']:>7} {m['n']:>5} {m['total_ms']:>7}  {q[:150]}")
    long_q = ma.get("long_queries") or []
    add(f"  结束时连接数 {ma.get('process_total', '?')}；非 Sleep 且 Time≥1s 的查询：{len(long_q)} 条")
    for q in long_q:
        add(f"    Time={q['time']}s cmd={q['cmd']} state={q['state']} sql={q['info'][:160]}")
    add("")

    # 9 日志线索
    add("【9. 容器日志线索】")
    ng = ctx.get("nginx") or {}
    if not ng:
        add("  nginx 与容器日志未检查（docker 不可用或已跳过）。")
    else:
        if ng.get("err"):
            add(f"  nginx 日志未检查：{ng['err']}")
        else:
            add(f"  nginx access 最近 {ng.get('access_total', 0)} 行：4xx/5xx 状态统计 {ng.get('counts') or '{}'}；"
                f"/dashboard、/patrols、ban-layers、lba/login 状态分布 {ng.get('api_status') or '{}'}")
            if ng.get("top_499"):
                tmap = ng.get("top_499_time") or {}
                parts = []
                for p, n in ng["top_499"]:
                    tm = tmap.get(p) or {}
                    span = (f"（{tm['first']} ~ {tm['last']}）"
                            if tm.get("first") and tm.get("last") else "")
                    parts.append(f"{p}×{n}{span}")
                add("  499 按路径（次数；发生时段，北京时间）：" + "；".join(parts))
            for ln in ng.get("recent_499") or []:
                add("  [499] " + ln)
            if ng.get("recent_api"):
                add("  最近 dashboard / patrols 访问记录：")
                for ln in ng["recent_api"][-5:]:
                    add("    " + ln[:240])
            if ng.get("error_lines"):
                add("  nginx error.log 最近：")
                for ln in ng["error_lines"]:
                    add("    " + ln[:220])
        api_logs = ctx.get("api_log_lines") or []
        add(f"  api 容器日志（最近 500 行中匹配 error/timeout/exception/traceback，共 {len(api_logs)} 条，列最后 15 条）：")
        for ln in api_logs[-15:]:
            add("    " + ln[:230])
        ng_logs = ctx.get("nginx_log_lines") or []
        add(f"  nginx 容器日志（最近 300 行中匹配 upstream/timed out/499/502/504，共 {len(ng_logs)} 条，列最后 12 条）：")
        for ln in ng_logs[-12:]:
            add("    " + ln[:230])
    add("")

    # 10 部署对齐与前端超时
    add("【10. 部署对齐与前端超时配置】")
    ui = ctx.get("ui_cfg") or {}
    add(f"  frontend/src/api/index.js axios 默认 timeout：{ui.get('axios_timeout')} ms")
    for ln in ui.get("lines") or []:
        add("    " + ln)
    for ln in ui.get("nginx_read_timeout") or []:
        add("    deploy/nginx/nginx.conf: " + ln)
    mk = ctx.get("markers") or {}
    if mk.get("err"):
        add(f"  容器内代码检查：{mk['err']}")
    else:
        add(f"  前端构建产物含 rule-whitelist/items：{'是（' + mk['frontend'].split('/')[-1] + '）' if mk.get('frontend') else '否/未检测'}")
        for key, val in (mk.get("backend") or {}).items():
            add(f"  api 容器标记 {key}: {val}")
    add("")

    # 11 说明
    add("【11. 说明与发回方式】")
    add("  - 本脚本只读：不触发巡检、不写库/Redis、不改设备；HTTP 仅 GET 与登录 POST。")
    add("  - 首页 /dashboard 使用前端 axios 默认 15s；巡检接口 30s（手动执行巡检 120s）；行为分析 60s。")
    add("  - 报告路径：" + str(out_path))
    add("  - 把整个 txt 文件原样发回即可（不含口令 / token / 业务敏感明细）。")
    if ctx.get("notes"):
        add("  - 备注：")
        for note in ctx["notes"]:
            add("      " + note)
    add("=" * 92)
    return "\n".join(lines) + "\n"


def local_ui_config() -> dict:
    cfg = {"axios_timeout": None, "lines": [], "nginx_read_timeout": []}
    index_js = ROOT / "frontend/src/api/index.js"
    if index_js.exists():
        text = index_js.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r"axios\.create\(\{[^}]*timeout:\s*(\d+)", text)
        if m:
            cfg["axios_timeout"] = int(m.group(1))
        keys = ("dashboard:", "patrolRun:", "patrolLatest", "patrolRunDetail",
                "patrolRecentCandidates", "banLayerStats", "patrolRuleWhitelist",
                "patrolIpHistory")
        for line in text.splitlines():
            s = line.strip()
            if any(k in s for k in keys):
                cfg["lines"].append(s[:170])
    nginx_conf = ROOT / "deploy/nginx/nginx.conf"
    if nginx_conf.exists():
        for line in nginx_conf.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith(("proxy_read_timeout", "proxy_connect_timeout")):
                cfg["nginx_read_timeout"].append(s)
    return cfg


# --------------------------------------------------------------------------- 主流程
def main() -> int:
    parser = argparse.ArgumentParser(description="AegisSoc 首页 / 日志巡检 timeout 只读诊断")
    parser.add_argument("--base", default=os.getenv("DIAG_BASE", ""),
                        help="前端入口地址，默认读取 .env 的 FRONTEND_PORT（http://127.0.0.1:8080）")
    parser.add_argument("--user", default=os.getenv("DIAG_USER", "admin"), help="管理员用户名")
    parser.add_argument("--password", default=os.getenv("DIAG_PASSWORD", ""),
                        help="管理员口令（默认读环境变量 DIAG_PASSWORD 或 .env 的 BOOTSTRAP_ADMIN_PASSWORD）")
    parser.add_argument("--timeout", type=int, default=45, help="单个 HTTP 请求最长等待秒数（默认 45）")
    parser.add_argument("--out", default="", help="报告文件路径（默认仓库根目录 diag_timeout_report_<主机>_<时间>.txt）")
    parser.add_argument("--no-docker", action="store_true", help="跳过宿主机 docker 采集（容器内运行/本地调试）")
    args = parser.parse_args()

    dotenv = read_dotenv(ROOT / ".env")
    in_container = os.path.exists("/.dockerenv")
    base = (args.base or ("http://127.0.0.1:8000" if in_container
                          else f"http://127.0.0.1:{dotenv.get('FRONTEND_PORT') or '8080'}")).rstrip("/")
    password = (args.password or os.getenv("DIAG_PASSWORD")
                or dotenv.get("BOOTSTRAP_ADMIN_PASSWORD")
                or os.getenv("BOOTSTRAP_ADMIN_PASSWORD") or "")
    docker = Docker(ROOT)
    if args.no_docker:
        docker.available = False
        docker.reason = "已指定 --no-docker"
    if in_container and not args.out:
        out_path = Path(f"/tmp/diag_timeout_report_{time.strftime('%Y%m%d-%H%M%S')}.txt")
    elif args.out:
        out_path = Path(args.out)
    else:
        out_path = ROOT / (f"diag_timeout_report_{socket.gethostname().split('.')[0]}_"
                           f"{time.strftime('%Y%m%d-%H%M%S')}.txt")

    ctx: dict = {
        "base": base, "user": args.user, "password": password, "timeout": max(1, args.timeout),
        "results": [], "notes": [], "token": None, "healthz": {}, "run_id": None,
        "dash_wait_s": 0.0, "redis_before": {}, "redis_after": {},
        "mysql_before": {}, "mysql_after": {}, "nginx": {}, "direct": [],
        "markers": {}, "ui_cfg": local_ui_config(),
        "docker_available": docker.available, "docker_reason": docker.reason,
        "docker_ps": "", "docker_stats": "", "api_log_lines": [], "nginx_log_lines": [],
        "ps_delta": [],
    }

    print("AegisSoc 首页 / 日志巡检 timeout 诊断（只读）", flush=True)
    print(f"  部署目录: {ROOT}", flush=True)
    print(f"  访问入口: {base}（单请求上限 {ctx['timeout']}s）", flush=True)
    if docker.available:
        print("[1/5] 采集 docker / Redis / MySQL 基线 …", flush=True)
        try:
            ctx["docker_ps"], ctx["docker_stats"] = collect_docker_basic(docker)
        except Exception as exc:
            ctx["notes"].append(f"docker 基本信息采集异常：{type(exc).__name__}: {exc}")
        try:
            ctx["redis_before"] = redis_snapshot(docker)
        except Exception as exc:
            ctx["redis_before"] = {"reachable": False, "keys": [], "err": str(exc)}
        try:
            ctx["mysql_before"] = mysql_pre(docker)
        except Exception as exc:
            ctx["mysql_before"] = {"available": True, "probe_err": str(exc), "variables": {},
                                   "status": {}, "ps": None, "ps_err": str(exc)}
    else:
        print(f"[1/5] 跳过 docker 采集：{docker.reason}", flush=True)
        ctx["redis_before"] = redis_snapshot(docker)
        ctx["mysql_before"] = mysql_pre(docker)

    print(f"[2/5] 实测 HTTP 接口（入口 {base}）…", flush=True)
    try:
        run_http_suite(ctx)
    except Exception as exc:
        ctx["notes"].append(f"HTTP 实测阶段异常：{type(exc).__name__}: {exc}")

    print("[3/5] 采集 Redis / MySQL / nginx / 容器日志 / 容器内对照 …", flush=True)
    if docker.available:
        for fn, key in ((lambda: redis_snapshot(docker), "redis_after"),
                        (lambda: mysql_post(docker, ctx["mysql_before"]), "mysql_after"),
                        (lambda: collect_nginx(docker), "nginx"),
                        (lambda: collect_markers(docker), "markers"),
                        (lambda: collect_direct(docker, ctx), "direct")):
            try:
                ctx[key] = fn()
            except Exception as exc:
                ctx["notes"].append(f"{key} 采集异常：{type(exc).__name__}: {exc}")
        try:
            ctx["api_log_lines"] = collect_docker_logs(
                docker, "api", 500, r"timeout|timed out|error|exception|traceback|deadlock|lock wait")
            ctx["nginx_log_lines"] = collect_docker_logs(
                docker, "nginx", 300, r"upstream|timed out|\b499\b|\b502\b|\b504\b")
        except Exception as exc:
            ctx["notes"].append(f"容器日志采集异常：{type(exc).__name__}: {exc}")
    try:
        mb_ps = (ctx.get("mysql_before") or {}).get("ps")
        ma_ps = (ctx.get("mysql_after") or {}).get("ps2")
        ctx["ps_delta"] = ps_delta(mb_ps, ma_ps)
    except Exception as exc:
        ctx["notes"].append(f"慢 SQL 增量计算异常：{type(exc).__name__}: {exc}")

    print("[4/5] 生成报告 …", flush=True)
    meta = {
        "time": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"),
        "host": socket.gethostname(),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "root": str(ROOT),
        "in_container": in_container,
        "cpu": os.cpu_count(),
    }
    try:
        meta["loadavg"] = "/".join(f"{x:.2f}" for x in os.getloadavg())
    except (OSError, AttributeError):
        meta["loadavg"] = "-"
    try:
        du = shutil.disk_usage(str(ROOT))
        meta["disk_free_gb"] = round(du.free / (1024 ** 3), 1)
        meta["disk_total_gb"] = round(du.total / (1024 ** 3), 1)
    except OSError:
        pass
    git = {}
    for key, argv in (("head", ["git", "rev-parse", "--short", "HEAD"]),
                      ("branch", ["git", "rev-parse", "--abbrev-ref", "HEAD"]),
                      ("when", ["git", "log", "-1", "--format=%ci"])):
        try:
            cp = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=10)
            git[key] = cp.stdout.strip() if cp.returncode == 0 else ""
        except Exception:
            git[key] = ""
    try:
        cp = subprocess.run(["git", "status", "--porcelain"], cwd=str(ROOT), capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=10)
        git["dirty"] = len([ln for ln in cp.stdout.splitlines() if ln.strip()])
    except Exception:
        git["dirty"] = None

    try:
        text = build_report(ctx, meta, git, out_path)
    except Exception as exc:
        text = ("AegisSoc 诊断报告生成异常：\n" + f"{type(exc).__name__}: {exc}\n\n"
                "接口实测结果（原始）：\n" + json.dumps(
                    [{k: v for k, v in r.items() if k != "_parsed"} for r in ctx.get("results", [])],
                     ensure_ascii=False, indent=2, default=str))
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    except OSError as exc:
        print(f"报告写入 {out_path} 失败：{exc}", file=sys.stderr)
        out_path = Path.cwd() / out_path.name
        out_path.write_text(text, encoding="utf-8")

    findings = ctx.get("findings") or compute_findings(ctx)
    print("[5/5] 完成", flush=True)
    print()
    for item in findings:
        print("  " + item)
    print()
    print(f"报告文件：{out_path}")
    print("把这个 txt 文件发回即可（报告不含口令 / token）。", flush=True)
    if in_container:
        print("当前在容器内运行：在宿主机执行 "
              f"docker compose cp api:{out_path} ./{out_path.name} 取回报告。", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
