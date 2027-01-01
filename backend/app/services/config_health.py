"""配置体检：检查数据源、规则策略、白名单、AI/通知配置是否自洽。

输出结构化的 findings（``level`` = fail / warn / info）给健康体检的
``check_config`` 渲染。原则：

- **只读、不联网**：只读当前库配置 + 最近一轮巡检已落库的统计
  （``patrol_run.summary.streams`` 的 ``missing`` / ``optional_present`` /
  ``optional_skipped``，以及 ``summary.scan`` 的 ``blocked_alert`` /
  ``with_credential``），不追加 Graylog 查询；
- **复用保存路径的校验**：``patrol_settings.validate_stream`` 负责契约/身份列/
  query/抢列提示，本模块只补「从整份配置与最近一轮数据才看得出来」的检查
  （映射是否会被执行、32 列预算、复核字段是否取到值、规则是否缺数据列、
  排除条件是否永不命中、白名单是否失效等），避免两套口径各说各话。
"""
from __future__ import annotations

import ipaddress
import logging
from typing import Any

from sqlalchemy.orm import Session

from app.models import PatrolRuleWhitelist, PatrolRun
from app.services import patrol, patrol_settings, sysconf

logger = logging.getLogger("aegis")

# 凭据盗用规则依赖的四个契约列（任一即可）
CRED_FIELDS: tuple[str, ...] = ("authorization", "cookie", "headers", "token")


def _add(findings: list[dict[str, Any]], level: str, group: str, target: str,
         code: str, title: str, detail: str = "", fix: str = "",
         page: str = "") -> None:
    findings.append({
        "level": level, "group": group, "target": target, "code": code,
        "title": title, "detail": detail, "fix": fix, "page": page,
    })


def _latest_run(db: Session) -> PatrolRun | None:
    return (
        db.query(PatrolRun)
        .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
        .first()
    )


def _stream_stats(run: PatrolRun | None) -> dict[str, dict[str, Any]]:
    stats: dict[str, dict[str, Any]] = {}
    if run is not None and isinstance(run.summary, dict):
        for stat in run.summary.get("streams") or []:
            if isinstance(stat, dict) and stat.get("name"):
                stats[str(stat["name"]).upper()] = stat
    return stats


def _scan_stat(run: PatrolRun | None) -> dict[str, Any]:
    if run is not None and isinstance(run.summary, dict):
        scan = run.summary.get("scan")
        if isinstance(scan, dict):
            return scan
    return {}


def _rule_enabled(cfg: patrol_settings.PatrolConfig, key: str) -> bool:
    dims = (cfg.thresholds or {}).get(key) or {}
    return bool(dims.get("enabled", 1))


def _contract_fields(stream: dict[str, Any]) -> set[str]:
    fields = set()
    for name in (stream.get("required_fields") or []) + (stream.get("optional_fields") or []):
        text = str(name).strip()
        if text:
            fields.add(text)
    return fields


def _request_columns(stream: dict[str, Any], cred_enabled: bool) -> list[str]:
    """与巡检相同的请求列计算（含凭据规则启用的 message 附加列）。"""
    extra: list[str] = []
    if cred_enabled and str(stream.get("log_nature") or "alert") == "alert":
        extra.append("message")
    try:
        return list(patrol._request_fields(stream, extra=extra))
    except Exception:  # noqa: BLE001 - 体检不能因单条流的怪配置崩掉
        return []


def _exclusion_satisfiable(field: str, stream: dict[str, Any],
                           cols: set[str]) -> bool:
    """排除条件用到的字段在这条流上是否可能取到值。

    ``rule`` / ``threat_type`` 的值来自字段别名集合（含规则名、message），
    ``domain`` 没列时会从 url 取主机名——按巡逻侧的实际取键逻辑判断，避免
    「配了映射/derive 兜底却被误报为空」。
    """
    contract = _contract_fields(stream)
    rule_cols = set(patrol.FIELD_ALIASES.get("rule") or ())
    if field == "rule":
        return bool(cols & rule_cols)
    if field == "threat_type":
        return "threat_type" in contract or bool(cols & rule_cols)
    if field == "domain":
        return "dst_domain" in contract or "url" in contract
    if field == "url":
        return "url" in contract
    return field in contract


# ---------------------------------------------------------------- 数据源流

def _check_streams(cfg: patrol_settings.PatrolConfig,
                   stats: dict[str, dict[str, Any]],
                   findings: list[dict[str, Any]]) -> None:
    cred_enabled = _rule_enabled(cfg, "credential_replay")
    enabled_streams = [s for s in cfg.streams if s.get("enabled", True)]
    if not enabled_streams:
        _add(findings, "warn", "stream", "数据源", "no_enabled_stream",
             "没有启用的数据源流", "所有流都被停用，巡检不会取任何日志",
             "到「数据源」页启用至少一条流", "logSources")

    seen_sources: dict[tuple[str, str], list[str]] = {}
    for stream in enabled_streams:
        name = str(stream.get("name") or "")
        target = stream.get("label") or name or "未命名流"
        mapping = stream.get("field_mapping") or {}
        contract = _contract_fields(stream)

        # ① 保存路径同口径校验（必填/非契约字段/身份列/query 语法/抢列）
        errors, warnings = patrol_settings.validate_stream(stream)
        for msg in errors:
            _add(findings, "fail", "stream", target, "contract_error",
                 "配置错误", msg, "到「数据源」页按保存校验提示修正", "logSources")
        for msg in warnings:
            _add(findings, "warn", "stream", target, "stream_warning",
                 "配置提示", msg, "到「数据源」页按提示核对", "logSources")

        # ② 未配置采集条件 / 采集条件重复
        stream_id = str(stream.get("stream_id") or "").strip()
        query = str(stream.get("query") or "").strip()
        if not stream_id and not query:
            _add(findings, "warn", "stream", target, "unconfigured",
                 "已启用但未配置采集", "stream_id 与附加查询都为空，巡检会跳过该源",
                 "填 stream_id 或附加查询；确实不用就停用该源", "logSources")
        else:
            seen_sources.setdefault((stream_id, query), []).append(target)

        # ③ 字段映射：左侧不在请求清单 → 映射永不执行（只查显式映射，默认预设不报）
        for platform_key, device_col in mapping.items():
            key = str(platform_key)
            if not str(device_col).strip():
                _add(findings, "warn", "stream", target, "mapping_empty",
                     "字段映射右侧为空", f"映射 {key} → 「」不会生效",
                     "补全设备列名或删除这行映射", "logSources")
            elif key not in contract:
                _add(findings, "warn", "stream", target, "mapping_orphan",
                     "字段映射不会被请求",
                     f"映射 {key} → {device_col}，但 {key} 不在必填/复核清单里，"
                     f"请求列不会包含 {device_col}，这条映射永不执行",
                     f"把 {key} 加入必填或复核清单，或删除这条映射", "logSources")
        # 两个平台字段映射到同一设备列：多半是抄错了
        by_device: dict[str, list[str]] = {}
        for platform_key, device_col in mapping.items():
            col = str(device_col).strip()
            if col:
                by_device.setdefault(col, []).append(str(platform_key))
        for col, keys in by_device.items():
            if len(keys) > 1:
                _add(findings, "warn", "stream", target, "mapping_duplicate",
                     "多个字段映射到同一设备列",
                     f"{'、'.join(sorted(keys))} 都映射到 {col}，反写会互相覆盖",
                     "核对设备真实列名，一个字段一个列", "logSources")

        # ④ 32 列预算：哪些复核字段会被优先级挤掉
        cols = _request_columns(stream, cred_enabled)
        col_set = set(cols)
        required_set = {str(f).strip() for f in (stream.get("required_fields") or [])}
        optional = [str(f).strip() for f in (stream.get("optional_fields") or [])
                    if str(f).strip() and str(f).strip() not in required_set]
        alias = patrol.REQUEST_FIELD_ALIASES
        dropped = []
        for field_name in optional:
            graylog = str(mapping.get(field_name) or alias.get(field_name, field_name))
            if graylog and graylog not in col_set:
                dropped.append(field_name)
        if dropped:
            _add(findings, "warn", "stream", target, "column_budget",
                 "复核字段超出 32 列预算",
                 f"{'、'.join(dropped[:8])}{' 等' if len(dropped) > 8 else ''} "
                 f"在优先级队列末尾，不会被请求（当前已占 {len(cols)}/32 列）",
                 "删掉低价值复核字段（如 device_id / site_id / content_type），"
                 "或减少必填列", "logSources")

        # ⑤ 最近一轮统计：必填是否取到值 / 复核是否取到值
        stat = stats.get(name.upper())
        if not stat:
            continue
        fetched = int(stat.get("fetched") or 0)
        if fetched <= 0:
            err = str(stat.get("error") or "").strip()
            if err:
                _add(findings, "warn", "stream", target, "fetch_failed",
                     "最近一轮采集失败", err[:200],
                     "到「数据源」页点「试取」定位（连通性 / stream_id / query）",
                     "logSources")
            continue

        missing = stat.get("missing") if isinstance(stat.get("missing"), dict) else {}
        required = [str(f) for f in (stat.get("required_fields")
                                     or stream.get("required_fields") or [])]
        fatal, partial = [], []
        for field_name in required:
            cnt = int(missing.get(field_name) or 0)
            if cnt <= 0:
                continue
            ratio = cnt / fetched
            mapped = mapping.get(field_name)
            how = (f"映射 {field_name} → {mapped}" if mapped
                   else f"按同名列 {field_name} 请求（设备列名通常不同，需要配映射）")
            text = f"{field_name} 缺失 {cnt}/{fetched}（{ratio:.0%}，{how}）"
            if ratio >= 0.99:
                fatal.append(text)
            elif ratio > 0.005:
                partial.append(text)
        if fatal:
            _add(findings, "fail", "stream", target, "required_field_empty",
                 "必填字段在最近一轮取不到值", "；".join(fatal[:6]),
                 "点「试取」核对设备真实列名并修正字段映射；设备确实不给的换列", "logSources")
        if partial:
            _add(findings, "warn", "stream", target, "required_field_partial",
                 "必填字段部分缺失", "；".join(partial[:6]),
                 "核对字段映射与设备对该字段的覆盖情况", "logSources")

        optional_stat = [str(f) for f in (stat.get("optional_fields") or [])]
        present = stat.get("optional_present") if isinstance(stat.get("optional_present"), dict) else {}
        if optional_stat and stat.get("optional_skipped"):
            _add(findings, "warn", "stream", target, "optional_skipped",
                 "最近一轮未请求复核字段", str(stat.get("optional_skipped"))[:200],
                 "服务端可能拒收未知列：核对字段映射并精简复核清单", "logSources")
        elif optional_stat:
            zeros = [f for f in optional_stat if int(present.get(f) or 0) == 0]
            if zeros:
                detail = "最近一轮从未取到值：" + "、".join(zeros[:8])
                if len(zeros) > 8:
                    detail += f" 等 {len(zeros)} 项"
                mapped_zeros = [f"{f} → {mapping[f]}" for f in zeros if mapping.get(f)]
                if mapped_zeros:
                    detail += f"（已配映射：{'，'.join(mapped_zeros[:4])}，核对右侧设备列名）"
                _add(findings, "warn", "stream", target, "optional_field_empty",
                     "复核字段从未取到值", detail,
                     "核对设备真实列名并配字段映射，或从复核清单移除用不到的列",
                     "logSources")

    for (stream_id, query), targets in seen_sources.items():
        if len(targets) > 1:
            _add(findings, "warn", "stream", " / ".join(targets), "duplicate_source",
                 "多条流采集条件相同",
                 f"stream_id={stream_id or '空'}、query={query or '空'} 被 {len(targets)} 条流共用，"
                 f"同一批日志会重复计入候选",
                 "只保留一条，或给各流设置不同的附加查询", "logSources")


# ---------------------------------------------------------------- 规则策略

def _check_rules(cfg: patrol_settings.PatrolConfig,
                 scan: dict[str, Any],
                 findings: list[dict[str, Any]]) -> None:
    thresholds = cfg.thresholds or {}
    all_rules = [str(k) for k in thresholds]
    if all_rules and all(not _rule_enabled(cfg, k) for k in all_rules):
        _add(findings, "warn", "patrol", "规则策略", "all_rules_disabled",
             "全部规则已关闭", f"{len(all_rules)} 条规则 enabled 都是 0，巡检不会产出任何候选",
             "到「巡检设置 → 规则开关与阈值」打开需要的规则", "patrol")

    cred_enabled = _rule_enabled(cfg, "credential_replay")
    if not cred_enabled:
        return
    alert_streams = [
        s for s in cfg.streams
        if s.get("enabled", True) and str(s.get("log_nature") or "alert") != "access"
    ]
    # 凭据规则依赖告警流请求凭据四列之一
    lacking = []
    cols_by_stream: dict[str, set[str]] = {}
    for stream in alert_streams:
        target = stream.get("label") or stream.get("name") or "未命名流"
        cols_by_stream[target] = set(_request_columns(stream, cred_enabled))
        if not (_contract_fields(stream) & set(CRED_FIELDS)):
            lacking.append(target)
    if lacking:
        _add(findings, "warn", "patrol", " / ".join(lacking), "credential_no_columns",
             "凭据盗用规则缺少取数列",
             f"credential_replay 已启用，但 {'、'.join(lacking)} 的必填/复核清单里没有 "
             f"authorization / cookie / headers / token，规则在这些源上只能靠原始报文兜底解析",
             "到「数据源」页勾选凭据四列（至少 headers 或 authorization），"
             "设备列名不同时配字段映射（如 headers → r_hdr）；"
             "凭据只留在原始报文里时可不配映射，四列全空会自动从 message 解析", "logSources")

    blocked = int(scan.get("blocked_alert") or 0)
    with_cred = int(scan.get("with_credential") or 0)
    if blocked > 0 and with_cred == 0:
        _add(findings, "warn", "patrol", "规则策略", "credential_no_data",
             "凭据盗用规则取不到凭据数据",
             f"最近一轮已拦截告警 {blocked:,} 条，凭据列（authorization / cookie / "
             f"headers / token）全空，原始报文里也没解析出请求头凭据",
             "核对告警流是否记录了请求头（复核字段/报文正文）；"
             "凭据只留在原始报文时无需映射，四列全空会自动从 message 解析", "logSources")

    exclusions = ((thresholds.get("credential_replay") or {}).get("exclusions") or [])
    if isinstance(exclusions, list) and alert_streams:
        unsatisfied: list[str] = []
        for row in exclusions:
            if not isinstance(row, dict):
                continue
            field_name = str(row.get("field") or "").strip()
            if not field_name:
                continue
            if not any(_exclusion_satisfiable(field_name, s, cols_by_stream.get(
                    s.get("label") or s.get("name") or "未命名流", set()))
                    for s in alert_streams):
                unsatisfied.append(field_name)
        if unsatisfied:
            uniq = list(dict.fromkeys(unsatisfied))
            _add(findings, "warn", "patrol", "规则策略", "exclusion_never_matches",
                 "排除条件用到的字段取不到值",
                 f"排除条件引用了 {'、'.join(uniq)}，但没有任何告警类流请求对应列"
                 f"（或能从规则名/URL 派生的来源），这些条件永不命中、误报不会被过滤",
                 "到「数据源」页把对应字段加入复核清单，或删除这些排除条件", "logSources")


# ---------------------------------------------------------------- 巡检接入 / 通知

def _check_patrol(cfg: patrol_settings.PatrolConfig, run: PatrolRun | None,
                  findings: list[dict[str, Any]]) -> None:
    if not cfg.enabled:
        _add(findings, "warn", "patrol", "巡检接入", "patrol_disabled",
             "日志巡检未启用", "enabled=false：不会自动取日志、产出候选与数据源健康度",
             "到「巡检设置」开启巡检；如只是临时停用可忽略", "patrol")
    else:
        if not cfg.url:
            _add(findings, "fail", "patrol", "巡检接入", "mcp_url_missing",
                 "巡检已启用但未配置 Graylog MCP 地址", "mcp_url 为空，所有采集都会失败",
                 "到「巡检设置」填写 Graylog MCP 地址", "patrol")
        if str(cfg.auth or "token").lower() != "none" and not cfg.token:
            _add(findings, "fail", "patrol", "巡检接入", "mcp_token_missing",
                 "巡检已启用但未配置访问凭据", "mcp_token 为空，Graylog 查询会被拒绝",
                 "到「巡检设置」填写 MCP Token（或按现场鉴权方式配置）", "patrol")

    if run is not None:
        if run.status == "failed":
            _add(findings, "warn", "patrol", "最近一轮巡检", "last_run_failed",
                 "最近一轮巡检失败", str(run.error or "详见该轮执行流水")[:200],
                 "到「日志巡检」查看该轮执行流水与 MCP 连通性", "patrol")
        elif run.status == "degraded":
            _add(findings, "info", "patrol", "最近一轮巡检", "last_run_degraded",
                 "最近一轮巡检降级", str(run.error or "部分数据源采集失败或字段缺失")[:200],
                 "到「日志巡检」查看该轮执行流水", "patrol")

    notify = cfg.notify or {}
    if notify.get("enabled"):
        if not str(notify.get("feishu_url") or "").strip():
            _add(findings, "warn", "patrol", "巡检通知", "notify_no_webhook",
                 "巡检通知已开启但未配置飞书 Webhook",
                 "notify.enabled=true，但 webhook 地址为空，通知发不出去",
                 "到「巡检设置」填写飞书 Webhook 地址并发送测试", "patrol")
    else:
        _add(findings, "info", "patrol", "巡检通知", "notify_disabled",
             "巡检通知未开启", "告警页/飞书不会推送巡检候选与严重告警",
             "如需推送严重告警，到「巡检设置」开启通知并填 Webhook", "patrol")

    if str(cfg.mode or "") == "dry-run":
        _add(findings, "info", "patrol", "巡检模式", "mode_dry_run",
             "巡检处于 dry-run 模式", "只产出候选与报告，不会自动下发封禁",
             "确认符合预期；需要自动下发时改 assist / auto", "patrol")


# ---------------------------------------------------------------- 白名单

def _check_whitelist(db: Session, cfg: patrol_settings.PatrolConfig,
                     findings: list[dict[str, Any]]) -> int:
    rows = db.query(PatrolRuleWhitelist).all()
    valid_rules = set((cfg.thresholds or {}).keys())
    bad_keys: dict[str, int] = {}
    bad_ips: list[str] = []
    for row in rows:
        if row.rule_key not in valid_rules:
            bad_keys[row.rule_key] = bad_keys.get(row.rule_key, 0) + 1
        try:
            ipaddress.ip_address(str(row.ip_value or "").strip())
        except ValueError:
            bad_ips.append(f"{row.ip_value}（{row.rule_key}）")
    if bad_keys:
        _add(findings, "warn", "whitelist", "规则白名单", "whitelist_unknown_rule",
             "白名单引用了不存在的规则",
             "、".join(f"{k}（{v} 条）" for k, v in bad_keys.items())
             + " 不在当前规则 key 中，这些白名单条目永不生效（旧规则改名/删除残留）",
             "到「日志巡检 → 规则白名单」删除或改用现行规则", "patrol")
    if bad_ips:
        _add(findings, "warn", "whitelist", "规则白名单", "whitelist_bad_ip",
             "规则白名单含非法 IP", "、".join(bad_ips[:8]),
             "删除或改成合法 IP", "patrol")

    for stream in cfg.streams:
        if not stream.get("enabled", True):
            continue
        target = stream.get("label") or stream.get("name") or "未命名流"
        bad = []
        for entry in stream.get("ip_whitelist") or []:
            text = str(entry or "").strip()
            if not text:
                continue
            try:
                ipaddress.ip_network(text, strict=False)
            except ValueError:
                bad.append(text)
        if bad:
            _add(findings, "warn", "whitelist", target, "stream_whitelist_bad_ip",
                 "流级白名单含非法地址", "、".join(bad[:8]),
                 "到「数据源」页修正流级 IP 白名单", "logSources")
    return len(rows)


# ---------------------------------------------------------------- AI 与通知

def _check_ai(db: Session, findings: list[dict[str, Any]]) -> None:
    try:
        values = sysconf.read_raw(db)
    except Exception as exc:  # noqa: BLE001 - 读配置失败不能拖垮体检
        logger.warning("配置体检读取系统配置失败：%s", exc)
        return
    base_url = str(values.get("ai_llm_base_url") or "").strip()
    api_key = str(values.get("ai_llm_api_key") or "").strip()
    level = str(values.get("ai_external_level") or "summary").strip().lower()
    cred_review = str(values.get("ai_credential_review") or "0").strip().lower() in {
        "1", "true", "yes", "on"}

    if level == "full":
        _add(findings, "warn", "ai", "AI 外发档位", "ai_level_full",
             "AI 外发处于全量档（full）",
             "full 档外发原始证据（含 C 档敏感原文），虽凭据值仍脱敏，仍建议评估合规性",
             "到「AI 接入」确认是否确需 full，否则降回 summary/feature", "ai")

    if not (base_url and api_key):
        if cred_review:
            _add(findings, "warn", "ai", "凭据盗用 AI 复核", "ai_review_unconfigured",
                 "凭据盗用 AI 复核已开启但 AI 未配置完整",
                 "缺少 AI 接口地址或 API Key，复核不会执行（只走规则结果）",
                 "到「AI 接入」补全地址与密钥，或关闭该开关", "ai")
        else:
            _add(findings, "info", "ai", "AI 研判", "ai_unconfigured",
                 "AI 未配置，研判走规则回退",
                 "未填 AI 接口地址 / API Key：巡检 AI 总结与逐候选研判不会调用模型",
                 "如需 AI 研判，到「AI 接入」配置；不需要可忽略", "ai")


# ---------------------------------------------------------------- 主入口

def collect(db: Session) -> dict[str, Any]:
    """执行配置体检，返回 findings 与统计（不写库、不联网）。"""
    cfg = patrol_settings.load(db)
    run = _latest_run(db)
    stats = _stream_stats(run)
    scan = _scan_stat(run)
    findings: list[dict[str, Any]] = []

    _check_streams(cfg, stats, findings)
    _check_rules(cfg, scan, findings)
    _check_patrol(cfg, run, findings)
    whitelist_total = _check_whitelist(db, cfg, findings)
    _check_ai(db, findings)

    order = {"fail": 0, "warn": 1, "info": 2}
    findings.sort(key=lambda f: (order.get(f["level"], 9), f["group"], f["target"]))
    counts = {level: sum(1 for f in findings if f["level"] == level)
              for level in ("fail", "warn", "info")}
    return {
        "checked": {
            "streams": len(cfg.streams),
            "rules": len(cfg.thresholds or {}),
            "whitelist": whitelist_total,
        },
        "counts": counts,
        "findings": findings,
        "last_run_at": run.created_at.isoformat() if run is not None else None,
    }
