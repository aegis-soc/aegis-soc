"""配置备份与恢复：导出 / 预览 / 导入 / 快照回滚。

备份边界（只备「让平台按同样配置跑起来」的人工设置）：
- 数据源流配置（streams 全集：字段契约、字段映射、值映射、附加查询、流级白名单…）；
- 巡检策略（21 条规则的开关/阈值/凭据排除条件、巡检节奏、模式）与接入参数
  （MCP 地址/鉴权方式/工具名，**不含 token**）；
- 巡检通知开关（enabled/min_would_block/max_items，**不含 webhook 地址**）；
- 规则级 IP 白名单（patrol_rule_whitelist）。

**永不出现在文件里的东西**：mcp_token、飞书 webhook、AI 密钥（ai_llm_api_key /
ai_redact_salt）、Graylog 密钥、设备凭据。导入也不会清空本机现值（与页面保存
「token 留空 = 不修改」同一约定）。运行态数据（巡检轮次/候选/报告、黑名单、
告警、任务、审计）不属于配置，不在备份范围。

设计约束：
- 导入与页面保存**走同一条归一化/校验路径**（patrol_settings），文件结构变更用
  ``version`` 标记，导入只认 ≤ 当前版本；
- ``checksum`` = payload 规范 JSON 的 sha256，防手改/传输截断；
- 预览（``prepare_import``）不写任何东西，应用（``apply_import``）先存自动快照
  再落库，导错可一键回滚。
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import logging
from typing import Any

from sqlalchemy.orm import Session

from app import __version__
from app.common import BizError
from app.database import utcnow
from app.models import ConfigSnapshot, PatrolRuleWhitelist
from app.services import patrol_settings
from app.services.version_info import boot_commit

logger = logging.getLogger("aegis")

FORMAT = "aegis-soc.config"
VERSION = 1
SCOPES: tuple[str, ...] = ("streams", "patrol", "rule_whitelist")
SCOPE_LABELS: dict[str, str] = {
    "streams": "数据源流配置",
    "patrol": "巡检策略与接入",
    "rule_whitelist": "规则白名单",
}
IMPORT_MODES: tuple[str, ...] = ("merge", "replace")
SNAPSHOT_KEEP = 10

# patrol 分组里允许出现在备份文件里的标量键（白名单制：不认识的键一律忽略，
# 也不存在把 token / webhook 误写进文件的路径）
_PATROL_TEXT_KEYS = ("mcp_url", "mcp_auth", "mcp_tool", "mcp_stream_tool", "mcp_args", "mode")


def _canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _checksum(payload: Any) -> str:
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- 导出

def _whitelist_rows(db: Session) -> list[dict[str, str]]:
    rows = (
        db.query(PatrolRuleWhitelist)
        .order_by(PatrolRuleWhitelist.rule_key.asc(), PatrolRuleWhitelist.ip_value.asc(),
                  PatrolRuleWhitelist.id.asc())
        .all()
    )
    return [{"rule_key": r.rule_key, "ip_value": r.ip_value, "remark": r.remark or ""}
            for r in rows]


def _patrol_payload(cfg: patrol_settings.PatrolConfig) -> dict[str, Any]:
    """巡检策略 + 接入参数 + 通知（非密）——不含 token 与 webhook 地址。"""
    notify = cfg.notify or {}
    return {
        "enabled": bool(cfg.enabled),
        "mcp_url": cfg.url,
        "mcp_auth": cfg.auth,
        "mcp_tool": cfg.tool,
        "mcp_stream_tool": cfg.stream_tool,
        "mcp_args": cfg.args,
        "interval_seconds": int(cfg.interval),
        "overlap_seconds": int(cfg.overlap),
        "max_records": int(cfg.max_records),
        "timeout_seconds": int(cfg.timeout),
        "repeat_hours": int(cfg.repeat_hours),
        "ineffective_hits": int(cfg.ineffective_hits),
        "mode": cfg.mode,
        "thresholds": copy.deepcopy(cfg.thresholds),
        "notify": {
            "enabled": bool(notify.get("enabled")),
            "min_would_block": int(notify.get("min_would_block") or 1),
            "max_items": int(notify.get("max_items") or 10),
        },
    }


def _resolve_scopes(scopes: Any) -> list[str]:
    if scopes is None or scopes == "":
        return list(SCOPES)
    if isinstance(scopes, str):
        wanted = [part.strip() for part in scopes.split(",") if part.strip()]
    elif isinstance(scopes, (list, tuple)):
        wanted = [str(part).strip() for part in scopes if str(part).strip()]
    else:
        raise BizError("导出范围需为逗号分隔的 scope 列表", 400, 400)
    unknown = [s for s in wanted if s not in SCOPES]
    if unknown:
        raise BizError(f"未知的导出范围：{', '.join(unknown)}", 400, 400)
    chosen = [s for s in SCOPES if s in wanted]
    if not chosen:
        raise BizError("导出范围不能为空", 400, 400)
    return chosen


def export_config(db: Session, scopes: Any = None, operator: str = "system") -> dict[str, Any]:
    """导出配置备份文件（JSON 信封，不含任何密钥）。"""
    chosen = _resolve_scopes(scopes)
    cfg = patrol_settings.load(db)
    payload: dict[str, Any] = {}
    if "streams" in chosen:
        payload["streams"] = [copy.deepcopy(dict(s)) for s in cfg.streams]
    if "patrol" in chosen:
        payload["patrol"] = _patrol_payload(cfg)
    if "rule_whitelist" in chosen:
        payload["rule_whitelist"] = _whitelist_rows(db)
    return {
        "format": FORMAT,
        "version": VERSION,
        "exported_at": utcnow().isoformat(),
        "exported_by": operator,
        "app_version": __version__,
        "commit": boot_commit(),
        "scope": chosen,
        "secrets_included": False,
        "checksum": _checksum(payload),
        "payload": payload,
    }


def export_filename() -> str:
    return f"aegis-config-{utcnow().strftime('%Y%m%d-%H%M%S')}.json"


# ---------------------------------------------------------------- 导入：校验与预览

def _check_envelope(file: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """文件级硬校验：格式 / 版本 / payload / 校验和。不过就抛 BizError。"""
    if not isinstance(file, dict):
        raise BizError("备份文件内容需为 JSON 对象", 400, 400)
    if str(file.get("format") or "") != FORMAT:
        raise BizError("不是配置备份文件（format 需为 aegis-soc.config）", 400, 400)
    version = file.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise BizError("备份文件 version 非法", 400, 400)
    if version > VERSION:
        raise BizError(
            f"备份文件由更新版本的平台导出（version {version}，当前支持 {VERSION}），请先升级平台",
            400, 400)
    payload = file.get("payload")
    if not isinstance(payload, dict):
        raise BizError("备份文件缺少 payload", 400, 400)
    checksum = str(file.get("checksum") or "").strip().lower()
    if not checksum or checksum != _checksum(payload):
        raise BizError("备份文件校验和不匹配（文件被修改过或传输不完整）", 400, 400)
    return file, payload


def _short(value: Any, limit: int = 400) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"…（共 {len(value)} 字符）"
    return value


def _stream_diff(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for field in sorted(set(before) | set(after)):
        old, new = before.get(field), after.get(field)
        if old != new:
            changes.append({"field": field, "before": _short(old), "after": _short(new)})
    return changes


def _prepare_streams(raw_streams: Any, current: list[dict[str, Any]], mode: str,
                     errors: list[str], warnings: list[str]
                     ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """校验流清单并计算合并结果。返回：(最终流清单, 差异项, 计数)。"""
    counts = {"added": 0, "updated": 0, "removed": 0, "same": 0}
    if not isinstance(raw_streams, list) or not raw_streams:
        errors.append("数据源流清单为空或格式非法（streams 需为非空数组）")
        return [dict(s) for s in current], [], counts

    imported: list[dict[str, Any]] = []
    seen: set[str] = set()
    for idx, raw in enumerate(raw_streams):
        if not isinstance(raw, dict) or not str(raw.get("name") or "").strip():
            errors.append(f"第 {idx + 1} 条数据源流缺少 name")
            continue
        raw_name = str(raw.get("name")).strip().upper()[:16]
        if raw_name in seen:
            errors.append(f"数据源流名重复：{raw_name}")
            continue
        seen.add(raw_name)
        normalized = patrol_settings.normalize_streams([raw])
        if not normalized:
            errors.append(f"数据源流「{raw_name}」结构非法")
            continue
        stream = normalized[0]
        if stream.get("source_code") not in patrol_settings.SOURCE_CODES:
            errors.append(
                f"数据源流「{raw_name}」来源类型非法：{stream.get('source_code')}"
                "（需为 ips / waf / ztna / nta）")
            continue
        # 与页面保存同口径：只对启用的流做契约校验（停用的流保存时本就不校验）
        if stream.get("enabled", True):
            label = stream.get("label") or raw_name
            stream_errors, stream_warnings = patrol_settings.validate_stream(stream)
            for item in stream_errors:
                errors.append(f"数据源「{label}」：{item}")
            for item in stream_warnings:
                warnings.append(f"数据源「{label}」：{item}")
        imported.append(stream)

    current_by_name = {str(s.get("name") or "").upper(): s for s in current}
    imported_names = {str(s.get("name") or "").upper() for s in imported}

    diff: list[dict[str, Any]] = []
    final: list[dict[str, Any]] = [dict(s) for s in current]
    index = {str(s.get("name") or "").upper(): i for i, s in enumerate(final)}

    for stream in imported:
        key = str(stream.get("name") or "").upper()
        before = current_by_name.get(key)
        if before is None:
            counts["added"] += 1
            diff.append({"name": stream.get("name"), "label": stream.get("label"),
                         "action": "add", "changes": []})
            index[key] = len(final)
            final.append(stream)
            continue
        changes = _stream_diff(before, stream)
        if changes:
            counts["updated"] += 1
            diff.append({"name": stream.get("name"), "label": stream.get("label"),
                         "action": "update", "changes": changes})
        else:
            counts["same"] += 1
            diff.append({"name": stream.get("name"), "label": stream.get("label"),
                         "action": "same", "changes": []})
        final[index[key]] = stream

    for stream in current:
        key = str(stream.get("name") or "").upper()
        if key in imported_names:
            continue
        if mode == "replace":
            counts["removed"] += 1
            diff.append({"name": stream.get("name"), "label": stream.get("label"),
                         "action": "remove", "changes": []})
    if mode == "replace":
        final = [dict(s) for s in imported]
    return final, diff, counts


def _prepare_patrol(raw_patrol: Any, cfg: patrol_settings.PatrolConfig,
                    keep_mcp_url: bool, errors: list[str], warnings: list[str]
                    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """校验巡检策略并计算补丁。返回：(save 用补丁, 标量差异, 阈值差异)。"""
    patch: dict[str, Any] = {}
    pdiff: list[dict[str, Any]] = []
    tdiff: list[dict[str, Any]] = []
    if not isinstance(raw_patrol, dict):
        errors.append("巡检策略（patrol）结构非法")
        return patch, pdiff, tdiff

    def _track(field: str, before: Any, after: Any) -> None:
        if before != after:
            pdiff.append({"field": field, "before": _short(before), "after": _short(after)})

    if "enabled" in raw_patrol:
        enabled = bool(raw_patrol.get("enabled"))
        patch["enabled"] = enabled
        _track("enabled", bool(cfg.enabled), enabled)

    if "mcp_url" in raw_patrol and not keep_mcp_url:
        url = str(raw_patrol.get("mcp_url") or "").strip()
        if url and not url.startswith(("http://", "https://")):
            errors.append("巡检 MCP 地址需以 http:// 或 https:// 开头")
        else:
            patch["mcp_url"] = url
            _track("mcp_url", cfg.url, url)

    for key in _PATROL_TEXT_KEYS:
        if key == "mcp_url" or key not in raw_patrol:
            continue
        value = str(raw_patrol.get(key) or "").strip()
        if key == "mcp_auth":
            value = value.lower() or "token"
            if value not in patrol_settings.AUTH_CHOICES:
                errors.append(f"巡检鉴权方式需为 {'/'.join(sorted(patrol_settings.AUTH_CHOICES))}")
                continue
            before = cfg.auth
        elif key == "mode":
            value = value.lower() or "dry-run"
            if value not in patrol_settings.MODES:
                errors.append("巡检模式需为 dry-run / assist / auto")
                continue
            before = cfg.mode
        elif key in ("mcp_tool", "mcp_stream_tool"):
            if not value:
                errors.append("工具名不能为空")
                continue
            before = cfg.tool if key == "mcp_tool" else cfg.stream_tool
        else:
            before = cfg.args
        patch[key] = value
        _track(key, before, value)

    current_ints = {
        "interval_seconds": cfg.interval, "overlap_seconds": cfg.overlap,
        "max_records": cfg.max_records, "timeout_seconds": cfg.timeout,
        "repeat_hours": cfg.repeat_hours, "ineffective_hits": cfg.ineffective_hits,
    }
    for key, (name, low, high) in patrol_settings.PATROL_INT_BOUNDS.items():
        if key not in raw_patrol:
            continue
        try:
            value = patrol_settings._clamp(raw_patrol.get(key), low, high, name,
                                           current_ints[key])
        except BizError as exc:
            errors.append(str(exc.msg if hasattr(exc, "msg") else exc))
            continue
        patch[key] = value
        _track(key, current_ints[key], value)

    if "notify" in raw_patrol:
        raw_notify = raw_patrol.get("notify")
        if not isinstance(raw_notify, dict):
            errors.append("巡检通知（notify）结构非法")
        else:
            # 只接受三个非密开关；feishu_url 不在备份文件里，合并时保留本机现值
            incoming = {
                "enabled": raw_notify.get("enabled", bool(cfg.notify.get("enabled"))),
                "min_would_block": raw_notify.get("min_would_block",
                                                  cfg.notify.get("min_would_block")),
                "max_items": raw_notify.get("max_items", cfg.notify.get("max_items")),
            }
            merged = patrol_settings._notify(incoming, cfg.notify)
            before_map = {
                "enabled": bool(cfg.notify.get("enabled")),
                "min_would_block": int(cfg.notify.get("min_would_block") or 1),
                "max_items": int(cfg.notify.get("max_items") or 10),
            }
            for key in ("enabled", "min_would_block", "max_items"):
                after = bool(merged.get(key)) if key == "enabled" else int(merged.get(key) or 0)
                _track(f"notify.{key}", before_map[key], after)
            patch["notify"] = {k: merged[k] for k in
                               ("enabled", "min_would_block", "max_items")}

    if "thresholds" in raw_patrol:
        raw_thresholds = raw_patrol.get("thresholds")
        if not isinstance(raw_thresholds, dict):
            errors.append("规则策略（thresholds）结构非法")
        else:
            # 备份是「整份策略」：文件里缺的规则按出厂默认补（不沿用本机现值），
            # 这样恢复旧备份得到的才是当时那份完整配置。
            normalized = patrol_settings._thresholds(raw_thresholds, None)
            current_thresholds = cfg.thresholds or {}
            for rule_key, dims in normalized.items():
                old_dims = current_thresholds.get(rule_key) or {}
                for dim, value in dims.items():
                    old = old_dims.get(dim)
                    if old != value:
                        tdiff.append({"rule": rule_key, "dim": dim,
                                      "before": _short(old), "after": _short(value)})
            patch["thresholds"] = normalized
    return patch, pdiff, tdiff


def _prepare_whitelist(raw_wl: Any, current: list[dict[str, str]], mode: str,
                       errors: list[str]) -> tuple[list[dict[str, str]], dict[str, Any]]:
    rows: list[dict[str, str]] = []
    if not isinstance(raw_wl, list):
        errors.append("规则白名单（rule_whitelist）结构非法")
        return rows, {"added": [], "updated": [], "removed": [], "unchanged": 0}
    seen: set[tuple[str, str]] = set()
    for idx, item in enumerate(raw_wl):
        if not isinstance(item, dict):
            errors.append(f"规则白名单第 {idx + 1} 条格式非法")
            continue
        key = str(item.get("rule_key") or "").strip()
        ip = str(item.get("ip_value") or "").strip()
        remark = str(item.get("remark") or "").strip()[:255]
        if not key:
            errors.append(f"规则白名单第 {idx + 1} 条缺少 rule_key")
            continue
        if not ip:
            errors.append(f"规则白名单第 {idx + 1} 条缺少 ip_value")
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            errors.append(f"规则白名单第 {idx + 1} 条 IP 非法：{ip}")
            continue
        if (key, ip) in seen:
            continue
        seen.add((key, ip))
        rows.append({"rule_key": key, "ip_value": ip, "remark": remark})

    existing = {(r["rule_key"], r["ip_value"]): r for r in current}
    added = [r for r in rows if (r["rule_key"], r["ip_value"]) not in existing]
    updated = [r for r in rows
               if (r["rule_key"], r["ip_value"]) in existing
               and (existing[(r["rule_key"], r["ip_value"])].get("remark") or "") != r["remark"]]
    unchanged = len(rows) - len(added) - len(updated)
    removed = ([r for r in current if (r["rule_key"], r["ip_value"]) not in seen]
               if mode == "replace" else [])
    return rows, {"added": added, "updated": updated, "removed": removed,
                  "unchanged": unchanged}


def _build_plan(db: Session, file: Any, mode: str, keep_mcp_url: bool) -> dict[str, Any]:
    mode = str(mode or "merge").lower()
    if mode not in IMPORT_MODES:
        raise BizError("导入模式需为 merge 或 replace", 400, 400)
    envelope, payload = _check_envelope(file)
    sections = [s for s in SCOPES if s in payload]
    if not sections:
        raise BizError("备份文件不含可导入的配置分组", 400, 400)

    cfg = patrol_settings.load(db)
    current_streams = [dict(s) for s in cfg.streams]
    errors: list[str] = []
    warnings: list[str] = []

    final_streams = current_streams
    stream_diff: list[dict[str, Any]] = []
    stream_counts = {"added": 0, "updated": 0, "removed": 0, "same": 0}
    if "streams" in payload:
        final_streams, stream_diff, stream_counts = _prepare_streams(
            payload.get("streams"), current_streams, mode, errors, warnings)

    patrol_patch: dict[str, Any] = {}
    patrol_diff: list[dict[str, Any]] = []
    threshold_diff: list[dict[str, Any]] = []
    if "patrol" in payload:
        patrol_patch, patrol_diff, threshold_diff = _prepare_patrol(
            payload.get("patrol"), cfg, keep_mcp_url, errors, warnings)

    whitelist_rows: list[dict[str, str]] | None = None
    whitelist_diff: dict[str, Any] | None = None
    if "rule_whitelist" in payload:
        whitelist_rows, whitelist_diff = _prepare_whitelist(
            payload.get("rule_whitelist"), _whitelist_rows(db), mode, errors)

    changed = bool(
        stream_counts["added"] or stream_counts["updated"] or stream_counts["removed"]
        or patrol_diff or threshold_diff
        or (whitelist_diff and (whitelist_diff["added"] or whitelist_diff["updated"]
                                or whitelist_diff["removed"]))
    )
    preview = {
        "ok": not errors,
        "changed": changed,
        "mode": mode,
        "keep_mcp_url": bool(keep_mcp_url),
        "errors": errors,
        "warnings": warnings,
        "file": {
            "format": envelope.get("format"),
            "version": envelope.get("version"),
            "exported_at": envelope.get("exported_at"),
            "exported_by": envelope.get("exported_by"),
            "app_version": envelope.get("app_version"),
            "commit": envelope.get("commit"),
            "scope": sections,
            "secrets_included": False,
        },
        "diff": {
            "streams": stream_diff,
            "patrol": patrol_diff,
            "thresholds": threshold_diff,
            "rule_whitelist": whitelist_diff,
        },
        "counts": {
            "streams_added": stream_counts["added"],
            "streams_updated": stream_counts["updated"],
            "streams_removed": stream_counts["removed"],
            "streams_same": stream_counts["same"],
            "patrol_changes": len(patrol_diff),
            "threshold_changes": len(threshold_diff),
            "whitelist_added": len(whitelist_diff["added"]) if whitelist_diff else 0,
            "whitelist_updated": len(whitelist_diff["updated"]) if whitelist_diff else 0,
            "whitelist_removed": len(whitelist_diff["removed"]) if whitelist_diff else 0,
        },
    }
    return {
        "preview": preview,
        "errors": errors,
        "has_streams": "streams" in payload,
        "final_streams": final_streams,
        "patrol_patch": patrol_patch,
        "whitelist_rows": whitelist_rows,
        "mode": mode,
        "changed": changed,
    }


def preview_import(db: Session, file: Any, *, mode: str = "merge",
                   keep_mcp_url: bool = False) -> dict[str, Any]:
    """导入预览：只校验与算差异，不写任何东西。"""
    return _build_plan(db, file, mode, keep_mcp_url)["preview"]


def _apply_whitelist(db: Session, rows: list[dict[str, str]], mode: str,
                     operator: str) -> None:
    existing = {(r.rule_key, r.ip_value): r for r in db.query(PatrolRuleWhitelist).all()}
    if mode == "replace":
        keep = {(r["rule_key"], r["ip_value"]) for r in rows}
        for key, row in list(existing.items()):
            if key not in keep:
                db.delete(row)
        existing = {k: v for k, v in existing.items() if k in keep}
    for item in rows:
        key = (item["rule_key"], item["ip_value"])
        row = existing.get(key)
        if row is not None:
            row.remark = item["remark"] or None
        else:
            db.add(PatrolRuleWhitelist(rule_key=item["rule_key"], ip_value=item["ip_value"],
                                       remark=item["remark"] or None, created_by=operator))


def apply_import(db: Session, file: Any, *, mode: str = "merge",
                 keep_mcp_url: bool = False, operator: str = "system") -> dict[str, Any]:
    """应用导入：先留自动快照，再按 merge/replace 落库，返回预览同结构 + 应用信息。"""
    plan = _build_plan(db, file, mode, keep_mcp_url)
    errors = plan["errors"]
    if errors:
        head = "；".join(errors[:5])
        more = f"（另有 {len(errors) - 5} 项，见预览）" if len(errors) > 5 else ""
        raise BizError(f"导入被拒绝：{head}{more}", 400, 400)
    preview = plan["preview"]
    if not plan["changed"]:
        preview.update({"applied": True, "no_change": True, "snapshot_id": None})
        return preview

    snapshot = create_snapshot(db, source="auto_before_import",
                               label=f"导入前自动留底（{operator}）", operator=operator)
    patch: dict[str, Any] = dict(plan["patrol_patch"])
    if plan["has_streams"]:
        patch["streams"] = plan["final_streams"]
    if patch:
        patrol_settings.save(db, patch, operator=operator)
    if plan["whitelist_rows"] is not None:
        _apply_whitelist(db, plan["whitelist_rows"], plan["mode"], operator)
        db.commit()
    preview.update({"applied": True, "no_change": False, "snapshot_id": snapshot.id})
    logger.info("配置备份导入完成（by %s）：mode=%s 流+ %s/~ %s/- %s，策略变更 %s 项，阈值 %s 项，白名单 +%s/~%s/-%s",
                operator, plan["mode"],
                preview["counts"]["streams_added"], preview["counts"]["streams_updated"],
                preview["counts"]["streams_removed"], preview["counts"]["patrol_changes"],
                preview["counts"]["threshold_changes"],
                preview["counts"]["whitelist_added"], preview["counts"]["whitelist_updated"],
                preview["counts"]["whitelist_removed"])
    return preview


# ---------------------------------------------------------------- 快照

def _payload_summary(payload: dict[str, Any]) -> dict[str, Any]:
    patrol = payload.get("patrol") if isinstance(payload.get("patrol"), dict) else {}
    return {
        "scope": [s for s in SCOPES if s in payload],
        "streams": len(payload.get("streams") or []),
        "rules": len(patrol.get("thresholds") or {}),
        "rule_whitelist": len(payload.get("rule_whitelist") or []),
        "checksum": _checksum(payload)[:16],
    }


def _trim_snapshots(db: Session) -> None:
    rows = (
        db.query(ConfigSnapshot)
        .order_by(ConfigSnapshot.created_at.desc(), ConfigSnapshot.id.desc())
        .all()
    )
    for row in rows[SNAPSHOT_KEEP:]:
        db.delete(row)
    if len(rows) > SNAPSHOT_KEEP:
        db.commit()


def create_snapshot(db: Session, *, source: str = "manual", label: str = "",
                    operator: str = "system",
                    payload: dict[str, Any] | None = None) -> ConfigSnapshot:
    """保存一份配置快照（默认取当前配置），并裁剪到最近 SNAPSHOT_KEEP 份。"""
    if payload is None:
        payload = export_config(db, operator=operator)["payload"]
    snap = ConfigSnapshot(
        source=source,
        label=(str(label or "").strip()[:128] or None),
        payload=copy.deepcopy(payload),
        summary=_payload_summary(payload),
        created_by=operator,
    )
    db.add(snap)
    db.commit()
    db.refresh(snap)
    _trim_snapshots(db)
    return snap


def snapshot_public(snap: ConfigSnapshot) -> dict[str, Any]:
    return {
        "id": snap.id,
        "source": snap.source,
        "label": snap.label or "",
        "summary": snap.summary or {},
        "created_by": snap.created_by,
        "created_at": snap.created_at.isoformat() if snap.created_at else None,
    }


def list_snapshots(db: Session, limit: int = SNAPSHOT_KEEP) -> dict[str, Any]:
    rows = (
        db.query(ConfigSnapshot)
        .order_by(ConfigSnapshot.created_at.desc(), ConfigSnapshot.id.desc())
        .limit(max(1, min(limit, 50)))
        .all()
    )
    return {"items": [snapshot_public(r) for r in rows], "keep": SNAPSHOT_KEEP}


def snapshot_envelope(db: Session, snapshot_id: int) -> dict[str, Any]:
    """把一份快照包装成与导出文件同结构的信封（可下载、可直接用于导入）。"""
    snap = db.get(ConfigSnapshot, snapshot_id)
    if snap is None:
        raise BizError("配置快照不存在", 404, 404)
    payload = snap.payload if isinstance(snap.payload, dict) else {}
    return {
        "format": FORMAT,
        "version": VERSION,
        "exported_at": snap.created_at.isoformat() if snap.created_at else utcnow().isoformat(),
        "exported_by": snap.created_by or "system",
        "app_version": __version__,
        "commit": boot_commit(),
        "scope": [s for s in SCOPES if s in payload],
        "secrets_included": False,
        "checksum": _checksum(payload),
        "payload": payload,
    }


def restore_snapshot(db: Session, snapshot_id: int, *,
                     operator: str = "system") -> dict[str, Any]:
    """回滚到指定快照：按 replace 走同一导入路径（同样会先给当前配置留底）。"""
    envelope = snapshot_envelope(db, snapshot_id)
    result = apply_import(db, envelope, mode="replace", keep_mcp_url=False,
                          operator=operator)
    result["restored_snapshot_id"] = snapshot_id
    return result


def delete_snapshot(db: Session, snapshot_id: int) -> dict[str, Any]:
    snap = db.get(ConfigSnapshot, snapshot_id)
    if snap is None:
        raise BizError("配置快照不存在", 404, 404)
    db.delete(snap)
    db.commit()
    return {"id": snapshot_id, "deleted": True}
