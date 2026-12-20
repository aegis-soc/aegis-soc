"""日志源接口：数据源清单、健康度与局部配置。

权限：
- 读 ``inspection:read``——数据源健康是"看系统有没有漏"的一部分，与巡检同权限；
- 写 ``system:*``——stream_id 与字段契约属敏感配置，只给管理员。

刻意不提供"删除源"：四类源是规范里的固定集合（ips/waf/ztna/nta），
删掉只会让 LBA 或巡检悄悄少一类数据，要停用就置 ``enabled=false``。
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.common import client_ip, ok
from app.database import get_db
from app.deps import require_perms
from app.models import SystemUser
from app.schemas import LogSourceCreate, LogSourceUpdate
from app.services import log_sources
from app.services import patrol_settings
from app.services.audit import write_audit

router = APIRouter(prefix="/log-sources", tags=["日志源"])


@router.get("")
def list_log_sources(
    db: Session = Depends(get_db),
    _=Depends(require_perms("inspection:read")),
):
    """四类源的配置 + 最近一轮巡检的健康度（不触发 Graylog 查询）。"""
    return ok(log_sources.list_sources(db))


@router.get("/field-catalog")
def log_source_field_catalog(
    _=Depends(require_perms("inspection:read")),
):
    """平台契约字段目录——数据源页「必填 / 复核」下拉的唯一数据来源。

    为什么由后端下发：字段名是**契约层**的东西，写在前端等于多一份真源，
    两边漂移时页面会把「合法字段」显示成孤儿（2026-12-13 前端硬编码就少了
    ``display_name`` / ``dst_domain`` / ``l7_app_request_type`` 三项，一旦把
    自由输入关掉，零信任的姓名列就再也选不回来）。设备列名不在这里，
    它只属于 ``field_mapping`` 的右侧。
    """
    return ok(patrol_settings.field_catalog())


@router.post("")
def create_log_source(
    payload: LogSourceCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """新增一条数据源流：允许与已有流同 source_code（如 ZTNA + ZTNA-AUTH）。

    同源多流靠流名（name）唯一标识；source_code 决定字段契约与默认日志性质。
    """
    data = payload.model_dump(exclude_unset=True, exclude_none=True)
    result = log_sources.create_source(db, data, operator=user.username)
    source = result.get("source") or {}
    write_audit(
        db, "LOG_SOURCE_CREATE", operator=user.username, role_code=user.role_code,
        target_type="log_source", target_id=str(source.get("name") or payload.name),
        content={
            "name": source.get("name"),
            "source_code": source.get("source_code"),
            "log_nature": source.get("log_nature"),
            "purpose": source.get("purpose"),
            "stream_id": source.get("stream_id"),
            "query": source.get("query"),
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(result)


@router.post("/{key}/probe")
def probe_log_source(
    key: str,
    minutes: int | None = None,
    limit: int = 20,
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    """对一条流立即取一次数，返回实际发送的 MCP 参数与服务端原始返回。

    ``key`` 可以是流名（ZTNA-AUTH）或 source_code（定位该源第一条流）。
    用于排查数据源页「无数据」：参数拼错、stream id 不对、还是这条流真没消息，
    一次就能分清。不落库、不影响巡检检查点。
    """
    return ok(log_sources.probe_source(db, key, minutes=minutes, limit=limit))


@router.put("/{key}")
def update_log_source(
    key: str,
    payload: LogSourceUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """改一条流的 stream_id / 字段契约 / 启停。

    ``key`` 可以是流名（ZTNA-AUTH，同源多流时精确命中）或 source_code
    （兼容旧路径，定位该源第一条流）；只传要改的字段，``stream_id`` 传空串
    表示清空（页面上的"解绑"）。改流名不支持：新建一条再停用旧流。
    """
    data = payload.model_dump(exclude_unset=True, exclude_none=True)
    result = log_sources.update_source(db, key, data, operator=user.username)
    source = result.get("source") or {}
    write_audit(
        db, "LOG_SOURCE_UPDATE", operator=user.username, role_code=user.role_code,
        target_type="log_source", target_id=str(source.get("name") or key),
        content={
            "changed": sorted(data.keys()),
            "name": source.get("name"),
            "source_code": source.get("source_code"),
            "stream_id": source.get("stream_id"),
            "enabled": source.get("enabled"),
            "schema_version": source.get("schema_version"),
            "required_fields": source.get("required_fields"),
            "log_nature": source.get("log_nature"),
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(result)
