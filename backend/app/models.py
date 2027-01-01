"""SQLAlchemy 2.0 ORM 模型。

20 张表与 sql/init.sql 一一对应。采用「逻辑外键 + 显式索引/唯一约束」，
关联完整性由应用层与幂等唯一键保证，便于后续分库与数据归档。
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    DateTime,
    Float,
    Index,
    Integer,
    JSON,
    LargeBinary,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base, utcnow

# SQLite 主键必须为 INTEGER 才能自增；MySQL 下保持 BIGINT
BigIntPK = BigInteger().with_variant(Integer, "sqlite")


class SystemRole(Base):
    __tablename__ = "system_role"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    role_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    role_name: Mapped[str] = mapped_column(String(64), nullable=False)
    permission_json: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class SystemUser(Base):
    __tablename__ = "system_user"
    __table_args__ = (Index("idx_role", "role_code"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    nickname: Mapped[str | None] = mapped_column(String(64), nullable=True)
    role_code: Mapped[str] = mapped_column(String(32), nullable=False, default="auditor")
    status: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    must_change_password: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class SecurityEvent(Base):
    __tablename__ = "security_event"
    __table_args__ = (
        UniqueConstraint("source_system", "source_event_id", name="uk_source_event"),
        Index("idx_event_time", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    source_system: Mapped[str] = mapped_column(String(64), nullable=False)
    source_event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    raw_payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class AlertEvent(Base):
    __tablename__ = "alert_event"
    __table_args__ = (
        UniqueConstraint("alert_id", name="uk_alert_id"),
        Index("idx_dedupe_key", "dedupe_key"),
        Index("idx_alert_status", "status"),
        Index("idx_alert_received", "received_at"),
        # 2026-12-19：处置率/缺口/趋势按 created_at（及 status+created_at）过滤，
        # 没有索引时告警表一大这些统计就全表扫
        Index("idx_alert_created", "created_at"),
        Index("idx_alert_status_created", "status", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(String(128), nullable=False)
    source_system: Mapped[str] = mapped_column(String(64), nullable=False, default="graylog")
    source_event_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    title: Mapped[str | None] = mapped_column(String(255), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String(16), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    src_ips: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    ioc_candidates: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    raw_payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    dedupe_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    process_msg: Mapped[str | None] = mapped_column(String(500), nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class IocIndicator(Base):
    """黑名单流水表：**不做同值合并**。

    同一 IP 今天被封、明天再次命中，是两条独立记录（各自有添加时间、
    过期时间、来源告警），因为部分设备不支持按 IP 覆盖式解封，
    只能依赖到期自动失效，必须保留每一次下发的完整上下文。
    """

    __tablename__ = "ioc_indicator"
    __table_args__ = (
        Index("idx_ioc_value", "ioc_type", "normalized_value"),
        Index("idx_ioc_status", "status"),
        Index("idx_ioc_expire", "expire_at"),
        Index("idx_ioc_type", "ioc_type"),
        Index("idx_ioc_type_created", "ioc_type", "created_at"),
        Index("idx_ioc_source", "source_type"),
        Index("idx_ioc_geo", "geo_country"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    ioc_type: Mapped[str] = mapped_column(String(16), nullable=False)
    ioc_value: Mapped[str] = mapped_column(String(512), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(512), nullable=False)
    # active 已下发 / rejected 校验拦截未下发 / whitelisted 白名单豁免
    # / expired 已到期 / disabled 已手动解封
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String(16), nullable=True)
    expire_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    tags: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    remark: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # 来源分类：IPS / WAF / ZTNA / TI / AV / FW / NTA / GRAYLOG / MANUAL / API
    source_type: Mapped[str] = mapped_column(String(24), nullable=False, default="UNKNOWN")
    # 来源原始标识（设备名 / stream / vendor 等），用于回溯到底哪台设备报的
    source_detail: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # 关联告警 ID，便于从一条黑名单直接跳到原始告警
    alert_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # 状态原因：被拦截/豁免的理由，或到期未解封的说明
    reject_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # IP 归属地快照：写入时由 app.services.geoip 查离线库填充。
    # 刻意存快照而不是每次查询：库每月更新，历史记录应保留当时的归属，
    # 也避免列表接口依赖库文件（库缺失时旧记录照样能看）。
    geo_country: Mapped[str | None] = mapped_column(String(64), nullable=True)
    geo_province: Mapped[str | None] = mapped_column(String(64), nullable=True)
    geo_city: Mapped[str | None] = mapped_column(String(64), nullable=True)
    geo_isp: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class IocIpDetail(Base):
    __tablename__ = "ioc_ip_detail"
    __table_args__ = (
        UniqueConstraint("ioc_id", name="uk_ioc_ip"),
        Index("idx_ip_bin", "ip_bin"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    ioc_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    ip_bin: Mapped[bytes] = mapped_column(LargeBinary(16), nullable=False)
    prefix_len: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=32)
    address_family: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=4)
    cidr: Mapped[str | None] = mapped_column(String(64), nullable=True)


class IocDomainDetail(Base):
    __tablename__ = "ioc_domain_detail"
    __table_args__ = (
        UniqueConstraint("ioc_id", name="uk_ioc_domain"),
        Index("idx_root_domain", "root_domain"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    ioc_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    match_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="exact")
    root_domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_wildcard: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)


class IocSource(Base):
    __tablename__ = "ioc_source"
    __table_args__ = (
        UniqueConstraint("ioc_id", "source_system", "source_event_id", name="uk_ioc_source"),
        Index("idx_ioc_source_ref", "source_event_id"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    ioc_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    source_system: Mapped[str] = mapped_column(String(64), nullable=False)
    source_event_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    raw_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class IocDeviceBinding(Base):
    __tablename__ = "ioc_device_binding"
    __table_args__ = (
        UniqueConstraint("ioc_id", "device_id", name="uk_ioc_device"),
        Index("idx_binding_device", "device_id"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    ioc_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    device_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    last_operation: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_task_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    last_task_id: Mapped[int | None] = mapped_column(BigIntPK, nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class IpWhitelist(Base):
    __tablename__ = "ip_whitelist"
    __table_args__ = (
        UniqueConstraint("ip_value", "prefix_len", name="uk_whitelist"),
        Index("idx_wl_ip_bin", "ip_bin"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    ip_value: Mapped[str] = mapped_column(String(64), nullable=False)
    cidr: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_bin: Mapped[bytes] = mapped_column(LargeBinary(16), nullable=False)
    prefix_len: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=32)
    cidr_flag: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    remark: Mapped[str | None] = mapped_column(String(500), nullable=True)
    status: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class SecurityDevice(Base):
    __tablename__ = "security_device"
    __table_args__ = (
        UniqueConstraint("device_code", name="uk_device_code"),
        Index("idx_device_plugin", "plugin_code"),
        Index("idx_device_status", "status"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    device_code: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    vendor: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    region: Mapped[str | None] = mapped_column(String(64), nullable=True)
    plugin_code: Mapped[str] = mapped_column(String(64), nullable=False)
    config_json: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    credential_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    capabilities: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    auto_dispatch: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    last_check_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class DevicePlugin(Base):
    __tablename__ = "device_plugin"
    __table_args__ = (UniqueConstraint("plugin_code", name="uk_plugin_code"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    plugin_code: Mapped[str] = mapped_column(String(64), nullable=False)
    plugin_name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    manifest: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    enabled: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    builtin: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class DeviceCapability(Base):
    __tablename__ = "device_capability"
    __table_args__ = (
        UniqueConstraint("device_id", "ioc_type", "capability", name="uk_capability"),
        Index("idx_cap_plugin", "plugin_code"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    plugin_code: Mapped[str] = mapped_column(String(64), nullable=False)
    ioc_type: Mapped[str] = mapped_column(String(16), nullable=False)
    capability: Mapped[str] = mapped_column(String(16), nullable=False)
    enabled: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)


class AutomationPolicy(Base):
    __tablename__ = "automation_policy"
    __table_args__ = (
        UniqueConstraint("policy_code", name="uk_policy_code"),
        Index("idx_policy_priority", "priority"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    policy_code: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    enabled: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    conditions: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    threshold_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    window_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    min_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_levels: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    target_plugins: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    block_duration: Mapped[int] = mapped_column(Integer, nullable=False, default=7200)
    require_approval: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    auto_dispatch: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class PolicyDeviceRel(Base):
    __tablename__ = "policy_device_rel"
    __table_args__ = (UniqueConstraint("policy_id", "device_id", name="uk_policy_device"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    policy_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    device_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)


class WorkflowDefinition(Base):
    __tablename__ = "workflow_definition"
    __table_args__ = (UniqueConstraint("workflow_code", name="uk_workflow_code"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    workflow_code: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    dag_json: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    enabled: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class DeviceTask(Base):
    __tablename__ = "device_task"
    __table_args__ = (
        UniqueConstraint("task_no", name="uk_task_no"),
        UniqueConstraint("ioc_id", "device_id", "operation", "request_id", name="uk_task_idempotent"),
        Index("idx_task_status", "task_status"),
        Index("idx_task_next_retry", "next_retry_at"),
        Index("idx_task_expire", "expire_at"),
        Index("idx_task_ioc", "ioc_id"),
        Index("idx_task_created", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    task_no: Mapped[str] = mapped_column(String(64), nullable=False)
    ioc_id: Mapped[int | None] = mapped_column(BigIntPK, nullable=True)
    ioc_type: Mapped[str] = mapped_column(String(16), nullable=False, default="IP")
    ioc_value: Mapped[str] = mapped_column(String(512), nullable=False)
    device_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    plugin_code: Mapped[str] = mapped_column(String(64), nullable=False)
    operation: Mapped[str] = mapped_column(String(16), nullable=False)
    task_status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING")
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_retry: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    result_msg: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    expire_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class DeviceTaskLog(Base):
    __tablename__ = "device_task_log"
    __table_args__ = (Index("idx_tasklog_task", "task_id"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    task_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    request_payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cost_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    success: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    error_msg: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class ApprovalRecord(Base):
    __tablename__ = "approval_record"
    __table_args__ = (Index("idx_approval_status", "status"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    task_id: Mapped[int | None] = mapped_column(BigIntPK, nullable=True)
    ioc_id: Mapped[int | None] = mapped_column(BigIntPK, nullable=True)
    applicant: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approver: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="PENDING")
    reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class OperationAudit(Base):
    __tablename__ = "operation_audit"
    __table_args__ = (
        Index("idx_audit_operator", "operator"),
        Index("idx_audit_type", "op_type"),
        Index("idx_audit_time", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    operator: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    role_code: Mapped[str | None] = mapped_column(String(32), nullable=True)
    op_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class InspectionReport(Base):
    """AI 巡检报告：每次巡检生成一条，checks 为各检查项结果的 JSON 数组。"""

    __tablename__ = "inspection_report"
    __table_args__ = (Index("idx_inspect_time", "created_at"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)  # 0-100 健康分
    overall: Mapped[str] = mapped_column(String(16), nullable=False, default="ok")  # ok / warn / fail
    trigger: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")  # manual / cron
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    checks: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    # 核心 KPI 快照（处置率/缺口/持续攻击/来源覆盖等），前端 KPI 条与趋势取这里，
    # 不必再遍历 checks 反推；历史报告也能保留当时的运营口径。
    metrics: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_enhanced: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)  # 1 = LLM 生成
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class PatrolSetting(Base):
    """Graylog MCP 配置（单行，id=1）：页面可改，环境变量只做首次默认值。

    为什么落库而不是只读 env：换 Graylog 地址、轮换 token、把某条流换成新的
    stream id 都属日常运维，改一次重启一次后端不现实；同时 token 存库后接口
    只回掩码，避免在页面上被二次泄露。
    """

    __tablename__ = "patrol_setting"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    enabled: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    mcp_url: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mcp_token: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mcp_auth: Mapped[str | None] = mapped_column(String(16), nullable=True)
    mcp_tool: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mcp_stream_tool: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mcp_args: Mapped[str | None] = mapped_column(Text, nullable=True)
    # [{name,label,stream_id,query}]：三流映射随配置一起存，避免两处维护
    streams: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    overlap_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    max_records: Mapped[int] = mapped_column(Integer, nullable=False, default=2000)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    repeat_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    # 已封仍命中：候选 IP 在生效黑名单中，但本轮窗口内仍被记录 ≥N 次，
    # 说明封禁没有真正生效（封错设备 / 规则未覆盖 / 设备侧仍是观察模式）。
    ineffective_hits: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="dry-run")
    # 通知配置（JSON）：{enabled, feishu_url, min_would_block, max_items}。
    # 单独一列而不是平铺四个字段：通知渠道以后会加（钉钉/企微/邮件），
    # 每次加渠道都 ALTER TABLE 不现实。
    notify: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    # 形状阈值（JSON）：ips_observed {targets,ports,domains,hits}、
    # waf_observed {targets,ports,domains,urls}。
    # 与 notify 一样单独一列：维度以后可能加（如 URL 数、规则数），平铺成列每加
    # 一个都要 ALTER TABLE，且会把「判定口径」散落在模型层。
    thresholds: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    updated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class PatrolRuleWhitelist(Base):
    """巡检「规则 → IP」白名单：命中某条规则但判定为正常的 IP 不再因此规则候选。

    2026-12-20 需求：历史候选 IP 行上直接「加白」，针对命中的规则把 IP 加白
    （如 ``auth_redirect_scan`` 抓到的正常业务/监控出口），后续巡检该规则跳过
    该 IP，其它规则仍正常判定。只豁免指定规则而不是整个 IP：安全运营不需要为
    了放行一条误报把该 IP 在 IPS/WAF 等规则下的信号一起屏蔽。

    独立表而不是塞进 ``patrol_setting`` 的 JSON：白名单随运营操作增删，需要
    唯一键防重、按 IP 反查与独立的创建人/备注留痕。
    """

    __tablename__ = "patrol_rule_whitelist"
    __table_args__ = (
        UniqueConstraint("rule_key", "ip_value", name="uk_patrol_rule_wl"),
        Index("idx_patrol_rule_wl_ip", "ip_value"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    rule_key: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_value: Mapped[str] = mapped_column(String(64), nullable=False)
    remark: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class PatrolRun(Base):
    """日志巡检批次：每 5 分钟一轮，记录窗口、抓取量、候选与结论。

    P0 阶段只做「只读 + 报告」，``decision`` 列写的是"如果执行会怎样"，
    不会真的产生封禁任务；切到 assist / auto 后同一套字段直接承载执行结果。
    """

    __tablename__ = "patrol_run"
    __table_args__ = (Index("idx_patrol_time", "created_at"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    # 巡检对象是 Graylog 日志，与平台自检（inspection_report）区分开
    trigger: Mapped[str] = mapped_column(String(16), nullable=False, default="cron")  # cron / manual
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="dry-run")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ok")  # ok / degraded / failed / skipped
    window_start: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fetched: Mapped[int] = mapped_column(Integer, nullable=False, default=0)        # 拉到的日志条数
    candidate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)  # 候选 IP 数
    would_block: Mapped[int] = mapped_column(Integer, nullable=False, default=0)      # 通过闸门的 IP 数
    blocked: Mapped[int] = mapped_column(Integer, nullable=False, default=0)          # 实际下发数（P0 恒为 0）
    # streams / rules / skipped / errors 等结构化摘要，前端直接渲染，不必反推
    summary: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    # 执行流水：每步「做了什么、扫了多少条」，页面折叠面板按原样渲染。
    # 与 summary 分开存：流水在巡检**过程中**就会追加并落库（页面能看进度），
    # 而 summary 是结束后一次成型——混在一列里会被后半段的赋值覆盖掉前半段的步骤。
    steps: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    # AI 异常研判结果（有候选/账号异常时自动生成，也可手动重跑）：状态/风险等级/
    # 结论/逐候选发现/建议。只存内部展示；发给模型的内容见 services/patrol_ai.py。
    ai_analysis: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    # 凭据盗用专属 AI 复核结果（逐候选 real_attack/false_positive/uncertain +
    # 依据/置信度/建议）。**只标注不处置**：不改候选严重度与封禁判定。
    credential_ai: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class PatrolCandidate(Base):
    """巡检候选 IP：一条记录 = 某轮巡检对某个 IP 的判定（含被跳过的原因）。"""

    __tablename__ = "patrol_candidate"
    __table_args__ = (
        Index("idx_patrol_ip", "ip_value"),
        Index("idx_patrol_run", "run_id"),
        # 封禁分层统计按「判定 + 时间窗」过滤/分组：没有这个索引时
        # patrol_candidate 累积到几十万行后每次打开巡检页/首页都要全表扫。
        # (decision, created_at) 同时满足 ban_ineffective 的
        # WHERE decision=? AND created_at>=? ORDER BY created_at DESC LIMIT 2000，
        # 以及 GROUP BY decision 的窗口计数（覆盖索引，不回表）。
        Index("idx_patrol_decision_created", "decision", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    run_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    ip_value: Mapped[str] = mapped_column(String(64), nullable=False)
    streams: Mapped[str | None] = mapped_column(String(64), nullable=True)   # 命中流，逗号分隔
    hits: Mapped[int] = mapped_column(Integer, nullable=False, default=0)     # 窗口内命中条数：告警类为事件数，撞库候选为访问条数
    severity: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    # [{key, name, count, weight, desc, threshold, evidence:[…]}] —— 前端直接展示
    # 命中原因，不必再查字典；evidence 是「凭什么命中」的原始片段（路径/载荷）。
    rules: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    # 证据样本：路径、账号数、载荷片段等。与 rules 分开存，是因为老前端/老数据
    # 只读 rules 也不受影响，且 samples 还给摘要 top_ips 复用。
    samples: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    evidence: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    # 凭据盗用专属 AI 复核的报文样本（≤3 条，采集阶段已脱敏：凭据值→方括号记法、
    # 内网 IP 等→占位符）。只存脱敏文本，凭据原文不落库；供 AI 复核与人工核对。
    credential_samples: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    # would_block / skipped_whitelist / skipped_existing / skipped_repeat / ban_ineffective
    decision: Mapped[str] = mapped_column(String(24), nullable=False, default="would_block")
    decision_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # 封禁未生效（ban_ineffective）按封禁下发时刻切分后的证据：
    # 只有严格晚于 banned_at 的日志才计入「封后命中」；封前记录不算未生效。
    # 落库固定判定当时的 ban 时间/来源，后续重封不会再漂移出负间隔。
    banned_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    banned_source: Mapped[str | None] = mapped_column(String(32), nullable=True)
    after_ban_hits: Mapped[int | None] = mapped_column(Integer, nullable=True)
    after_ban_first_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    after_ban_last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # 跨窗统计快照（hits_1h / hits_24h / rounds_24h / persist_ratio）：
    # 单窗判定看不见慢速攻击，页面要能直接看到「为什么这条现在才出现」。
    history: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class PatrolIpRound(Base):
    """巡检留痕：一条 = 某轮巡检中「某 IP」在新增区间内的计数快照。

    为什么必须存在：``patrol_candidate`` 只收「命中规则」的 IP，而慢速攻击的
    特征恰恰是**单窗内谁都不达标**（每 5 分钟 4 条，比任何阈值都低）。判定在
    规则阈值前就把它们丢掉了，跨窗累计连原料都没有。所以这里在规则之前留痕：
    只要本轮新增区间内命中数 ≥ ``LEDGER_MIN_HITS`` 就写一行，与是否进候选无关。

    ``agg_start``/``agg_end`` 是**新增区间**（不含上一轮的 overlap 取数段）：
    窗口取数会回看 60s 兜边界重复，但统计只认 ``seen_at >= agg_start``，
    因此相邻两轮的快照不重叠，跨窗 ``SUM`` 不会虚增。

    表只留 48 小时（见 :mod:`app.services.retention`）：跨窗判定的最大尺度是
    24 小时，多留一倍用于排查，再长没有读者。
    """

    __tablename__ = "patrol_ip_round"
    __table_args__ = (
        UniqueConstraint("ip_value", "run_id", name="uk_patrol_ip_round"),
        Index("idx_patrol_ip_round_ip", "ip_value", "agg_end"),
        Index("idx_patrol_ip_round_end", "agg_end"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    run_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    ip_value: Mapped[str] = mapped_column(String(64), nullable=False)
    agg_start: Mapped[datetime] = mapped_column(DateTime, nullable=False)   # 新增区间起点（上一轮终点）
    agg_end: Mapped[datetime] = mapped_column(DateTime, nullable=False)     # 本轮终点，跨窗查询按它裁剪
    hits: Mapped[int] = mapped_column(Integer, nullable=False, default=0)   # 告警类日志条数
    waf_rejects: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    brute_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    streams: Mapped[str | None] = mapped_column(String(64), nullable=True)  # 命中流，逗号分隔
    severity: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class PatrolReport(Base):
    """巡检日报 / 周报 / 月报：按周期聚合巡检数据并附 AI 总结。

    只保留近期报告（日报 30 天、周报 4 份、月报 2 份，见 ``services.retention``），
    不做长期归档：报告是给当天/当周/当月复盘用的，过期直接删除，避免表无限增长。

    一个周期一份（``uk_patrol_report_period``），重复生成按 ``force`` 覆盖同一行；
    ``stats`` 存聚合后的数字（轮次/候选/规则 Top/判定分布等），``ai_analysis``
    存 AI 结论（状态/风险等级/总结/要点/建议），字段口径与 ``patrol_run.ai_analysis``
    及大盘 AI 总结保持一致，前端复用同一类渲染。
    """

    __tablename__ = "patrol_report"
    __table_args__ = (
        UniqueConstraint("report_type", "period_key", name="uk_patrol_report_period"),
        Index("idx_patrol_report_type_end", "report_type", "period_end"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    report_type: Mapped[str] = mapped_column(String(16), nullable=False)   # daily / weekly / monthly
    period_key: Mapped[str] = mapped_column(String(16), nullable=False)    # 2026-12-26 / 2026-W52 / 2026-12
    # 周期的 UTC 起止（左闭右开）；周期按北京时间自然日/周/月切分
    period_start: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ok")  # ok / empty
    stats: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    ai_analysis: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    generated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    generated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class ChatSession(Base):
    """人机对话会话：一次"开个新对话"就是一条。

    刻意按用户 + 会话两级存：运营复盘时常问"我当时是怎么问出来的"，
    只有消息没有会话边界，翻起来是散的。
    """

    __tablename__ = "chat_session"
    __table_args__ = (Index("idx_chat_session_user", "username"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(120), nullable=False, default="新对话")
    message_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class ChatMessage(Base):
    """一条问题或一条回答。

    ``payload`` 存渲染块（表格/KPI/柱图），``dsl`` 存当时解析出的 DSL——
    后者是排查"为什么这么答"的唯一凭据，比日志更耐久，所以单独一列。
    """

    __tablename__ = "chat_message"
    __table_args__ = (Index("idx_chat_msg_session", "session_id"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(BigIntPK, nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)      # user / assistant
    content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    blocks: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    route: Mapped[str | None] = mapped_column(String(16), nullable=True)
    dsl: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    trace: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    elapsed_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class SystemSetting(Base):
    """运行期可改的系统级配置（key/value）。

    为什么不塞进 ``.env``：像「告警接口允许哪些来源 IP」这种开关，运维改一次
    就要重建容器，实际没人愿意改；落库后页面保存即生效，且变更走审计。
    ``.env`` 只保留启动必需的连接串与密钥。
    """

    __tablename__ = "system_setting"
    __table_args__ = (UniqueConstraint("skey", name="uk_setting_key"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    skey: Mapped[str] = mapped_column(String(64), nullable=False)
    svalue: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class LbaUserHourly(Base):
    """LBA 登录行为分析：用户 × 小时预聚合行（lba-collector 落库）。

    为什么按小时而不是按天：页面窗口是 1h/24h/7d，天粒度下 1h 窗口会把
    一整天都算进去；小时行让三个窗口都能按行边界裁剪。行内容：
    - ``requests/fails``：窗口内请求/失败计数（增量合并，按事件键去重）；
    - ``events``：时间线事件快照（封顶 200，超出丢最旧）；
    - ``event_keys``：事件去重键（封顶 1000，供两轮采集窗口重叠去重）；
    - ``ips/devices/domains``：IP / 设备指纹 / 访问域名明细（JSON 合并）。
    页面读数时跨行 union 出 IP/设备集合并重算风险，原始日志不落库。
    """
    __tablename__ = "lba_user_hourly"
    __table_args__ = (
        UniqueConstraint("username", "bucket", name="uk_lba_user_hour"),
        Index("idx_lba_user_hour_bucket", "bucket"),
        Index("idx_lba_user_hour_last_active", "last_active"),
        # 2026-12-19：概览候选用户聚合（SUM(fails)/MAX(last_active)）与全局总数
        # （COUNT/SUM(requests)）按 bucket 范围扫；覆盖索引可 index-only 不读大 JSON
        Index("idx_lba_user_hour_scan", "bucket", "username", "requests", "fails", "last_active"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    bucket: Mapped[datetime] = mapped_column(DateTime, nullable=False)   # 小时起点（UTC naive）
    requests: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fails: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ips: Mapped[str | None] = mapped_column(Text, nullable=True)         # JSON {ip: {...}}
    devices: Mapped[str | None] = mapped_column(Text, nullable=True)     # JSON {device_key: {...}}
    domains: Mapped[str | None] = mapped_column(Text, nullable=True)     # JSON {domain: count}
    events: Mapped[str | None] = mapped_column(Text, nullable=True)      # JSON [{ts,url,...}] 封顶 200
    event_keys: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON [key,...] 封顶 1000
    last_active: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class LbaDeviceRegistry(Base):
    """LBA 设备台账：一台**物理终端**一行（用户 × 终端类型）。

    为什么单独建表（2026-12-06）：概览的「识别设备数量」原先从
    ``lba_user_hourly.devices`` 的 JSON 明细里现算，只能覆盖前 300 个候选用户
    （``CANDIDATE_USER_LIMIT``），既拿不到真实台数，又和全量的活跃用户数口径
    打架（用户 6000 / 设备 300）。设备是**低基数慢变化**数据，正确做法是写入时
    维护台账、读取时一条 ``COUNT``——统计不该去解析明细 JSON。

    口径（2026-12-06 二次修订，用户定义）：``device_key = sha1(username|platform)``。
    ``terminal_class`` 是**一级大类**（pc / mobile / other / unknown），
    ``platform`` 是**二级子类**（windows / macos / linux / android / ios /
    harmony），``channel`` 是**三级入口**（feishu / chrome / edge / safari ...）。

    为什么 platform 参与台数、channel 不参与：一台 Windows 笔记本 + 一台
    Linux 服务器确实是两台物理终端（platform 不同）；同一台机器上装飞书
    客户端和 Chrome 仍是一台（channel 不同）。浏览器与版本依旧不进指纹。
    ``platform`` 无法识别（other/unknown）时指纹回退到 terminal 粒度，避免
    UA 解析抖动把一台机器拆成两台。
    """
    __tablename__ = "lba_device_registry"
    __table_args__ = (
        UniqueConstraint("username", "device_key", name="uk_lba_device"),
        Index("idx_lba_device_last_seen", "last_seen"),
        Index("idx_lba_device_terminal", "terminal_class"),
        Index("idx_lba_device_platform", "platform"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    device_key: Mapped[str] = mapped_column(String(64), nullable=False)      # sha1(username|platform)
    terminal_class: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    platform: Mapped[str | None] = mapped_column(String(16), nullable=True)   # 二级：windows/macos/linux/android/ios/harmony
    channel: Mapped[str | None] = mapped_column(String(16), nullable=True)    # 三级：最近一次入口（feishu/chrome/...）
    ua_class: Mapped[str | None] = mapped_column(String(24), nullable=True)  # 细分类型（展示用）
    browser: Mapped[str | None] = mapped_column(String(32), nullable=True)
    browser_ver: Mapped[str | None] = mapped_column(String(16), nullable=True)
    ua_raw: Mapped[str | None] = mapped_column(String(512), nullable=True)
    browsers: Mapped[str | None] = mapped_column(Text, nullable=True)        # JSON 去重浏览器集合
    managed: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class EdgeEventHourly(Base):
    """边界安全产品（IPS/WAF/NTA）：源 × 小时预聚合行（edge-collector 落库）。

    为什么按源×小时：分析页窗口是 1h/24h/7d/30d，天粒度下 1h 窗口会把整天
    算进去；小时行让四个窗口都能按整桶聚合。原始日志不落库，行内只存：
    - ``requests``：窗口内事件数（按事件键去重，跨轮重叠不虚增）；
    - ``src_ips``：JSON {攻击IP: count}——Top 攻击 IP 与攻击 IP 总数；
    - ``proxy_ips``：JSON {代理IP: count}——未配可信代理网段时无法还原的私网源，
      单列展示、不进攻击榜（C 方案降级分支）；
    - ``actions``：JSON {动作值: count}——取契约字段 action 原值汇总；
    - ``severities``：**已停写，列保留仅为老库兼容**。severity 在 IPS/WAF 真机
      实测 0/20（占位符 ``-``），字段本身不是契约必填，页面已取消「严重级别
      分布」——图永远是空的或全是 unknown，只会误导。老数据不迁移、不清理。
    - ``ip_detail``：JSON {IP: {d: {目标IP: count}, a: {动作桶: count},
      c: {攻击类别: count}, r: {规则名: count}}}——Top 源 IP 的「打哪、拦没拦住、
      是什么攻击」三个维度。键名压到一个字母是为了塞进同一行：30 天窗口下
      一桶最多几百个 IP，长键名会把 TEXT 撑爆。
    页面读数时跨行 union 计数，秒开且不受 Graylog 单次 5000 条截断。
    原始日志仍不落库、不落明细——这里只存计数，不存任何报文内容。
    """
    __tablename__ = "edge_event_hourly"
    __table_args__ = (
        UniqueConstraint("source_code", "bucket", name="uk_edge_source_hour"),
        Index("idx_edge_hour_bucket", "bucket"),
        Index("idx_edge_hour_source", "source_code", "bucket"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    source_code: Mapped[str] = mapped_column(String(32), nullable=False)   # ips / waf / nta
    bucket: Mapped[datetime] = mapped_column(DateTime, nullable=False)     # 小时起点（UTC naive）
    requests: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    src_ips: Mapped[str | None] = mapped_column(Text, nullable=True)       # JSON {ip: count}——真实攻击源
    proxy_ips: Mapped[str | None] = mapped_column(Text, nullable=True)     # JSON {代理IP: count}——未配白名单时单列，不进攻击榜
    actions: Mapped[str | None] = mapped_column(Text, nullable=True)       # JSON {action: count}
    severities: Mapped[str | None] = mapped_column(Text, nullable=True)    # JSON {severity: count}
    ip_detail: Mapped[str | None] = mapped_column(Text, nullable=True)     # JSON {ip: {d/a/c/r}}——Top IP 的目标/动作/类别
    event_keys: Mapped[str | None] = mapped_column(Text, nullable=True)    # JSON [key,...] 去重
    last_active: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class EdgeCollectState(Base):
    """边界采集器状态（按源一行）：增量水位与最近一轮结果。

    水位语义同 LBA：``watermark`` = 已合并记录的最大 ``seen_at``；每轮取
    ``[watermark - 重叠, now]``，重叠 + 事件键去重，迟到记录不丢、边界不重计。
    """
    __tablename__ = "edge_collect_state"
    __table_args__ = (UniqueConstraint("source_code", name="uk_edge_collect_source"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    source_code: Mapped[str] = mapped_column(String(32), nullable=False)   # ips / waf / nta
    watermark: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # ok / error / skipped
    last_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    fetched_total: Mapped[int] = mapped_column(BigIntPK, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class LbaWhitelistRule(Base):
    """LBA 加白规则：读时匹配，命中的设备/IP/事件不参与风险统计。

    为什么存规则而不是存结果：白名单随运维口径变化（今天豁免飞书、明天
    豁免某测试账号），若采进预聚合表就必须重跑历史。读时匹配 + 缓存键带
    规则指纹，规则一改立即生效，历史数据自愈。
    """
    __tablename__ = "lba_whitelist_rule"
    __table_args__ = (Index("idx_lba_wl_enabled", "enabled"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    field: Mapped[str] = mapped_column(String(32), nullable=False)       # ua_class / ua_raw / src_ip / ...
    operator: Mapped[str] = mapped_column(String(16), nullable=False)    # eq / in / contains / prefix / regex / cidr
    value: Mapped[str] = mapped_column(String(255), nullable=False)      # in 用逗号分隔
    scope: Mapped[str] = mapped_column(String(16), nullable=False, default="device")  # device / ip / event
    enabled: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    builtin: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    remark: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class LbaCollectState(Base):
    """LBA 采集器状态（按源一行）：增量水位与最近一轮结果。

    水位语义：``watermark`` 是已合并记录的最大 ``seen_at``；每轮取
    ``[watermark - 重叠, now]``，重叠 2 分钟 + 事件键去重，保证Graylog
    迟到记录不丢、边界重复不重计。首轮水位为空时回填 7 天（受单次 5000
    条上限约束，后续增量轮自然补齐）。
    """
    __tablename__ = "lba_collect_state"
    __table_args__ = (UniqueConstraint("source_code", name="uk_lba_collect_source"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    source_code: Mapped[str] = mapped_column(String(32), nullable=False)   # ztna
    watermark: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # ok / error / skipped
    last_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # 最近一轮的结构化结果：页面据此区分「上游真没日志」与「拉到了但没入表」。
    # 只有 last_message 字符串时只能靠人念，两种「窗口内 0 条」长得一模一样。
    last_fetched: Mapped[int] = mapped_column(BigIntPK, nullable=False, default=0)
    last_users: Mapped[int] = mapped_column(BigIntPK, nullable=False, default=0)
    # 最近一轮里没有身份字段的条数：4033 条全匿名时 users=0 与「拉到了没入表」
    # 长得一样，但两者处置完全不同（前者查 username 映射，后者查时间戳/表结构）。
    last_anonymous: Mapped[int] = mapped_column(BigIntPK, nullable=False, default=0)
    fetched_total: Mapped[int] = mapped_column(BigIntPK, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class AiCallLog(Base):
    """AI 外发审计：每次真正发出去的调用一行。

    目的不是统计模型用量，而是事后能被问到三件事：发给了谁、发了哪几类
    字段、发出去多少字符。字段清单只记**逻辑名**（``check.status`` /
    ``metrics`` / ``url``），不记字段值——审计表本身不能变成第二个泄露点。
    ``status=blocked`` 表示出口复检命中敏感模式、已拒发，``sensitive``
    里是命中项名称，用于定位是上游哪段脱敏漏了。
    """
    __tablename__ = "ai_call_log"
    __table_args__ = (
        Index("idx_ai_call_created", "created_at"),
        Index("idx_ai_call_purpose", "purpose", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    purpose: Mapped[str] = mapped_column(String(64), nullable=False)   # inspection_summary / scan_dict ...
    level: Mapped[str] = mapped_column(String(16), nullable=False)     # summary / feature
    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # ark / openai / compatible
    model: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)    # ok / blocked / failed / skipped
    fields: Mapped[list | None] = mapped_column(JSON, nullable=True)   # 发送字段的逻辑名
    chars_in: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    chars_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    redactions: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sensitive: Mapped[list | None] = mapped_column(JSON, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    prompt_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reply_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class ThreatDomain(Base):
    """恶意域名台账（微步 IPS 出向 DNS 告警等）：只备查，不进封禁链路。

    与 ``ioc_indicator(ioc_type=DOMAIN)`` 刻意分开：那张表是「封禁口径」，
    active 记录会自动生成设备任务并带过期时间；这里的域名只是**发现记录**，
    不产生任何任务、不过期，按域名去重累计首次/最近出现与命中次数。
    """
    __tablename__ = "threat_domain"
    __table_args__ = (
        UniqueConstraint("domain", name="uk_threat_domain"),
        Index("idx_threat_domain_last_seen", "last_seen"),
    )

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    # 威胁分类原值（如「黑产团伙」），同域名多种分类用英文逗号拼接，便于直接展示与 LIKE 筛选
    threat_names: Mapped[str | None] = mapped_column(String(255), nullable=True)
    app_name: Mapped[str | None] = mapped_column(String(32), nullable=True)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    sample: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class ThreatDomainSetting(Base):
    """恶意域名清单的采集配置 + 增量水位（单行，id=1）。

    配置与状态同行：只有一个采集器、一条流，拆两张表只会多一次 JOIN/查询。
    改配置时只更新配置列，采集状态列由采集器单独写，互不覆盖（保存时重置
    ``cursor_end`` 仅在切换数据源/stream/查询时才做，避免换源后按旧水位跳过日志）。
    """
    __tablename__ = "threat_domain_setting"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    enabled: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    # 复用已有数据源（ips/waf/ztna/nta）的 stream_id；也可用 stream_id 显式覆盖
    source_code: Mapped[str] = mapped_column(String(16), nullable=False, default="ips")
    stream_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    query: Mapped[str] = mapped_column(String(255), nullable=False, default="onesig_app_name:dns")
    domain_field: Mapped[str] = mapped_column(String(64), nullable=False, default="onesig_object")
    threat_field: Mapped[str] = mapped_column(String(64), nullable=False, default="onesig_threat_name")
    app_field: Mapped[str] = mapped_column(String(64), nullable=False, default="onesig_app_name")
    src_ip_field: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    source_label: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    backfill_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    record_src_ip: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=1)
    # 采集状态
    cursor_end: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_fetched: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_new: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_changed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class ConfigSnapshot(Base):
    """配置备份快照：导入前的自动留底与手动保存，供一键回滚。

    只存「配置备份」同一套 payload（数据源流 / 巡检策略 / 规则白名单），
    **不含任何密钥**（token、webhook、AI key 本来就不进备份）。保留最近
    N 份，超出由服务层裁剪，避免这张表无限增长。
    """

    __tablename__ = "config_snapshot"
    __table_args__ = (Index("idx_config_snapshot_time", "created_at"),)

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(24), nullable=False, default="manual")  # manual / auto_before_import
    label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    payload: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    # 摘要：各分组计数与校验和，列表页不读 payload 也能看清「这份是什么」
    summary: Mapped[Any | None] = mapped_column(JSON, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
