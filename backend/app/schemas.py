"""Pydantic v2 请求 / 响应模型。"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

IocType = Literal["IP", "DOMAIN", "URL", "HASH"]
Operation = Literal["BLOCK", "UNBLOCK", "QUERY"]


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------- 认证 ----------------
class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class PasswordChangeIn(BaseModel):
    old_password: str
    new_password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    must_change_password: bool
    role_code: str


class UserOut(_Out):
    id: int
    username: str
    nickname: str | None = None
    role_code: str
    status: int
    must_change_password: int
    last_login_at: datetime | None = None


# ---------------- 告警 ----------------
class IocCandidate(BaseModel):
    ioc_type: IocType
    value: str
    confidence: float | None = None


class GenericAlertIn(BaseModel):
    alert_id: str | None = None
    title: str | None = None
    source_system: str = "generic"
    severity: str | None = None
    risk_level: str | None = None
    confidence: float | None = None
    src_ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    payload: dict[str, Any] | None = None


class AlertReceiveOut(BaseModel):
    status: str = "accepted"
    alert_id: str
    duplicated: bool = False
    ioc_count: int = 0
    task_count: int = 0
    rejected_count: int = 0
    message: str | None = None


class AlertOut(_Out):
    id: int
    alert_id: str
    source_system: str
    title: str | None = None
    severity: str | None = None
    risk_level: str | None = None
    confidence: float | None = None
    src_ips: Any = None
    ioc_candidates: Any = None
    status: str
    process_msg: str | None = None
    received_at: datetime
    # 原始报文：只在单条详情返回（列表里排除），否则一页 20 条会拖出几百 KB。
    # 巡检告警的 raw_payload 是结构化证据（IP / 规则 / 证据片段），详情页要用。
    raw_payload: str | None = None


# ---------------- IOC 黑名单 ----------------
class IocCreateIn(BaseModel):
    ioc_type: IocType = "IP"
    ioc_value: str = Field(min_length=1, max_length=512)
    confidence: float | None = Field(default=None, ge=0, le=100)
    risk_level: str | None = None
    expire_at: datetime | None = None
    duration_seconds: int | None = Field(default=None, ge=0, description="为空则永久")
    tags: list[str] = Field(default_factory=list)
    remark: str | None = None
    dispatch: bool = True


class IocUpdateIn(BaseModel):
    confidence: float | None = Field(default=None, ge=0, le=100)
    risk_level: str | None = None
    expire_at: datetime | None = None
    tags: list[str] | None = None
    remark: str | None = None
    status: Literal["active", "disabled", "expired"] | None = None


class IocOut(_Out):
    id: int
    ioc_type: str
    ioc_value: str
    normalized_value: str
    status: str
    confidence: float | None = None
    risk_level: str | None = None
    expire_at: datetime | None = None
    tags: Any = None
    remark: str | None = None
    source_type: str = "UNKNOWN"
    source_detail: str | None = None
    alert_id: str | None = None
    reject_reason: str | None = None
    # 归属地快照（写入时查询离线库；库缺失或 IPv6 时为空）
    geo_country: str | None = None
    geo_province: str | None = None
    geo_city: str | None = None
    geo_isp: str | None = None
    source_count: int
    created_by: str | None = None
    created_at: datetime

    @computed_field  # type: ignore[prop-decorator]
    @property
    def geo_region(self) -> str | None:
        """省·市 合成一列给前端用，直辖市去重（北京市·北京市 → 北京市）。"""
        parts = [p for p in (self.geo_province, self.geo_city) if p]
        if not parts:
            return None
        if len(parts) == 2 and parts[0] == parts[1]:
            return parts[0]
        return "·".join(parts)


# ---------------- 白名单 ----------------
class WhitelistCreateIn(BaseModel):
    ip_value: str = Field(min_length=1, max_length=64, description="单 IP 或 CIDR，如 198.51.100.0/24")
    remark: str | None = None
    unblock_existing: bool = Field(default=True, description="新增后自动对已下发的黑名单生成解封任务")


class WhitelistImportIn(BaseModel):
    text: str = Field(description="每行一个 IP 或 CIDR，支持 # 注释")


class WhitelistOut(_Out):
    id: int
    ip_value: str
    cidr: str | None = None
    prefix_len: int
    cidr_flag: int
    remark: str | None = None
    status: int
    created_by: str | None = None
    created_at: datetime


class WhitelistCheckOut(BaseModel):
    ip: str
    whitelisted: bool
    matched: str | None = None


# ---------------- 设备与插件 ----------------
class DeviceCreateIn(BaseModel):
    device_code: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    plugin_code: str = Field(min_length=1, max_length=64)
    vendor: str | None = None
    model: str | None = None
    region: str | None = None
    config_json: dict[str, Any] = Field(default_factory=dict)
    credential_ref: str | None = Field(default=None, description="环境变量名，禁止传明文口令")
    auto_dispatch: bool = True


class DeviceUpdateIn(BaseModel):
    name: str | None = None
    vendor: str | None = None
    model: str | None = None
    region: str | None = None
    config_json: dict[str, Any] | None = None
    credential_ref: str | None = None
    auto_dispatch: bool | None = None
    status: str | None = None


class DeviceOut(_Out):
    id: int
    device_code: str
    name: str
    vendor: str | None = None
    model: str | None = None
    region: str | None = None
    plugin_code: str
    config_json: Any = None
    credential_ref: str | None = None
    capabilities: Any = None
    status: str
    auto_dispatch: int
    last_check_at: datetime | None = None


class PluginOut(_Out):
    id: int | None = None
    plugin_code: str
    plugin_name: str
    version: str | None = None
    manifest: Any = None
    enabled: int = 1
    builtin: int = 1
    description: str | None = None


class PluginTestIn(BaseModel):
    device_id: int | None = None
    plugin_code: str | None = None
    config_json: dict[str, Any] = Field(default_factory=dict)


# ---------------- 策略 ----------------
class PolicyBase(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = None
    enabled: bool = True
    priority: int = 100
    conditions: dict[str, Any] = Field(default_factory=dict)
    threshold_count: int = Field(default=1, ge=1)
    window_minutes: int = Field(default=10, ge=1)
    min_confidence: float = Field(default=0.0, ge=0, le=100)
    risk_levels: list[str] = Field(default_factory=lambda: ["critical", "high", "medium"])
    target_plugins: list[str] = Field(default_factory=list)
    block_duration: int = Field(default=7200, ge=0)
    require_approval: bool = False
    auto_dispatch: bool = True


class PolicyCreateIn(PolicyBase):
    policy_code: str = Field(min_length=1, max_length=64)


class PolicyUpdateIn(BaseModel):
    name: str | None = None
    description: str | None = None
    enabled: bool | None = None
    priority: int | None = None
    conditions: dict[str, Any] | None = None
    threshold_count: int | None = None
    window_minutes: int | None = None
    min_confidence: float | None = None
    risk_levels: list[str] | None = None
    target_plugins: list[str] | None = None
    block_duration: int | None = None
    require_approval: bool | None = None
    auto_dispatch: bool | None = None


class PolicyOut(_Out):
    id: int
    policy_code: str
    name: str
    description: str | None = None
    enabled: int
    priority: int
    conditions: Any = None
    threshold_count: int
    window_minutes: int
    min_confidence: float
    risk_levels: Any = None
    target_plugins: Any = None
    block_duration: int
    require_approval: int
    auto_dispatch: int
    created_at: datetime


# ---------------- 任务 / 审计 / 大盘 ----------------
class TaskOut(_Out):
    id: int
    task_no: str
    ioc_id: int | None = None
    ioc_type: str
    ioc_value: str
    device_id: int
    plugin_code: str
    operation: str
    task_status: str
    retry_count: int
    max_retry: int
    next_retry_at: datetime | None = None
    result_msg: str | None = None
    expire_at: datetime | None = None
    created_at: datetime
    finished_at: datetime | None = None


class TaskLogOut(_Out):
    id: int
    task_id: int
    attempt: int
    request_payload: str | None = None
    response_payload: str | None = None
    http_status: int | None = None
    cost_ms: int | None = None
    success: int
    error_msg: str | None = None
    created_at: datetime


class AuditOut(_Out):
    id: int
    operator: str
    role_code: str | None = None
    op_type: str
    target_type: str | None = None
    target_id: str | None = None
    content: str | None = None
    client_ip: str | None = None
    created_at: datetime


class DashboardOut(BaseModel):
    alerts_today: int
    alerts_total: int
    ioc_active: int
    ioc_expired: int
    ioc_rejected: int = 0
    whitelist_count: int
    device_online: int
    device_total: int
    task_pending: int
    task_success: int
    task_failed: int
    task_total: int
    kill_switch: bool
    risk_distribution: dict[str, int]
    recent_alerts: list[AlertOut]
    # 用户行为态势（近 24h，只读 lba_user_hourly）
    lba_active_users: int = 0
    lba_devices: int = 0
    lba_high_risk_users: int = 0
    lba_pending_anomaly: int = 0
    lba_source: str = "store_empty"
    # 边界防护态势（近 24h，只读 edge_event_hourly，按已配置源动态生成）
    edge_protection: list[dict] = []
    # 封禁未生效提示：近 24h 巡检发现「已在生效黑名单但仍在攻击」的 IP（只提示，不处置）
    ineffective_block: dict = {}
    # 日志巡检态势（近 24h，读 patrol_run / patrol_candidate）
    patrol_overview: dict = {}


class KillSwitchIn(BaseModel):
    enabled: bool
    reason: str | None = None


class SystemSettingsIn(BaseModel):
    """系统设置页保存的运行期配置；两项一起提交，避免半更新。

    ``alert_ip_allowlist`` 每行一个 IP 或 CIDR，留空表示不限制来源。
    """

    alert_ip_enforce: bool = False
    alert_ip_allowlist: str = Field(default="", max_length=4000)


class RuntimeConfigIn(BaseModel):
    """运行配置保存：只提交改动项，未提交的保持原值。

    ``values`` 的 key 必须在后端注册表里登记过（后端会再校验一次类型与范围，
    不信任前端）。secret 类字段三种语义：``********`` 或空串 = 不修改，
    ``__clear__`` = 清空，其它 = 新值（加密后落库）——这样页面回填掩码后
    直接保存不会把密钥冲掉。
    """

    values: dict[str, Any] = Field(default_factory=dict)


class MasterKeyIn(BaseModel):
    """页面「生成主密钥」。

    ``rotate`` 不是「换一个更好的」，而是「承认已有凭据全部作废」：主密钥
    一旦变化，旧密文永久解不开。所以有密文时默认拒绝，必须显式带 true。
    """

    rotate: bool = False


class AiConnTestIn(BaseModel):
    """AI 连通性测试：可以直接测页面上还没保存的值。

    三项都为空时按已保存配置测；只填 Key 则沿用已保存的地址与模型。密钥不会
    落库、不进审计、不回显——它只用于这一次请求。
    """

    base_url: str | None = Field(default=None, max_length=500)
    api_key: str | None = Field(default=None, max_length=500)
    model: str | None = Field(default=None, max_length=120)


class IpVerdictSettingsIn(BaseModel):
    """IP 真伪研判配置（系统设置页）。

    ``trusted_proxies`` 是「可以采信其 X-Forwarded-For 的来源」，**不是放行名单**：
    来自这些地址的报文照常判定、照常进候选，只是攻击源 IP 换成 XFF 里的客户端。
    ``spoofed_ranges`` 留空表示使用内置 RFC 标准段。
    """

    enabled: bool = True
    trusted_proxies: str = Field(default="", max_length=8000)
    spoofed_ranges: str = Field(default="", max_length=8000)
    xff_chain_policy: str = Field(default="skip_trusted", max_length=32)
    on_unresolved: str = Field(default="observe_only", max_length=32)


class SystemStatusOut(BaseModel):
    version: str
    commit: str                      # 进程启动时加载的 commit，即真正在跑的代码
    build_time: str
    # 磁盘上最新的 commit 与进程启动时间：两者不一致 = 代码换了但服务没重启
    head_commit: str = "unknown"
    started_at: str = ""
    uptime_hours: float = 0.0
    needs_restart: bool = False
    app_env: str
    kill_switch: bool
    task_eager: bool
    database: str
    plugin_count: int


class UpdateCommitOut(BaseModel):
    """远端多出来的那条提交（页面只展示标题，正文太长没用）。"""

    short: str
    message: str
    date: str
    url: str


class UpdateCheckOut(BaseModel):
    """检查更新结果。只读：不含任何升级动作，也不代表系统会自己去下载。

    判定按提交而不是版本号：本项目用 ``git pull`` 升级，``__version__`` 长期不变，
    比版本号永远得出「已是最新」。``behind`` 是远端分支比你正在跑的构建多出的提交数。
    """

    current_version: str
    current_commit: str
    build_time: str
    enabled: bool
    branch: str
    remote_commit: str
    remote_commit_at: str
    behind: int
    behind_unknown: bool
    commits: list[UpdateCommitOut]
    has_update: bool
    cached: bool
    checked_at: str
    error: str


class InspectionCheck(BaseModel):
    key: str
    name: str
    status: str
    score: int
    summary: str
    advice: str = ""
    data: Any = None


class InspectionOut(_Out):
    id: int
    score: int
    overall: str
    trigger: str
    duration_ms: int
    checks: Any = None
    metrics: Any = None
    summary: str | None = None
    ai_enhanced: int = 0
    created_by: str | None = None
    created_at: datetime



# ---------------- 日志巡检（P0） ----------------
class PatrolCandidateOut(_Out):
    id: int
    run_id: int
    ip_value: str
    streams: str | None = None
    hits: int
    severity: int
    rules: Any = None
    # 证据样本：路径 / 账号数 / 载荷片段。老记录没有这两列时为空，前端隐藏即可
    samples: Any = None
    evidence: Any = None
    # 凭据盗用报文样本（采集即脱敏）；老记录为空，前端隐藏即可
    credential_samples: Any = None
    decision: str
    decision_reason: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    # 跨窗统计快照；为空表示该 IP 没有 1h/24h 数据（首轮或刚上线）
    history: Any = None


class PatrolRunOut(_Out):
    id: int
    trigger: str
    mode: str
    status: str
    window_start: datetime
    window_end: datetime
    duration_ms: int
    fetched: int
    candidate_count: int
    would_block: int
    blocked: int
    summary: Any = None
    # 执行流水（折叠面板）：[{i, ms, phase, level, msg}]，按发生顺序
    steps: Any = None
    # AI 异常研判结果（有候选/账号异常时自动生成，可手动重跑）
    ai_analysis: Any = None
    # 凭据盗用专属 AI 复核结果（只标注不处置；开关 ai_credential_review）
    credential_ai: Any = None
    error: str | None = None
    created_by: str | None = None
    created_at: datetime


class PatrolDetailOut(PatrolRunOut):
    candidates: list[PatrolCandidateOut] = []


class PatrolReportOut(_Out):
    """巡检日报 / 周报 / 月报（聚合统计 + AI 总结）。"""

    id: int
    report_type: str
    period_key: str
    period_start: datetime
    period_end: datetime
    status: str
    stats: Any = None
    ai_analysis: Any = None
    generated_by: str | None = None
    generated_at: datetime


class PatrolReportGenerateIn(BaseModel):
    report_type: str = "daily"
    # 缺省 = 最近一个已结束周期（昨日 / 上周 / 上月）
    period_key: str | None = None
    force: bool = True


# ---------------- 日志巡检配置 ----------------
class PatrolStreamConfig(BaseModel):
    """一条日志源（Graylog 流）的配置。

    前四个字段是老结构（只有流），后五个是日志源规范引入的契约字段：
    ``source_code`` 决定平台怎么读，``required_fields`` 是缺失率统计的依据。
    旧配置不传后五个也能保存，服务端会按 name 推导。
    """

    name: str = Field(min_length=1, max_length=16)
    label: str = Field(default="", max_length=64)
    stream_id: str = Field(default="", max_length=64)
    query: str = Field(default="", max_length=255)
    source_code: str = Field(default="", max_length=16)
    purpose: list[str] | None = None
    schema_version: str = Field(default="", max_length=16)
    required_fields: list[str] | None = None
    # 复核字段：只请求、不计入契约健康度。用于查证「设备到底给不给这一列」
    # （状态码、方法、查询串、目标 IP/端口、响应字节…），见 patrol_settings.DEFAULT_OPTIONAL
    optional_fields: list[str] | None = None
    # 字段映射：平台契约字段 → Graylog 实际字段（如 username → employee_id）。
    # 取数按 Graylog 名请求列，取回后反写回平台名；不配则按内置别名/同名处理。
    field_mapping: dict[str, str] | None = None
    # 值映射：平台字段 → {原始值 → 标准词表}（厂商动作枚举 1/3/6/8 → observe/block/ban）。
    # 巡检规则只认标准词表，厂商差异在这里抹平。
    value_mapping: dict[str, dict[str, str]] | None = None
    # 流级 IP 白名单（监控探针等可信地址），命中的 IP 不进巡检候选。
    ip_whitelist: list[str] | None = None
    enabled: bool | None = None
    # 日志性质：alert=告警类（IPS/WAF/态感，每条即一次已判定事件，按 IP 计数封禁）；
    # access=访问类（零信任等全量访问日志，主体是账号，不按 IP 计频次）。
    # 不传则按 source_code 推导：ztna → access，其余 → alert。
    log_nature: str | None = Field(default=None, max_length=16)


class PatrolConfigIn(BaseModel):
    """页面保存的配置；字段都可选，未传的保持原值。

    ``mcp_token`` 留空表示不修改，``clear_token=True`` 才清空。
    """

    enabled: bool | None = None
    mcp_url: str | None = Field(default=None, max_length=255)
    mcp_token: str | None = Field(default=None, max_length=255)
    clear_token: bool | None = None
    mcp_auth: str | None = Field(default=None, max_length=16)
    mcp_tool: str | None = Field(default=None, max_length=64)
    mcp_stream_tool: str | None = Field(default=None, max_length=64)
    mcp_args: str | None = None
    streams: list[PatrolStreamConfig] | None = None
    interval_seconds: int | None = Field(default=None, ge=60, le=3600)
    overlap_seconds: int | None = Field(default=None, ge=0, le=600)
    max_records: int | None = Field(default=None, ge=1, le=10000)
    timeout_seconds: int | None = Field(default=None, ge=5, le=120)
    repeat_hours: int | None = Field(default=None, ge=1, le=720)
    ineffective_hits: int | None = Field(default=None, ge=1, le=1000)
    mode: str | None = Field(default=None, max_length=16)
    # 通知：{enabled, feishu_url, min_would_block, max_items}。webhook 留空/掩码
    # 表示不修改，clear_feishu=True 才清空（与 token 同一套约定）。
    notify: dict[str, Any] | None = None
    # 规则策略：{规则key: {enabled: 0/1, 维度: 数值, exclusions?: [{field,match,value}]}}。
    # 覆盖全部 IP/账号规则：enabled 为该规则独立开关（0=停用），其余维度为可调阈值
    # （IPS/WAF 形状规则为 targets/ports/domains/hits|urls，其余见
    # patrol_settings.DEFAULT_RULE_POLICY）；credential_replay 另带 exclusions 列表。
    # 因此值类型是 Any 而非 int|bool——曾声明成 int|bool，列表型 exclusions 被
    # Pydantic 拒绝，前端整表保存（恒带 exclusions）一律 400（2027-01-01 现场）。
    # 不传保持原值，按规则深合并（只提交一条规则也成立，未提交维度保留原值）；
    # 具体收敛与校验由 patrol_settings._thresholds 负责。
    thresholds: dict[str, dict[str, Any]] | None = None
    clear_feishu: bool | None = None


class LogSourceUpdate(BaseModel):
    """数据源局部更新：只改传进来的字段（None 视为不改）。

    这是「系统设置 → 数据源」页的入参，比整套巡检配置轻——运营只想换一个
    stream_id 或调一条字段契约时，不必把 MCP 地址、token 一起提交。
    """

    label: str | None = Field(default=None, max_length=64)
    stream_id: str | None = Field(default=None, max_length=64)
    query: str | None = Field(default=None, max_length=255)
    enabled: bool | None = None
    schema_version: str | None = Field(default=None, max_length=16)
    required_fields: list[str] | None = None
    optional_fields: list[str] | None = None
    field_mapping: dict[str, str] | None = None
    # 值映射：{平台字段: {原始值: 标准词}}。schema 里漏了这个字段时，pydantic 会
    # 静默丢弃——页面提示「保存成功」，库里什么都没变，抽屉重开一片空白。
    # 字段映射与白名单同病，一起补（2026-12-12 用户报「值映射加了不显示」）。
    value_mapping: dict[str, dict[str, str]] | None = None
    ip_whitelist: list[str] | None = None
    # 日志性质：alert / access。页面本来就在传，但 schema 一直没接——传了被
    # 静默丢掉，勾选「访问类」save 成功却什么都没变，正是最容易误判的那种失效。
    log_nature: str | None = Field(default=None, max_length=16)
    # 单流取数上限：0 = 跟随巡检设置页的全局值。schema 漏接同样会被 pydantic
    # 静默丢弃——页面「保存成功」、库里没变（2026-12-14 实测踩到，与
    # value_mapping / log_nature 是同一个坑）。
    max_records: int | None = Field(default=None, ge=0, le=10000)
    # 用途勾选（lba / patrol / soar / edge）：这也是一直没接的一个——页面在传，
    # 后端收不到，取消「边界分析」保存后又被默认值加回来。
    purpose: list[str] | None = None
    purpose: list[str] | None = None


class LogSourceCreate(LogSourceUpdate):
    """新建一条数据源流（允许与已有流同 source_code，如 ZTNA + ZTNA-AUTH）。

    name 作为流身份标识（大写，≤16 字符）；source_code 决定字段契约与默认值：ips / waf / ztna / nta。
    """

    name: str = Field(min_length=1, max_length=16)
    source_code: str = Field(min_length=2, max_length=16)


class PatrolProbeIn(BaseModel):
    """保存前试连：只带要覆盖的字段，不落库。"""

    mcp_url: str | None = None
    mcp_token: str | None = None
    mcp_auth: str | None = None
    mcp_tool: str | None = None
    mcp_stream_tool: str | None = None
    streams: list[PatrolStreamConfig] | None = None


class PatrolBanIn(BaseModel):
    """巡检候选单 IP 手动封禁。``duration_seconds`` 为 0/空表示永久。"""

    ip: str = Field(min_length=1, max_length=64)
    # 可选：候选来自哪一轮巡检（用于校验该轮确实是 would_block 并写进来源）
    run_id: int | None = None
    duration_seconds: int | None = Field(default=86400, ge=0)
    remark: str | None = Field(default=None, max_length=500)


class PatrolRuleWhitelistIn(BaseModel):
    """巡检规则级加白：把 IP 加入指定规则白名单（后续该规则不再对它产出候选）。"""

    ip: str = Field(min_length=1, max_length=64)
    rule_keys: list[str] = Field(min_length=1, max_length=50)
    remark: str | None = Field(default=None, max_length=255)


# ---------------- LBA 加白规则 ----------------
class LbaWhitelistIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    field: str = Field(min_length=1, max_length=32)
    operator: str = Field(min_length=1, max_length=16)
    value: str = Field(min_length=1, max_length=255)
    scope: str = Field(default="device", max_length=16)
    enabled: bool = True
    remark: str | None = Field(default=None, max_length=255)


class LbaWhitelistOut(_Out):
    id: int
    name: str
    field: str
    operator: str
    value: str
    scope: str
    enabled: int
    builtin: int
    remark: str | None = None
    created_by: str | None = None
    created_at: datetime
    updated_at: datetime


class LbaWhitelistCheckIn(BaseModel):
    """规则试匹配：只带要验证的字段，不落库。"""
    ua_class: str | None = None
    ua_raw: str | None = None
    browser: str | None = None
    username: str | None = None
    src_ip: str | None = None
    country: str | None = None
    dst_domain: str | None = None
    app_id: str | None = None
    url: str | None = None


# ---------------- 人机对话 ----------------
class ChatAskIn(BaseModel):
    """一次提问。``session_id`` 为空表示开新会话。"""

    question: str = Field(min_length=1, max_length=300)
    session_id: int | None = None


class ChatSessionOut(_Out):
    id: int
    title: str
    message_count: int
    created_at: datetime
    updated_at: datetime


class ChatMessageOut(_Out):
    id: int
    role: str
    content: str
    blocks: list[Any] | None = None
    route: str | None = None
    trace: Any | None = None
    elapsed_ms: int = 0
    created_at: datetime


class ChatAskOut(BaseModel):
    """回答：``answer`` 给人看，``blocks`` 给前端渲染，``trace`` 用来复盘。"""

    session_id: int
    message_id: int
    answer: str
    blocks: list[dict[str, Any]] = Field(default_factory=list)
    trace: dict[str, Any] = Field(default_factory=dict)
    suggestions: list[str] = Field(default_factory=list)
    route: str = "db"


class ChatCatalogOut(BaseModel):
    sources: list[dict[str, Any]] = Field(default_factory=list)
    suggestions: list[str] = Field(default_factory=list)


# ---------------- 恶意域名清单（只备查，不封禁） ----------------
class ThreatDomainConfigIn(BaseModel):
    """采集设置；字段都可选，未传的保持原值。"""

    enabled: bool | None = None
    source_code: str | None = Field(default=None, max_length=16)
    stream_id: str | None = Field(default=None, max_length=64)
    query: str | None = Field(default=None, max_length=255)
    domain_field: str | None = Field(default=None, max_length=64)
    threat_field: str | None = Field(default=None, max_length=64)
    app_field: str | None = Field(default=None, max_length=64)
    src_ip_field: str | None = Field(default=None, max_length=64)
    source_label: str | None = Field(default=None, max_length=128)
    interval_seconds: int | None = Field(default=None, ge=60, le=86400)
    backfill_days: int | None = Field(default=None, ge=0, le=90)
    record_src_ip: bool | None = None


# ---------------- 全局搜索 ----------------
class TraceConfigIn(BaseModel):
    """搜索模式配置：local=只查本地；full=本地 + Graylog 实时。"""

    mode: str = Field(min_length=2, max_length=8)


# ---------------- 配置备份（导出/导入/快照） ----------------
class ConfigImportIn(BaseModel):
    """导入请求：file 为导出的 JSON 信封（含 format/version/checksum/payload）。"""

    file: dict[str, Any]
    mode: str = Field(default="merge", pattern="^(merge|replace)$")
    keep_mcp_url: bool = False


class ConfigSnapshotIn(BaseModel):
    label: str | None = Field(default=None, max_length=128)
