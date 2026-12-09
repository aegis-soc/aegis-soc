"""全局配置：仅从环境变量读取，任何真实凭据都不得写入代码或配置文件。"""
from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import quote_plus


def _get(key: str, default: str = "") -> str:
    value = os.getenv(key)
    return value if value not in (None, "") else default


def _bool(key: str, default: bool = False) -> bool:
    return _get(key, "true" if default else "false").strip().lower() in {"1", "true", "yes", "on"}


def _int(key: str, default: int) -> int:
    try:
        return int(_get(key, str(default)))
    except ValueError:
        return default


def _database_url() -> str:
    """连接串组装：显式 ``DATABASE_URL`` 优先；否则用 ``DB_*`` 分量拼，密码自动 URL 编码。

    为什么需要分量化（2026-11-26 真机踩坑）：密码含 ``@ : / # ?`` 等字符时
    （如 ``admin@123``），拼在 URL 里会截断解析——``@`` 是 user-info 与 host
    的分隔符，``aegis:admin@123@mysql`` 会被解析成 host=123@mysql。分量化
    让 .env 里写**原始密码**即可，编码由平台负责，用户不用手写 ``%40``。
    """
    explicit = _get("DATABASE_URL")
    if explicit:
        return explicit
    password = _get("DB_PASSWORD")
    if not password:
        return "mysql+pymysql://aegis:change-me@127.0.0.1:3306/aegis_soc?charset=utf8mb4"
    user = _get("DB_USER", "aegis")
    host = _get("DB_HOST", "mysql")
    port = _get("DB_PORT", "3306")
    name = _get("DB_NAME", "aegis_soc")
    return (f"mysql+pymysql://{quote_plus(user)}:{quote_plus(password)}"
            f"@{host}:{port}/{name}?charset=utf8mb4")


@dataclass(frozen=True)
class Settings:
    app_env: str
    debug: bool
    log_level: str
    database_url: str
    redis_url: str
    celery_broker_url: str
    celery_result_backend: str
    jwt_secret: str
    jwt_algorithm: str
    jwt_expire_minutes: int
    graylog_webhook_secret: str
    graylog_bearer_token: str
    bootstrap_admin_password: str
    global_kill_switch: bool
    alert_dedupe_ttl: int
    alert_replay_tolerance: int
    default_block_duration: int
    task_max_retry: int
    task_retry_backoff: int
    task_eager: bool
    max_block_per_alert: int
    # IP 归属地（ip2region 离线库）：关闭或库文件缺失时归属地留空，不影响封禁
    geoip_enabled: bool
    geoip_db_path: str
    # 可选：OpenAI 兼容 LLM 接口，用于生成巡检总结；不配置则用内置规则总结
    ai_llm_base_url: str
    ai_llm_api_key: str
    ai_llm_model: str
    # 外发档位：none 不外发 / summary 仅 A 档 / feature 再加脱敏后 B 档
    ai_external_level: str
    ai_redact_salt: str               # 账号哈希盐，留空用内置常量
    # 日志巡检（P0）：通过 MCP 读取 Graylog 三流日志，找 Graylog 规则漏掉的攻击源
    patrol_enabled: bool
    patrol_interval_seconds: int
    patrol_overlap_seconds: int
    patrol_mode: str                  # dry-run（只出报告）/ assist（待人工确认）/ auto（自动封）
    patrol_mcp_url: str
    patrol_mcp_token: str
    patrol_mcp_auth: str              # token（Graylog 官方 Basic "<token>:token"）/ bearer / basic（现成 base64 串）/ none / raw
    patrol_mcp_tool: str
    patrol_mcp_stream_tool: str       # 列流的工具名，Graylog 为 list_streams
    patrol_mcp_args: str              # JSON 模板，留空则按工具 inputSchema 自动映射
    patrol_streams: str               # JSON 数组：[{name, label, stream_id, query}]
    patrol_max_records: int
    patrol_mcp_timeout: float
    patrol_repeat_hours: int          # 同一 IP 在该时间窗内重复命中标记为 repeat
    patrol_ineffective_hits: int      # 已封 IP 在窗口内仍被记录 ≥N 次 → 判定封禁未生效
    # IP 真伪研判（通用可配置）：只填可信代理网段，其余用 RFC 标准段 + 统一算法
    ip_verdict_enabled: bool
    ip_verdict_trusted_proxies: str   # JSON 数组 CIDR：每家公司填自己实际的 LB/WAF 网段（无固定值）；示例用 RFC 文档段 ["192.0.2.0/24"]，请替换。留空=不采信 XFF
    ip_verdict_spoofed_ranges: str    # JSON 数组 CIDR，留空用内置 RFC 标准段
    ip_verdict_xff_chain_policy: str  # skip_trusted / rightmost / leftmost
    ip_verdict_on_unresolved: str     # observe_only / mark_suspicious
    # 安全与运维加固
    allow_weak_secrets: bool          # 仅调试用：生产默认拒绝 change-me 占位密钥
    frontend_origin: str              # CORS 允许来源，逗号分隔；空或 * = 全部放行
    edge_retention_days: int          # 边界小时桶保留天数，0 = 永久保留
    lba_retention_days: int           # 行为分析小时桶保留天数，0 = 永久保留
    patrol_round_retention_days: int  # 巡检跨窗留痕保留天数（默认 2，覆盖 24h 判定）
    # 版本与更新检查（只读：只查有没有新版，绝不下载或升级）
    update_check_enabled: bool
    github_repo: str
    github_api_base: str              # 可换镜像，如 https://ghfast.top/https://api.github.com
    update_branch: str                # 比对哪个分支的 head（默认 main；发版分支改这里）
    update_check_timeout: float
    update_cache_ttl: int

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            app_env=_get("APP_ENV", "production"),
            debug=_bool("DEBUG", False),
            log_level=_get("LOG_LEVEL", "INFO"),
            database_url=_database_url(),
            redis_url=_get("REDIS_URL", "redis://127.0.0.1:6379/0"),
            celery_broker_url=_get("CELERY_BROKER_URL", "redis://127.0.0.1:6379/1"),
            celery_result_backend=_get("CELERY_RESULT_BACKEND", "redis://127.0.0.1:6379/2"),
            jwt_secret=_get("JWT_SECRET", "change-me-jwt-secret-at-least-32-characters-long"),
            jwt_algorithm=_get("JWT_ALGORITHM", "HS256"),
            jwt_expire_minutes=_int("JWT_EXPIRE_MINUTES", 480),
            graylog_webhook_secret=_get("GRAYLOG_WEBHOOK_SECRET", "change-me-graylog-webhook-secret"),
            graylog_bearer_token=_get("GRAYLOG_BEARER_TOKEN", ""),
            bootstrap_admin_password=_get("BOOTSTRAP_ADMIN_PASSWORD", "Admin@123456"),
            global_kill_switch=_bool("GLOBAL_KILL_SWITCH", False),
            alert_dedupe_ttl=_int("ALERT_DEDUPE_TTL", 3600),
            alert_replay_tolerance=_int("ALERT_REPLAY_TOLERANCE", 300),
            default_block_duration=_int("DEFAULT_BLOCK_DURATION", 7200),
            task_max_retry=_int("TASK_MAX_RETRY", 3),
            task_retry_backoff=_int("TASK_RETRY_BACKOFF", 60),
            task_eager=_bool("TASK_EAGER", False),
            max_block_per_alert=_int("MAX_BLOCK_PER_ALERT", 20),
            geoip_enabled=_bool("GEOIP_ENABLED", True),
            geoip_db_path=_get("GEOIP_DB_PATH", ""),
            ai_llm_base_url=_get("AI_LLM_BASE_URL", ""),      # 如 https://api.openai.com/v1
            ai_llm_api_key=_get("AI_LLM_API_KEY", ""),
            ai_llm_model=_get("AI_LLM_MODEL", "gpt-4o-mini"),
            ai_external_level=_get("AI_EXTERNAL_LEVEL", "summary"),
            ai_redact_salt=_get("AI_REDACT_SALT", ""),
            patrol_enabled=_bool("PATROL_ENABLED", False),
            patrol_interval_seconds=_int("PATROL_INTERVAL_SECONDS", 300),
            patrol_overlap_seconds=_int("PATROL_OVERLAP_SECONDS", 60),
            patrol_mode=_get("PATROL_MODE", "dry-run"),
            patrol_mcp_url=_get("PATROL_MCP_URL", ""),
            patrol_mcp_token=_get("PATROL_MCP_TOKEN", ""),
            patrol_mcp_auth=_get("PATROL_MCP_AUTH", "token"),
            patrol_mcp_tool=_get("PATROL_MCP_TOOL", "search_messages"),
            patrol_mcp_stream_tool=_get("PATROL_MCP_STREAM_TOOL", "list_streams"),
            # 留空 = 按工具 inputSchema 自动映射参数（推荐）；填了就按模板渲染
            patrol_mcp_args=_get("PATROL_MCP_ARGS", ""),
            patrol_streams=_get(
                "PATROL_STREAMS",
                '[{"name": "IPS", "label": "IPS 入侵防御", "stream_id": "", "query": ""},'
                ' {"name": "WAF", "label": "WAF 应用防火墙", "stream_id": "", "query": ""},'
                ' {"name": "ZTNA", "label": "零信任接入", "stream_id": "", "query": ""}]',
            ),
            patrol_max_records=_int("PATROL_MAX_RECORDS", 2000),
            patrol_mcp_timeout=float(_get("PATROL_MCP_TIMEOUT", "30")),
            patrol_repeat_hours=_int("PATROL_REPEAT_HOURS", 24),
            patrol_ineffective_hits=_int("PATROL_INEFFECTIVE_HITS", 3),
            ip_verdict_enabled=_bool("IP_VERDICT_ENABLED", True),
            ip_verdict_trusted_proxies=_get("IP_VERDICT_TRUSTED_PROXIES", "[]"),
            ip_verdict_spoofed_ranges=_get("IP_VERDICT_SPOOFED_RANGES", ""),
            ip_verdict_xff_chain_policy=_get("IP_VERDICT_XFF_CHAIN_POLICY", "skip_trusted"),
            ip_verdict_on_unresolved=_get("IP_VERDICT_ON_UNRESOLVED", "observe_only"),
            allow_weak_secrets=_bool("AEGIS_ALLOW_WEAK_SECRETS", False),
            frontend_origin=_get("FRONTEND_ORIGIN", ""),
            edge_retention_days=_int("EDGE_RETENTION_DAYS", 45),
            lba_retention_days=_int("LBA_RETENTION_DAYS", 45),
            patrol_round_retention_days=_int("PATROL_ROUND_RETENTION_DAYS", 2),
            update_check_enabled=_bool("AEGIS_UPDATE_CHECK", True),
            github_repo=_get("AEGIS_GITHUB_REPO", "aegis-soc/aegis-soc"),
            # 国内网络可用镜像前缀覆盖，例如 https://ghfast.top/https://api.github.com
            github_api_base=_get("AEGIS_GITHUB_API_BASE", "https://api.github.com").rstrip("/"),
            update_branch=_get("AEGIS_UPDATE_BRANCH", "main"),
            update_check_timeout=float(_get("AEGIS_UPDATE_CHECK_TIMEOUT", "5")),
            update_cache_ttl=_int("AEGIS_UPDATE_CACHE_TTL", 600),
        )

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"

    @property
    def cors_origins(self) -> list[str]:
        """CORS 允许来源：``FRONTEND_ORIGIN`` 逗号分隔，空/``*`` = 全放行。

        生产同域部署（nginx 反代）可留空；前后端分域时填实际前端域名，
        避免 ``*`` 让任意站点替用户发起请求。
        """
        raw = (self.frontend_origin or "").strip()
        if not raw or raw == "*":
            return ["*"]
        return [item.strip() for item in raw.split(",") if item.strip()]


def secret_policy_problems(cfg: "Settings") -> list[str]:
    """生产环境占位密钥检查。

    手动 ``cp .env.example .env`` 后忘改密钥时，``JWT_SECRET`` 仍是公开默认值，
    知道默认值就能伪造管理员 token。官方 ``scripts/install.sh`` 会生成随机密钥，
    不受影响；确有临时需求可用 ``AEGIS_ALLOW_WEAK_SECRETS=true`` 显式豁免。
    """
    if not cfg.is_production or cfg.allow_weak_secrets:
        return []
    problems: list[str] = []
    for name, value in (
        ("JWT_SECRET", cfg.jwt_secret),
        ("GRAYLOG_WEBHOOK_SECRET", cfg.graylog_webhook_secret),
    ):
        if str(value or "").strip().lower().startswith("change-me"):
            problems.append(name)
    return problems


def enforce_secret_policy(cfg: "Settings | None" = None) -> None:
    """生产环境用占位密钥时拒绝启动，并给出可操作的修复提示。"""
    target = cfg or settings
    problems = secret_policy_problems(target)
    if not problems:
        return
    raise RuntimeError(
        f"检测到占位密钥：{', '.join(problems)}。生产环境禁止使用 .env.example "
        "里的 change-me 默认值（可据此伪造登录凭证）。请改成随机字符串"
        "（如 `openssl rand -hex 32`）后重启；仅本地调试可显式设置 "
        "AEGIS_ALLOW_WEAK_SECRETS=true。"
    )


settings = Settings.from_env()
