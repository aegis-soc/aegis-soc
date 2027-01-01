"""首次启动自举：幂等补齐角色、插件、示例设备、默认策略与初始管理员。

生产（MySQL）由 sql/init.sql + sql/seed.sql 初始化，本模块只补管理员并兜底；
SQLite / 单元测试环境则通过 ORM 全量建表与播种，保证两端行为一致。
管理员口令不在 SQL 中硬编码，由 BOOTSTRAP_ADMIN_PASSWORD 生成 bcrypt 哈希，
并强制首次登录改密。
"""
from __future__ import annotations

import ipaddress
import logging
import time
from contextlib import contextmanager
from typing import Any, Iterator

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, SessionLocal, engine, init_db
from app.models import (
    AutomationPolicy,
    DeviceCapability,
    DevicePlugin,
    IpWhitelist,
    LbaWhitelistRule,
    PolicyDeviceRel,
    SecurityDevice,
    SystemRole,
    SystemUser,
)
from app.security import hash_password

logger = logging.getLogger("aegis")

ROLES: list[dict[str, Any]] = [
    {
        "role_code": "admin",
        "role_name": "系统管理员",
        "permission_json": ["*"],
        "description": "全部权限，含用户管理与系统设置",
    },
    {
        "role_code": "operator",
        "role_name": "安全运营",
        "permission_json": [
            "alert:*", "ioc:*", "whitelist:*", "device:*", "plugin:*",
            "policy:*", "task:*", "audit:read", "dashboard:read",
            "inspection:read", "inspection:run", "lba:read", "lba:write", "chat:ask",
        ],
        "description": "日常告警处置、IOC 与策略管理",
    },
    {
        "role_code": "auditor",
        "role_name": "只读审计员",
        "permission_json": [
            "alert:read", "ioc:read", "whitelist:read", "device:read", "plugin:read",
            "policy:read", "task:read", "audit:read", "dashboard:read",
            "inspection:read", "lba:read", "chat:ask",
        ],
        "description": "仅查看，禁止任何写操作",
    },
]

DEMO_WHITELIST = [
    ("192.0.2.0", "192.0.2.0/24", "RFC5737 示例网段：演示 CIDR 白名单包含检查"),
    ("198.51.100.10", None, "RFC5737 示例地址：演示单 IP 白名单豁免"),
]


def _ip_bin(value: str) -> tuple[bytes, int, bool]:
    network = ipaddress.ip_network(value, strict=False)
    return network.network_address.packed.ljust(16, b"\x00"), network.prefixlen, "/" in value


def _wait_for_tables(max_retries: int = 30, interval: float = 2.0) -> None:
    last_reason = ""
    for attempt in range(1, max_retries + 1):
        try:
            with SessionLocal() as db:
                db.execute(text("SELECT 1 FROM system_role LIMIT 1"))
            return
        except Exception as exc:
            # 只记类名排不了障——「Access denied」和「Can't connect」的处置完全不同；
            # 错误文本可能含连接串里的密码，截断并只在末次失败时打全量原因
            last_reason = str(exc).strip()[:300] or exc.__class__.__name__
            logger.warning("等待数据库就绪 (%s/%s): %s", attempt, max_retries, exc.__class__.__name__)
            time.sleep(interval)
    raise RuntimeError(
        f"数据库在限定时间内未就绪（末次原因：{last_reason}）；"
        "请检查 MySQL 容器状态、.env 的 MYSQL_PASSWORD 与 DATABASE_URL 是否一致、"
        "密码特殊字符是否已 URL 编码"
    )


def _create_missing_tables() -> None:
    """为老库补建新版本新增的表/列（幂等；不修改已有数据）。

    create_all 只建缺失表，不会给已有表加列；新增列统一走
    ``migrations.ensure_columns`` 按列名判定后 ALTER TABLE ADD COLUMN，
    MySQL/SQLite 均支持且可重入。
    """
    from app import models  # noqa: F401  确保全部模型注册到 Base.metadata
    from app.migrations import ensure_columns

    Base.metadata.create_all(bind=engine)
    # 边界分析 C 方案：老库补 proxy_ips 列；新库 init.sql 已含此列，此处幂等跳过
    # 边界 Top IP 明细：补 ip_detail（目标IP/动作/攻击分类），缺列时页面只显示次数
    ensure_columns(engine, "edge_event_hourly",
                   {"proxy_ips": "TEXT", "ip_detail": "TEXT"})
    # 封禁失效检测：老库补巡检阈值列，缺列时 apply_gates 会读不到配置
    ensure_columns(engine, "patrol_setting",
                   {"ineffective_hits": "INT NOT NULL DEFAULT 3",
                    "notify": "JSON NULL",
                    "thresholds": "JSON NULL"})
    # 跨窗判定：老库补候选的跨窗统计快照列与留痕表（表由 create_all 建，列需显式补）
    # 证据样本：samples/evidence 缺列时老库写入会被静默丢弃（SQLAlchemy 只写模型声明的列，
    # 列不存在则 INSERT 报错），所以必须与模型同步补
    ensure_columns(engine, "patrol_candidate",
                   {"history": "JSON NULL", "samples": "JSON NULL",
                    "evidence": "JSON NULL",
                    # 凭据盗用专属 AI 复核的脱敏报文样本（老库补列，历史候选为空）
                    "credential_samples": "JSON NULL",
                    # 封禁未生效按封后日志判定：落库判定当时的 ban 时间与封后命中证据
                    "banned_at": "DATETIME(3) NULL",
                    "banned_source": "VARCHAR(32) NULL",
                    "after_ban_hits": "INT NULL",
                    "after_ban_first_seen": "DATETIME(3) NULL",
                    "after_ban_last_seen": "DATETIME(3) NULL"})
    # 执行流水：缺列时「进度」整块不可见（且 running 状态的 run 无法落步骤）
    ensure_columns(engine, "patrol_run", {"steps": "JSON NULL",
                                     "ai_analysis": "JSON NULL",
                                     "credential_ai": "JSON NULL"})
    # 设备台账二级平台 / 三级入口：老库补列，缺列时概览读不到子分类（回退为未识别）
    ensure_columns(engine, "lba_device_registry",
                   {"platform": "VARCHAR(16) NULL", "channel": "VARCHAR(16) NULL"})
    # 采集器最近一轮的结构化结果：缺列时页面无法把「上游 0 条」和「拉到了没入表」
    # 分开，只能靠人念 last_message（2026-12-13 用户实测「1h 完全无数据」后的整改）
    ensure_columns(engine, "lba_collect_state",
                   {"last_fetched": "BIGINT NOT NULL DEFAULT 0",
                    "last_users": "BIGINT NOT NULL DEFAULT 0",
                    "last_anonymous": "BIGINT NOT NULL DEFAULT 0"})


def ensure_schema() -> None:
    """只补表结构、不播种——worker / beat 启动钩子与 api 共用。

    ``uvicorn --workers 2`` 只有 api 在 lifespan 里跑完整自举，单独重启
    worker / beat 时表结构可能落后（例如刚升级、api 还没起），这里补一次；
    幂等且失败只告警，不阻塞任务进程（真正的结构升级仍以 api 为准）。
    """
    _create_missing_tables()


@contextmanager
def _bootstrap_lock() -> Iterator[None]:
    """MySQL 下用 advisory lock 串行化自举，避免多 api 进程并发 ALTER/播种。

    ``uvicorn --workers 2`` 会让两个进程同时执行 run_bootstrap：补列虽有
    duplicate 容错，但播种（角色/设备/策略）在唯一键上仍会互撞。GET_LOCK
    是连接级的，必须全程复用同一个连接，锁才不会被提前释放。
    SQLite 单进程不需要，其它数据库（非 MySQL）也直接跳过。
    """
    if settings.is_sqlite or "mysql" not in settings.database_url:
        yield
        return

    conn = engine.connect()
    locked = False
    try:
        try:
            locked = bool(
                conn.execute(text("SELECT GET_LOCK('aegis_bootstrap', 60)")).scalar()
            )
        except Exception as exc:  # pragma: no cover - 依赖真实 MySQL
            logger.warning("获取 bootstrap 锁失败，继续自举（可能有并发告警）: %s", exc)
        yield
    finally:
        if locked:
            try:
                conn.execute(text("SELECT RELEASE_LOCK('aegis_bootstrap')"))
            except Exception as exc:  # pragma: no cover
                logger.warning("释放 bootstrap 锁失败: %s", exc)
        conn.close()


def _get_or_create(db: Session, model: type, *, lookup: dict[str, Any], defaults: dict[str, Any]) -> Any:
    row = db.query(model).filter_by(**lookup).first()
    if row is not None:
        return row
    row = model(**{**lookup, **defaults})
    db.add(row)
    db.flush()
    return row


def _sync_role_permissions(db: Session) -> None:
    """老库升级：内置角色缺新权限时补齐。
    只加不减——客户自己加的额外权限不会被这次升级抹掉。
    """
    for role in ROLES:
        row = db.query(SystemRole).filter_by(role_code=role["role_code"]).first()
        if row is None:
            continue
        current = list(row.permission_json or [])
        if "*" in current:
            continue
        missing = [perm for perm in role["permission_json"] if perm not in current]
        if missing:
            row.permission_json = current + missing
            logger.warning("角色 %s 补齐权限：%s", role["role_code"], ", ".join(missing))


def _plugin_manifests() -> list[dict[str, Any]]:
    """从插件注册表读取 Manifest；插件包未就绪时静默跳过（由后续启动补齐）。"""
    try:
        from plugins.registry import list_manifests

        return list_manifests()
    except Exception as exc:  # pragma: no cover
        logger.warning("插件注册表暂不可用: %s", exc)
        return []


def _seed_plugins(db: Session) -> None:
    for item in _plugin_manifests():
        _get_or_create(
            db,
            DevicePlugin,
            lookup={"plugin_code": item["plugin_code"]},
            defaults={
                "plugin_name": item.get("plugin_name", item["plugin_code"]),
                "version": item.get("version", "1.0.0"),
                "manifest": item.get("manifest", {}),
                "enabled": 1,
                "builtin": 1,
                "description": item.get("description"),
            },
        )


def _seed_device_and_policy(db: Session) -> None:
    device = _get_or_create(
        db,
        SecurityDevice,
        lookup={"device_code": "mock-device-01"},
        defaults={
            "name": "演示设备（Mock）",
            "vendor": "AegisSoc",
            "model": "mock",
            "region": "lab",
            "plugin_code": "mock",
            "config_json": {"mode": "log"},
            "credential_ref": None,
            "capabilities": [
                {"ioc_type": "IP", "capability": "BLOCK"},
                {"ioc_type": "IP", "capability": "UNBLOCK"},
                {"ioc_type": "DOMAIN", "capability": "BLOCK"},
            ],
            "status": "online",
            "auto_dispatch": 1,
        },
    )
    for ioc_type, capability in [
        ("IP", "BLOCK"), ("IP", "UNBLOCK"), ("IP", "QUERY"), ("DOMAIN", "BLOCK")
    ]:
        _get_or_create(
            db,
            DeviceCapability,
            lookup={"device_id": device.id, "ioc_type": ioc_type, "capability": capability},
            defaults={"plugin_code": "mock", "enabled": 1},
        )

    policy = _get_or_create(
        db,
        AutomationPolicy,
        lookup={"policy_code": "default-auto-block"},
        defaults={
            "name": "默认自动封禁",
            "description": "Graylog 高危告警命中后自动封禁 2 小时；白名单与内网地址强制豁免",
            "enabled": 1,
            "priority": 100,
            "conditions": {},
            "threshold_count": 1,
            "window_minutes": 10,
            "min_confidence": 60.0,
            "risk_levels": ["critical", "high", "medium"],
            "target_plugins": [],
            "block_duration": 7200,
            "require_approval": 0,
            "auto_dispatch": 1,
        },
    )
    _get_or_create(
        db,
        PolicyDeviceRel,
        lookup={"policy_id": policy.id, "device_id": device.id},
        defaults={},
    )


def _seed_whitelist(db: Session) -> None:
    for ip_value, cidr, remark in DEMO_WHITELIST:
        packed, prefix_len, is_cidr = _ip_bin(cidr or ip_value)
        _get_or_create(
            db,
            IpWhitelist,
            lookup={"ip_value": ip_value, "prefix_len": prefix_len},
            defaults={
                "cidr": cidr,
                "ip_bin": packed,
                "cidr_flag": 1 if is_cidr else 0,
                "remark": remark,
                "status": 1,
                "created_by": "system",
            },
        )


def _seed_lba_whitelist(db: Session) -> None:
    """内置飞书加白预设：仅播种，默认关闭。

    用户口径（2026-12-02）：预设默认关——保留现有 coop_only 行为（跨 IP/跨国
    豁免但失败≥10 仍判高）；只有用户点「一键加白飞书」才启用，启用后飞书
    设备/IP 全部不计入风险统计。已存在的规则不覆盖（用户可能已启停/改值）。
    """
    _get_or_create(
        db,
        LbaWhitelistRule,
        lookup={"name": "飞书全系客户端（预设）", "builtin": 1},
        defaults={
            "field": "ua_class", "operator": "in",
            "value": "feishu,feishu_mobile,feishu_pc",
            "scope": "device", "enabled": 0, "builtin": 1,
            "remark": "内置预设：飞书客户端全系豁免风险统计；默认关闭，可在行为分析页一键启用",
            "created_by": "system",
        },
    )


def _seed_admin(db: Session) -> None:
    _get_or_create(
        db,
        SystemUser,
        lookup={"username": "admin"},
        defaults={
            "password_hash": hash_password(settings.bootstrap_admin_password),
            "nickname": "系统管理员",
            "role_code": "admin",
            "status": 1,
            "must_change_password": 1,
        },
    )


def _seed_ip_verdict(db: Session) -> None:
    """把 ``.env`` 里已有的 IP 判定配置导入数据库（只补缺失 key，仅首次）。

    升级过渡用：老部署把可信代理配在 ``.env``，迁到系统设置页后以页面为准。
    导入失败不阻断启动——页面里改正即可。
    """
    from app.services import sysconf

    try:
        count = sysconf.seed_ip_verdict(
            db,
            trusted_proxies=settings.ip_verdict_trusted_proxies,
            spoofed_ranges=settings.ip_verdict_spoofed_ranges,
            enabled=settings.ip_verdict_enabled,
            xff_chain_policy=settings.ip_verdict_xff_chain_policy,
            on_unresolved=settings.ip_verdict_on_unresolved,
            operator="system",
        )
    except Exception as exc:  # pragma: no cover - 迁移失败不能挡住启动
        logger.warning("IP 判定配置从 .env 导入失败（可在系统设置页重配）：%s", exc)
        return
    if count:
        logger.warning("IP 判定配置已从 .env 导入 %d 项，后续请改「系统设置 → IP 真伪研判」", count)


def _seed_runtime_config(db: Session) -> None:
    """把 ``.env`` 里已有的运行期配置导入库（只补缺失 key，仅首次）。

    与 IP 研判同样的过渡逻辑：之后配置以页面为准，``.env`` 只作启动默认值。
    secret 在主密钥未配置时跳过——宁可让运维先把 ``AEGIS_MASTER_KEY`` 配上，
    也不把凭据写成明文。导入失败不阻断启动，页面里重配即可。
    """
    from app.services import sysconf

    try:
        count = sysconf.seed_runtime(db, settings, operator="system")
    except Exception as exc:  # pragma: no cover - 迁移失败不能挡住启动
        logger.warning("运行期配置从 .env 导入失败（可在系统设置页重配）：%s", exc)
        return
    if count:
        logger.warning(
            "运行期配置已从 .env 导入 %d 项，后续请改「系统设置 → 运行配置」", count)


def run_bootstrap() -> None:
    if settings.is_sqlite:
        init_db()
    else:
        _wait_for_tables()

    # 补表 + 播种都在同一把锁内：两个 uvicorn worker 并发 create_all/ALTER/
    # insert 同一角色或设备会撞唯一键。SQLite 为单进程，锁函数直接放行。
    with _bootstrap_lock():
        # 老库升级补表：create_all 幂等（只建缺失表，不动已有表结构与数据）。
        # 新版本新增的表若只写在 sql/init.sql 里，老库永远赶不上——
        # lba_collect_state 缺失曾导致巡检/行为分析页整体 500。
        # SQLite 老库同样要补列：init_db 里的 upgrade_sqlite_schema 只覆盖少数列
        # （如 patrol_run.ai_analysis），patrol_setting.ineffective_hits / notify /
        # thresholds 等后加列缺失时，全局搜索等页面读巡检配置会直接 500。
        _create_missing_tables()

        with SessionLocal() as db:
            for role in ROLES:
                _get_or_create(
                    db, SystemRole, lookup={"role_code": role["role_code"]},
                    defaults={k: v for k, v in role.items() if k != "role_code"},
                )
            _sync_role_permissions(db)
            _seed_plugins(db)
            _seed_device_and_policy(db)
            _seed_whitelist(db)
            _seed_lba_whitelist(db)
            _seed_admin(db)
            _seed_ip_verdict(db)
            _seed_runtime_config(db)
            db.commit()
    logger.info("bootstrap 完成（环境：%s）", settings.app_env)
