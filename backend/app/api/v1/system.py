"""系统设置：全局熔断开关、运行状态、用户列表、运行期配置、版本与更新检查。"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app import __version__
from app.cache import cache
from app.common import BizError, client_ip, ok
from app.config import settings
from app.database import get_db, utcnow
from app.deps import require_perms
from app.models import SystemUser
from app.runtime import runtime
from app.schemas import (
    AiConnTestIn,
    IpVerdictSettingsIn,
    KillSwitchIn,
    MasterKeyIn,
    RuntimeConfigIn,
    SystemSettingsIn,
    SystemStatusOut,
    UpdateCheckOut,
    UserOut,
)
from app.services import ai, sysconf, update_check
from app.services.audit import write_audit
from app.services.version_info import (
    boot_commit,
    get_version_info,
    live_commit,
    started_at_local,
    uptime_hours,
)
from plugins import registry

router = APIRouter(prefix="/system", tags=["系统"])


@router.get("/status")
def system_status(_db: Session = Depends(get_db),
                  _=Depends(require_perms("dashboard:read"))):
    """运行状态：版本/commit/构建时间/数据库/插件数。

    需要登录与 dashboard:read——这些信息对攻击者有价值（版本指纹）；
    容器健康检查走 /api/healthz，不受影响。
    """
    info = get_version_info()
    head = live_commit()
    # 只比 commit：容器里没有 git 时两边都是 unknown，不误报「需要重启」
    needs_restart = bool(
        head and head != "unknown" and info["commit"] != "unknown"
        and head != info["commit"]
    )
    return ok(
        SystemStatusOut(
            version=__version__,
            commit=boot_commit(),
            build_time=info["build_time"],
            head_commit=head,
            started_at=started_at_local(),
            uptime_hours=uptime_hours(),
            needs_restart=needs_restart,
            app_env=settings.app_env,
            kill_switch=cache.kill_switch,
            task_eager=settings.task_eager,
            database="sqlite" if settings.is_sqlite else "mysql",
            plugin_count=len(registry.list_manifests()),
        ).model_dump()
    )


@router.get("/update/check")
def check_update(force: bool = False, _=Depends(require_perms("system:*"))):
    """只读：问一次 GitHub 有没有新版。不下载、不部署、不改任何状态。"""
    return ok(UpdateCheckOut(**update_check.check(force=force)).model_dump())


@router.get("/kill-switch")
def get_kill_switch(_=Depends(require_perms("dashboard:read"))):
    return ok({"enabled": cache.kill_switch})


@router.post("/kill-switch")
def set_kill_switch(
    body: KillSwitchIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    cache.set_kill_switch(body.enabled)
    write_audit(
        db, "KILL_SWITCH_CHANGE", operator=user.username, role_code=user.role_code,
        target_type="system", target_id="kill_switch",
        content={"enabled": body.enabled, "reason": body.reason},
        client_ip=client_ip(request),
    )
    db.commit()
    return ok({"enabled": body.enabled})


@router.get("/settings")
def get_settings(
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    """运行期配置（当前用于告警接口的来源 IP 白名单）。"""
    return ok(sysconf.public(db))


@router.put("/settings")
def update_settings(
    body: SystemSettingsIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """保存运行期配置。保存即生效——校验读库，不需要重启容器。

    管理员专属：放开来源限制等于放开"收告警就封 IP"的入口。
    """
    try:
        data = sysconf.save(
            db,
            enforce=body.alert_ip_enforce,
            allowlist=body.alert_ip_allowlist,
            operator=user.username,
        )
    except ValueError as exc:
        raise BizError(str(exc), 400, 400) from None
    write_audit(
        db, "SYSTEM_SETTING_UPDATE", operator=user.username, role_code=user.role_code,
        target_type="system", target_id="settings",
        content={
            "alert_ip_enforce": data["alert_ip_enforce"],
            "alert_ip_entries": data["alert_ip_entries"],
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(data)


@router.get("/ip-verdict")
def get_ip_verdict(
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    """IP 真伪研判配置：可信代理网段、伪造段、取链策略、未判定处置。"""
    return ok(sysconf.ip_verdict_public(db))


@router.put("/ip-verdict")
def update_ip_verdict(
    body: IpVerdictSettingsIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """保存判定配置，保存即生效（采集/巡检下一轮读库，不用重启）。

    注意：可信代理不是放行名单——配置后来自该网段的攻击报文仍会被判定和封禁，
    只是攻击源 IP 改用 X-Forwarded-For 里的真实客户端。
    """
    try:
        data = sysconf.ip_verdict_save(
            db,
            enabled=body.enabled,
            trusted_proxies=body.trusted_proxies,
            spoofed_ranges=body.spoofed_ranges,
            xff_chain_policy=body.xff_chain_policy,
            on_unresolved=body.on_unresolved,
            operator=user.username,
        )
    except ValueError as exc:
        raise BizError(str(exc), 400, 400) from None
    write_audit(
        db, "IP_VERDICT_SETTING_UPDATE", operator=user.username, role_code=user.role_code,
        target_type="system", target_id="ip_verdict",
        content={
            "enabled": data["enabled"],
            "trusted_entries": data["trusted_entries"],
            "spoofed_entries": data["spoofed_entries"],
            "xff_chain_policy": data["xff_chain_policy"],
            "on_unresolved": data["on_unresolved"],
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(data)


@router.post("/ip-verdict/recalc")
def recalc_ip_verdict(
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """按当前配置重算历史：清空小时预聚合桶并重置采集水位。

    为什么需要它：判定口径只影响**新采集**的记录，旧桶里已经按代理 IP 计过数，
    不清就会一直显示旧口径（配了可信代理却仍看到「经代理/待还原」）。
    清空后下一轮 5 分钟采集按首轮规则回填 30 天，期间分析页显示「尚未生成」。
    这是人工确认的高成本操作（要回查 Graylog），所以不做成保存时自动执行。
    """
    from app.models import EdgeCollectState, EdgeEventHourly

    buckets = db.query(EdgeEventHourly).delete()
    states = db.query(EdgeCollectState).delete()
    write_audit(
        db, "IP_VERDICT_RECALC", operator=user.username, role_code=user.role_code,
        target_type="system", target_id="ip_verdict",
        content={"deleted_buckets": buckets, "deleted_states": states},
        client_ip=client_ip(request),
    )
    db.commit()
    return ok({
        "deleted_buckets": buckets,
        "deleted_states": states,
        "note": "已清空预聚合桶与水位，下一轮采集（≤5 分钟）开始按新配置回填 30 天",
    })


@router.get("/users")
def list_users(
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    rows = db.query(SystemUser).order_by(SystemUser.id.asc()).all()
    return ok({"items": [UserOut.model_validate(r).model_dump(mode="json") for r in rows]})

@router.get("/config")
def get_runtime_config(
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    """运行期可改配置：分组、类型、范围与当前值。

    secret 只回掩码与尾号，任何情况下不回明文。``master_key`` 表示能不能
    加密保存——不带这个字段的话，页面上「存不了密钥」会变成一个没有原因的报错。
    """
    return ok(sysconf.describe(db))


@router.put("/config")
def update_runtime_config(
    body: RuntimeConfigIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """保存运行期配置：校验 → 加密 → 落库 → 本进程立即生效。

    审计只记改了哪几个 key，**不记值**：secret 的明文一旦进审计表，等于给
    泄露多开一个出口。其它进程靠 5 秒 TTL 刷新（见 ``app.runtime``）。
    """
    keys = sorted(body.values or {})
    try:
        data = sysconf.write(db, body.values, user.username)
    except ValueError as exc:
        raise BizError(str(exc), 400, 400) from None
    write_audit(
        db, "RUNTIME_CONFIG_UPDATE", operator=user.username, role_code=user.role_code,
        target_type="system", target_id="runtime_config",
        content={
            "keys": keys,
            "secret_keys": [k for k in keys
                            if k in sysconf.BY_KEY and sysconf.BY_KEY[k].kind == "secret"],
        },
        client_ip=client_ip(request),
    )
    db.commit()
    runtime.refresh(db)          # 本进程立即生效，其余进程 ≤5 秒
    return ok(data)


@router.post("/master-key")
def generate_master_key(
    body: MasterKeyIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """生成主密钥并写进密钥文件——**写完立即能加密保存凭据，不用重启**。

    为什么是文件而不是数据库：主密钥入库等于把锁和钥匙塞进同一个抽屉，
    数据库备份泄露时密文和密钥一起走，加密就白做了。文件在独立的命名卷里。

    为什么不去改宿主机 ``.env``：容器能写 ``.env`` 就等于同时拿到
    ``DATABASE_URL`` / ``JWT_SECRET`` 的写权限，为了省一条命令把爆炸半径
    放大到「能让平台起不来」，不划算。

    审计只记「生成了一次、来自文件、让 N 条旧凭据失效」，**不记密钥本身**。
    """
    try:
        data = sysconf.set_master_key(db, user.username, rotate=body.rotate)
    except ValueError as exc:
        raise BizError(str(exc), 400, 400) from None
    write_audit(
        db, "MASTER_KEY_SET", operator=user.username, role_code=user.role_code,
        target_type="system", target_id="master_key",
        content={"source": data["source"], "affected": data["affected"],
                 "rotated": data["rotated"]},
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(data)


@router.post("/config/ai/test")
def test_ai_connection(
    body: AiConnTestIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """测一次 AI 接口连通性（地址通 / 密钥认 / 模型在）。

    发的是固定的一句话，**不带任何业务数据**，所以它既不受外发档位限制、
    也没有脱敏负担——档位为 none 时也允许测，页面会额外提示"测通了也不会被调用"。

    输入校验失败返回 200 + ``status=invalid`` 而不是 4xx：这个接口的产出就是
    一份诊断面板，前端只有一条渲染路径更不容易漏。真正出错（无权限、DB 挂了）
    仍然由框架返回错误码。
    """
    typed_key = (body.api_key or "").strip()
    # 掩码/清除标记不是密钥本身：误传进来当凭据用会得到一个误导性的 401
    if typed_key in (sysconf.MASK, sysconf.CLEAR):
        typed_key = ""

    result = ai.probe(
        db=db,        base_url=(body.base_url or "").strip() or None,
        api_key=typed_key or None,
        model=(body.model or "").strip() or None,
        source="form" if (body.base_url or typed_key or body.model) else "saved",
    )

    write_audit(
        db, "AI_CONNECTION_TEST", operator=user.username, role_code=user.role_code,
        target_type="system", target_id="ai_endpoint",
        # 只记结论与端点身份：地址留给 result 回显，密钥一个字都不进审计
        content={
            "ok": result["ok"], "status": result["status"],
            "provider": result["provider"], "model": result["model"],
            "duration_ms": result["duration_ms"], "source": result["source"],
        },
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(result)
