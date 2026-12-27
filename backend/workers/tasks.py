"""异步任务执行：下发、指数退避重试、状态回写、请求/响应留痕、到期解封。"""
from __future__ import annotations

import json
import logging
from datetime import timedelta
from typing import Any

from app.cache import cache
from app.config import settings
from app.runtime import runtime
from app.database import SessionLocal, utcnow
from app.engines.policy import expire_iocs_and_unblock
from app.engines.validation import resolve_device_config
from app.models import DeviceTask, DeviceTaskLog, IocDeviceBinding, SecurityDevice
from plugins import registry
from plugins.context import ActionRequest, DeviceTarget
from workers.celery_app import celery_app

logger = logging.getLogger("aegis")
TERMINAL = {"SUCCESS", "CANCELED", "REJECTED"}


def _safe_request_payload(task: DeviceTask, plugin_code: str) -> str:
    """审计留痕只记录动作与指标，绝不写入设备配置、口令或凭据。"""
    return json.dumps(
        {
            "task_no": task.task_no,
            "operation": task.operation,
            "plugin": plugin_code,
            "ioc_type": task.ioc_type,
            "ioc_value": task.ioc_value,
        },
        ensure_ascii=False,
    )


@celery_app.task(name="aegis.execute_task")
def execute_task(task_id: int) -> dict[str, Any]:
    db = SessionLocal()
    try:
        task = db.get(DeviceTask, task_id)
        if task is None:
            return {"skipped": "task not found"}
        if task.task_status in TERMINAL or task.task_status == "RUNNING":
            return {"skipped": f"status={task.task_status}"}

        lock_key = f"aegis:task:run:{task_id}"
        if not cache.set_nx(lock_key, ex=300):
            return {"skipped": "already running"}

        device = db.get(SecurityDevice, task.device_id)
        if device is None:
            task.task_status = "FAILED"
            task.result_msg = "设备记录不存在"
            task.finished_at = utcnow()
            db.commit()
            return {"success": False, "message": task.result_msg}

        config = resolve_device_config(device)
        target = DeviceTarget.from_flat(
            config,
            id=device.id,
            code=device.device_code,
            plugin_code=device.plugin_code,
        )
        duration = 0
        if task.expire_at and task.created_at:
            duration = max(0, int((task.expire_at - task.created_at).total_seconds() // 60))
        req = ActionRequest(
            operation=task.operation,
            ioc_value=task.ioc_value,
            ioc_type=task.ioc_type,
            duration_minutes=duration,
            reason=f"task {task.task_no}",
        )
        result = registry.execute(target, req)
        logger.info(
            "task=%s device=%s plugin=%s op=%s ioc=%s -> %s",
            task.task_no, target.code or target.address, target.plugin_code,
            req.operation, req.ioc_value, "OK" if result.success else "FAIL",
        )

        task.task_status = "RUNNING"
        task.started_at = task.started_at or utcnow()
        db.flush()

        db.add(
            DeviceTaskLog(
                task_id=task.id,
                attempt=(task.retry_count or 0) + 1,
                request_payload=_safe_request_payload(task, task.plugin_code),
                response_payload=(result.raw or "")[:60000],
                http_status=result.http_status,
                cost_ms=None,
                success=1 if result.success else 0,
                error_msg=None if result.success else result.message[:1000],
            )
        )

        if result.success:
            task.task_status = "SUCCESS"
            task.result_msg = result.message[:1000]
            task.finished_at = utcnow()
        elif (task.retry_count or 0) < (task.max_retry or 0) and not settings.task_eager:
            task.retry_count = (task.retry_count or 0) + 1
            delay = runtime.task_retry_backoff * (2 ** (task.retry_count - 1))
            task.task_status = "RETRY"
            task.next_retry_at = utcnow() + timedelta(seconds=delay)
            task.result_msg = f"第 {task.retry_count} 次失败，{delay}s 后重试: {result.message}"[:1000]
            celery_app.send_task(
                "aegis.execute_task", args=[task_id], countdown=delay, queue="aegis"
            )
        else:
            task.task_status = "FAILED"
            task.finished_at = utcnow()
            task.result_msg = result.message[:1000]

        binding = (
            db.query(IocDeviceBinding)
            .filter(
                IocDeviceBinding.ioc_id == task.ioc_id,
                IocDeviceBinding.device_id == task.device_id,
            )
            .first()
        )
        if binding:
            binding.last_operation = task.operation
            binding.last_task_status = task.task_status
            binding.last_task_id = task.id
            binding.last_sync_at = utcnow()

        db.commit()
        cache.delete(lock_key)
        return {"success": result.success, "task_status": task.task_status, "message": result.message}
    except Exception as exc:  # noqa: BLE001 - worker 不允许因单任务异常退出
        logger.exception("任务 %s 执行异常", task_id)
        db.rollback()
        try:
            task = db.get(DeviceTask, task_id)
            if task and task.task_status not in TERMINAL:
                task.task_status = "FAILED"
                task.result_msg = f"执行异常: {exc}"[:1000]
                task.finished_at = utcnow()
                db.commit()
        except Exception:
            logger.exception("回写任务失败状态时再次异常")
        return {"success": False, "message": str(exc)}
    finally:
        db.close()


@celery_app.task(name="aegis.expire_iocs")
def expire_iocs() -> dict[str, Any]:
    db = SessionLocal()
    try:
        count = expire_iocs_and_unblock(db)
        return {"task_count": count}
    finally:
        db.close()


@celery_app.task(name="aegis.compensate_pending")
def compensate_pending() -> dict[str, Any]:
    """补偿扫描：broker 抖动导致 PENDING 任务未投递时重新入队。"""
    if settings.task_eager:
        return {"skipped": "eager mode"}
    db = SessionLocal()
    try:
        now = utcnow()
        tasks = (
            db.query(DeviceTask)
            .filter(
                DeviceTask.task_status.in_(["PENDING", "RETRY"]),
                (DeviceTask.next_retry_at.is_(None)) | (DeviceTask.next_retry_at <= now),
            )
            .limit(200)
            .all()
        )
        redispatched = 0
        for task in tasks:
            if cache.set_nx(f"aegis:task:compensate:{task.id}", ex=180):
                celery_app.send_task("aegis.execute_task", args=[task.id], queue="aegis")
                redispatched += 1
        return {"scanned": len(tasks), "redispatched": redispatched}
    finally:
        db.close()


@celery_app.task(name="aegis.run_inspection")
def run_inspection() -> dict[str, Any]:
    """定时 AI 巡检：由 Beat 每天触发，报告落库供「AI 巡检」页面查看。"""
    from app.services.inspector import run_inspection as _run

    db = SessionLocal()
    try:
        report = _run(db, trigger="cron", created_by="celery")
        return {"score": report.score, "overall": report.overall, "report_id": report.id}
    finally:
        db.close()



@celery_app.task(name="aegis.run_patrol")
def run_patrol_task() -> dict[str, Any]:
    """日志巡检：Beat 每分钟唤醒一次，是否真跑由页面配置决定（开关 + 间隔）。

    这样在界面上把间隔从 300s 改成 600s 立刻生效，无需重启 Beat；
    没配数据库配置时回落到 ``PATROL_ENABLED`` / ``PATROL_INTERVAL_SECONDS``。
    """
    from app.database import utcnow
    from app.models import PatrolRun
    from app.services.patrol import load_config, run_patrol as _run

    db = SessionLocal()
    try:
        cfg = load_config(db)
        if not cfg.enabled:
            return {"skipped": "定时巡检未启用（日志巡检 → MCP 配置）"}
        last = (
            db.query(PatrolRun)
            .order_by(PatrolRun.created_at.desc(), PatrolRun.id.desc())
            .first()
        )
        if last is not None and last.created_at is not None:
            elapsed = (utcnow() - last.created_at).total_seconds()
            # 留 5s 余量，避免恰好差一两秒被跳过而导致实际间隔翻倍
            if elapsed < max(cfg.interval - 5, 30):
                return {"skipped": f"距上轮 {int(elapsed)}s，未到间隔 {cfg.interval}s"}
        from app.common import BizError

        try:
            run = _run(db, trigger="cron", created_by="celery", cfg=cfg)
        except BizError as exc:
            # 已有巡检在跑（手动或上一轮定时尚未结束）：本轮跳过，不叠一轮
            return {"skipped": exc.msg}
        return {
            "run_id": run.id, "status": run.status, "fetched": run.fetched,
            "candidates": run.candidate_count, "would_block": run.would_block,
        }
    finally:
        db.close()


@celery_app.task(name="aegis.run_lba_collect")
def run_lba_collect_task() -> dict[str, Any]:
    """LBA 采集器：Beat 每 5 分钟唤醒，零信任流增量预聚合落 MySQL。

    页面（行为分析）在采集器健康时读本地表秒开；采集器未运行或刚部署
    时自动回落实时聚合，互不影响。
    """
    from app.services.lba_collector import run_collect

    db = SessionLocal()
    try:
        return run_collect(db, trigger="cron")
    finally:
        db.close()


@celery_app.task(name="aegis.run_edge_collect")
def run_edge_collect_task() -> dict[str, Any]:
    """边界采集器：Beat 每 5 分钟唤醒，IPS/WAF/NTA 流增量预聚合落 MySQL。

    逐源采集（只处理勾了「边界分析」用途且已绑定的源），分析页只读本地表，
    秒开且不打 Graylog。
    """
    from app.services.edge_collector import run_collect

    db = SessionLocal()
    try:
        return run_collect(db, trigger="cron")
    finally:
        db.close()


@celery_app.task(name="aegis.run_threat_domain_collect")
def run_threat_domain_collect_task() -> dict[str, Any]:
    """恶意域名清单采集：Beat 每分钟唤醒，真正是否跑由页面配置的开关与间隔决定。

    只读台账，不建 IOC、不下发任务；MCP 失败不推进水位，下轮自动重试同段。
    """
    from app.services.threat_domains import run_collect

    db = SessionLocal()
    try:
        return run_collect(db, trigger="cron", operator="celery")
    finally:
        db.close()


@celery_app.task(name="aegis.patrol_report")
def patrol_report_task() -> dict[str, Any]:
    """巡检日报 / 周报 / 月报：Beat 每天 00:10 生成昨日日报。

    昨日为周日时顺带上周周报、为月末时顺带上月月报；随后按保留策略清理过期报告。
    AI 已出结论的报告不重复调用（幂等）；当时被跳过 / 失败 / 拦截的下次定时会补算，手动「重新生成」强制刷新。
    """
    from app.services.patrol_report import generate_due

    db = SessionLocal()
    try:
        return generate_due(db, operator="celery")
    finally:
        db.close()


@celery_app.task(name="aegis.cleanup_hourly")
def cleanup_hourly_task() -> dict[str, Any]:
    """小时预聚合表保留策略：Beat 每天清理一次，删除保留期外的历史桶。

    默认保留 45 天（覆盖页面 30 天窗口并留余量），可用
    ``EDGE_RETENTION_DAYS`` / ``LBA_RETENTION_DAYS`` 调整，0 = 永久保留。
    """
    from app.services.retention import cleanup_hourly

    db = SessionLocal()
    try:
        return cleanup_hourly(db)
    finally:
        db.close()
