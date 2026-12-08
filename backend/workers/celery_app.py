"""Celery 应用配置。"""
from __future__ import annotations

import logging

from celery import Celery
from celery.signals import beat_init, task_prerun, worker_ready

from app.config import settings
from workers.beat_schedule import build_beat_schedule

logger = logging.getLogger("aegis")

celery_app = Celery(
    "aegis",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="Asia/Shanghai",
    enable_utc=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    result_expires=3600,
    task_always_eager=settings.task_eager,
    task_eager_propagates=False,
    task_default_queue="aegis",
    task_routes={"aegis.*": {"queue": "aegis"}},
    beat_schedule=build_beat_schedule(),
)


def _ensure_schema_safe() -> None:
    """worker / beat 启动时补一次表结构，避免 api 未先启动时缺列。

    完整自举（含播种）仍以 api 的 lifespan 为准；这里只做幂等补表，
    失败只告警，绝不阻塞任务进程——否则一个缺列会把整个 worker 拖死。
    """
    try:
        from app.bootstrap import ensure_schema

        ensure_schema()
    except Exception as exc:  # pragma: no cover - 依赖真实数据库
        logger.warning("worker/beat 启动补表失败（api 启动时会再补）: %s", exc)


@worker_ready.connect
def _on_worker_ready(sender=None, **kwargs) -> None:  # pragma: no cover - 信号回调
    _ensure_schema_safe()


@beat_init.connect
def _on_beat_init(sender=None, **kwargs) -> None:  # pragma: no cover - 信号回调
    _ensure_schema_safe()

@task_prerun.connect
def _refresh_runtime(sender=None, **kwargs) -> None:  # pragma: no cover - 信号回调
    """每个任务执行前刷一次运行期配置。

    worker 是独立进程，不走 ``get_db``；不在这里刷，页面改的封禁时长、保留期
    要等 worker 重启才生效——那正是这次改造要消灭的体验。TTL 5 秒，连续任务
    不会反复查库。
    """
    try:
        from app.database import SessionLocal
        from app.runtime import runtime

        with SessionLocal() as db:
            runtime.maybe_refresh(db)
    except Exception as exc:  # noqa: BLE001
        logger.warning("任务前刷新运行期配置失败（沿用上一版）: %s", exc.__class__.__name__)
