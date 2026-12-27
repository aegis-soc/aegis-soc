"""Celery Beat 定时计划：到期解封、任务补偿与每日 AI 巡检。"""
from __future__ import annotations

from typing import Any

from celery.schedules import crontab


def build_beat_schedule() -> dict[str, Any]:
    return {
        "expire-iocs-and-unblock-every-minute": {
            "task": "aegis.expire_iocs",
            "schedule": 60.0,
            "options": {"queue": "aegis"},
        },
        "compensate-pending-tasks-every-2-minutes": {
            "task": "aegis.compensate_pending",
            "schedule": 120.0,
            "options": {"queue": "aegis"},
        },
        # 每天早上 8:30 自动巡检一次，报告落库供「AI 巡检」页面回看
        "daily-ai-inspection": {
            "task": "aegis.run_inspection",
            "schedule": crontab(minute=30, hour=8),
            "options": {"queue": "aegis"},
        },
        # 日志巡检：每分钟唤醒一次，真正的间隔由页面配置（默认 300s）决定，
        # 任务内部做「距上轮是否够间隔」的判断——改配置无需重启 Beat
        "graylog-patrol": {
            "task": "aegis.run_patrol",
            "schedule": 60.0,
            "options": {"queue": "aegis"},
        },
        # 巡检日报 / 周报 / 月报：每天 00:10（Asia/Shanghai）生成昨日日报，
        # 昨日为周日/月末时顺带生成周报/月报，并清理保留期外的报告
        "patrol-report-daily": {
            "task": "aegis.patrol_report",
            "schedule": crontab(minute=10, hour=0),
            "options": {"queue": "aegis"},
        },
        # LBA 行为分析采集器：每 5 分钟增量预聚合零信任日志到 MySQL，
        # 页面读本地表秒开；采集器未运行时页面自动回落实时聚合
        "lba-collect-every-5-minutes": {
            "task": "aegis.run_lba_collect",
            "schedule": 300.0,
            "options": {"queue": "aegis"},
        },
        # 边界分析采集器：每 5 分钟增量预聚合 IPS/WAF/NTA 日志到 MySQL，
        # 分析页四个窗口只读本地表秒开，不打 Graylog
        "edge-collect-every-5-minutes": {
            "task": "aegis.run_edge_collect",
            "schedule": 300.0,
            "options": {"queue": "aegis"},
        },
        # 恶意域名清单采集：每分钟唤醒，间隔由页面配置（默认 300s）决定，
        # 与巡检一样「改配置无需重启 Beat」；只备查、不封禁
        "threat-domain-collect-every-minute": {
            "task": "aegis.run_threat_domain_collect",
            "schedule": 60.0,
            "options": {"queue": "aegis"},
        },
        # 小时预聚合表保留策略：每天 03:17 删除保留期外的历史桶（默认 45 天，
        # 覆盖 30 天查询窗口）；0 天 = 永久保留，任务内部自行跳过
        "cleanup-hourly-tables-daily": {
            "task": "aegis.cleanup_hourly",
            "schedule": crontab(minute=17, hour=3),
            "options": {"queue": "aegis"},
        },
    }
