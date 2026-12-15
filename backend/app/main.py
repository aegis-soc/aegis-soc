"""宙斯盾 AegisSoc FastAPI 入口。"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import __version__
from app.api.v1.router import api_router
from app.bootstrap import run_bootstrap
from app.cache import cache
from app.common import ok, register_exception_handlers
from app.config import enforce_secret_policy, settings
from app.database import get_db, utcnow
from app.services import geoip
from app.services.version_info import boot_commit, started_at_local

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("aegis")


@asynccontextmanager
async def lifespan(_: FastAPI):
    logger.info("宙斯盾 AegisSoc v%s 启动，环境=%s，缓存=%s", __version__, settings.app_env, cache.mode)
    # 生产环境用 change-me 占位密钥时直接拒绝启动（手动部署最易踩的坑）
    enforce_secret_policy()
    run_bootstrap()
    yield
    logger.info("宙斯盾 AegisSoc 已停止")


app = FastAPI(
    title="宙斯盾 AegisSoc API",
    description="通用安全运营自动化 AI+SOC 平台：告警接入 · IOC 管理 · 插件化设备联动 · 异步任务 · 全链路审计 · AI 巡检扩展",
    version=__version__,
    docs_url="/api/docs",
    redoc_url=None,
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    # 前端用 Bearer header，不需要 cookie 凭据；保持 False 才能安全兼容 "*"
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
# 日志巡检、用户详情这类响应 JSON 体常有几百 KB到几 MB，
# 开启 gzip 压缩后传输量下降一个量级；前端 axios 默认自带
# Accept-Encoding 并自动解压，不需改前端。
app.add_middleware(GZipMiddleware, minimum_size=1024)
register_exception_handlers(app)
app.include_router(api_router)


@app.get("/api/healthz", tags=["健康检查"], include_in_schema=False)
def healthz(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return ok(
        {
            "status": "healthy",
            "version": __version__,
            # 不带鉴权也能回答「这次部署生效了没有」，容器编排的健康检查也能用
            "commit": boot_commit(),
            "started_at": started_at_local(),
            "database": "sqlite" if settings.is_sqlite else "mysql",
            "cache": cache.mode,
            "kill_switch": cache.kill_switch,
            # 归属地库状态：false 时黑名单照常入库，只是国家/地区留空
            "geoip": {"enabled": geoip.is_enabled(), "db_exists": geoip.db_path().exists()},
        }
    )
