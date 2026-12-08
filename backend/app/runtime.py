"""运行期配置镜像：页面保存的阈值要在业务代码里立刻生效。

``settings`` 是 ``frozen dataclass``（启动期快照，19 处 import），既不能改、
也不该改——数据库连接串、JWT 密钥本来就只能启动时定。但业务阈值（封禁时长、
去重窗口、保留期）改一次重启一次不现实，所以在它上面加一层可写镜像：

- 启动时用 ``settings`` 打底，再由库里的值覆盖；
- 保存配置后立即 ``refresh(force=True)``，本进程马上生效；
- 其他进程（多 worker、Celery）靠 TTL 在下次取会话时刷新，最多滞后
  ``REFRESH_TTL`` 秒；
- 业务代码读 ``runtime.default_block_duration``，写法与 ``settings.xxx`` 一致，
  没纳入镜像的字段自动落回 ``settings``，不需要改的地方一行都不用动。

为什么不做 pub/sub 广播：多进程下要么引 Redis 通道、要么轮询，为了一个低频
变更不值当。5 秒 TTL + 一次带 TTL 的 SELECT，足够且不会引入新的失败模式。
"""
from __future__ import annotations

import logging
import time
from typing import Any

from sqlalchemy.orm import Session

from app.config import settings
from app.services import sysconf

logger = logging.getLogger("aegis")

# 刷新间隔：配置变更不频繁，5 秒的滞后对运维操作几乎不可感知
REFRESH_TTL = 5.0


class RuntimeConfig:
    """可写的配置视图；未覆盖的字段回落 ``settings``。"""

    def __init__(self) -> None:
        self._values: dict[str, Any] = sysconf.values_from_env(settings)
        # -inf 而不是 0：``time.monotonic()`` 在系统刚启动时可能小于 TTL，
        # 用 0 会导致「首次调用被 TTL 挡住」，页面刚改的配置迟迟不生效
        self._loaded_at: float = float("-inf")

    # -- 读 --------------------------------------------------------------
    def __getattr__(self, name: str) -> Any:
        # 只在正常属性查找失败时进来；先查镜像，再落回启动快照
        if name.startswith("_"):
            raise AttributeError(name)
        values = self.__dict__.get("_values") or {}
        if name in values:
            return values[name]
        return getattr(settings, name)

    def snapshot(self) -> dict[str, Any]:
        return dict(self._values)

    # -- 写 --------------------------------------------------------------
    def refresh(self, db: Session) -> None:
        """从库重读；任何异常都只是「沿用上一版」，不能影响正常请求。"""
        try:
            raw = sysconf.read_raw(db)
        except Exception as exc:                       # noqa: BLE001
            # 数据库抖动时业务请求还要继续走，配置退回上一版是安全的
            db.rollback()
            logger.warning("运行期配置刷新失败，沿用上一版：%s", exc.__class__.__name__)
            return
        self.apply(raw)

    def apply(self, raw: dict[str, Any]) -> None:
        for spec in sysconf.SPECS:
            if spec.key not in raw:
                continue
            self._values[spec.key] = sysconf_cast(spec, raw[spec.key])

    def maybe_refresh(self, db: Session, *, force: bool = False,
                      ttl: float = REFRESH_TTL) -> None:
        now = time.monotonic()
        if not force and now - self._loaded_at < ttl:
            return
        self._loaded_at = now
        self.refresh(db)


def sysconf_cast(spec: Any, value: Any) -> Any:
    """按 Spec 类型归一；值可能来自库（str）或已类型化（apply 被外部调用）。"""
    if spec.kind == "bool" and isinstance(value, bool):
        return value
    return sysconf.cast_value(spec, "" if value is None else str(value))


runtime = RuntimeConfig()
