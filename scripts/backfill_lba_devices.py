#!/usr/bin/env python
"""本地开发入口：回填 LBA 设备台账（实现见 ``app/cli/backfill_lba_devices.py``）。

容器内请直接用镜像里的模块（镜像不含 scripts/ 目录）：

    docker compose exec api python -m app.cli.backfill_lba_devices

用法（仓库根目录）：

    python scripts/backfill_lba_devices.py              # 增量补齐
    python scripts/backfill_lba_devices.py --rebuild    # 清空重建
    python scripts/backfill_lba_devices.py --dry-run    # 只统计不写库
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.cli.backfill_lba_devices import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
