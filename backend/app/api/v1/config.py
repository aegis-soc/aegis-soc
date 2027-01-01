"""配置备份与恢复接口：导出、导入预览/应用、快照与回滚。

权限划分：
- 导出 ``GET /config/export`` 只要 ``inspection:read``（只读、文件不含任何密钥）；
- 导入、快照的创建/下载/回滚/删除要 ``system:*``（会改配置或读取完整配置）；
- 所有写操作留审计（CONFIG_IMPORT / CONFIG_SNAPSHOT_*），导出也记一条
  CONFIG_EXPORT（谁在什么时候导出了哪部分配置）。
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.common import client_ip, ok
from app.database import get_db
from app.deps import require_perms
from app.models import SystemUser
from app.schemas import ConfigImportIn, ConfigSnapshotIn
from app.services import config_backup
from app.services.audit import write_audit

router = APIRouter(tags=["配置备份"])


@router.get("/config/export")
def export_config(
    request: Request,
    scope: str | None = Query(None, description="逗号分隔：streams,patrol,rule_whitelist"),
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("inspection:read")),
):
    """导出配置备份（JSON 附件，不含 token / webhook / AI 密钥）。"""
    envelope = config_backup.export_config(db, scopes=scope, operator=user.username)
    write_audit(
        db, "CONFIG_EXPORT", operator=user.username, role_code=user.role_code,
        target_type="config_backup", target_id=0,
        content={"scope": envelope["scope"], "checksum": envelope["checksum"],
                 "streams": len(envelope["payload"].get("streams") or [])},
        client_ip=client_ip(request),
    )
    db.commit()
    filename = config_backup.export_filename()
    return Response(
        content=json.dumps(envelope, ensure_ascii=False, indent=2).encode("utf-8"),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.post("/config/import/preview")
def preview_import(
    payload: ConfigImportIn,
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    """导入预览：校验文件并返回差异，不写任何东西。"""
    return ok(config_backup.preview_import(
        db, payload.file, mode=payload.mode, keep_mcp_url=payload.keep_mcp_url))


@router.post("/config/import")
def import_config(
    payload: ConfigImportIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """应用导入：先留自动快照再落库；有阻断错误整份拒绝。"""
    result = config_backup.apply_import(
        db, payload.file, mode=payload.mode, keep_mcp_url=payload.keep_mcp_url,
        operator=user.username)
    write_audit(
        db, "CONFIG_IMPORT", operator=user.username, role_code=user.role_code,
        target_type="config_backup", target_id=result.get("snapshot_id") or 0,
        content={"mode": payload.mode, "checksum": payload.file.get("checksum"),
                 "counts": result.get("counts"), "changed": result.get("changed"),
                 "no_change": result.get("no_change", False)},
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(result)


@router.get("/config/snapshots")
def list_snapshots(
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    return ok(config_backup.list_snapshots(db))


@router.post("/config/snapshots")
def create_snapshot(
    payload: ConfigSnapshotIn,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """把当前配置存一份手动快照（可下载、可回滚）。"""
    snap = config_backup.create_snapshot(
        db, source="manual", label=payload.label or "", operator=user.username)
    write_audit(
        db, "CONFIG_SNAPSHOT_CREATE", operator=user.username, role_code=user.role_code,
        target_type="config_snapshot", target_id=snap.id,
        content={"label": snap.label, "summary": snap.summary},
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(config_backup.snapshot_public(snap))


@router.get("/config/snapshots/{snapshot_id}/download")
def download_snapshot(
    snapshot_id: int,
    db: Session = Depends(get_db),
    _=Depends(require_perms("system:*")),
):
    envelope = config_backup.snapshot_envelope(db, snapshot_id)
    filename = f"aegis-snapshot-{snapshot_id}.json"
    return Response(
        content=json.dumps(envelope, ensure_ascii=False, indent=2).encode("utf-8"),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.post("/config/snapshots/{snapshot_id}/restore")
def restore_snapshot(
    snapshot_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    """回滚到指定快照：按 replace 走同一导入校验路径。"""
    result = config_backup.restore_snapshot(db, snapshot_id, operator=user.username)
    write_audit(
        db, "CONFIG_SNAPSHOT_RESTORE", operator=user.username, role_code=user.role_code,
        target_type="config_snapshot", target_id=snapshot_id,
        content={"counts": result.get("counts"), "changed": result.get("changed")},
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(result)


@router.delete("/config/snapshots/{snapshot_id}")
def delete_snapshot(
    snapshot_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: SystemUser = Depends(require_perms("system:*")),
):
    result = config_backup.delete_snapshot(db, snapshot_id)
    write_audit(
        db, "CONFIG_SNAPSHOT_DELETE", operator=user.username, role_code=user.role_code,
        target_type="config_snapshot", target_id=snapshot_id, content={},
        client_ip=client_ip(request),
    )
    db.commit()
    return ok(result)
