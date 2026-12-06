"""小时预聚合表保留策略：过期桶按天删除，期内保留，0 天 = 永久保留。"""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.database import SessionLocal, utcnow
from app.models import EdgeEventHourly, LbaUserHourly
from app.services.retention import cleanup_hourly


@pytest.fixture
def db():
    from app.database import Base, engine
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def _edge(bucket: datetime, source="ips") -> EdgeEventHourly:
    return EdgeEventHourly(source_code=source, bucket=bucket, requests=1,
                           last_active=bucket)


def _lba(bucket: datetime, user="zhang") -> LbaUserHourly:
    return LbaUserHourly(username=user, bucket=bucket, requests=1,
                         last_active=bucket)


def test_cleanup_deletes_only_expired_buckets(db):
    now = datetime(2026, 12, 6, 12, 0, 0)
    db.add_all([
        _edge(now - timedelta(days=60)),      # 过期
        _edge(now - timedelta(days=10)),      # 保留
        _lba(now - timedelta(days=60)),       # 过期
        _lba(now - timedelta(days=1)),        # 保留
    ])
    db.commit()

    result = cleanup_hourly(db, now=now, edge_days=45, lba_days=45)

    assert result["edge_deleted"] == 1
    assert result["lba_deleted"] == 1
    assert db.query(EdgeEventHourly).count() == 1
    assert db.query(LbaUserHourly).count() == 1
    assert db.query(EdgeEventHourly).one().bucket == now - timedelta(days=10)


def test_zero_days_keeps_forever(db):
    now = datetime(2026, 12, 6, 12, 0, 0)
    db.add_all([_edge(now - timedelta(days=365)), _lba(now - timedelta(days=365))])
    db.commit()

    result = cleanup_hourly(db, now=now, edge_days=0, lba_days=0)

    assert result["edge_deleted"] == 0 and result["lba_deleted"] == 0
    assert db.query(EdgeEventHourly).count() == 1
    assert db.query(LbaUserHourly).count() == 1


def test_cleanup_empty_tables_is_safe(db):
    result = cleanup_hourly(db, now=utcnow(), edge_days=30, lba_days=30)
    assert result["edge_deleted"] == 0 and result["lba_deleted"] == 0
