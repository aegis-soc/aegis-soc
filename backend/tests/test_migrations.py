"""结构升级测试：MySQL 老库补列走 bootstrap，SQLite 老库走 init_db。"""
from __future__ import annotations

from sqlalchemy import create_engine, text

from app.migrations import ensure_columns


def _columns(engine, table: str) -> list[str]:
    with engine.connect() as conn:
        return [row[1] for row in conn.execute(text(f"PRAGMA table_info({table})"))]


def test_ensure_columns_adds_missing_column_and_is_idempotent():
    """老库缺列时 ALTER TABLE 补列；重复执行不报错、不重复加列。"""
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE edge_event_hourly (id INTEGER PRIMARY KEY, src_ips TEXT)"))

    ensure_columns(engine, "edge_event_hourly", {"proxy_ips": "TEXT"})
    assert "proxy_ips" in _columns(engine, "edge_event_hourly")

    ensure_columns(engine, "edge_event_hourly", {"proxy_ips": "TEXT"})
    assert _columns(engine, "edge_event_hourly").count("proxy_ips") == 1


def test_bootstrap_mysql_path_ensures_edge_proxy_column(monkeypatch):
    """生产 MySQL 启动补表时，必须显式补 edge_event_hourly.proxy_ips。"""
    from app import bootstrap, migrations

    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE edge_event_hourly (id INTEGER PRIMARY KEY)"))
    monkeypatch.setattr(bootstrap, "engine", engine)
    called: list[tuple[str, dict[str, str]]] = []
    monkeypatch.setattr(
        migrations, "ensure_columns",
        lambda eng, table, cols: called.append((table, cols)),
    )

    bootstrap._create_missing_tables()
    assert any(t == "edge_event_hourly" and "proxy_ips" in c for t, c in called)
