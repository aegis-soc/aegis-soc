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


def test_ensure_columns_tolerates_concurrent_duplicate(monkeypatch):
    """并发自举时后到进程会撞 duplicate column：必须忽略而不是让 api 启动失败。

    模拟方式：骗过列名探测（假装列不存在），让 ALTER 真的撞到已存在的列。
    """
    from app import migrations

    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE edge_event_hourly (id INTEGER PRIMARY KEY, proxy_ips TEXT)"))

    monkeypatch.setattr(migrations, "_columns", lambda eng, table: [])
    migrations.ensure_columns(engine, "edge_event_hourly", {"proxy_ips": "TEXT"})

    assert _columns(engine, "edge_event_hourly").count("proxy_ips") == 1


def test_sqlite_old_db_gets_patrol_setting_columns(monkeypatch, tmp_path):
    """SQLite 老库在 bootstrap 阶段也要补列。

    回归：bootstrap 曾只在非 SQLite 分支调用 _create_missing_tables，
    而 upgrade_sqlite_schema 只补了少数列；缺 patrol_setting.ineffective_hits
    时全局搜索读巡检配置直接 500（no such column: patrol_setting.ineffective_hits）。
    """
    from app import bootstrap

    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE patrol_setting (id INTEGER PRIMARY KEY, enabled BOOLEAN)"))
        conn.execute(text("CREATE TABLE patrol_run (id INTEGER PRIMARY KEY, status VARCHAR(16))"))
    monkeypatch.setattr(bootstrap, "engine", engine)

    bootstrap._create_missing_tables()

    setting_cols = _columns(engine, "patrol_setting")
    for name in ("ineffective_hits", "notify", "thresholds"):
        assert name in setting_cols
    assert "ai_analysis" in _columns(engine, "patrol_run")
