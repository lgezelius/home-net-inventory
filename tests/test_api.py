def test_devices_empty(client):
    r = client.get("/devices")
    assert r.status_code == 200
    assert r.json() == []


def test_scan_status_shape(client):
    r = client.get("/scan/status")
    assert r.status_code == 200
    body = r.json()

    # stable keys (don’t over-specify values)
    assert "running" in body
    assert "last_started" in body
    assert "last_finished" in body
    assert "last_error" in body


def test_device_detail_404(client):
    r = client.get("/devices/999999")
    assert r.status_code == 404
    assert r.json()["detail"] == "device not found"

def test_ui_refresh_url_omits_limit_when_unset(client):
    r = client.get("/ui/devices")
    assert r.status_code == 200
    assert "limit=None" not in r.text
    assert 'hx-get="/ui/devices?partial=1"' in r.text


def test_ui_refresh_url_keeps_limit_when_set(client):
    r = client.get("/ui/devices?limit=5")
    assert r.status_code == 200
    # Refresh picks up limit (and sort) from the hidden view-state inputs.
    assert 'hx-include="#view-state input"' in r.text
    assert '<input type="hidden" name="limit" value="5">' in r.text


def test_file_sqlite_uses_wal_and_busy_timeout(tmp_path):
    from sqlalchemy import text
    from app.db import make_engine

    engine = make_engine(f"sqlite+pysqlite:///{tmp_path / 'inv.db'}")
    try:
        with engine.connect() as conn:
            assert conn.execute(text("PRAGMA journal_mode")).scalar().lower() == "wal"
            assert conn.execute(text("PRAGMA busy_timeout")).scalar() == 15000
    finally:
        engine.dispose()
