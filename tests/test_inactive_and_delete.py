from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest

from app.models import Device


@pytest.fixture()
def seeded(client):
    now = datetime.now(timezone.utc)
    db = client.app.state.SessionLocal()
    try:
        active = Device(display_name="Kitchen-iPad", ip="192.168.1.10", mac="DE:22:A7:3D:A1:C4",
                        first_seen=now - timedelta(days=300), last_seen=now - timedelta(hours=1))
        stale = Device(display_name="Old-iPad", ip="192.168.1.104", mac="F2:57:B8:FA:4C:6F",
                       first_seen=now - timedelta(days=300), last_seen=now - timedelta(days=31))
        db.add_all([active, stale])
        db.commit()
        ids = {"active": active.id, "stale": stale.id}
    finally:
        db.close()
    client.ids = ids
    return client


def test_list_hides_inactive_by_default(seeded):
    text = seeded.get("/ui/devices").text
    assert "Kitchen-iPad" in text
    assert "Old-iPad" not in text
    assert "Showing 1 device seen in the last 30 days." in text
    assert "Show inactive (1)" in text


def test_list_shows_inactive_dimmed_when_toggled(seeded):
    text = seeded.get("/ui/devices?inactive=1").text
    assert "Old-iPad" in text and "Kitchen-iPad" in text
    assert "including 1 not seen in the last 30 days" in text
    assert "Hide inactive" in text
    assert "opacity-50" in text
    # Sort links and Refresh keep the toggle.
    assert 'hx-push-url="/ui/devices?sort=name&amp;dir=asc&amp;inactive=1"' in text
    assert '<input type="hidden" name="inactive" value="1">' in text


def test_api_still_returns_all_devices_with_flag(seeded):
    devices = {d["display_name"]: d for d in seeded.get("/devices").json()}
    assert devices["Old-iPad"]["inactive"] is True
    assert devices["Kitchen-iPad"]["inactive"] is False


def test_detail_page_marks_inactive_and_offers_delete(seeded):
    text = seeded.get(f"/ui/devices/{seeded.ids['stale']}").text
    assert "Inactive: not seen in the last 30 days" in text
    assert f'action="/ui/devices/{seeded.ids["stale"]}/delete"' in text
    active_text = seeded.get(f"/ui/devices/{seeded.ids['active']}").text
    assert "Inactive: not seen" not in active_text


def test_delete_removes_device_and_returns_to_list(seeded):
    r = seeded.post(
        f"/ui/devices/{seeded.ids['stale']}/delete",
        data={"next": "/ui/devices?sort=name&dir=desc&inactive=1"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    loc = urlsplit(r.headers["location"])
    assert loc.path == "/ui/devices"
    assert parse_qs(loc.query) == {"sort": ["name"], "dir": ["desc"], "inactive": ["1"], "deleted": ["Old-iPad"]}

    assert seeded.get(f"/ui/devices/{seeded.ids['stale']}").status_code == 404
    assert [d["display_name"] for d in seeded.get("/devices").json()] == ["Kitchen-iPad"]
    assert "Deleted “Old-iPad”." in seeded.get(r.headers["location"]).text


@pytest.mark.parametrize("bad_next", ["https://evil.example/ui/devices", "//evil.example/x", "/devices", ""])
def test_delete_ignores_unsafe_next(seeded, bad_next):
    r = seeded.post(f"/ui/devices/{seeded.ids['stale']}/delete", data={"next": bad_next}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/ui/devices?deleted=Old-iPad"


def test_delete_refuses_cross_site_post(seeded):
    r = seeded.post(f"/ui/devices/{seeded.ids['stale']}/delete", headers={"Origin": "https://evil.example"},
                    follow_redirects=False)
    assert r.status_code == 403
    assert len(seeded.get("/devices").json()) == 2


def test_delete_missing_device_is_404(seeded):
    r = seeded.post("/ui/devices/999999/delete", follow_redirects=False)
    assert r.status_code == 404
