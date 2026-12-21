import re

import pytest

from app.models import Device


@pytest.fixture()
def seeded(client):
    rows = [
        # (display_name, ip, mac)
        ("kitchen-ipad", "192.168.1.10", "DE:22:A7:3D:A1:C4"),
        ("Bedroom TV", "192.168.1.9", "08:27:A8:00:AE:62"),
        ("apple watch", "192.168.1.2", "D2:56:52:6B:C5:3E"),
        (None, "192.168.2.1", "AA:00:00:00:00:01"),
        ("Router", "192.168.1.1", None),
        ("no-ip", None, "00:11:22:33:44:55"),
    ]
    db = client.app.state.SessionLocal()
    try:
        for name, ip, mac in rows:
            db.add(Device(display_name=name, ip=ip, mac=mac))
        db.commit()
    finally:
        db.close()
    return client


def _field(client, field, **params):
    r = client.get("/devices", params=params)
    assert r.status_code == 200
    return [d[field] for d in r.json()]


def test_default_sort_is_numeric_ip(seeded):
    assert _field(seeded, "ip") == [
        "192.168.1.1",
        "192.168.1.2",
        "192.168.1.9",
        "192.168.1.10",
        "192.168.2.1",
        None,
    ]


def test_ip_sort_descending_keeps_missing_last(seeded):
    assert _field(seeded, "ip", sort="ip", dir="desc") == [
        "192.168.2.1",
        "192.168.1.10",
        "192.168.1.9",
        "192.168.1.2",
        "192.168.1.1",
        None,
    ]


def test_name_sort_is_case_insensitive_with_blanks_last(seeded):
    assert _field(seeded, "display_name", sort="name") == [
        "apple watch",
        "Bedroom TV",
        "kitchen-ipad",
        "no-ip",
        "Router",
        None,
    ]
    assert _field(seeded, "display_name", sort="name", dir="desc")[-1] is None


def test_mac_sort(seeded):
    assert _field(seeded, "mac", sort="mac") == [
        "00:11:22:33:44:55",
        "08:27:A8:00:AE:62",
        "AA:00:00:00:00:01",
        "D2:56:52:6B:C5:3E",
        "DE:22:A7:3D:A1:C4",
        None,
    ]


def test_limit_applies_after_sorting(seeded):
    assert _field(seeded, "ip", limit=2) == ["192.168.1.1", "192.168.1.2"]


def test_invalid_sort_is_rejected(seeded):
    assert seeded.get("/devices?sort=vendor").status_code == 422
    assert seeded.get("/ui/devices?dir=sideways").status_code == 422


def test_ui_rows_follow_sort(seeded):
    r = seeded.get("/ui/devices?partial=1&sort=ip&dir=desc")
    assert r.status_code == 200
    ips = re.findall(r'font-mono text-slate-200">([\d.]+)<', r.text)
    assert ips == ["192.168.2.1", "192.168.1.10", "192.168.1.9", "192.168.1.2", "192.168.1.1"]


def test_ui_header_toggles_direction_for_active_column(seeded):
    r = seeded.get("/ui/devices?sort=ip&dir=asc")
    text = r.text.replace("&amp;", "&")
    # Active column flips to desc; other columns start at asc.
    assert 'hx-push-url="/ui/devices?sort=ip&dir=desc"' in text
    assert 'hx-push-url="/ui/devices?sort=name&dir=asc"' in text
    assert 'hx-push-url="/ui/devices?sort=mac&dir=asc"' in text
    assert 'aria-sort="ascending"' in text
