from datetime import datetime, timezone

import pytest

from app import matter, mdns_records as mr, vendors
from app.models import Device

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)


@pytest.fixture()
def prefix_file(tmp_path, monkeypatch):
    f = tmp_path / "nmap-mac-prefixes"
    f.write_text("# test list\n105A95 TP-Link Systems\n742917 Apple\n70B3D5 IEEE Registration Authority\n70B3D5123 Some MA-S Vendor\n")
    monkeypatch.setenv("INVENTORY_OUI_FILE", str(f))
    vendors._load.cache_clear()
    yield f
    vendors._load.cache_clear()


def test_vendor_lookup_prefers_longest_prefix(prefix_file):
    assert vendors.lookup_vendor("10:5A:95:84:8F:A1") == "TP-Link Systems"
    assert vendors.lookup_vendor("74-29-17-b2-49-84") == "Apple"
    assert vendors.lookup_vendor("70:B3:D5:12:34:56") == "Some MA-S Vendor"
    assert vendors.lookup_vendor("70:B3:D5:99:34:56") == "IEEE Registration Authority"
    assert vendors.lookup_vendor("00:00:00:00:00:01") is None


def test_vendor_lookup_skips_randomized_macs(prefix_file):
    # Second hex digit 2/6/A/E: locally administered, no registered owner.
    assert vendors.lookup_vendor("12:5A:95:84:8F:A1") is None


def _matter_srv():
    """Device 89's announcements as the scanner sees them: subtypes listed separately."""
    rows = []
    for fabric in ("4AF3F6561AB41F31-00000000CEFC3794", "9F2910D336C0C4B8-0000000000000001"):
        inst = f"{fabric}._matter._tcp.local."
        rows.append({"instance": inst, "service_type": "_matter._tcp.local.", "target": "105A95848FA1", "port": 5540})
        rows.append({"instance": inst, "service_type": f"_I{fabric.split('-')[0]}._sub._matter._tcp.local.",
                     "target": "105A95848FA1", "port": 5540})
    for inst_id in ("10DD3209F0EA28C9", "19B0BF778ECB858A"):
        inst = f"{inst_id}._matterc._udp.local."
        for sub in ("_L176", "_S0", "_T256", "_V4488", "_CM"):
            rows.append({"instance": inst, "service_type": f"{sub}._sub._matterc._udp.local.",
                         "target": "105A95848FA1", "port": 5540})
        rows.append({"instance": inst, "service_type": "_matterc._udp.local.", "target": "105A95848FA1",
                     "port": 5540, "txt": {"VP": "4488+258", "DN": "Smart Switch"}})
    return rows


def test_subtypes_fold_into_base_service():
    entries = mr.merge_scan([], _matter_srv(), NOW)
    assert [(e["service_type"], e["ephemeral"]) for e in entries] == [
        ("_matter._tcp.local.", False),
        ("_matter._tcp.local.", False),
        ("_matterc._udp.local.", True),  # random pairing-window IDs collapse to one entry
    ]
    pairing = entries[2]
    assert pairing["subtypes"] == ["_CM", "_L176", "_S0", "_T256", "_V4488"]
    assert pairing["seen_count"] == 1  # one scan, even with two pairing-window IDs
    assert entries[0]["subtypes"] == ["_I4AF3F6561AB41F31"]
    assert mr.base_service_types(["_V4488._sub._matterc._udp.local.", "_matter._tcp.local."]) == [
        "_matter._tcp.local.", "_matterc._udp.local."]


def test_existing_subtype_entries_are_compacted():
    """Entries stored before this change (one per subtype) collapse on startup."""
    stored = []
    for r in _matter_srv():
        stored.append({**r, "ephemeral": False, "txt": r.get("txt", {}), "first_seen": "2026-04-29T00:56:17+00:00",
                       "last_seen": "2026-12-21T06:04:46+00:00", "seen_count": 1})
    assert mr.needs_compaction(stored)
    out = mr.compact(stored, None, None)
    assert len(out) == 3
    assert not mr.needs_compaction(out)
    assert mr.compact(out, None, None) == out  # idempotent


def test_matter_decode():
    m = matter.decode(mr.merge_scan([], _matter_srv(), NOW))
    assert m["vendor_id"] == 4488 and m["vendor_name"] == "TP-Link"
    assert m["product_id"] == 258
    assert m["device_type"] == 0x0100 and m["device_type_name"] == "On/Off Light"
    assert m["device_name"] == "Smart Switch"
    assert m["long_discriminator"] == 176
    assert [f["fabric_id"] for f in m["fabrics"]] == ["4AF3F6561AB41F31", "9F2910D336C0C4B8"]
    assert matter.decode([{"service_type": "_airplay._tcp.local."}]) is None


def test_matter_panel_on_detail_page(client):
    db = client.app.state.SessionLocal()
    try:
        d = Device(mac="10:5A:95:84:8F:A1", hostname="S505.lan", display_name="S505.lan",
                   mdns_srv=mr.merge_scan([], _matter_srv(), NOW))
        db.add(d)
        db.commit()
        device_id = d.id
    finally:
        db.close()
    text = client.get(f"/ui/devices/{device_id}").text
    assert "TP-Link (ID 4488)" in text
    assert "On/Off Light (0x0100)" in text
    assert "2 controllers" in text
    assert "subtypes: _CM, _L176, _S0, _T256, _V4488" in text


def test_scan_uses_hostname_instead_of_id_like_mdns_name(monkeypatch, client, prefix_file):
    from app.scanner import ScanHost
    import app.main as main

    host = ScanHost(ip="192.168.1.143", hostname="S505.lan", mac="10:5A:95:84:8F:A1", vendor=None)
    instances = sorted({r["instance"] for r in _matter_srv()})
    best = main._pick_best_name("105A95848FA1", instances)
    assert best is None  # every candidate is an ID, so there's no usable mDNS name
    mdns = {"192.168.1.143": {"hostname": "105A95848FA1", "service_types": ["_matter._tcp.local."],
                              "instances": instances, "srv": _matter_srv(), "txt": {}, "best_name": best}}
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: [host])
    monkeypatch.setattr("app.main.collect_mdns_signals", lambda timeout_seconds=6: mdns)
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200

    d = client.get("/devices").json()[0]
    assert d["display_name"] == "S505.lan"
    assert d["device_name"] is None and d["friendly_name"] is None
    assert d["vendor"] == "TP-Link Systems"  # nmap gave none; filled from the prefix list


def test_startup_fills_vendors_and_fixes_id_like_names(tmp_path, prefix_file):
    from sqlalchemy import select
    from app.db import make_engine, make_sessionmaker, Base
    from app.main import _fill_vendors_and_fix_names

    engine = make_engine(f"sqlite+pysqlite:///{tmp_path / 'inv.db'}")
    try:
        Base.metadata.create_all(engine)
        SessionLocal = make_sessionmaker(engine)
        seen = datetime(2026, 12, 1, 8, 0, 0, 123456, tzinfo=timezone.utc)
        with SessionLocal() as db:
            db.add(Device(mac="10:5A:95:84:8F:A1", hostname="S505.lan", display_name="105A95848FA1",
                          device_name="105A95848FA1", friendly_name="105A95848FA1", mdns_name="105A95848FA1",
                          first_seen=seen, last_seen=seen))
            db.commit()
        _fill_vendors_and_fix_names(SessionLocal)
        with SessionLocal() as db:
            d = db.scalar(select(Device))
            assert d.vendor == "TP-Link Systems"
            assert d.display_name == "S505.lan"
            assert d.device_name is None and d.friendly_name is None
            assert d.mdns_name == "105A95848FA1"  # raw mDNS signal is kept
            assert d.last_seen.replace(tzinfo=timezone.utc) == seen
    finally:
        engine.dispose()


def test_id_like_names():
    from app.main import _is_id_like

    for name in ("105A95848FA1", "9F2910D336C0C4B8 0000000000000001. matter. tcp.local",
                 "1AB05C70 EFD5 4789 BCA3 6DA38F3462A3. rp tunnel. tcp.local",
                 "B422CD96-DDCC-4110-BF1A-AD87B6E5A843"):
        assert _is_id_like(name), name
    for name in ("S505.lan", "HP28C5C8CE4B6C", "Kitchen-iPad", "Living Room Stereo", "EP25-73AE.lan",
                 "DEADBEEF", None):
        assert not _is_id_like(name), name


def test_startup_repairs_names_built_from_instance_ids(tmp_path):
    from sqlalchemy import select
    from app.db import make_engine, make_sessionmaker, Base
    from app.main import _fill_vendors_and_fix_names

    bad = "9F2910D336C0C4B8 0000000000000001. matter. tcp.local"
    engine = make_engine(f"sqlite+pysqlite:///{tmp_path / 'inv.db'}")
    try:
        Base.metadata.create_all(engine)
        SessionLocal = make_sessionmaker(engine)
        with SessionLocal() as db:
            db.add(Device(mac="10:5A:95:84:8F:A1", hostname="S505.lan", display_name=bad, device_name=bad,
                          friendly_name=bad))
            db.add(Device(mac="54:60:09:C0:58:04", hostname="Chromecast-Audio-5804.lan",
                          display_name="Living Room Stereo", mdns_name="Chromecast-Audio-0123456789abcdef0123"))
            db.commit()
        _fill_vendors_and_fix_names(SessionLocal)
        with SessionLocal() as db:
            names = {d.mac: d.display_name for d in db.scalars(select(Device))}
        assert names == {"10:5A:95:84:8F:A1": "S505.lan", "54:60:09:C0:58:04": "Living Room Stereo"}
    finally:
        engine.dispose()
