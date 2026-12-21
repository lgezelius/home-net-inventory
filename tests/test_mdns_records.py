from datetime import datetime, timedelta, timezone

from app import mdns_records as mr

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def _srv(instance, stype, port, target="host", txt=None):
    return {"instance": instance, "service_type": stype, "target": target, "port": port, "txt": txt or {}}


def test_ephemeral_detection():
    assert mr.is_ephemeral_instance(
        "B422CD96-DDCC-4110-BF1A-AD87B6E5A843._asquic._udp.local.", "_asquic._udp.local.")
    assert mr.is_ephemeral_instance("56476c4699b9._continuity._tcp.local.", "_continuity._tcp.local.")
    assert not mr.is_ephemeral_instance("Dawn’s iMac._airplay._tcp.local.", "_airplay._tcp.local.")
    assert not mr.is_ephemeral_instance("26CA2520FA21@Dawn’s iMac._raop._tcp.local.", "_raop._tcp.local.")
    assert not mr.is_ephemeral_instance(None, "_airplay._tcp.local.")


def test_txt_filter_drops_secrets_and_rotating_keys():
    out = mr.filter_service_txt(
        {"model": "iMac20,1", "osvers": "15.2", "rpMd": "iPhone17,1", "rpFl": "0x20000",
         "pk": "x" * 64, "authTag": "s", "rpBA": "rot", "rpHN": "rot", "long": "y" * 500}
    )
    assert out == {"model": "iMac20,1", "osvers": "15.2", "rpMd": "iPhone17,1", "rpFl": "0x20000", "long": "y" * 256}


def test_merge_updates_port_in_place_and_counts_scans():
    stype = "_companion-link._tcp.local."
    entries = []
    for i, port in enumerate((50001, 50002, 50003)):
        entries = mr.merge_scan(entries, [_srv("iMac._companion-link._tcp.local.", stype, port)], NOW + timedelta(hours=i))
    assert len(entries) == 1
    e = entries[0]
    assert e["port"] == 50003 and e["seen_count"] == 3
    assert e["first_seen"] == NOW.isoformat()
    assert e["last_seen"] == (NOW + timedelta(hours=2)).isoformat()


def test_merge_collapses_random_instances_per_type():
    stype = "_remotepairing._tcp.local."
    entries = []
    for i in range(10):
        entries = mr.merge_scan(entries, [_srv(f"{i:08X}-0000-4000-8000-000000000000.{stype}", stype, 49152)], NOW)
    assert len(entries) == 1
    assert entries[0]["ephemeral"] is True
    assert entries[0]["seen_count"] == 10


def test_merge_expires_services_unseen_for_30_days():
    old = mr.merge_scan([], [_srv("TV._airplay._tcp.local.", "_airplay._tcp.local.", 7000)], NOW - timedelta(days=31))
    recent = mr.merge_scan(old, [_srv("TV._raop._tcp.local.", "_raop._tcp.local.", 7000)], NOW - timedelta(days=29))
    assert {e["service_type"] for e in recent} == {"_airplay._tcp.local.", "_raop._tcp.local."}
    now = mr.merge_scan(recent, [_srv("TV._raop._tcp.local.", "_raop._tcp.local.", 7000)], NOW)
    assert {e["service_type"] for e in now} == {"_raop._tcp.local."}


def test_merge_keeps_previous_txt_when_scan_has_none():
    stype = "_airplay._tcp.local."
    e = mr.merge_scan([], [_srv("TV._airplay._tcp.local.", stype, 7000, txt={"model": "AppleTV3,1"})], NOW)
    e = mr.merge_scan(e, [_srv("TV._airplay._tcp.local.", stype, 7000)], NOW + timedelta(hours=1))
    assert e[0]["txt"] == {"model": "AppleTV3,1"}


def test_normalize_legacy_collapses_old_records():
    stype = "_companion-link._tcp.local."
    legacy = [{"instance": "iMac._companion-link._tcp.local.", "service_type": stype, "target": "iMac", "port": p}
              for p in (1, 2, 3)]
    legacy += [{"instance": f"{i:08X}-0000-4000-8000-000000000000._asquic._udp.local.",
                "service_type": "_asquic._udp.local.", "target": None, "port": 6000 + i} for i in range(5)]
    assert mr.needs_normalizing(legacy)
    out = mr.normalize_legacy(legacy, NOW - timedelta(days=100), NOW)
    assert not mr.needs_normalizing(out)
    by_type = {e["service_type"]: e for e in out}
    assert len(out) == 2
    assert by_type[stype]["port"] == 3  # newest (last appended) wins
    assert by_type["_asquic._udp.local."]["port"] == 6004
    assert by_type["_asquic._udp.local."]["ephemeral"] is True
    assert mr.normalize_legacy(out, None, None) == out  # idempotent


def test_hardware_ids_and_stable_instances():
    entries = mr.merge_scan([], [
        _srv("iMac._airplay._tcp.local.", "_airplay._tcp.local.", 7000, txt={"deviceid": "26:CA:25:20:FA:21"}),
        _srv("iMac._raop._tcp.local.", "_raop._tcp.local.", 7000, txt={"deviceid": "26:CA:25:20:FA:21"}),
        _srv("0000A000-0000-4000-8000-000000000000._remotepairing._tcp.local.", "_remotepairing._tcp.local.", 1,
             txt={"deviceID": "00008140-00186C6A1198801C"}),
    ], NOW)
    assert [h["value"] for h in mr.hardware_ids(entries)] == ["26:CA:25:20:FA:21", "00008140-00186C6A1198801C"]
    assert mr.stable_instances(entries) == ["iMac._airplay._tcp.local.", "iMac._raop._tcp.local."]


def test_startup_compaction_does_not_change_last_seen(tmp_path):
    from sqlalchemy import select
    from app.db import make_engine, make_sessionmaker, Base
    from app.main import _compact_legacy_mdns_records
    from app.models import Device

    engine = make_engine(f"sqlite+pysqlite:///{tmp_path / 'inv.db'}")
    try:
        Base.metadata.create_all(engine)
        SessionLocal = make_sessionmaker(engine)
        seen = datetime(2026, 1, 14, 22, 26, 5, 123456, tzinfo=timezone.utc)
        with SessionLocal() as db:
            db.add(Device(mac="F2:57:B8:FA:4C:6F", first_seen=seen, last_seen=seen, mdns_srv=[
                {"instance": "Kitchen-iPad._companion-link._tcp.local.",
                 "service_type": "_companion-link._tcp.local.", "target": "Kitchen-iPad", "port": p}
                for p in (1, 2, 3)
            ]))
            db.commit()

        _compact_legacy_mdns_records(SessionLocal)

        with SessionLocal() as db:
            d = db.scalar(select(Device))
            assert len(d.mdns_srv) == 1
            assert d.last_seen.replace(tzinfo=timezone.utc) == seen
    finally:
        engine.dispose()
