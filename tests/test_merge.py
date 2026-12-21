from datetime import datetime, timedelta, timezone

import pytest

import app.main as main
from app import merge
from app.models import Device, Interface
from app.scanner import ScanHost

NOW = datetime.now(timezone.utc)
CAST_ID = "OLED65C2AUA-8c841e6479094f439cc1f59f5fb8"


def _srv(*extra, seen):
    base = [
        {"service_type": "_googlecast._tcp.local.", "instance": f"{CAST_ID}._googlecast._tcp.local.",
         "target": "x", "port": 8009, "txt": {}, "last_seen": seen.isoformat(), "first_seen": seen.isoformat(),
         "seen_count": 3},
        {"service_type": "_airplay._tcp.local.", "instance": "Living Room TV._airplay._tcp.local.",
         "target": "x", "port": 7000, "txt": {}, "last_seen": seen.isoformat(), "first_seen": seen.isoformat(),
         "seen_count": 3},
    ]
    return base + list(extra)


def _add_tvs(db):
    wired = Device(mac="7C:64:6C:6C:2E:3E", vendor="LG Electronics", ip="192.168.1.13", hostname="LGwebOSTV.lan",
                   display_name="Living Room TV", device_name="OLED65C2AUA",
                   first_seen=NOW - timedelta(days=2), last_seen=NOW, mdns_srv=_srv(seen=NOW))
    wifi = Device(mac="80:5B:65:CA:63:3A", vendor="LG Innotek", ip="192.168.1.17", hostname="LGwebOSTV.lan",
                  display_name="Living Room TV", device_name="OLED65C2AUA",
                  first_seen=NOW - timedelta(days=360), last_seen=NOW - timedelta(days=66),
                  mdns_srv=_srv({"service_type": "_display._tcp.local.", "instance": "Living Room TV._display._tcp.local.",
                                 "target": "x", "port": 7250, "txt": {},
                                 "last_seen": (NOW - timedelta(days=66)).isoformat()},
                                seen=NOW - timedelta(days=66)))
    unrelated = Device(mac="AA:BB:CC:00:00:01", vendor="HP", ip="192.168.1.10", display_name="Printer", last_seen=NOW)
    db.add_all([wired, wifi, unrelated])
    db.commit()
    return wired.id, wifi.id, unrelated.id


@pytest.fixture()
def tvs(client):
    with client.app.state.SessionLocal() as db:
        return _add_tvs(db)


# --- suggestions -----------------------------------------------------------------

def test_shared_cast_id_is_suggested(client, tvs):
    wired, wifi, unrelated = tvs
    devices = {d["id"]: d for d in client.get("/devices?inactive=1").json()}
    assert devices[wired]["possibly_same_as"] == [wifi]
    assert devices[wifi]["possibly_same_as"] == [wired]
    assert devices[unrelated]["possibly_same_as"] == []

    page = client.get(f"/ui/devices/{wired}").text
    assert "Possibly the same device" in page
    assert f"Google Cast ID {CAST_ID}" in page
    assert "Possible duplicate" in client.get("/ui/devices?inactive=1").text


def test_generic_names_are_not_identifiers():
    # Two different iPads may both be called "iPad"; that must not suggest a merge.
    a = Device(id=1, mdns_srv=[{"service_type": "_companion-link._tcp.local.", "instance": "iPad._companion-link._tcp.local."}])
    b = Device(id=2, mdns_srv=[{"service_type": "_companion-link._tcp.local.", "instance": "iPad._companion-link._tcp.local."}])
    assert merge.candidates([a, b]) == {}


def test_not_the_same_dismisses_the_suggestion(client, tvs):
    wired, wifi, _ = tvs
    r = client.post(f"/ui/devices/{wired}/not-same", data={"other_id": wifi}, follow_redirects=False)
    assert r.status_code == 303
    devices = {d["id"]: d for d in client.get("/devices").json()}
    assert devices[wired]["possibly_same_as"] == [] and devices[wifi]["possibly_same_as"] == []
    assert "Possibly the same device" not in client.get(f"/ui/devices/{wired}").text


def test_cross_site_merge_is_refused(client, tvs):
    wired, wifi, _ = tvs
    r = client.post(f"/ui/devices/{wired}/merge", data={"other_id": wifi},
                    headers={"origin": "http://evil.example"}, follow_redirects=False)
    assert r.status_code == 403
    assert len(client.get("/devices").json()) == 3


# --- merge -----------------------------------------------------------------------

def _merge(client, target, other):
    r = client.post(f"/ui/devices/{target}/merge", data={"other_id": other}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith(f"/ui/devices/{target}?notice=")


def test_merge_folds_the_other_record_in(client, tvs):
    wired, wifi, _ = tvs
    _merge(client, wired, wifi)
    devices = client.get("/devices").json()
    assert [d["id"] for d in devices if d["display_name"] == "Living Room TV"] == [wired]
    d = next(d for d in devices if d["id"] == wired)
    assert {i["mac"] for i in d["interfaces"]} == {"7C:64:6C:6C:2E:3E", "80:5B:65:CA:63:3A"}
    kinds = {i["mac"]: i["kind"] for i in d["interfaces"]}
    assert kinds["80:5B:65:CA:63:3A"] == "likely Wi-Fi"
    # Kept the newest IP and the oldest first-seen; services from both records.
    assert d["ip"] == "192.168.1.13"
    assert d["first_seen"].startswith((NOW - timedelta(days=360)).date().isoformat())
    assert "_display._tcp.local." in {e["service_type"] for e in d["mdns_srv"]}
    cast = next(e for e in d["mdns_srv"] if e["service_type"] == "_googlecast._tcp.local.")
    assert cast["seen_count"] == 6
    assert d["possibly_same_as"] == []

    page = client.get(f"/ui/devices/{wired}").text
    assert "Interfaces" in page and "Split off as its own device" in page
    assert "Merged “Living Room TV” into this device." in client.get(
        f"/ui/devices/{wired}?notice=Merged “Living Room TV” into this device.").text


def test_scan_of_merged_mac_updates_the_same_device(monkeypatch, client, tvs):
    wired, wifi, _ = tvs
    _merge(client, wired, wifi)
    # The TV is back on Wi-Fi.
    host = ScanHost(ip="192.168.1.17", hostname="LGwebOSTV.lan", mac="80:5B:65:CA:63:3A", vendor="LG Innotek")
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: [host])
    monkeypatch.setattr(main.settings, "enable_mdns", False)
    monkeypatch.setattr(main.settings, "scan_cidrs", "192.168.1.0/24")
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200

    devices = client.get("/devices").json()
    assert len(devices) == 2  # no new record for the Wi-Fi MAC
    d = next(d for d in devices if d["id"] == wired)
    assert d["ip"] == "192.168.1.17"
    wifi_iface = next(i for i in d["interfaces"] if i["mac"] == "80:5B:65:CA:63:3A")
    assert wifi_iface["ip"] == "192.168.1.17"
    assert wifi_iface["last_seen"] > (NOW - timedelta(minutes=1)).isoformat()


def test_split_undoes_a_merge(client, tvs):
    wired, wifi, _ = tvs
    _merge(client, wired, wifi)
    d = client.get(f"/devices/{wired}").json()
    iface = next(i for i in d["interfaces"] if not i["primary"])

    r = client.post(f"/ui/devices/{wired}/split", data={"interface_id": iface["id"]}, follow_redirects=False)
    assert r.status_code == 303
    devices = {x["mac"]: x for x in client.get("/devices").json()}
    split_off = devices["80:5B:65:CA:63:3A"]
    assert split_off["ip"] == "192.168.1.17" and split_off["vendor"] == "LG Innotek"
    assert devices["7C:64:6C:6C:2E:3E"]["interfaces"] == []  # back to a plain device
    # You said they're separate: no suggestion to merge them again.
    assert devices["7C:64:6C:6C:2E:3E"]["possibly_same_as"] == []



def test_primary_interface_cannot_be_split(client, tvs):
    wired, wifi, _ = tvs
    _merge(client, wired, wifi)
    d = client.get(f"/devices/{wired}").json()
    own = next(i for i in d["interfaces"] if i["primary"])
    r = client.post(f"/ui/devices/{wired}/split", data={"interface_id": own["id"]}, follow_redirects=False)
    assert r.status_code == 409


def test_deleting_a_merged_device_deletes_its_interfaces(client, tvs):
    wired, wifi, _ = tvs
    _merge(client, wired, wifi)
    r = client.post(f"/ui/devices/{wired}/delete", data={"next": "/ui/devices"}, follow_redirects=False)
    assert r.status_code == 303
    with client.app.state.SessionLocal() as db:
        assert db.query(Interface).count() == 0


# --- Rachio: SDK default hostnames ---------------------------------------------------

def test_sdk_default_names():
    assert main._is_sdk_default("WICED-hap-C01148")
    assert main._is_sdk_default("ESP_3A4B5C")
    assert main._is_sdk_default("espressif")
    assert not main._is_sdk_default("Rachio-C01148")
    assert not main._is_sdk_default("Espresso-Machine")
    assert not main._is_sdk_default(None)


def test_scan_names_rachio_after_its_homekit_name(monkeypatch, client):
    host = ScanHost(ip="192.168.1.167", hostname="Rachio-C01148.lan", mac="AA:BB:CC:11:48:00", vendor="Murata Manufacturing")
    srv = [{"service_type": "_hap._tcp.local.", "instance": "Rachio-C01148._hap._tcp.local.",
            "target": "WICED-hap-C01148", "port": 80, "txt": {}}]
    mdns = {"192.168.1.167": {"hostname": None, "service_types": [], "instances": [srv[0]["instance"]],
                              "srv": srv, "txt": {}, "best_name": main._pick_best_name("WICED-hap-C01148", [srv[0]["instance"]])}}
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: [host])
    monkeypatch.setattr("app.main.collect_mdns_signals", lambda timeout_seconds=6: mdns)
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200
    d = client.get("/devices").json()[0]
    assert d["display_name"] == "Rachio-C01148"


def test_startup_repairs_sdk_default_names(app):
    SessionLocal = app.state.SessionLocal
    with SessionLocal() as db:
        db.add(Device(mac="AA:BB:CC:11:48:00", vendor="Murata Manufacturing", hostname="Rachio-C01148.lan",
                      display_name="WICED-hap-C01148", friendly_name="WICED-hap-C01148", mdns_name="WICED-hap-C01148",
                      device_name="Rachio-C01148", mdns_instances=["Rachio-C01148._hap._tcp.local."]))
        db.commit()
    main._fill_vendors_and_fix_names(SessionLocal)
    with SessionLocal() as db:
        d = db.query(Device).one()
        assert (d.display_name, d.friendly_name, d.mdns_name) == ("Rachio-C01148",) * 3


def test_cast_groups_and_flags_are_not_identifiers():
    group = {"service_type": "_googlecast._tcp.local.",
             "instance": "Google-Cast-Group-206BCAB2B1294683A1A27953A793DFB4._googlecast._tcp.local."}
    flag = {"service_type": "_companion-link._tcp.local.", "instance": "Dawn’s iMac._companion-link._tcp.local.",
            "txt": {"rpMac": "0"}}
    a = Device(id=1, mdns_srv=[group, flag])
    b = Device(id=2, mdns_srv=[group, dict(flag, instance="Kitchen iPad._companion-link._tcp.local.")])
    assert merge.candidates([a, b]) == {}
