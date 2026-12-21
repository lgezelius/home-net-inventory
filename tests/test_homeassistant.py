import pytest

import app.main as main
from app import homeassistant as ha
from app import vendors
from app.models import Device
from app.scanner import ScanHost

HA_IP = "192.168.1.11"
HA_MAC = "BC:24:11:1A:D0:91"


def _srv():
    # What a Home Assistant OS host announces (from a real one, IDs changed).
    def e(st, inst, target, port, txt=None):
        return {"service_type": st, "instance": inst, "target": target, "port": port, "txt": txt or {}}

    return [
        # The add-on announces twice; only one record carries TXT.
        e("_esphomebuilder._tcp.local.", "5c53de3b-esphome._esphomebuilder._tcp.local.", "5c53de3b-esphome-abcd", 6052),
        e("_esphomebuilder._tcp.local.", "esphome-builder-abcd._esphomebuilder._tcp.local.", "5c53de3b-esphome-abcd", 6052,
          {"esphome_version": "2026.12.1", "ha_addon": "1"}),
        e("_hap._tcp.local.", "HASS Bridge 81EC2A._hap._tcp.local.", "c547ab2c32694bfc848bee2e091c2bd2-hap", 21064,
          {"md": "HASS Bridge"}),
        e("_home-assistant._tcp.local.", "Home._home-assistant._tcp.local.", None, 8123,
          {"location_name": "Home", "version": "2026.12.3", "internal_url": "http://192.168.1.11:8123"}),
        e("_matter._tcp.local.", "9F2910D336C0C4B8-000000000001B669._matter._tcp.local.", "BC24111AD0910000", 52406, {"T": "6"}),
        e("_orb._tcp.local.", "d4953696-orb-homeassistant xjvyw._orb._tcp.local.", "d4953696-orb-homeassistant-xjvyw", 7443,
          {"v": "v1.7.2"}),
        e("_touch-remote._tcp.local.", "0000000000000000000000000000003232235787._touch-remote._tcp.local.", None, 55509),
        e("_workstation._tcp.local.", "homeassistant [a44197f94fa045569f4014260a0b8bc1]._workstation._tcp.local.",
          "homeassistant", 0),
    ]


# --- recognizing add-on hostnames ---------------------------------------------

@pytest.mark.parametrize("name", [
    "d4953696-orb-homeassistant-xjvyw",
    "d4953696-orb-homeassistant xjvyw",
    "5c53de3b-esphome-abcd",
    "core-mosquitto",
    "c547ab2c32694bfc848bee2e091c2bd2-hap",
    "d4953696-orb-homeassistant-xjvyw.local.",
])
def test_addon_hosts(name):
    assert ha.is_addon_host(name)


@pytest.mark.parametrize("name", [
    "homeassistant", "homeassistant.lan", "Larrys-iPhone", "orb-sensor-5r9jc", "pi.hole",
    "Dawns-iMac", "HP28C5C8CE4B6C", None, "",
])
def test_not_addon_hosts(name):
    assert not ha.is_addon_host(name)


def test_best_name_skips_addons():
    insts = ["d4953696-orb-homeassistant xjvyw._orb._tcp.local.", "HASS Bridge 81EC2A._hap._tcp.local."]
    assert main._pick_best_name("d4953696-orb-homeassistant-xjvyw", insts) == "HASS Bridge 81EC2A"
    assert main._pick_best_name("homeassistant", insts) == "homeassistant"


# --- detection -----------------------------------------------------------------

def test_detect_home_assistant():
    info = ha.detect(_srv())
    assert info["version"] == "2026.12.3"
    assert info["location_name"] == "Home"
    assert info["url"] == "http://192.168.1.11:8123"
    assert info["os"] == "Home Assistant OS"
    assert info["hostname"] == "homeassistant"
    addons = {a["name"]: a for a in info["addons"]}
    assert set(addons) == {"ESPHome Device Builder", "Orb", "Matter Server"}
    assert addons["ESPHome Device Builder"]["version"] == "2026.12.1"
    assert addons["Orb"]["version"] == "v1.7.2"
    integrations = {i["name"]: i for i in info["integrations"]}
    assert set(integrations) == {"HomeKit Bridge", "Apple TV"}
    assert integrations["Apple TV"]["likely"] is True
    assert info["matter_controller"] is True
    assert ha.summary(info) == "Home Assistant 2026.12.3"


def test_detect_addons_from_ports():
    fp = {"ports": [{"port": 1883}, {"port": 10200}, {"port": 10300}, {"port": 3493},
                    {"port": 1880, "tls": False, "title": "Node-RED"}, {"port": 22}]}
    addons = {a["name"]: a for a in ha.detect(_srv(), fp)["addons"]}
    assert addons["Mosquitto broker (MQTT)"]["likely"] is True
    assert "port 1883" in addons["Mosquitto broker (MQTT)"]["reason"]
    assert {"Piper (text-to-speech)", "Whisper (speech-to-text)", "Network UPS Tools"} <= set(addons)
    assert addons["Node-RED"]["likely"] is False


def test_not_home_assistant():
    assert ha.detect([{"service_type": "_airplay._tcp.local.", "txt": {}}]) is None
    assert ha.detect(None) is None
    assert ha.summary(None) is None


# --- VMs -------------------------------------------------------------------------

def test_virtual_platform():
    assert vendors.virtual_platform("BC:24:11:1A:D0:91") == "Proxmox VE"
    assert vendors.virtual_platform("52:54:00:12:34:56") == "QEMU/KVM"
    assert vendors.virtual_platform("00:0C:29:00:00:01") == "VMware"
    assert vendors.virtual_platform("A8:B8:E0:03:2C:66") is None
    assert vendors.virtual_platform(None) is None


# --- scan, startup repair and pages ---------------------------------------------

def _scan_ha(monkeypatch, client, mdns_hostname="d4953696-orb-homeassistant-xjvyw"):
    hosts = [ScanHost(ip=HA_IP, hostname="homeassistant.lan", mac=HA_MAC, vendor="Proxmox Server Solutions GmbH")]
    mdns = {HA_IP: {
        "hostname": mdns_hostname,
        "service_types": [], "instances": [e["instance"] for e in _srv()],
        "srv": _srv(), "txt": {"md": "HASS Bridge", "version": "2026.12.3"},
        "best_name": mdns_hostname,
    }}
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: hosts)
    monkeypatch.setattr("app.main.collect_mdns_signals", lambda timeout_seconds=6: mdns)
    monkeypatch.setattr(main.settings, "scan_cidrs", "192.168.1.0/24")
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200
    return next(d for d in client.get("/devices").json() if d["ip"] == HA_IP)


def test_scan_names_home_assistant_after_itself(monkeypatch, client):
    d = _scan_ha(monkeypatch, client)
    assert d["display_name"] == "homeassistant.lan"
    assert d["device_name"] == "Home Assistant"
    assert d["friendly_name"] is None
    assert d["mdns_name"] == "homeassistant"
    assert d["software"] == "Home Assistant 2026.12.3"
    assert d["virtual_machine"]["platform"] == "Proxmox VE"
    assert d["virtual_machine"]["host"] is None  # no Proxmox node found yet


def test_startup_repairs_add_on_names(app):
    SessionLocal = app.state.SessionLocal
    with SessionLocal() as db:
        db.add(Device(mac=HA_MAC, ip=HA_IP, hostname="homeassistant.lan", mdns_srv=_srv(),
                      display_name="d4953696-orb-homeassistant-xjvyw",
                      friendly_name="d4953696-orb-homeassistant-xjvyw",
                      mdns_name="c547ab2c32694bfc848bee2e091c2bd2-hap", device_name="HASS Bridge"))
        db.commit()
    main._fill_vendors_and_fix_names(SessionLocal)
    with SessionLocal() as db:
        d = db.query(Device).one()
        assert (d.display_name, d.friendly_name, d.mdns_name, d.device_name) == (
            "homeassistant.lan", None, "homeassistant", "Home Assistant")


def test_pages_show_home_assistant_and_vm_host(monkeypatch, client):
    from tests.test_fingerprint import PROXMOX

    with client.app.state.SessionLocal() as db:
        db.add(Device(mac="A8:B8:E0:03:2C:66", ip="192.168.1.2", hostname="f3.lan", display_name="f3.lan",
                      fingerprint=PROXMOX))
        db.commit()
    d = _scan_ha(monkeypatch, client)
    assert d["virtual_machine"]["host"] == "f3"

    page = client.get(f"/ui/devices/{d['id']}").text
    assert ">Home Assistant</h2>" in page
    assert "2026.12.3" in page
    assert "ESPHome Device Builder" in page and "HomeKit Bridge" in page
    assert "Proxmox VE guest (VM or container), likely on f3" in page
    assert "Home Assistant&#39;s Matter controller" in page or "Home Assistant's Matter controller" in page

    listing = client.get("/ui/devices").text
    assert "Guest · Proxmox VE on f3" in listing
    assert "Home Assistant 2026.12.3" in listing


def test_home_assistant_hosts_get_add_on_ports_probed(monkeypatch, client):
    calls = []

    def fake_probe(ips, ports=None, workers=32, extra_ports=None, check_only=frozenset()):
        calls.append((list(ips), extra_ports, set(check_only)))
        return {ip: {"probed_at": "t", "ip": ip, "ports": []} for ip in ips}

    monkeypatch.setattr("app.fingerprint.probe_hosts", fake_probe)
    _scan_ha(monkeypatch, client)
    (ips, extra, check_only) = calls[0]
    assert ips == [HA_IP]
    assert set(extra[HA_IP]) == set(ha.ADDON_PORTS)
    assert 1883 in check_only and 6052 not in check_only


def test_mac_that_also_runs_home_assistant_keeps_its_name(app):
    srv = [
        {"service_type": "_home-assistant._tcp.local.", "instance": "Home-2._home-assistant._tcp.local.",
         "target": None, "port": 8123, "txt": {}},
        {"service_type": "_matter._tcp.local.", "instance": "FF7503B92DC3315B-000000000001B669._matter._tcp.local.",
         "target": "000C2960AC940000", "port": 41221, "txt": {}},
    ]
    info = ha.detect(srv)
    assert info["os"] is None  # a Matter controller alone says nothing about add-ons
    assert [a["name"] for a in info["addons"]] == ["Matter Server"]

    SessionLocal = app.state.SessionLocal
    with SessionLocal() as db:
        db.add(Device(mac="AA:BB:CC:00:00:45", ip="192.168.1.224", hostname="Larrys-MacBook-Pro-14.lan",
                      mdns_srv=srv, display_name="Larrys-MacBook-Pro-14.lan", device_name="MacBookPro18,3",
                      mdns_name="Larrys-MacBook-Pro-14"))
        db.commit()
    main._fill_vendors_and_fix_names(SessionLocal)
    with SessionLocal() as db:
        d = db.query(Device).one()
        # Named as an Apple device (rebuilt from its hostname here), never "Home Assistant".
        assert (d.display_name, d.device_name, d.mdns_name) == (
            "Larry's MacBook Pro 14", "MacBookPro18,3", "Larrys-MacBook-Pro-14")


def test_names_stay_put_when_workstation_record_is_missed(monkeypatch, client):
    """Seen in prod: a scan that misses _workstation named the host after ESPHome's record."""
    srv = [e for e in _srv() if e["service_type"] != "_workstation._tcp.local."]
    srv.append({"service_type": "_esphomebuilder._tcp.local.",
                "instance": "esphome-builder-djzbisau._esphomebuilder._tcp.local.",
                "target": "esphome-builder-djzbisau", "port": 6052, "txt": {"ha_addon": "1"}})
    hosts = [ScanHost(ip=HA_IP, hostname="homeassistant.lan", mac=HA_MAC, vendor=None)]
    best = "esphome builder djzbisau. esphomebuilder. tcp.local"
    mdns = {HA_IP: {"hostname": "BC24111AD0910000", "service_types": [],
                    "instances": [e["instance"] for e in srv], "srv": srv, "txt": {}, "best_name": best}}
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: hosts)
    monkeypatch.setattr("app.main.collect_mdns_signals", lambda timeout_seconds=6: mdns)
    monkeypatch.setattr(main.settings, "scan_cidrs", "192.168.1.0/24")
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200
    d = client.get("/devices").json()[0]
    assert (d["display_name"], d["friendly_name"], d["device_name"]) == ("homeassistant.lan", None, "Home Assistant")


def test_startup_repairs_esphome_name(app):
    SessionLocal = app.state.SessionLocal
    bad = "esphome builder djzbisau. esphomebuilder. tcp.local"
    with SessionLocal() as db:
        db.add(Device(mac=HA_MAC, ip=HA_IP, hostname="homeassistant.lan", mdns_srv=_srv(),
                      display_name=bad, friendly_name=bad, mdns_name="homeassistant", device_name="Home Assistant"))
        db.commit()
    main._fill_vendors_and_fix_names(SessionLocal)
    with SessionLocal() as db:
        d = db.query(Device).one()
        assert (d.display_name, d.friendly_name) == ("homeassistant.lan", None)


def test_guest_kind():
    assert vendors.guest_kind("Proxmox VE") == "VM or container"
    assert vendors.guest_kind("Xen or LXD/Incus") == "VM or container"
    assert vendors.guest_kind("VMware") == "VM"
    assert vendors.guest_kind(None) is None
