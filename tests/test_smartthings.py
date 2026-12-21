import app.main as main
from app import smartthings
from app.models import Device
from app.scanner import ScanHost

SRV = [
    {"service_type": "_matter._tcp.local.", "instance": "87DA5599F13F9A3E-19B07C0B5D163950._matter._tcp.local.",
     "target": "hubv2-024fd5b000002fce6", "port": 40897, "txt": {"T": "6"}},
    {"service_type": "_smartthings-hedge._tcp.local.",
     "instance": "hub-78b19140b1204179bccd00ba2ebc6508._smartthings-hedge._tcp.local.",
     "target": "hub-78b19140b1204179bccd00ba2ebc6508", "port": 8766, "txt": {"txtvers": "1", "feat": "ctrl"}},
    {"service_type": "_smartthings._tcp.local.", "instance": "24FD5B000002FCE6._smartthings._tcp.local.",
     "target": "hubv2-024fd5b000002fce6", "port": 8081, "txt": {"path": "/", "id": "24FD5B000002FCE6", "type": "hubv2"}},
]
HUB_ID = "78b19140-b120-4179-bccd-00ba2ebc6508"


def test_detect():
    assert smartthings.detect(SRV) == {
        "model": "SmartThings Hub v2", "type": "hubv2", "hub_id": HUB_ID, "eui": "24FD5B000002FCE6"}
    assert smartthings.detect([{"service_type": "_airplay._tcp.local."}]) is None
    assert smartthings.detect([SRV[2] | {"txt": {"type": "hubv9"}}])["model"] == "SmartThings Hub (hubv9)"


def test_hub_id_is_not_a_name():
    assert main._is_id_like("hub-78b19140b1204179bccd00ba2ebc6508")
    assert not main._is_id_like("Home Hub")


def test_scan_names_hub_by_model_and_shows_ids(monkeypatch, client):
    host = ScanHost(ip="192.168.1.20", hostname="hubv2-024fd5b000002fce6.lan", mac="24:FD:5B:02:FC:C2", vendor="SmartThings")
    name = "hub-78b19140b1204179bccd00ba2ebc6508"
    mdns = {"192.168.1.20": {"hostname": name, "service_types": [], "instances": [e["instance"] for e in SRV],
                             "srv": SRV, "txt": {}, "best_name": name}}
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: [host])
    monkeypatch.setattr("app.main.collect_mdns_signals", lambda timeout_seconds=6: mdns)
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200
    d = client.get("/devices").json()[0]
    assert (d["display_name"], d["device_name"], d["friendly_name"]) == ("SmartThings Hub v2", "SmartThings Hub v2", None)

    page = client.get(f"/ui/devices/{d['id']}").text
    assert HUB_ID in page and "Hub EUI" in page and "24FD5B000002FCE6" in page
    assert "the SmartThings hub&#39;s Matter controller" in page or "the SmartThings hub's Matter controller" in page


def test_startup_repairs_hub_name(app):
    SessionLocal = app.state.SessionLocal
    name = "hub-78b19140b1204179bccd00ba2ebc6508"
    with SessionLocal() as db:
        db.add(Device(mac="24:FD:5B:02:FC:C2", vendor="SmartThings", hostname="hubv2-024fd5b000002fce6.lan",
                      mdns_srv=SRV, display_name=name, friendly_name=name, device_name=name, mdns_name=name))
        db.commit()
    main._fill_vendors_and_fix_names(SessionLocal)
    with SessionLocal() as db:
        d = db.query(Device).one()
        assert (d.display_name, d.device_name, d.friendly_name) == ("SmartThings Hub v2", "SmartThings Hub v2", None)
