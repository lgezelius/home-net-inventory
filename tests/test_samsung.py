import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import app.main as main
from app import fingerprint, samsung
from app.models import Device
from app.scanner import ScanHost

API = {"device": {"name": "Samsung The Frame 43", "modelName": "QN43LS03BDFXZA", "model": "22_PONTUSM_FTV",
                  "type": "Samsung SmartTV", "OS": "Tizen", "resolution": "3840x2160", "FrameTVSupport": "true",
                  "ssid": "34:98:b5:b4:b1:ce", "wifiMac": "B0:E4:5C:7A:BC:E2", "duid": "uuid:x"},
       "name": "Samsung The Frame 43", "type": "Samsung SmartTV"}

AIRPLAY = {"service_type": "_airplay._tcp.local.", "instance": "Samsung The Frame 43._airplay._tcp.local.",
           "target": "Samsung", "port": 7000, "txt": {"model": "LS03B", "manufacturer": "Samsung"}}


@pytest.mark.parametrize("code, expected", [
    ("QN43LS03BDFXZA", "Samsung The Frame 43-inch (2022)"),
    ("LS03B", "Samsung The Frame (2022)"),
    ("QN65QN90BAFXZA", "Samsung Neo QLED QN90B 65-inch (2022)"),
    ("QN65Q80BAFXZA", "Samsung QLED Q80B 65-inch (2022)"),
    ("QN65S90CAFXZA", "Samsung OLED S90C 65-inch (2023)"),
    ("UN55TU7000FXZA", "Samsung Crystal UHD TU7000 55-inch (2020)"),
    ("OLED65C2AUA", None),
    ("", None),
    (None, None),
])
def test_model_name(code, expected):
    assert samsung.model_name(code) == expected


def test_api_info_keeps_only_listed_fields():
    info = samsung.api_info(API)
    assert info["name"] == "Samsung The Frame 43" and info["modelName"] == "QN43LS03BDFXZA"
    assert "ssid" not in info and "wifiMac" not in info and "duid" not in info
    assert samsung.api_info({"something": "else"}) is None
    assert samsung.api_info(None) is None


class _Api(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/api/v2/":
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(API).encode())

    def log_message(self, *a):
        pass


def test_http_get_reads_samsung_api():
    srv = HTTPServer(("127.0.0.1", 0), _Api)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        rec = fingerprint._http_get("127.0.0.1", srv.server_address[1], False, samsung.API_PATH, want_json=True)
    finally:
        srv.shutdown()
        srv.server_close()
    assert rec["samsung"]["modelName"] == "QN43LS03BDFXZA"
    ident = fingerprint.identify({"ports": [{"port": 8001, **rec}]})
    assert ident["products"][0]["name"] == "Samsung Smart TV"
    assert ident["products"][0]["detail"] == "Tizen, 3840x2160"
    assert "device-info API" in ident["products"][0]["reason"]


def test_scan_names_tv_by_airplay_and_fingerprint_adds_model(monkeypatch, client):
    host = ScanHost(ip="192.168.1.19", hostname="Samsung.lan", mac="B0:E4:5C:7A:BC:E2", vendor="Samsung Electronics")
    mdns = {"192.168.1.19": {"hostname": "Samsung", "service_types": [], "instances": [AIRPLAY["instance"]],
                             "srv": [AIRPLAY], "txt": {"model": "LS03B"}, "best_name": "Samsung"}}
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: [host])
    monkeypatch.setattr("app.main.collect_mdns_signals", lambda timeout_seconds=6: mdns)
    monkeypatch.setattr(main.settings, "scan_cidrs", "192.168.1.0/24")
    monkeypatch.setattr(
        "app.fingerprint.probe_hosts",
        lambda ips, **kw: {ip: {"probed_at": "t", "ip": ip, "ports": [
            {"port": 8001, "tls": False, "status": 200, "path": "/api/v2/", "samsung": samsung.api_info(API)}]} for ip in ips},
    )
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200
    d = client.get("/devices").json()[0]
    assert d["display_name"] == "Samsung The Frame 43"
    assert d["device_name"] == "QN43LS03BDFXZA"
    assert d["model_name"] == "Samsung The Frame 43-inch (2022)"
    assert d["software"] == "Samsung Smart TV (Tizen, 3840x2160)"
    assert "Samsung The Frame 43-inch (2022)" in client.get("/ui/devices").text


def test_startup_renames_tv_and_leaves_lg_alone(app):
    SessionLocal = app.state.SessionLocal
    lg_airplay = {"service_type": "_airplay._tcp.local.", "instance": "Living Room TV._airplay._tcp.local.",
                  "target": "LGwebOSTV", "port": 7000, "txt": {}}
    with SessionLocal() as db:
        db.add(Device(mac="B0:E4:5C:7A:BC:E2", vendor="Samsung Electronics", hostname="Samsung.lan",
                      mdns_srv=[AIRPLAY], display_name="Samsung", friendly_name="Samsung", device_name="LS03B"))
        db.add(Device(mac="AA:BB:CC:00:00:12", vendor="LG Electronics", mdns_srv=[lg_airplay],
                      display_name="Living Room TV", friendly_name="Living Room TV", device_name="OLED65C2AUA"))
        db.commit()
    main._fill_vendors_and_fix_names(SessionLocal)
    with SessionLocal() as db:
        tv, lg = db.query(Device).order_by(Device.id).all()
        assert (tv.display_name, tv.device_name) == ("Samsung The Frame 43", "LS03B")
        assert (lg.display_name, lg.device_name) == ("Living Room TV", "OLED65C2AUA")
