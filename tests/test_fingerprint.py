import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from sqlalchemy import create_engine, text

import app.main as main
from app import fingerprint
from app.db import add_missing_columns
from app.models import Device
from app.scanner import ScanHost

PROXMOX = {
    "probed_at": "2026-12-21T00:00:00+00:00",
    "ip": "192.168.1.2",
    "ports": [
        {"port": 22, "banner": "SSH-2.0-OpenSSH_10.0p2 Debian-7"},
        {
            "port": 8006, "tls": True, "status": 200, "path": "/",
            "server": "pve-api-daemon/3.0", "title": "f3 - Proxmox Virtual Environment",
            "cert": {
                "subject": {"organizationalUnitName": "PVE Cluster Node", "organizationName": "Proxmox Virtual Environment", "commonName": "f3.local"},
                "issuer": {"commonName": "Proxmox Virtual Environment", "organizationName": "PVE Cluster Manager CA"},
            },
        },
    ],
}


# --- identification ---------------------------------------------------------

def test_identifies_proxmox_with_node_name():
    ident = fingerprint.identify(PROXMOX)
    assert [p["name"] for p in ident["products"]] == ["Proxmox VE"]
    assert ident["products"][0]["detail"] == "node f3"
    assert "8006" in ident["products"][0]["reason"]
    assert ident["os"] == "Debian"
    assert fingerprint.summary(PROXMOX) == "Proxmox VE (node f3)"


def test_identifies_proxmox_from_certificate_alone():
    fp = {"ports": [{"port": 8006, "tls": True, "cert": PROXMOX["ports"][1]["cert"]}]}
    assert fingerprint.summary(fp) == "Proxmox VE (node f3)"


@pytest.mark.parametrize(
    "port, title, expected",
    [
        (8123, "Home Assistant", "Home Assistant"),
        (80, "Pi-hole pihole", "Pi-hole"),
        (80, "OpenWrt - LuCI", "OpenWrt"),
        (3000, "Homepage", "Homepage"),
        (5001, "Synology DiskStation", "Synology DSM"),
        (8000, "Devices · Home Net Inventory", "Home Net Inventory"),
    ],
)
def test_identifies_by_title(port, title, expected):
    fp = {"ports": [{"port": port, "tls": False, "status": 200, "title": title}]}
    assert fingerprint.summary(fp) == expected


def test_openwrt_from_certificate_or_luci_redirect():
    cert = {"subject": {"organizationName": "OpenWrt3136c5e0", "commonName": "OpenWrt"}, "issuer": {}}
    assert fingerprint.summary({"ports": [{"port": 443, "tls": True, "cert": cert}]}) == "OpenWrt"
    assert fingerprint.summary({"ports": [{"port": 80, "tls": False, "location": "cgi-bin/luci/"}]}) == "OpenWrt"


def test_unknown_or_empty_fingerprints():
    assert fingerprint.identify(None) == {"products": [], "os": None, "web_titles": []}
    fp = {"ports": [{"port": 80, "tls": False, "title": "My Router"}, {"port": 22, "banner": "SSH-2.0-dropbear"}]}
    ident = fingerprint.identify(fp)
    assert ident["products"] == []
    assert ident["web_titles"] == ["My Router"]
    assert ident["os"].startswith("Embedded Linux")
    assert fingerprint.summary(fp) is None


def test_same_host_path():
    f = fingerprint._same_host_path
    assert f("/admin/", "10.0.0.5", 80, False) == "/admin/"
    assert f("http://10.0.0.5/x", "10.0.0.5", 80, False) == "/x"
    assert f("https://10.0.0.5/", "10.0.0.5", 80, False) is None  # different scheme/port
    assert f("http://example.com/", "10.0.0.5", 80, False) is None  # other host: never followed


# --- probing (against a local server, no LAN) ---------------------------------

class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = b'<html><head><meta http-equiv="refresh" content="0; URL=cgi-bin/luci/"></head></html>'
        elif self.path == "/cgi-bin/luci/":
            body = b"<html><head><title>OpenWrt - LuCI</title></head></html>"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Server", "uhttpd")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def local_http():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def test_probe_follows_meta_refresh_and_reads_title(local_http):
    rec = fingerprint.probe_port("127.0.0.1", local_http)
    assert rec["tls"] is False
    assert rec["title"] == "OpenWrt - LuCI"
    assert rec["path"] == "/cgi-bin/luci/"
    assert "uhttpd" in rec["server"]


def test_probe_hosts_skips_closed_ports(monkeypatch, local_http):
    # conftest stubs probe_hosts; use the real one here (localhost only).
    monkeypatch.undo()
    res = fingerprint.probe_hosts(["127.0.0.1"], ports=[local_http, 1])
    ports = [p["port"] for p in res["127.0.0.1"]["ports"]]
    assert ports == [local_http]


# --- scheduling in the scan ----------------------------------------------------

@pytest.fixture()
def probe_calls(monkeypatch):
    calls: list[list[str]] = []

    def fake_probe(ips, ports=None, workers=32, **kw):
        calls.append(list(ips))
        return {ip: PROXMOX | {"ip": ip} for ip in ips}

    monkeypatch.setattr("app.fingerprint.probe_hosts", fake_probe)
    monkeypatch.setattr(main.settings, "enable_mdns", False)
    monkeypatch.setattr(
        "app.main.run_nmap_discovery",
        lambda cidr: [ScanHost(ip="192.168.1.2", hostname="f3.lan", mac="A8:B8:E0:03:2C:66", vendor=None)],
    )
    monkeypatch.setattr(main.settings, "scan_cidrs", "192.168.1.0/24")
    return calls


def _scan(client):
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200


def test_new_device_is_fingerprinted_in_the_scan_that_finds_it(client, probe_calls):
    _scan(client)
    assert probe_calls == [["192.168.1.2"]]
    d = client.get("/devices").json()[0]
    assert d["software"] == "Proxmox VE (node f3)"
    assert d["fingerprinted_at"]


def test_fingerprint_is_not_repeated_within_the_interval(client, probe_calls):
    _scan(client)
    _scan(client)
    assert len(probe_calls) == 1


def test_fingerprint_is_refreshed_after_the_interval(client, probe_calls):
    _scan(client)
    with client.app.state.SessionLocal() as db:
        d = db.query(Device).one()
        d.fingerprinted_at = datetime.now(timezone.utc) - timedelta(hours=25)
        db.commit()
    _scan(client)
    assert len(probe_calls) == 2


def test_fingerprinting_can_be_disabled(client, probe_calls, monkeypatch):
    monkeypatch.setattr(main.settings, "enable_fingerprint", False)
    _scan(client)
    assert probe_calls == []


# --- UI ------------------------------------------------------------------------

def test_detail_page_and_probe_now(client, probe_calls):
    _scan(client)
    device_id = client.get("/devices").json()[0]["id"]

    page = client.get(f"/ui/devices/{device_id}").text
    assert "Ports &amp; software" in page
    assert "Proxmox VE (node f3)" in page
    assert "pve-api-daemon/3.0" in page
    assert "PVE Cluster Manager CA" in page

    listing = client.get("/ui/devices").text
    assert "Proxmox VE (node f3)" in listing

    r = client.post(f"/ui/devices/{device_id}/fingerprint", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == f"/ui/devices/{device_id}#fingerprint"
    assert len(probe_calls) == 2  # forced, even though it's fresh

    r = client.post(
        f"/ui/devices/{device_id}/fingerprint",
        headers={"origin": "http://evil.example"},
        follow_redirects=False,
    )
    assert r.status_code == 403


def test_detail_page_before_probing(client):
    with client.app.state.SessionLocal() as db:
        db.add(Device(mac="AA:BB:CC:00:00:01", ip="192.168.1.50"))
        db.commit()
    page = client.get("/ui/devices/1").text
    assert "Not probed yet" in page


def test_root_redirects_to_device_list(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 307
    assert r.headers["location"] == "/ui/devices"


# --- migration -----------------------------------------------------------------

def test_missing_columns_are_added_to_an_existing_database(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE devices (id INTEGER PRIMARY KEY, mac VARCHAR)"))
        conn.execute(text("INSERT INTO devices (mac) VALUES ('AA:BB:CC:00:00:01')"))
    added = add_missing_columns(engine)
    assert "devices.fingerprint" in added
    assert "devices.fingerprinted_at" in added
    assert add_missing_columns(engine) == []
    with engine.connect() as conn:
        assert conn.execute(text("SELECT mac, fingerprint FROM devices")).one() == ("AA:BB:CC:00:00:01", None)
    engine.dispose()


def _cert(org, ou=None):
    subj = {"organizationName": org, "commonName": "x"}
    if ou:
        subj["organizationalUnitName"] = ou
    return {"subject": subj, "issuer": {}}


@pytest.mark.parametrize(
    "rec, expected",
    [
        ({"port": 80, "tls": False, "title": "RBR750P"}, "Netgear Orbi (router RBR750P)"),
        ({"port": 80, "tls": False, "title": "RBS750P"}, "Netgear Orbi (satellite RBS750P)"),
        ({"port": 443, "tls": True, "title": "HP Embedded Web Server"}, "HP Embedded Web Server"),
        ({"port": 8443, "tls": True, "cert": _cert("Google Inc", "Cast TV (Vizio)")}, "Google Cast (Cast TV (Vizio))"),
        ({"port": 5000, "tls": False, "status": 403, "server": "AirTunes/960.13.25"}, "AirPlay receiver"),
        ({"port": 80, "tls": False, "server": "SHIP 2.0"}, "TP-Link Kasa/Tapo"),
    ],
)
def test_identifies_devices(rec, expected):
    assert fingerprint.summary({"ports": [rec]}) == expected


def test_cert_maker():
    fp = lambda org: {"ports": [{"port": 443, "tls": True, "cert": _cert(org)}]}
    assert fingerprint.cert_maker(fp("Rachio")) == ("Rachio", 443)
    assert fingerprint.cert_maker(fp("NetgearFieldDevices")) == ("Netgear", 443)
    assert fingerprint.cert_maker(fp("Google Inc")) == ("Google", 443)
    for software in ("Proxmox Virtual Environment", "OpenWrt3136c5e0", "Internet Widgits Pty Ltd"):
        assert fingerprint.cert_maker(fp(software)) is None
    assert fingerprint.cert_maker(None) is None


def test_likely_manufacturer_from_certificate():
    from app import manufacturer

    device = {
        "vendor": "Cypress Semiconductor",  # the Wi-Fi module, not the product
        "hostname": "WICED-hap-C01148",
        "fingerprint": {"ports": [{"port": 443, "tls": True, "cert": _cert("Rachio")}]},
    }
    guess = manufacturer.likely_manufacturer(device)
    assert guess["name"] == "Rachio"
    assert "certificate" in guess["reason"]
