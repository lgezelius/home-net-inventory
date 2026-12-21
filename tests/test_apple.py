import pytest

import app.main as main
from app import apple
from app.models import Device
from app.scanner import ScanHost


def e(st, inst, txt=None, ephemeral=False):
    return {"service_type": st, "instance": f"{inst}.{st}", "target": "x", "port": 1, "txt": txt or {}, "ephemeral": ephemeral}


def test_name_from_services_prefers_owner_names():
    srv = [
        e("_orb._tcp.local.", "Larrys-MacBook-Pro-14.lan 6tgug"),
        e("_raop._tcp.local.", "EEE0F323900F@Larry's MacBook Pro 14", {"am": "MacBookPro18,3"}),
        e("_airplay._tcp.local.", "Larry's MacBook Pro 14", {"model": "MacBookPro18,3"}),
        e("_hscp._tcp.local.", "Larry’s Library_Music"),
    ]
    assert apple.name_from_services(srv) == "Larry's MacBook Pro 14"
    assert apple.identifier_from_services(srv) == "MacBookPro18,3"


def test_curly_apostrophes_and_conflict_suffixes():
    srv = [e("_companion-link._tcp.local.", "Larry’s iPad (3)"), e("_companion-link._tcp.local.", "Larry’s iPad")]
    assert apple.name_from_services(srv) == "Larry's iPad"
    assert apple.name_from_services([e("_companion-link._tcp.local.", "Larry’s iPad (3)")]) == "Larry's iPad"


def test_raop_name_after_at_sign_and_ephemeral_skipped():
    assert apple.name_from_services([e("_raop._tcp.local.", "96BE0D4B8658@Larry’s Office")]) == "Larry's Office"
    assert apple.name_from_services([e("_companion-link._tcp.local.", "1AB05C70", ephemeral=True)]) is None
    assert apple.name_from_services(None) is None


@pytest.mark.parametrize("host, expected", [
    ("Larrys-Apple-Watch.lan", "Larry's Apple Watch"),
    ("Larrys-iPhone-16-Pro", "Larry's iPhone 16 Pro"),
    ("Evan-Overstreets-iPhone-2", "Evan Overstreet's iPhone 2"),
    ("Nuthatch-Watch.lan", "Nuthatch Watch"),
    ("Evans-Air.lan", "Evans Air"),  # not followed by a product word: left alone
    ("Watch.lan", "Watch"),
    ("Sucia", "Sucia"),
    (None, None),
])
def test_name_from_hostname(host, expected):
    assert apple.name_from_hostname(host) == expected


@pytest.mark.parametrize("ident, expected", [
    ("MacBookPro18,3", "MacBook Pro 14-inch (M1 Pro, 2021)"),
    ("Mac14,2", "MacBook Air 13-inch (M2, 2022)"),
    ("iMac20,1", "iMac 27-inch (Retina 5K, 2020)"),
    ("MacBookAir10,1", "MacBook Air (M1, 2020)"),
    ("AudioAccessory5,1", "HomePod mini"),
    ("AppleTV3,1", "Apple TV (3rd generation)"),
    ("iPhone17,1", "iPhone 16 Pro"),
    ("MacBookPro99,1", "MacBook Pro"),  # unknown model: its family
    ("Mac99,9", "Mac"),
    ("Larrys-iPad-3", None),
    (None, None),
])
def test_model_name(ident, expected):
    assert apple.model_name(ident) == expected


def test_scan_names_iphone_from_rdlink(monkeypatch, client):
    host = ScanHost(ip="192.168.1.50", hostname="iPhone.lan", mac="12:E6:94:47:88:73", vendor=None)
    srv = [
        {"service_type": "_rdlink._tcp.local.", "instance": "Larry's iPhone 16 Pro._rdlink._tcp.local.",
         "target": "Larrys-iPhone-16-Pro", "port": 1, "txt": {}},
        {"service_type": "_orb._tcp.local.", "instance": "localhost j75vz._orb._tcp.local.",
         "target": "localhost-j75vz", "port": 7443, "txt": {}},
    ]
    mdns = {"192.168.1.50": {"hostname": "Larrys-iPhone-16-Pro", "service_types": [],
                             "instances": [x["instance"] for x in srv], "srv": srv, "txt": {},
                             "best_name": "Larrys-iPhone-16-Pro"}}
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: [host])
    monkeypatch.setattr("app.main.collect_mdns_signals", lambda timeout_seconds=6: mdns)
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200
    d = client.get("/devices").json()[0]
    assert d["display_name"] == "Larry's iPhone 16 Pro"
    assert d["friendly_name"] == "Larry's iPhone 16 Pro"
    assert d["device_name"] is None  # no model announced; the hostname isn't a model


def test_startup_renames_macbook_and_shows_model(app, client):
    srv = [
        {"service_type": "_airplay._tcp.local.", "instance": "Larry's MacBook Pro 14._airplay._tcp.local.",
         "target": "Larrys-MacBook-Pro-14", "port": 7000, "txt": {"model": "MacBookPro18,3"}},
        {"service_type": "_orb._tcp.local.", "instance": "Larrys-MacBook-Pro-14.lan 6tgug._orb._tcp.local.",
         "target": "Larrys-MacBook-Pro-14.lan-6tgug", "port": 7443, "txt": {}},
    ]
    SessionLocal = app.state.SessionLocal
    with SessionLocal() as db:
        db.add(Device(mac="C2:F2:3E:29:F4:66", ip="192.168.1.224", hostname="Larrys-MacBook-Pro-14.lan",
                      mdns_srv=srv, display_name="Larrys-MacBook-Pro-14.lan-6tgug",
                      friendly_name="Larrys-MacBook-Pro-14.lan-6tgug", device_name="MacBookPro18,3"))
        db.commit()
    main._fill_vendors_and_fix_names(SessionLocal)
    d = client.get("/devices").json()[0]
    assert (d["display_name"], d["friendly_name"]) == ("Larry's MacBook Pro 14", "Larry's MacBook Pro 14")
    assert d["model_name"] == "MacBook Pro 14-inch (M1 Pro, 2021)"
    page = client.get(f"/ui/devices/{d['id']}").text
    assert "MacBook Pro 14-inch (M1 Pro, 2021)" in page and "MacBookPro18,3" in page
    assert "MacBook Pro 14-inch (M1 Pro, 2021)" in client.get("/ui/devices").text


def test_non_apple_devices_are_untouched(app):
    SessionLocal = app.state.SessionLocal
    with SessionLocal() as db:
        db.add(Device(mac="28:C5:C8:CE:4B:6D", vendor="HP", hostname="HPICE4B6C.lan",
                      display_name="HP OfficeJet Pro 9130e Series", device_name="HP OfficeJet Pro 9130e Series"))
        db.commit()
    main._fill_vendors_and_fix_names(SessionLocal)
    with SessionLocal() as db:
        d = db.query(Device).one()
        assert (d.display_name, d.device_name) == ("HP OfficeJet Pro 9130e Series", "HP OfficeJet Pro 9130e Series")
