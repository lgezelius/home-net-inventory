from app.manufacturer import infer, likely_manufacturer
from app.models import Device


def _e(stype, txt=None, **kw):
    return {"service_type": stype, "instance": f"x.{stype}", "txt": txt or {}, **kw}


def test_explicit_manufacturer_in_txt_wins():
    g = infer({"mdns_srv": [_e("_airplay._tcp.local.", {"manufacturer": "Samsung", "model": "LS03B"})]})
    assert g["name"] == "Samsung" and g["strength"] == "strong"
    g = infer({"mdns_srv": [_e("_ipp._tcp.local.", {"usb_MFG": "HP", "ty": "HP OfficeJet Pro 9130e Series"})]})
    assert g["name"] == "HP"


def test_matter_vendor():
    g = infer({"mdns_srv": [_e("_matterc._udp.local.", subtypes=["_V4488", "_T256"])]})
    assert g == {"name": "TP-Link", "reason": "Matter vendor ID 4488", "strength": "strong"}


def test_apple_model_identifier():
    assert infer({"mdns_srv": [_e("_airplay._tcp.local.", {"model": "iMac20,1"})]})["reason"] == "Apple model iMac20,1"
    assert infer({"mdns_srv": [_e("_companion-link._tcp.local.", {"rpMd": "AudioAccessory5,1"})]})["name"] == "Apple"
    # Third-party AirPlay models don't count.
    assert infer({"mdns_srv": [_e("_airplay._tcp.local.", {"model": "LS03B"})]}) is None


def test_apple_only_services_but_not_airplay():
    g = infer({"mdns_service_types": ["_companion-link._tcp.local.", "_asquic._udp.local."]})
    assert g["name"] == "Apple" and g["reason"] == "Apple-only services: Apple QUIC, Companion Link"
    assert infer({"mdns_service_types": ["_airplay._tcp.local.", "_raop._tcp.local.", "_hap._tcp.local."]}) is None


def test_google_cast_model_but_not_third_party_cast():
    assert infer({"mdns_srv": [_e("_googlecast._tcp.local.", {"md": "Google Home Mini"})]})["name"] == "Google"
    assert infer({"mdns_srv": [_e("_googlecast._tcp.local.", {"md": "D32f-F1"})]}) is None  # Vizio TV


def test_name_hints_are_weak():
    g = infer({"hostname": "Nuthatch-Watch.lan"})
    assert g["name"] == "Apple" and g["strength"] == "weak"
    assert infer({"hostname": "Galaxy-Watch5.lan"})["name"] == "Samsung"
    assert infer({"hostname": "LGwebOSTV.lan"})["name"] == "LG"
    assert infer({"hostname": "Stopwatch-Pi.lan"}) is None
    assert infer({"hostname": "EP25-73AE.lan"}) is None


def test_only_shown_when_it_adds_to_the_mac_vendor():
    apple = {"mdns_service_types": ["_companion-link._tcp.local."]}
    assert likely_manufacturer({**apple, "vendor": None})["name"] == "Apple"
    assert likely_manufacturer({**apple, "vendor": "Apple"}) is None
    assert likely_manufacturer({"vendor": "Samsung Electronics", "mdns_srv": [
        _e("_airplay._tcp.local.", {"manufacturer": "Samsung"})]}) is None
    assert likely_manufacturer({"vendor": "Arcadyan", "hostname": "LGwebOSTV.lan"})["name"] == "LG"


def test_shown_in_list_and_detail(client):
    db = client.app.state.SessionLocal()
    try:
        d = Device(mac="FE:1D:5B:E2:D8:66", hostname="Nuthatch-Watch.lan", display_name="Nuthatch-Watch.lan")
        db.add(d)
        db.commit()
        device_id = d.id
    finally:
        db.close()
    assert client.get(f"/devices/{device_id}").json()["likely_manufacturer"]["name"] == "Apple"
    listing = client.get("/ui/devices").text
    assert 'Apple <span class="text-xs not-italic text-slate-500">(likely)</span>' in listing
    detail = client.get(f"/ui/devices/{device_id}").text
    assert "Likely manufacturer" in detail
    assert "From the name “Nuthatch-Watch.lan” (weak signal)" in detail
    assert "Randomized MACs have no registered vendor" in detail
