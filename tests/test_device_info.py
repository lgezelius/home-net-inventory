from app import device_info as di
from app.models import Device
from app.scanner import ScanHost

IPP_TXT = {
    "ty": "HP OfficeJet Pro 9130e Series", "usb_MFG": "HP", "usb_MDL": "OfficeJet Pro 9130e Series",
    "product": "(HP OfficeJet Pro 9130e Series)", "adminurl": "http://HP28C5C8CE4B6C.local./network/advancedSettings/airprint",
    "UUID": "f8e36463-4f8a-4ceb-91f8-b5d645fa7248", "Color": "T", "Duplex": "T", "Fax": "T", "rfo": "ipp/faxout",
    "Scan": "T", "URF": "V1.5,PQ3-4-5", "mopria-certified": "2.2", "PaperMax": "<legal-A4",
    "kind": "envelope,photo,document,postcard",
}
SCAN_TXT = {"ty": "HP OfficeJet Pro 9130e Series", "rs": "eSCL", "is": "platen,adf", "duplex": "T",
            "cs": "color,grayscale,binary", "mopria-certified-scan": "1.5", "usb_MFG": "HP"}


def _printer_srv():
    inst = "HP OfficeJet Pro 9130e Series [CE4B6C]"
    return [
        {"service_type": "_ipp._tcp.local.", "instance": f"{inst}._ipp._tcp.local.", "target": "HP28C5C8CE4B6C",
         "port": 631, "txt": IPP_TXT},
        {"service_type": "_pdl-datastream._tcp.local.", "instance": f"{inst}._pdl-datastream._tcp.local.",
         "target": "HP28C5C8CE4B6C", "port": 9100, "txt": {"ty": "HP OfficeJet Pro 9130 Series"}},
        {"service_type": "_uscan._tcp.local.", "instance": f"{inst}._uscan._tcp.local.", "target": "HP28C5C8CE4B6C",
         "port": 80, "txt": SCAN_TXT},
    ]


def test_model_from_services():
    assert di.model_from_services(_printer_srv()) == "HP OfficeJet Pro 9130e Series"
    assert di.model_from_services([{"service_type": "_ipp._tcp.local.",
                                    "txt": {"usb_MFG": "Brother", "usb_MDL": "HL-L2350DW"}}]) == "Brother HL-L2350DW"
    assert di.model_from_services([{"service_type": "_googlecast._tcp.local.", "txt": {"md": "Google Cast Group"}},
                                   {"service_type": "_googlecast._tcp.local.", "txt": {"md": "Google Home Mini"}}]
                                  ) == "Google Home Mini"
    assert di.model_from_services([{"service_type": "_raop._tcp.local.", "txt": {"md": "0,1,2"}},
                                   {"service_type": "_airplay._tcp.local.", "txt": {"model": "iMac20,1"}}]) == "iMac20,1"
    assert di.model_from_services([]) is None


def test_default_names_and_human_models():
    assert di.is_default_name("HP28C5C8CE4B6C", "28:C5:C8:CE:4B:6C")
    assert di.is_default_name("HP28C5C8CE4B6C", "28:C5:C8:CE:4B:6D")  # the printer's second interface
    assert not di.is_default_name("Dawns-iMac", "0E:EF:D9:28:79:E5")
    assert not di.is_default_name("Kitchen Speaker", "38:8B:59:3E:DD:17")
    assert di.is_human_model("HP OfficeJet Pro 9130e Series")
    assert not di.is_human_model("iMac20,1")


def test_printer_info():
    p = di.printer_info(_printer_srv(), "192.168.1.10")
    assert p["model"] == "HP OfficeJet Pro 9130e Series"
    assert p["features"] == ["Color", "Two-sided printing", "Fax", "Scan (flatbed, document feeder)",
                             "Two-sided scanning"]
    assert p["certifications"] == ["AirPrint", "Mopria 2.2", "Mopria Scan 1.5"]
    assert p["protocols"] == ["IPP", "Raw (port 9100)", "eSCL (AirScan)"]
    assert p["paper"] == "Up to Legal/A4"
    assert p["admin_url"] == "http://192.168.1.10/"
    assert di.printer_info([{"service_type": "_airplay._tcp.local.", "txt": {}}], "1.2.3.4") is None


def test_scan_names_printer_by_model(monkeypatch, client):
    host = ScanHost(ip="192.168.1.10", hostname="HPICE4B6C.lan", mac="28:C5:C8:CE:4B:6D", vendor="HP")
    mdns = {"192.168.1.10": {"hostname": "HP28C5C8CE4B6C", "service_types": [], "instances": [],
                             "srv": _printer_srv(), "txt": {"vers": "2.9"}, "best_name": "HP28C5C8CE4B6C"}}
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: [host])
    monkeypatch.setattr("app.main.collect_mdns_signals", lambda timeout_seconds=6: mdns)
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200

    d = client.get("/devices").json()[0]
    assert d["display_name"] == "HP OfficeJet Pro 9130e Series"
    assert d["device_name"] == "HP OfficeJet Pro 9130e Series"

    text = client.get(f"/ui/devices/{d['id']}").text
    assert "Printer &amp; scanner" in text
    assert 'href="http://192.168.1.10/"' in text
    assert "Scan (flatbed, document feeder)" in text
    assert "f8e36463-4f8a-4ceb-91f8-b5d645fa7248" in text  # UUID shown as a hardware ID


def test_scan_keeps_real_names(monkeypatch, client):
    """A real name (Dawns-iMac) is never replaced by an Apple model identifier."""
    host = ScanHost(ip="192.168.1.163", hostname="iMac.lan", mac="0E:EF:D9:28:79:E5", vendor=None)
    mdns = {"192.168.1.163": {"hostname": "Dawns-iMac", "service_types": [], "instances": [],
                              "srv": [{"service_type": "_airplay._tcp.local.", "instance": "Dawn’s iMac._airplay._tcp.local.",
                                       "target": "Dawns-iMac", "port": 7000, "txt": {"model": "iMac20,1"}}],
                              "txt": {"model": "iMac20,1"}, "best_name": "Dawns-iMac"}}
    monkeypatch.setattr("app.main.run_nmap_discovery", lambda cidr: [host])
    monkeypatch.setattr("app.main.collect_mdns_signals", lambda timeout_seconds=6: mdns)
    client.app.state.background_scanner_enabled = False
    assert client.post("/scan?sync=1").status_code == 200
    d = client.get("/devices").json()[0]
    assert d["display_name"] == "Dawn's iMac"  # the name she gave it, from AirPlay
    assert d["device_name"] == "iMac20,1"
