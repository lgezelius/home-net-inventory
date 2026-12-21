from app.models import Device


def _add(client, **fields) -> int:
    db = client.app.state.SessionLocal()
    try:
        d = Device(**fields)
        db.add(d)
        db.commit()
        return d.id
    finally:
        db.close()


def test_list_rows_link_to_detail(client):
    device_id = _add(client, display_name="Kitchen-iPad", ip="192.168.1.10", mac="DE:22:A7:3D:A1:C4")
    r = client.get("/ui/devices")
    assert f'data-href="/ui/devices/{device_id}"' in r.text
    assert f'<a href="/ui/devices/{device_id}"' in r.text


def test_detail_page_shows_device(client):
    device_id = _add(
        client,
        display_name="Dawns-iMac",
        device_name="iMac20,1",
        ip="192.168.1.163",
        mac="0E:EF:D9:28:79:E5",
        mdns_txt={"model": "iMac20,1", "flags": "0x204"},
    )
    r = client.get(f"/ui/devices/{device_id}")
    assert r.status_code == 200
    assert "<title>Dawns-iMac</title>" in r.text
    assert "192.168.1.163" in r.text
    assert "Randomized (private) address" in r.text  # 0E: 2nd hex digit is E
    assert "0x204" in r.text
    assert "Undefined" not in r.text


def test_detail_page_not_randomized_for_vendor_mac(client):
    device_id = _add(client, display_name="Router", ip="192.168.1.1", mac="BC:24:11:6C:E3:4B")
    assert "Randomized (private) address" not in client.get(f"/ui/devices/{device_id}").text


def test_detail_page_groups_srv_records_by_type(client):
    srv = [
        {"instance": "Dawn’s iMac._companion-link._tcp.local.", "service_type": "_companion-link._tcp.local.",
         "target": "Dawns-iMac", "port": port}
        for port in (50001, 50002, 50003)
    ] + [
        {"instance": "Dawn’s iMac._airplay._tcp.local.", "service_type": "_airplay._tcp.local.",
         "target": "Dawns-iMac", "port": 7000},
    ]
    device_id = _add(
        client,
        display_name="Dawns-iMac",
        mdns_srv=srv,
        mdns_service_types=["_airplay._tcp.local.", "_companion-link._tcp.local.", "_continuity._tcp.local."],
    )
    text = client.get(f"/ui/devices/{device_id}").text
    assert text.count('<div class="text-slate-100">Apple Companion Link</div>') == 1
    # Newest (last appended) record is the one shown; the rest are in the history.
    assert ">50003</td>" in text
    assert "3 records seen over time" in text
    # Service types without SRV records are listed separately.
    assert "Advertised without a port" in text
    assert "_continuity._tcp.local." in text


def test_detail_page_missing_device_is_404(client):
    r = client.get("/ui/devices/999999")
    assert r.status_code == 404
    assert "No device with that ID" in r.text
