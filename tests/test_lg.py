import pytest

from app import lg
from app.models import Device


@pytest.mark.parametrize("code, expected", [
    ("OLED65C2AUA", "LG OLED C2 65-inch (2022)"),
    ("OLED55CXPUA", "LG OLED CX 55-inch (2020)"),
    ("OLED77G4WUA", "LG OLED G4 77-inch (2024)"),
    ("43UA7000PUB.BUSFLKR", "LG UHD UA7000 43-inch (2025)"),
    ("55UQ7590PUB", "LG UHD UQ7590 55-inch (2022)"),
    ("65NANO75UPA", "LG NanoCell 75 65-inch (2021)"),
    ("65QNED80URA", "LG QNED 80 65-inch (2023)"),
    ("QN43LS03BDFXZA", None),
    ("", None),
    (None, None),
])
def test_model_name(code, expected):
    assert lg.model_name(code) == expected


def test_model_names_use_the_makers_scheme(client):
    with client.app.state.SessionLocal() as db:
        # LG TV with a Wi-Fi module from another maker: LG is known from its AirPlay TXT.
        db.add(Device(mac="AA:BB:CC:00:00:85", vendor="Arcadyan", display_name="Bedroom TV",
                      device_name="43UA7000PUB.BUSFLKR",
                      mdns_srv=[{"service_type": "_airplay._tcp.local.", "instance": "Bedroom TV._airplay._tcp.local.",
                                 "txt": {"manufacturer": "LG", "model": "43UA7000PUB.BUSFLKR"}}]))
        db.add(Device(mac="AA:BB:CC:00:01:12", vendor="LG Electronics", display_name="Living Room TV",
                      device_name="OLED65C2AUA"))
        db.add(Device(mac="AA:BB:CC:00:00:19", vendor="Samsung Electronics", display_name="TV", device_name="LS03B"))
        db.add(Device(mac="AA:BB:CC:00:01:43", vendor="TP-Link", display_name="S505.lan", device_name="S505"))
        db.commit()
    names = {d["display_name"]: d["model_name"] for d in client.get("/devices").json()}
    assert names == {
        "Bedroom TV": "LG UHD UA7000 43-inch (2025)",
        "Living Room TV": "LG OLED C2 65-inch (2022)",
        "TV": "Samsung The Frame (2022)",
        "S505.lan": None,
    }
