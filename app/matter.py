"""Decode what Matter devices announce over mDNS.

Matter uses two services:

- ``_matterc._udp`` (commissionable): advertised while the device's pairing
  window is open. Its subtypes carry the vendor ID (``_V<n>``), device type
  (``_T<n>``), long/short discriminator (``_L<n>``/``_S<n>``) and pairing mode
  (``_CM``). TXT may add ``VP`` (vendor+product IDs), ``DT``, ``DN`` and ``CM``.
- ``_matter._tcp`` (operational): one instance per controller ("fabric") the
  device is paired with, named ``<compressed fabric ID>-<node ID>``.

Vendor names come from the CSA Distributed Compliance Ledger
(app/data/matter_vendors.json; refresh with ``make matter-vendors``).
"""

from __future__ import annotations

import json
import pathlib
import re
from functools import lru_cache

COMMISSIONABLE = "_matterc._udp.local."
OPERATIONAL = "_matter._tcp.local."

# Device types from the Matter Device Library specification.
DEVICE_TYPES: dict[int, str] = {
    0x000A: "Door Lock",
    0x000B: "Door Lock Controller",
    0x000E: "Aggregator (bridge)",
    0x000F: "Generic Switch",
    0x0011: "Power Source",
    0x0013: "Bridged Node",
    0x0015: "Contact Sensor",
    0x0016: "Root Node",
    0x0022: "Speaker",
    0x0023: "Casting Video Player",
    0x0024: "Content App",
    0x0027: "Mode Select",
    0x0028: "Basic Video Player",
    0x0029: "Casting Video Client",
    0x002A: "Video Remote Control",
    0x002B: "Fan",
    0x002C: "Air Quality Sensor",
    0x002D: "Air Purifier",
    0x0041: "Water Freeze Detector",
    0x0042: "Water Valve",
    0x0043: "Water Leak Detector",
    0x0044: "Rain Sensor",
    0x0070: "Refrigerator",
    0x0072: "Room Air Conditioner",
    0x0073: "Laundry Washer",
    0x0074: "Robotic Vacuum Cleaner",
    0x0075: "Dishwasher",
    0x0076: "Smoke CO Alarm",
    0x0077: "Cook Surface",
    0x0078: "Cooktop",
    0x0079: "Microwave Oven",
    0x007A: "Extractor Hood",
    0x007B: "Oven",
    0x007C: "Laundry Dryer",
    0x0100: "On/Off Light",
    0x0101: "Dimmable Light",
    0x0103: "On/Off Light Switch",
    0x0104: "Dimmer Switch",
    0x0105: "Color Dimmer Switch",
    0x0106: "Light Sensor",
    0x0107: "Occupancy Sensor",
    0x010A: "On/Off Plug-in Unit",
    0x010B: "Dimmable Plug-in Unit",
    0x010C: "Color Temperature Light",
    0x010D: "Extended Color Light",
    0x0202: "Window Covering",
    0x0203: "Window Covering Controller",
    0x0300: "Heating/Cooling Unit",
    0x0301: "Thermostat",
    0x0302: "Temperature Sensor",
    0x0303: "Pump",
    0x0304: "Pump Controller",
    0x0305: "Pressure Sensor",
    0x0306: "Flow Sensor",
    0x0307: "Humidity Sensor",
    0x050C: "EVSE (EV charger)",
    0x0840: "Control Bridge",
    0x0850: "On/Off Sensor",
}

_VENDOR_FILE = pathlib.Path(__file__).with_name("data") / "matter_vendors.json"
_SUBTYPE = re.compile(r"^_([A-Z]+)(.*)$")


@lru_cache(maxsize=1)
def _vendors() -> dict[int, str]:
    try:
        raw = json.loads(_VENDOR_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {int(k): v for k, v in raw.items() if v}


def vendor_name(vendor_id: int | None) -> str | None:
    if vendor_id is None:
        return None
    if 0xFFF1 <= vendor_id <= 0xFFF4:
        return "Test vendor"
    return _vendors().get(vendor_id)


def device_type_name(device_type: int | None) -> str | None:
    return DEVICE_TYPES.get(device_type) if device_type is not None else None


def _int(s: object) -> int | None:
    try:
        return int(str(s), 10)
    except (TypeError, ValueError):
        return None


def decode(entries: list[dict] | None) -> dict | None:
    """Summarize a device's Matter announcements, or None if it has none."""
    commissionable = [e for e in entries or [] if e.get("service_type") == COMMISSIONABLE]
    operational = [e for e in entries or [] if e.get("service_type") == OPERATIONAL]
    if not commissionable and not operational:
        return None

    vendor_id = product_id = device_type = long_disc = short_disc = None
    device_name = None
    pairing_seen = None
    for e in sorted(commissionable, key=lambda e: e.get("last_seen") or ""):
        pairing_seen = e.get("last_seen") or pairing_seen
        for sub in e.get("subtypes") or []:
            m = _SUBTYPE.match(sub)
            if not m:
                continue
            tag, val = m.groups()
            if tag == "V":
                vendor_id = _int(val) if _int(val) is not None else vendor_id
            elif tag == "T":
                device_type = _int(val) if _int(val) is not None else device_type
            elif tag == "L":
                long_disc = _int(val) if _int(val) is not None else long_disc
            elif tag == "S":
                short_disc = _int(val) if _int(val) is not None else short_disc
        txt = e.get("txt") or {}
        if txt.get("VP"):
            v, _, p = str(txt["VP"]).partition("+")
            vendor_id = _int(v) if _int(v) is not None else vendor_id
            product_id = _int(p) if _int(p) is not None else product_id
        if _int(txt.get("DT")) is not None:
            device_type = _int(txt.get("DT"))
        if txt.get("DN"):
            device_name = str(txt["DN"])
        if txt.get("D") and _int(txt.get("D")) is not None:
            long_disc = _int(txt.get("D"))

    fabrics = []
    for e in sorted(operational, key=lambda e: e.get("instance") or ""):
        label = (e.get("instance") or "").split(".", 1)[0]
        fabric_id, _, node_id = label.partition("-")
        if fabric_id:
            fabrics.append({"fabric_id": fabric_id, "node_id": node_id or None, "last_seen": e.get("last_seen")})

    return {
        "vendor_id": vendor_id,
        "vendor_name": vendor_name(vendor_id),
        "product_id": product_id,
        "device_type": device_type,
        "device_type_name": device_type_name(device_type),
        "device_name": device_name,
        "long_discriminator": long_disc,
        "short_discriminator": short_disc,
        "pairing_last_seen": pairing_seen,
        "fabrics": fabrics,
    }
