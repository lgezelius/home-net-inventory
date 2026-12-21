"""Merging records that are one device seen on several network interfaces.

A TV on Ethernet and Wi-Fi, or a phone that changed its private Wi-Fi address,
shows up as two records, one per MAC. Records that share an identifier only one
device has (its Google Cast ID, HomeKit ID, Matter node, ...) are suggested as
"possibly the same device". Nothing is merged until the user says so; a merge
can be split apart again.
"""

from __future__ import annotations

import re
from datetime import datetime

from sqlalchemy.orm import Session

from . import mdns_records
from .models import Device, Interface

# MAC vendors that make Wi-Fi modules for other brands' devices.
WIFI_MODULE_MAKERS = re.compile(r"Innotek|Murata|AzureWave|Espressif|Cypress|Universal Global Scientific", re.I)

# HomeKit accessory names end with a 4+ hex suffix unique to the accessory ("LG webOS TV AC2E").
_HAP_SUFFIX = re.compile(r"\s[0-9A-F]{4,6}$")


def identifiers(device: Device) -> dict[tuple[str, str], str]:
    """{(kind, value): label} for identifiers only this device should have."""
    out: dict[tuple[str, str], str] = {}
    for e in device.mdns_srv or []:
        if not isinstance(e, dict) or e.get("ephemeral"):
            continue
        st = e.get("service_type") or ""
        label = mdns_records.instance_label(e.get("instance"), st) or ""
        txt = e.get("txt") or {}
        # A Cast group is announced by whichever speaker leads it, so it moves between devices.
        if st == "_googlecast._tcp.local." and label and not label.startswith("Google-Cast-Group"):
            out[("cast", label)] = f"Google Cast ID {label}"
        elif st == "_hap._tcp.local.":
            if txt.get("id"):
                out[("hap-id", txt["id"])] = f"HomeKit ID {txt['id']}"
            if label and _HAP_SUFFIX.search(label):
                out[("hap-name", label)] = f"HomeKit accessory “{label}”"
        elif st == "_smartthings._tcp.local." and txt.get("id"):
            out[("st-eui", txt["id"])] = f"SmartThings Hub EUI {txt['id']}"
        elif st == "_matter._tcp.local." and label:
            out[("matter", label)] = f"Matter node {label}"
    for h in mdns_records.hardware_ids(device.mdns_srv):
        out[("hw", h["value"])] = f"{h['key']} {h['value']}"
    udn = (device.googlecast_info or {}).get("ssdp_udn")
    if isinstance(udn, str) and udn:
        out[("udn", udn)] = f"UPnP device ID {udn}"
    return out


def candidates(devices: list[Device]) -> dict[int, list[dict[str, object]]]:
    """{device id: [{"device": other, "reasons": [...]}, ...]} for records sharing an identifier."""
    by_value: dict[tuple[str, str], list[int]] = {}
    labels: dict[tuple[str, str], str] = {}
    for d in devices:
        for key, label in identifiers(d).items():
            by_value.setdefault(key, []).append(d.id)
            labels[key] = label
    pairs: dict[tuple[int, int], list[str]] = {}
    for key, ids in by_value.items():
        ids = sorted(set(ids))
        for i, a in enumerate(ids):
            for b in ids[i + 1:]:
                pairs.setdefault((a, b), []).append(labels[key])
    by_id = {d.id: d for d in devices}
    out: dict[int, list[dict[str, object]]] = {}
    for (a, b), reasons in pairs.items():
        da, db_ = by_id[a], by_id[b]
        if b in (da.not_same_as or []) or a in (db_.not_same_as or []):
            continue
        out.setdefault(a, []).append({"device": db_, "reasons": sorted(reasons)})
        out.setdefault(b, []).append({"device": da, "reasons": sorted(reasons)})
    return out


def interface_kind(mac: str | None, vendor: str | None) -> str | None:
    if mac and len(mac) > 1 and mac[1].upper() in "26AE":
        return "Wi-Fi (private address)"
    if vendor and WIFI_MODULE_MAKERS.search(vendor):
        return "likely Wi-Fi"
    return None


def _ensure_interface_rows(device: Device) -> None:
    """A device about to own several interfaces gets a row for its own MAC first."""
    if device.mac and not any(i.mac == device.mac for i in device.interfaces):
        device.interfaces.append(Interface(
            mac=device.mac, vendor=device.vendor, ip=device.ip, hostname=device.hostname,
            first_seen=device.first_seen, last_seen=device.last_seen,
        ))


def _later(a: datetime | None, b: datetime | None) -> bool:
    """True if a is later than b (naive values are UTC)."""
    if a is None:
        return False
    if b is None:
        return True
    return mdns_records._parse(a.isoformat()) > mdns_records._parse(b.isoformat())


def _merge_srv(a: list | None, b: list | None) -> list[dict]:
    merged: dict[tuple[str, str], dict] = {}
    for e in list(a or []) + list(b or []):
        if not isinstance(e, dict):
            continue
        k = mdns_records._key(e)
        cur = merged.get(k)
        if cur is None:
            merged[k] = dict(e)
            continue
        newer = e if (e.get("last_seen") or "") > (cur.get("last_seen") or "") else cur
        out = dict(newer)
        firsts = [x for x in (cur.get("first_seen"), e.get("first_seen")) if x]
        out["first_seen"] = min(firsts) if firsts else None
        out["seen_count"] = (cur.get("seen_count") or 0) + (e.get("seen_count") or 0)
        merged[k] = out
    return list(merged.values())


def merge(db: Session, target: Device, other: Device) -> None:
    """Fold `other` into `target` (which keeps its id). `other` is deleted."""
    if target.id == other.id:
        raise ValueError("cannot merge a device with itself")
    _ensure_interface_rows(target)
    if other.interfaces:
        for iface in list(other.interfaces):
            other.interfaces.remove(iface)
            target.interfaces.append(iface)
    elif other.mac:
        target.interfaces.append(Interface(
            mac=other.mac, vendor=other.vendor, ip=other.ip, hostname=other.hostname,
            first_seen=other.first_seen, last_seen=other.last_seen,
        ))

    if _later(other.last_seen, target.last_seen):
        target.last_seen, target.ip, target.hostname = other.last_seen, other.ip, other.hostname
    if other.first_seen and (target.first_seen is None or _later(target.first_seen, other.first_seen)):
        target.first_seen = other.first_seen
    for field in ("vendor", "device_name", "friendly_name", "display_name", "mdns_name", "googlecast_info"):
        if not getattr(target, field) and getattr(other, field):
            setattr(target, field, getattr(other, field))
    if other.fingerprint and _later(other.fingerprinted_at, target.fingerprinted_at):
        target.fingerprint, target.fingerprinted_at = other.fingerprint, other.fingerprinted_at

    target.mdns_srv = _merge_srv(target.mdns_srv, other.mdns_srv)
    target.mdns_service_types = sorted(set(target.mdns_service_types or []) | set(other.mdns_service_types or []))
    target.mdns_instances = sorted(set(target.mdns_instances or []) | set(other.mdns_instances or []))
    txt = dict(other.mdns_txt or {})
    txt.update(target.mdns_txt or {})
    target.mdns_txt = txt or None
    dismissed = (set(target.not_same_as or []) | set(other.not_same_as or [])) - {target.id, other.id}
    target.not_same_as = sorted(dismissed) or None

    db.flush()
    db.delete(other)
    db.flush()


def split(db: Session, device: Device, interface_id: int) -> Device:
    """Make one of a merged device's interfaces its own device again. Returns the new device."""
    iface = next((i for i in device.interfaces if i.id == interface_id), None)
    if iface is None:
        raise LookupError("interface not found on this device")
    if iface.mac == device.mac:
        raise ValueError("the device's own interface can't be split off")
    fields = dict(mac=iface.mac, vendor=iface.vendor, ip=iface.ip, hostname=iface.hostname,
                  first_seen=iface.first_seen, last_seen=iface.last_seen)
    device.interfaces.remove(iface)
    db.flush()
    if len(device.interfaces) == 1 and device.interfaces[0].mac == device.mac:
        device.interfaces.clear()
    new = Device(**fields, display_name=fields["hostname"])
    db.add(new)
    db.flush()
    # You said these aren't one device: don't suggest merging them again.
    new.not_same_as = [device.id]
    device.not_same_as = sorted(set(device.not_same_as or []) | {new.id})
    db.flush()
    return new


def dismiss(a: Device, b: Device) -> None:
    a.not_same_as = sorted(set(a.not_same_as or []) | {b.id})
    b.not_same_as = sorted(set(b.not_same_as or []) | {a.id})
