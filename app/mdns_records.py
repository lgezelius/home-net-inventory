"""Keep one mDNS service record per service on each device.

Each entry in ``Device.mdns_srv`` describes one service the device advertises:

    {
        "service_type": "_airplay._tcp.local.",
        "instance": "Dawn’s iMac._airplay._tcp.local.",   # latest instance name
        "ephemeral": False,       # True when the instance name is a random ID
        "target": "Dawns-iMac",
        "port": 7000,             # latest port
        "txt": {...},             # latest TXT record for this service
        "first_seen": "2026-...", # ISO-8601 UTC
        "last_seen": "2026-...",
        "seen_count": 42,         # scans in which it was seen
    }

Two kinds of churn used to make records pile up: services that pick a new port
each time (Companion Link, Game Center), and services whose instance name is a
random ID that changes on every announcement (Remote Pairing, Apple QUIC,
Remote Path Tunnel). Entries are keyed by service type plus instance name, with
random-ID instances collapsed into one entry per type, and the port is updated
in place. Entries not seen for ``MAX_AGE`` are dropped.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

MAX_AGE = timedelta(days=30)

# A whole instance label that is just a random identifier.
_RANDOM_LABEL = re.compile(
    r"^(?:"
    r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}"  # UUID
    r"|[0-9A-F]{12,}"  # long hex blob
    r")$",
    re.IGNORECASE,
)

# TXT keys never stored: secrets, bulky keys, and Apple keys that rotate on
# every announcement (they'd change on every scan without telling us anything).
_TXT_DENY = {
    "authtag", "token", "access_token", "password", "passwd", "secret",
    "pk", "psi",
    "rpba", "rpad", "rpha", "rphi", "rphn",
}
_TXT_MAX_KEYS = 40
_TXT_MAX_VALUE = 256

# TXT keys that carry a hardware identifier which survives MAC randomization.
HARDWARE_ID_KEYS = {"deviceid", "rpmac"}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse(ts: object) -> datetime | None:
    if not isinstance(ts, str):
        return None
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def instance_label(instance: str | None, service_type: str | None) -> str | None:
    """'Dawn’s iMac._airplay._tcp.local.' -> 'Dawn’s iMac'."""
    if not instance:
        return None
    if service_type and instance.endswith("." + service_type):
        return instance[: -(len(service_type) + 1)]
    return instance


def is_ephemeral_instance(instance: str | None, service_type: str | None) -> bool:
    label = instance_label(instance, service_type)
    return bool(label and _RANDOM_LABEL.match(label))


def filter_service_txt(txt: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (txt or {}).items():
        if not isinstance(k, str) or not k or k.lower() in _TXT_DENY:
            continue
        out[k] = (v if isinstance(v, str) else "")[:_TXT_MAX_VALUE]
        if len(out) >= _TXT_MAX_KEYS:
            break
    return out


def _key(entry: dict) -> tuple[str, str]:
    stype = entry.get("service_type") or ""
    if entry.get("ephemeral"):
        return (stype, "*")
    return (stype, entry.get("instance") or "")


def normalize_legacy(
    records: list[dict] | None,
    first_seen: datetime | None,
    last_seen: datetime | None,
) -> list[dict]:
    """Convert old append-only records (no timestamps) to one entry per service.

    Old records were appended over time, so later ones are newer. Entries that
    are already in the new format pass through unchanged.
    """
    first = _iso(first_seen) if first_seen else None
    last = _iso(last_seen) if last_seen else None
    out: dict[tuple[str, str], dict] = {}
    for r in records or []:
        if not isinstance(r, dict):
            continue
        if "last_seen" in r:
            out[_key(r)] = dict(r)
            continue
        entry = {
            "service_type": r.get("service_type"),
            "instance": r.get("instance"),
            "ephemeral": is_ephemeral_instance(r.get("instance"), r.get("service_type")),
            "target": r.get("target"),
            "port": r.get("port"),
            "txt": {},
            "first_seen": first,
            "last_seen": last,
            "seen_count": 1,
        }
        k = _key(entry)
        if k in out:
            entry["first_seen"] = out[k].get("first_seen")
            entry["seen_count"] = out[k].get("seen_count", 1) + 1
        out[k] = entry
    return list(out.values())


def needs_normalizing(records: list[dict] | None) -> bool:
    return any(isinstance(r, dict) and "last_seen" not in r for r in records or [])


def merge_scan(
    existing: list[dict] | None,
    scanned: list[dict] | None,
    now: datetime,
    max_age: timedelta = MAX_AGE,
) -> list[dict]:
    """Merge one scan's SRV records into a device's stored entries.

    Updates port/target/TXT in place, adds new services, and drops entries
    whose last_seen is older than ``max_age``. Returns entries sorted by
    service type then instance.
    """
    now_iso = _iso(now)
    merged: dict[tuple[str, str], dict] = {_key(e): dict(e) for e in existing or [] if isinstance(e, dict)}
    seen_this_scan: set[tuple[str, str]] = set()

    for s in scanned or []:
        if not isinstance(s, dict):
            continue
        stype = s.get("service_type")
        instance = s.get("instance")
        ephemeral = is_ephemeral_instance(instance, stype)
        k = _key({"service_type": stype, "instance": instance, "ephemeral": ephemeral})
        entry = merged.get(k) or {"first_seen": now_iso, "seen_count": 0}
        if k not in seen_this_scan:
            entry["seen_count"] = int(entry.get("seen_count") or 0) + 1
            seen_this_scan.add(k)
        entry.update(
            {
                "service_type": stype,
                "instance": instance,
                "ephemeral": ephemeral,
                "target": s.get("target"),
                "port": s.get("port"),
                "last_seen": now_iso,
            }
        )
        txt = filter_service_txt(s.get("txt"))
        if txt or "txt" not in entry:
            entry["txt"] = txt
        merged[k] = entry

    cutoff = now - max_age
    kept = [e for e in merged.values() if (_parse(e.get("last_seen")) or now) >= cutoff]
    kept.sort(key=lambda e: (e.get("service_type") or "", e.get("instance") or ""))
    return kept


def service_types(entries: list[dict] | None) -> list[str]:
    return sorted({e["service_type"] for e in entries or [] if e.get("service_type")})


def stable_instances(entries: list[dict] | None) -> list[str]:
    """Instance names worth showing: everything except random-ID instances."""
    return sorted({e["instance"] for e in entries or [] if e.get("instance") and not e.get("ephemeral")})


def hardware_ids(entries: list[dict] | None) -> list[dict[str, str]]:
    """Stable hardware identifiers found in TXT records, e.g. Apple deviceID."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for e in entries or []:
        for k, v in (e.get("txt") or {}).items():
            if k.lower() in HARDWARE_ID_KEYS and v and v not in seen:
                seen.add(v)
                out.append({"key": k, "value": v, "service_type": e.get("service_type") or ""})
    return out
