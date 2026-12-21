"""Infer a device's likely manufacturer from what it announces.

The MAC vendor comes from the IEEE registry, but randomized (private) MACs have
no vendor, and the registered vendor is sometimes the maker of the Wi-Fi module
rather than the product (e.g. Arcadyan inside an LG TV). This looks at other
signals, strongest first, and returns the first match with the reason.

It's an inference, kept separate from the MAC vendor so the UI can show it as
"likely" with its reason.
"""

from __future__ import annotations

import re

from . import fingerprint, matter

# Services only Apple devices advertise. (AirPlay, RAOP and HomeKit are left
# out: TVs, speakers and bridges from other makers advertise those too.)
APPLE_ONLY_SERVICES = {
    "_companion-link._tcp.local.": "Companion Link",
    "_remotepairing._tcp.local.": "Remote Pairing",
    "_apple-mobdev2._tcp.local.": "Apple Wi-Fi Sync",
    "_rdlink._tcp.local.": "Remote Desktop Link",
    "_rp-tunnel._tcp.local.": "Remote Pairing Tunnel",
    "_gamed._tcp.local.": "Game Center",
    "_continuity._tcp.local.": "Continuity",
    "_asquic._udp.local.": "Apple QUIC",
}

# Apple hardware model identifiers, e.g. iMac20,1, Mac14,2, Watch7,1, AudioAccessory5,1 (HomePod).
_APPLE_MODEL = re.compile(
    r"^(?:iPhone|iPad|iPod|Watch|AppleTV|AudioAccessory|Mac|iMac|MacBook|MacBookAir|MacBookPro|Macmini|MacPro)\d+,\d+$"
)

_GOOGLE_CAST_MODEL = re.compile(r"^(?:Google |Chromecast|Nest )", re.IGNORECASE)

# Name hints: weakest signal, checked last. More specific patterns first.
_NAME_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"galaxy", re.I), "Samsung"),
    (re.compile(r"iphone|ipad|ipod|macbook|imac|mac-?mini|apple[- ]?tv|homepod|apple[- ]?watch|(?:^|[-_ ])watch(?:$|[-_. ])", re.I), "Apple"),
    (re.compile(r"google[- ]?(?:home|nest)|nest[- ]?(?:mini|hub|audio|wifi)|chromecast", re.I), "Google"),
    (re.compile(r"lgwebos|\blg[- ]?tv", re.I), "LG"),
    (re.compile(r"\becho\b|kindle|fire[- ]?tv", re.I), "Amazon"),
    (re.compile(r"\broku", re.I), "Roku"),
    (re.compile(r"\bsonos", re.I), "Sonos"),
]


def _txt_items(entries: list[dict]):
    for e in entries:
        for k, v in (e.get("txt") or {}).items():
            if isinstance(v, str) and v:
                yield e, k, v


def infer(device: dict) -> dict | None:
    """Return {"name", "reason", "strength"} or None."""
    entries = [e for e in device.get("mdns_srv") or [] if isinstance(e, dict)]

    # 1. The device names its maker in TXT (AirPlay "manufacturer", printers' "usb_MFG").
    for e, k, v in _txt_items(entries):
        if k.lower() in ("manufacturer", "usb_mfg", "mfg", "mf"):
            return {"name": v.strip(), "reason": f"{k}={v} in its {e.get('service_type')} announcement", "strength": "strong"}

    # 2. Matter vendor ID (registered with the CSA).
    m = matter.decode(entries)
    if m and m.get("vendor_name"):
        return {"name": m["vendor_name"], "reason": f"Matter vendor ID {m['vendor_id']}", "strength": "strong"}

    # 3. Apple hardware model identifier.
    for e, k, v in _txt_items(entries):
        if k.lower() in ("model", "rpmd", "md") and _APPLE_MODEL.match(v.strip()):
            return {"name": "Apple", "reason": f"Apple model {v.strip()}", "strength": "strong"}

    # 4. Services only Apple devices advertise.
    types = {e.get("service_type") for e in entries} | set(device.get("mdns_service_types") or [])
    apple = sorted(label for t, label in APPLE_ONLY_SERVICES.items() if t in types)
    if apple:
        return {"name": "Apple", "reason": "Apple-only services: " + ", ".join(apple), "strength": "strong"}

    # 5. Google's own Cast devices name themselves "Google Home Mini", "Chromecast Audio", ...
    for e, k, v in _txt_items(entries):
        if e.get("service_type") == "_googlecast._tcp.local." and k == "md" and _GOOGLE_CAST_MODEL.match(v):
            return {"name": "Google", "reason": f"Google Cast model {v}", "strength": "strong"}

    # 6. The organization in the device's own TLS certificate (found by fingerprinting).
    cert = fingerprint.cert_maker(device.get("fingerprint"))
    if cert:
        return {"name": cert[0], "reason": f"its TLS certificate on port {cert[1]}", "strength": "strong"}

    # 7. Name hints (hostname or names derived from mDNS).
    for field in ("hostname", "display_name", "mdns_name", "friendly_name"):
        name = device.get(field)
        if not isinstance(name, str):
            continue
        for pattern, maker in _NAME_HINTS:
            if pattern.search(name):
                return {"name": maker, "reason": f"the name “{name}”", "strength": "weak"}
    return None


def _same_maker(a: str, b: str) -> bool:
    """'Samsung Electronics' vs 'Samsung', 'TP-Link Systems' vs 'TP-Link'."""
    a, b = a.casefold(), b.casefold()
    first = lambda s: re.split(r"[\s,]+", s.strip())[0] if s.strip() else s
    return a in b or b in a or first(a) == first(b)


def likely_manufacturer(device: dict) -> dict | None:
    """The inference, but only when it adds something to the MAC vendor."""
    guess = infer(device)
    if not guess:
        return None
    vendor = device.get("vendor")
    if vendor and _same_maker(vendor, guess["name"]):
        return None
    return guess
