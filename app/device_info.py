"""Model names and printer/scanner details from per-service mDNS TXT records."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

# Apple hardware identifiers (iMac20,1, Watch7,1): accurate, but not what a person calls the device.
_IDENTIFIER = re.compile(r"^[A-Za-z]+\d+,\d+$")

PRINT_SERVICES = {
    "_ipp._tcp.local.": "IPP",
    "_ipps._tcp.local.": "IPP over TLS",
    "_pdl-datastream._tcp.local.": "Raw (port 9100)",
    "_printer._tcp.local.": "LPD",
}
SCAN_SERVICES = {
    "_uscan._tcp.local.": "eSCL (AirScan)",
    "_uscans._tcp.local.": "eSCL over TLS",
    "_scanner._tcp.local.": "Scanner",
}


def _clean(s: object) -> str | None:
    if not isinstance(s, str):
        return None
    s = s.strip().strip("()").strip()
    if not s or all(ch in "0123456789, ." for ch in s):
        return None
    return s


def model_from_services(entries: list[dict] | None) -> str | None:
    """Best model name the device announces, most descriptive first."""
    txts = [(e.get("service_type"), e.get("txt") or {}) for e in entries or [] if isinstance(e, dict)]
    candidates: list[str | None] = []
    for _, t in txts:
        candidates.append(t.get("ty"))  # printers/scanners: "HP OfficeJet Pro 9130e Series"
    for _, t in txts:
        mfg, mdl = _clean(t.get("usb_MFG")), _clean(t.get("usb_MDL"))
        if mdl:
            candidates.append(mdl if not mfg or mdl.lower().startswith(mfg.lower()) else f"{mfg} {mdl}")
    for _, t in txts:
        candidates.append(t.get("product"))
    for stype, t in txts:
        # "Google Home Mini". Speakers also host speaker groups ("Google Cast Group"); skip those.
        if stype == "_googlecast._tcp.local." and (t.get("md") or "").strip() != "Google Cast Group":
            candidates.append(t.get("md"))
    for _, t in txts:
        candidates.extend([t.get("model"), t.get("rpMd")])  # AirPlay / Companion Link
    for c in candidates:
        c = _clean(c)
        if c:
            return c
    return None


def is_human_model(model: str | None) -> bool:
    return bool(model) and not _IDENTIFIER.match(model)


def is_default_name(name: str | None, mac: str | None) -> bool:
    """Factory-default names built from a MAC, e.g. 'HP28C5C8CE4B6C'.

    Matches the MAC's last 6 hex digits, or its first 10 (devices with two
    interfaces, like this printer, name themselves after one MAC and use the next).
    """
    if not name or not mac:
        return False
    hexmac = re.sub(r"[^0-9A-F]", "", mac.upper())
    hexname = re.sub(r"[^0-9A-F]", "", name.upper())
    if len(hexmac) != 12:
        return False
    return hexmac[-6:] in hexname or hexmac[:10] in hexname


def _yes(v: object) -> bool:
    return isinstance(v, str) and v.strip().upper() in ("T", "TRUE", "1", "Y", "YES")


def printer_info(entries: list[dict] | None, ip: str | None) -> dict | None:
    """Capabilities of a printer/scanner, from its IPP and eSCL announcements."""
    entries = [e for e in entries or [] if isinstance(e, dict)]
    printing = [e for e in entries if e.get("service_type") in PRINT_SERVICES]
    scanning = [e for e in entries if e.get("service_type") in SCAN_SERVICES]
    if not printing and not scanning:
        return None

    def first(key: str, among: list[dict]) -> str | None:
        for e in among:
            v = (e.get("txt") or {}).get(key)
            if isinstance(v, str) and v.strip():
                return v.strip()
        return None

    p, s = printing, scanning
    features = []
    if p:
        features.append("Color" if _yes(first("Color", p)) else "Black & white")
        if _yes(first("Duplex", p)):
            features.append("Two-sided printing")
    if _yes(first("Fax", p)) or first("rfo", p):
        features.append("Fax")
    if s or _yes(first("Scan", p)):
        sources = {"platen": "flatbed", "adf": "document feeder", "camera": "camera"}
        src = [sources.get(x.strip(), x.strip()) for x in (first("is", s) or "").split(",") if x.strip()]
        features.append("Scan" + (f" ({', '.join(src)})" if src else ""))
        if _yes(first("duplex", s)):
            features.append("Two-sided scanning")

    certs = []
    if first("URF", p):
        certs.append("AirPrint")
    if first("mopria-certified", p):
        certs.append(f"Mopria {first('mopria-certified', p)}")
    if first("mopria-certified-scan", s):
        certs.append(f"Mopria Scan {first('mopria-certified-scan', s)}")

    types = {e.get("service_type") for e in entries}
    protocols = [label for t, label in {**PRINT_SERVICES, **SCAN_SERVICES}.items() if t in types]

    # The admin URL uses the printer's .local name; point it at the IP so it opens from anywhere.
    admin = first("adminurl", p) or first("adminurl", s)
    admin_ip = None
    if admin and ip:
        parts = urlsplit(admin)
        if parts.scheme in ("http", "https"):
            admin_ip = urlunsplit((parts.scheme, ip, "/", "", ""))

    paper_max = {"<legal-A4": "Up to Legal/A4", "legal-A4": "Legal/A4 and larger", "isoC-A2": "Up to A2/C",
                 ">isoC-A2": "Larger than A2"}.get(first("PaperMax", p) or "", first("PaperMax", p))
    return {
        "model": model_from_services(entries),
        "features": features,
        "certifications": certs,
        "protocols": protocols,
        "paper": paper_max,
        "media": (first("kind", p) or "").replace(",", ", ") or None,
        "admin_url": admin_ip,
    }
