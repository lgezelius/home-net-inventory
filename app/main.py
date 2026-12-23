from fastapi import FastAPI, HTTPException, Request, Query, Depends
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi import Form
from datetime import timedelta
from urllib.parse import urlencode, urlsplit
from contextlib import asynccontextmanager
from sqlalchemy.orm import Session
from sqlalchemy import select, func
import threading
import time
import os
import sys
import re
from datetime import datetime, timezone
import json
import pathlib
import ipaddress
from typing import Literal

from .db import make_engine, make_sessionmaker, Base, add_missing_columns
from .models import Device, Interface
from .config import settings
from .scanner import run_nmap_discovery
from . import mdns_records, matter, vendors, manufacturer, device_info, fingerprint, homeassistant, apple, samsung, lg, merge, smartthings
from zeroconf import Zeroconf, ServiceBrowser


# Devices not seen for this long are "inactive": hidden from the device list by default.
INACTIVE_AFTER = timedelta(days=30)


_ID_CHARS = re.compile(r"[0-9A-F \-]+", re.IGNORECASE)


def _is_id_like(name: object) -> bool:
    """Names that are just an identifier, not something a person would call the device.

    Covers MAC-style hostnames ('105A95848FA1', used by Matter devices) and names
    derived from ID-only service instances ('9F2910D336C0C4B8 0000000000000001.
    matter. tcp.local', '1AB05C70 EFD5 4789 ... rp tunnel. tcp.local'): only hex
    digits, spaces and dashes before the first dot, at least 12 hex digits.
    """
    if not isinstance(name, str):
        return False
    if smartthings.is_hub_id_name(name):
        return True
    head = name.split(".", 1)[0].strip()
    return bool(_ID_CHARS.fullmatch(head)) and len(re.sub(r"[ \-]", "", head)) >= 12


# Default hostnames of Wi-Fi chip SDKs ("WICED-hap-C01148", "ESP_3A4B5C", "espressif"):
# the firmware never set a name, so they say nothing about the device.
_SDK_DEFAULT_HOST = re.compile(r"^(?:WICED|ESP|espressif|esp32|esp8266|lwip)(?:[-_]|$)", re.IGNORECASE)


def _is_sdk_default(name: object) -> bool:
    return isinstance(name, str) and bool(_SDK_DEFAULT_HOST.match(name.strip()))


def _compact_legacy_mdns_records(SessionLocal) -> None:
    """Bring stored mDNS service records up to the current format (idempotent).

    Collapses old append-only records and subtype copies (e.g. Matter's _V/_T/_L
    labels) into one entry per service.
    """
    db = SessionLocal()
    try:
        changed = 0
        for device in db.scalars(select(Device)).all():
            if not mdns_records.needs_compaction(device.mdns_srv):
                continue
            entries = mdns_records.compact(device.mdns_srv, device.first_seen, device.last_seen)
            device.mdns_srv = entries
            device.mdns_instances = mdns_records.stable_instances(entries)
            device.mdns_service_types = mdns_records.base_service_types(
                mdns_records.service_types(entries) + list(device.mdns_service_types or [])
            )
            db.commit()
            changed += 1
        if changed:
            print(f"Compacted mDNS service records for {changed} devices", flush=True)
    finally:
        db.close()


def _fill_vendors_and_fix_names(SessionLocal) -> None:
    """Fill vendors nmap missed and replace ID-like names (idempotent)."""
    db = SessionLocal()
    try:
        vendors_filled = names_fixed = 0
        for device in db.scalars(select(Device)).all():
            if not device.vendor:
                v = vendors.lookup_vendor(device.mac)
                if v:
                    device.vendor = v
                    vendors_filled += 1
            if any(_is_id_like(n) for n in (device.display_name, device.device_name, device.friendly_name)):
                if _is_id_like(device.device_name):
                    device.device_name = None
                if _is_id_like(device.friendly_name):
                    device.friendly_name = None
                if _is_id_like(device.display_name):
                    device.display_name = device.friendly_name or device.device_name or device.hostname
                names_fixed += 1
            if _apply_identity(device):
                names_fixed += 1
            if any(_is_sdk_default(n) for n in (device.display_name, device.friendly_name, device.mdns_name)):
                better = _pick_best_name(device.hostname, list(device.mdns_instances or []))
                better = better.removesuffix(".lan") if better else None
                for field in ("display_name", "friendly_name", "mdns_name"):
                    if _is_sdk_default(getattr(device, field)):
                        setattr(device, field, better)
                names_fixed += 1
        db.commit()
        if vendors_filled or names_fixed:
            print(f"Filled {vendors_filled} vendors; fixed {names_fixed} names", flush=True)
    finally:
        db.close()


# Name derivation from mDNS data (pure functions).

_HEXISH_TAIL = re.compile(r"[0-9a-f]{16,}$", re.IGNORECASE)

def _service_instance_to_friendly(instance: str) -> str:
    # Example: "Google-Nest-Mini-9770..._googlecast._tcp.local." -> "Google Nest Mini"
    s = instance
    s = s.rstrip(".")
    # Drop the service type suffix if present
    for suffix in (
        "._googlecast._tcp.local",
        "._hap._tcp.local",
        "._airplay._tcp.local",
        "._raop._tcp.local",
        "._companion-link._tcp.local",
        "._rdlink._tcp.local",
        "._remotepairing._tcp.local",
        "._rfb._tcp.local",
    ):
        if s.lower().endswith(suffix):
            s = s[: -len(suffix)]
            if suffix == "._hap._tcp.local":
                # HomeKit accessory names are shown as-is in the Home app ("Rachio-C01148").
                return s.strip()
            break
    # Remove long hex-ish tail after a dash
    if "-" in s:
        head, tail = s.rsplit("-", 1)
        if _HEXISH_TAIL.match(tail):
            s = head
    # Replace separators with spaces
    s = s.replace("_", " ").replace("-", " ").strip()
    return s

def _server_to_hostname(server: str | None) -> str | None:
    if not server:
        return None
    s = server.rstrip(".")
    # Most are like "Larrys-iPhone.local." or "Sucia.local."
    if s.lower().endswith(".local"):
        s = s[: -len(".local")]
    s = s.strip()
    if not s:
        return None
    # Filter out very machine-id-ish hostnames
    if len(s) >= 24 and re.fullmatch(r"[0-9a-f\-]{24,}", s, flags=re.IGNORECASE):
        return None
    return s

def _pick_best_name(hostname: str | None, instances: list[str]) -> str | None:
    # Prefer a real hostname, otherwise derive from best-looking instance name.
    # ID-like hostnames (Matter devices use their MAC) say nothing, so skip them.
    if (hostname and not _is_id_like(hostname) and not homeassistant.is_addon_host(hostname)
            and not _is_sdk_default(hostname)):
        return hostname
    best: str | None = None
    for inst in instances:
        # Home Assistant add-on containers ("d4953696-orb-homeassistant xjvyw._orb...").
        if homeassistant.is_addon_host(inst.split("._", 1)[0]) or "._orb._tcp" in inst:
            continue
        cand = _service_instance_to_friendly(inst)
        if not cand:
            continue
        # Prefer names that don't look like UUIDs/hex blobs
        if re.fullmatch(r"[0-9a-f\-]{16,}", cand, flags=re.IGNORECASE) or _is_id_like(cand):
            continue
        if best is None or len(cand) > len(best):
            best = cand
    return best


def _apply_home_assistant_identity(device: Device, hostname: str | None = None) -> bool:
    """Name a Home Assistant host after itself, not an add-on or its HomeKit Bridge.

    Returns True if anything changed.
    """
    if not homeassistant.is_home_assistant(device.mdns_srv):
        return False
    before = (device.device_name, device.friendly_name, device.mdns_name, device.display_name)
    machine = homeassistant.machine_hostname(device.mdns_srv)

    def _not_its_name(name: str | None) -> bool:
        return (
            not name
            or homeassistant.is_addon_host(name)
            or _is_id_like(name)
            or name.startswith("HASS Bridge")
        )

    info = homeassistant.detect(device.mdns_srv) or {}
    if info.get("os") == "Home Assistant OS":
        # A dedicated Home Assistant host: every other name it announces over mDNS belongs
        # to an add-on (ESPHome, Orb, ...) or an integration, and which one is heard first
        # changes from scan to scan. Name it after its DNS hostname instead.
        device.device_name = "Home Assistant"
        device.friendly_name = None
        if machine and device.mdns_name != machine:
            device.mdns_name = machine
        device.display_name = hostname or device.hostname or machine or "Home Assistant"
        return before != (device.device_name, device.friendly_name, device.mdns_name, device.display_name)

    # Anything else that also runs Home Assistant (a Mac running it in a VM) keeps its own
    # model and name; only names from an add-on or the HomeKit Bridge are replaced.
    if _not_its_name(device.device_name):
        device.device_name = "Home Assistant"
    if _not_its_name(device.friendly_name):
        device.friendly_name = None
    if _not_its_name(device.mdns_name) and machine:
        device.mdns_name = machine
    if _not_its_name(device.display_name):
        device.display_name = hostname or device.hostname or machine or "Home Assistant"
    return before != (device.device_name, device.friendly_name, device.mdns_name, device.display_name)


def _is_apple(device: Device) -> bool:
    if (device.vendor or "").startswith("Apple"):
        return True
    guess = manufacturer.infer({
        "mdns_srv": device.mdns_srv,
        "mdns_service_types": device.mdns_service_types,
        "hostname": device.hostname,
        "display_name": device.display_name,
        "mdns_name": device.mdns_name,
        "friendly_name": device.friendly_name,
    })
    return bool(guess and guess["name"] == "Apple")


def _apply_apple_identity(device: Device) -> bool:
    """Name an Apple device the way its owner did ("Larry's iPhone 16 Pro").

    Uses the name it announces for AirPlay, Companion Link, ...; without one, rebuilds
    it from the hostname ("Larrys-Apple-Watch" -> "Larry's Apple Watch"). The model
    identifier ("MacBookPro18,3") goes in device_name. Returns True if anything changed.
    """
    if not _is_apple(device):
        return False
    before = (device.display_name, device.friendly_name, device.device_name)
    name = apple.name_from_services(device.mdns_srv)
    if name:
        device.friendly_name = name
        device.display_name = name
    else:
        source = device.mdns_name if device.mdns_name and not _is_id_like(device.mdns_name) else device.hostname
        rebuilt = apple.name_from_hostname(source)
        if rebuilt:
            device.display_name = rebuilt
    ident = apple.identifier_from_services(device.mdns_srv)
    if ident:
        device.device_name = ident
    elif device.device_name and not apple.is_identifier(device.device_name):
        # A name copied into the model field ("Larrys-iPad-3"), not a model.
        device.device_name = None
    return before != (device.display_name, device.friendly_name, device.device_name)


_AIRPLAY_SERVICES = ("_airplay._tcp.local.", "_raop._tcp.local.")


def _apply_receiver_identity(device: Device) -> bool:
    """Name AirPlay receivers (TVs, speakers) by their AirPlay name, the one their owner set.

    Samsung TVs also report their name and full model number through their device-info
    API (stored by fingerprinting). Returns True if anything changed.
    """
    before = (device.display_name, device.friendly_name, device.device_name)
    air = [e for e in device.mdns_srv or [] if isinstance(e, dict) and e.get("service_type") in _AIRPLAY_SERVICES]
    tv = samsung.info_from_fingerprint(device.fingerprint) or {}
    name = apple.name_from_services(air) or _normalize_name(tv.get("name"))
    if name:
        device.friendly_name = name
        device.display_name = name
    if tv.get("modelName"):
        device.device_name = tv["modelName"]
    return before != (device.display_name, device.friendly_name, device.device_name)


def _normalize_name(name: object) -> str | None:
    if not isinstance(name, str) or not name.strip():
        return None
    return name.strip().replace("\u2019", "'").replace("\u2018", "'")


def _apply_identity(device: Device, hostname: str | None = None) -> bool:
    """Brand-specific naming, most specific first. Returns True if anything changed."""
    changed = _apply_home_assistant_identity(device, hostname)
    if (homeassistant.detect(device.mdns_srv) or {}).get("os") == "Home Assistant OS":
        return changed  # a dedicated Home Assistant host is named after its hostname
    if _is_apple(device):
        return _apply_apple_identity(device) or changed
    hub = smartthings.detect(device.mdns_srv)
    if hub:
        # Its name is only in the SmartThings cloud; the model is the best name on the LAN.
        before = (device.display_name, device.friendly_name, device.device_name)
        device.device_name = hub["model"]
        if _is_id_like(device.friendly_name):
            device.friendly_name = None
        if not device.friendly_name:
            device.display_name = hub["model"]
        return before != (device.display_name, device.friendly_name, device.device_name) or changed
    return _apply_receiver_identity(device) or changed


def create_app(*, start_scanner: bool = True, db_url: str | None = None) -> FastAPI:
    """Create the FastAPI app.

    - Creates engine/sessionmaker
    - Creates tables
    - Optionally starts the background scan loop (disable in tests)
    """

    def scan_loop():
        while True:
            do_scan()
            time.sleep(settings.scan_interval_seconds)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if start_scanner:
            t = threading.Thread(target=scan_loop, daemon=True)
            t.start()
        yield

    app = FastAPI(title="Home Net Inventory", lifespan=lifespan)
    templates = Jinja2Templates(directory="templates")
    SERVICE_LABELS: dict[str, str] = {
        "_adisk._tcp":              "Time Machine Disk",
        "_afpovertcp._tcp":         "AFP File Sharing",
        "_airplay._tcp":            "AirPlay",
        "_amazon-expiscor._udp":    "Amazon Device Discovery",
        "_amzn-wplay._tcp":         "Amazon Fire TV",
        "_androidtvremote2._tcp":   "Android TV Remote",
        "_apple-mobdev2._tcp":      "Apple Wi-Fi Sync",
        "_appletv-v2._tcp":         "Apple TV (v2)",
        "_asquic._udp":             "Apple QUIC",
        "_atc._tcp":                "Apple TV/iTunes Controller",
        "_cdm._tcp":                "HP Cloud / Device Management",
        "_companion-link._tcp":     "Apple Companion Link",
        "_continuity._tcp":         "Apple Continuity",
        "_daap._tcp":               "DAAP / iTunes",
        "_device-info._tcp":        "Device Info",
        "_display._tcp":            "Miracast (Wireless Display)",
        "_dlna._tcp":               "DLNA/UPnP",
        "_dnssd-server._udp":       "DNS-SD Server (Thread)",
        "_esphomebuilder._tcp":     "ESPHome Device Builder",
        "_esphomelib._tcp":         "ESPHome Device",
        "_gamed._tcp":              "Apple Game Center",
        "_ghp._tcp":                "Google Home Protocol",
        "_googcrossdevice._tcp":    "Google Cross-Device",
        "_googlecast._tcp":         "Google Cast",
        "_googlerpc._tcp":          "Google RPC",
        "_googlezone._tcp":         "Google Cast Multi-Room Audio",
        "_hap._tcp":                "HomeKit",
        "_home-assistant._tcp":     "Home Assistant",
        "_home-sharing._tcp":       "Home Sharing",
        "_hscp._tcp":               "Apple Home Sharing",
        "_http._tcp":               "HTTP",
        "_https._tcp":              "HTTPS",
        "_hue._tcp":                "Philips Hue",
        "_ipp._tcp":                "IPP Printing",
        "_ipps._tcp":               "IPP Printing (TLS)",
        "_ippusb._tcp":             "IPP Printing over USB",
        "_matter._tcp":             "Matter (IP)",
        "_matterc._udp":            "Matter (pairing mode)",
        "_meshcop._udp":            "Thread Border Router",
        "_orb._tcp":                "Orb Sensor",
        "_pdl-datastream._tcp":     "Raw Printing (port 9100)",
        "_printer._tcp":            "Printer",
        "_raop._tcp":               "AirPlay Audio (RAOP)",
        "_rdlink._tcp":             "Remote Desktop Link",
        "_remotepairing._tcp":      "Remote Pairing",
        "_rfb._tcp":                "Screen Sharing (VNC)",
        "_rp-tunnel._tcp":          "Apple Remote Pairing Tunnel",
        "_rpft._tcp":               "Apple Remote Pairing File Transfer",
        "_sftp-ssh._tcp":           "SFTP",
        "_shelly._tcp":             "Shelly",
        "_sleep-proxy._udp":        "Bonjour Sleep Proxy",
        "_smartthings-hedge._tcp":  "SmartThings Hedge",
        "_smartthings._tcp":        "SmartThings",
        "_smb._tcp":                "SMB File Sharing",
        "_sonos._tcp":              "Sonos",
        "_spotify-connect._tcp":    "Spotify Connect",
        "_srpl-tls._tcp":           "Thread SRP Replication",
        "_ssh._tcp":                "SSH",
        "_touch-able._tcp":         "iTunes Remote (DACP)",
        "_touch-remote._tcp":       "iTunes Remote Pairing (DACP)",
        "_trel._udp":               "Thread over Wi-Fi/Ethernet (TREL)",
        "_uscan._tcp":              "eSCL Scanning",
        "_uscans._tcp":             "eSCL Scanning (TLS)",
        "_viziocast._tcp":          "Vizio SmartCast",
        "_wled._tcp":               "WLED",
        "_workstation._tcp":        "Workstation",
    }

    resolved_url = db_url or settings.resolved_db_url()
    engine = make_engine(resolved_url)
    SessionLocal = make_sessionmaker(engine)

    Base.metadata.create_all(bind=engine)
    added = add_missing_columns(engine)
    if added:
        print(f"Added database columns: {', '.join(added)}")
    _compact_legacy_mdns_records(SessionLocal)
    _fill_vendors_and_fix_names(SessionLocal)

    app.state.engine = engine
    app.state.SessionLocal = SessionLocal
    app.state.scan_lock = threading.Lock()
    app.state.scan_state = {
        "running": False,
        "last_started": None,
        "last_finished": None,
        "last_error": None,
        "last_macless_hosts": [],
    }
    app.state.background_scanner_enabled = start_scanner

    def get_db(request: Request):
        db = request.app.state.SessionLocal()
        try:
            yield db
        finally:
            db.close()

    def _debug_enabled() -> bool:
        return bool(getattr(settings, "enable_debug_logs", False))

    def _debug_path() -> pathlib.Path:
        return pathlib.Path(getattr(settings, "debug_dir", "/data/debug"))

    def _write_debug_text(filename: str, text: str) -> None:
        if not _debug_enabled():
            return
        d = _debug_path()
        d.mkdir(parents=True, exist_ok=True)
        (d / filename).write_text(text, encoding="utf-8")

    def _append_debug_text(filename: str, text: str) -> None:
        if not _debug_enabled():
            return
        d = _debug_path()
        d.mkdir(parents=True, exist_ok=True)
        path = d / filename
        try:
            existing = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            existing = ""
        path.write_text(existing + text, encoding="utf-8")


    def _write_debug_json(filename: str, payload: object) -> None:
        if not _debug_enabled():
            return
        d = _debug_path()
        d.mkdir(parents=True, exist_ok=True)
        (d / filename).write_text(
            json.dumps(payload, indent=2, sort_keys=True, default=str),
            encoding="utf-8",
        )

    def _cast_debug_name(ip: str, tag: str, ext: str = "txt") -> str:
        ts = _utcnow().strftime("%Y%m%d-%H%M%S")
        return f"{ts}-cast-{ip}-{tag}.{ext}"

    def _utcnow() -> datetime:
        # Always generate UTC-aware timestamps (UTC+0)
        return datetime.now(timezone.utc)

    def _dt_iso(dt: datetime | None) -> str | None:
        # Human-readable ISO-8601 with explicit UTC offset.
        if dt is None:
            return None
        if dt.tzinfo is None:
            # Since you plan to recreate the DB, we don't aim for legacy support,
            # but normalize defensively in case SQLite returns naive datetimes.
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()

    def _normalize_mac(mac: str | None) -> str | None:
        if not mac:
            return None
        mac = str(mac).strip()
        if not mac:
            return None
        return mac.upper()

    def _normalize_str(val: str | None) -> str | None:
        if not isinstance(val, str):
            return None
        s = val.strip()
        if not s:
            return None
        # Normalize curly apostrophes to ASCII for consistency.
        s = s.replace("\u2019", "'").replace("\u2018", "'")
        return s

    def _fetch_googlecast_info(ip: str, port: int | None = None) -> dict[str, object] | None:
        url = f"http://{ip}:{port or 8008}/setup/eureka_info?options=detail"
        try:
            import httpx as _httpx  # local import to avoid module-level missing httpx issues
            r = _httpx.get(url, timeout=2.0, headers={"Accept": "application/json"})
            if r.status_code != 200:
                _append_debug_text(_cast_debug_name(ip, "error"), f"{url} returned {r.status_code}\n")
                return None
            try:
                data = r.json()
            except Exception as e:
                _append_debug_text(_cast_debug_name(ip, "error"), f"{url} json error: {e}; body[:500]={r.text[:500]!r}\n")
                return None
            if isinstance(data, dict):
                _write_debug_json(_cast_debug_name(ip, "success", "json"), data)
                return data
            _append_debug_text(_cast_debug_name(ip, "error"), f"{url} returned non-dict JSON\n")
        except Exception as e:
            _append_debug_text(_cast_debug_name(ip, "error"), f"{url} failed: {e}\n")
            return None
        return None

    def _try_googlecast_info(ip: str, srv_list: list[dict[str, object]] | None) -> dict[str, object] | None:
        # Try common ports and any discovered cast ports.
        seen_ports: set[int] = set()
        for port in (8008, 8009, 8443):
            seen_ports.add(port)
            _append_debug_text(_cast_debug_name(ip, "attempt"), f"Trying {ip}:{port}\n")
            info = _fetch_googlecast_info(ip, port=port)
            if info:
                return info
        if srv_list:
            for s in srv_list:
                if not isinstance(s, dict):
                    continue
                stype = s.get("service_type")
                if not (isinstance(stype, str) and "_googlecast._tcp" in stype):
                    continue
                port = s.get("port")
                tgt = s.get("target") or ip
                try:
                    port_int = int(port) if port is not None else None
                except Exception:
                    port_int = None
                if port_int and port_int in seen_ports:
                    continue
                if port_int:
                    seen_ports.add(port_int)
                _append_debug_text(_cast_debug_name(ip, "attempt"), f"Trying {tgt}:{port_int or '(default)'} via SRV\n")
                info = _fetch_googlecast_info(str(tgt), port=port_int)
                if info:
                    return info
        return None

    def _mdns_device_and_friendly(txt: dict[str, str] | None, best_name: str | None) -> tuple[str | None, str | None]:
        """Derive model-like (device_name) and friendly names from TXT/best_name."""
        if not isinstance(txt, dict):
            txt = {}

        def _pick(candidates: list[str | None]) -> str | None:
            for c in candidates:
                s = _normalize_str(c)
                if s:
                    # Skip obviously placeholder numeric blobs (e.g., "0,1,2")
                    if all(ch in "0123456789, " for ch in s):
                        continue
                    return s
            return None

        model = _pick([txt.get("model"), txt.get("md"), best_name])
        friendly = _pick([txt.get("fn"), txt.get("name"), best_name])
        return model, friendly

    def _ip_sort_key(ip: str | None):
        # Numeric, octet-by-octet order (1.2 < 1.9 < 1.10); IPv4 before IPv6.
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return (addr.version, int(addr))

    def _sort_devices(devices: list[Device], sort: str, direction: str) -> list[Device]:
        """Sort by name, ip or mac. Devices missing the sort value always go last."""
        ip_key = lambda d: _ip_sort_key(d.ip) or (99, 0)
        mac_key = lambda d: d.mac or ""
        if sort == "name":
            primary = lambda d: d.display_name.casefold() if d.display_name else None
            tiebreak = lambda d: (ip_key(d), mac_key(d))
        elif sort == "mac":
            primary = lambda d: d.mac or None
            tiebreak = lambda d: ip_key(d)
        else:
            primary = lambda d: _ip_sort_key(d.ip)
            tiebreak = mac_key

        present = [d for d in devices if primary(d) is not None]
        missing = [d for d in devices if primary(d) is None]
        present.sort(key=lambda d: (primary(d), tiebreak(d)), reverse=(direction == "desc"))
        missing.sort(key=tiebreak)
        return present + missing

    def _proxmox_nodes(db: Session) -> list[str]:
        """Proxmox VE node names found by fingerprinting ("f3")."""
        nodes = []
        for fp in db.scalars(select(Device.fingerprint).where(Device.fingerprint.is_not(None))):
            for prod in fingerprint.identify(fp)["products"]:
                if prod["name"] == "Proxmox VE" and prod["detail"].startswith("node "):
                    nodes.append(prod["detail"][len("node "):])
        return sorted(set(nodes))

    def _virtual_machine(d: Device, pve_nodes: list[str]) -> dict[str, object] | None:
        platform = vendors.virtual_platform(d.mac)
        if not platform:
            return None
        host = pve_nodes[0] if platform == "Proxmox VE" and len(pve_nodes) == 1 else None
        return {
            "platform": platform,
            "host": host,
            "hosts": pve_nodes if platform == "Proxmox VE" else [],
            "kind": vendors.guest_kind(platform),
            "reason": f"its MAC prefix {d.mac[:8]} is one {platform} gives its "
            + ("VMs and containers" if vendors.guest_kind(platform) == "VM or container" else "VMs"),
        }

    def _model_name(code: str | None, out: dict[str, object]) -> str | None:
        """Marketing name for a model code, decoded by its maker's scheme."""
        if apple.is_identifier(code):
            return apple.model_name(code)
        guess = manufacturer.infer(out)
        makers = " ".join(x for x in (out.get("vendor"), guess["name"] if guess else None) if isinstance(x, str))
        if re.search(r"\bsamsung\b", makers, re.I):
            return samsung.model_name(code)
        if re.search(r"\bLG\b", makers):
            return lg.model_name(code)
        return None

    def _device_to_dict(d: Device, pve_nodes: list[str] | None = None) -> dict[str, object]:
        out: dict[str, object] = {
            "id": d.id,
            "mac": d.mac,
            "vendor": d.vendor,
            "ip": d.ip,
            "hostname": d.hostname,
            "device_name": d.device_name,
            "friendly_name": d.friendly_name,
            "display_name": d.display_name,
            "mdns_name": d.mdns_name,
            "mdns_srv": d.mdns_srv,
            "mdns_service_types": d.mdns_service_types,
            "mdns_instances": d.mdns_instances,
            "mdns_txt": d.mdns_txt,
            "googlecast_info": d.googlecast_info,
            "fingerprint": d.fingerprint,
            "fingerprinted_at": _dt_iso(d.fingerprinted_at),
            "first_seen": _dt_iso(d.first_seen),
            "last_seen": _dt_iso(d.last_seen),
            "inactive": _is_inactive(d),
        }
        out["likely_manufacturer"] = manufacturer.likely_manufacturer(out)
        ha = homeassistant.detect(d.mdns_srv, d.fingerprint)
        out["home_assistant"] = ha
        out["software"] = homeassistant.summary(ha) or fingerprint.summary(d.fingerprint)
        out["virtual_machine"] = _virtual_machine(d, pve_nodes or [])
        out["model_name"] = _model_name(d.device_name, out)
        out["interfaces"] = [
            {
                "id": i.id, "mac": i.mac, "vendor": i.vendor, "ip": i.ip, "hostname": i.hostname,
                "first_seen": _dt_iso(i.first_seen), "last_seen": _dt_iso(i.last_seen),
                "kind": merge.interface_kind(i.mac, i.vendor), "primary": i.mac == d.mac,
            }
            for i in d.interfaces
        ]
        return out

    def fingerprint_devices(db: Session, device_ids: list[int], force: bool = False) -> int:
        """Probe devices whose fingerprint is missing or older than the interval. Returns how many."""
        cutoff = _utcnow() - timedelta(hours=settings.fingerprint_interval_hours)
        due: list[tuple[int, str]] = []
        extra: dict[str, list[int]] = {}
        for d in db.scalars(select(Device).where(Device.id.in_(device_ids))):
            if not d.ip:
                continue
            at = d.fingerprinted_at
            if at is not None and at.tzinfo is None:
                at = at.replace(tzinfo=timezone.utc)
            if force or at is None or at < cutoff:
                due.append((d.id, d.ip))
                # Add-ons that don't announce themselves are found by their ports.
                if homeassistant.is_home_assistant(d.mdns_srv) or "Home Assistant" in (
                    fingerprint.summary(d.fingerprint) or ""
                ):
                    extra[d.ip] = list(homeassistant.ADDON_PORTS)
        # End the read transaction: probing takes seconds and must not hold the database.
        db.commit()
        if not due:
            return 0
        results = fingerprint.probe_hosts(
            sorted({ip for _id, ip in due}),
            extra_ports=extra,
            check_only={p for p, (_name, http) in homeassistant.ADDON_PORTS.items() if not http},
        )
        now = _utcnow()
        for device_id, ip in due:
            d = db.get(Device, device_id)
            if d is None or ip not in results:
                continue
            d.fingerprint = results[ip]
            d.fingerprinted_at = now
            _apply_identity(d)  # e.g. a Samsung TV's model number from its API
        db.commit()
        return len(due)

    app.state.fingerprint_devices = fingerprint_devices

    def _is_inactive(d: Device) -> bool:
        if d.last_seen is None:
            return True
        seen = d.last_seen if d.last_seen.tzinfo else d.last_seen.replace(tzinfo=timezone.utc)
        return _utcnow() - seen > INACTIVE_AFTER

    def _serialize_devices(
        db: Session,
        limit: int | None = None,
        sort: str = "ip",
        direction: str = "asc",
        include_inactive: bool = True,
    ) -> list[dict[str, object]]:
        devices = list(db.scalars(select(Device)).all())
        suggestions = merge.candidates(devices)
        if not include_inactive:
            devices = [d for d in devices if not _is_inactive(d)]
        devices = _sort_devices(devices, sort, direction)
        if limit and limit > 0:
            devices = devices[:limit]
        pve_nodes = _proxmox_nodes(db)
        out = []
        for d in devices:
            item = _device_to_dict(d, pve_nodes)
            item["possibly_same_as"] = sorted(c["device"].id for c in suggestions.get(d.id, []))
            out.append(item)
        return out

    def _decode_txt(props: dict[bytes, bytes] | None) -> dict[str, str]:
        if not props:
            return {}
        out: dict[str, str] = {}
        for k, v in props.items():
            try:
                ks = k.decode("utf-8", errors="ignore")
            except Exception:
                continue
            try:
                vs = v.decode("utf-8", errors="ignore")
            except Exception:
                vs = ""
            out[ks] = vs
        return out

    def _instance_service_type(instance: str) -> str | None:
        # "Name._airplay._tcp.local." -> "_airplay._tcp.local."
        m = re.search(r"(_[^.]+\._(?:tcp|udp)\.local\.?)$", instance)
        return m.group(1) if m else None

    def _filter_mdns_txt(txt: dict[str, str]) -> dict[str, str]:
        # Keep keys that are useful for device identification; drop likely-sensitive tokens.
        deny = {"authtag", "authTag", "token", "access_token", "password", "passwd"}
        allow_prefixes = ("id", "identifier", "model", "md", "mf", "mfg", "manufacturer", "ver", "minver", "pv", "flags", "fn", "name", "device", "type")
        out: dict[str, str] = {}
        for k, v in txt.items():
            if k in deny:
                continue
            kl = k.lower()
            if kl in deny:
                continue
            if kl.startswith(allow_prefixes):
                out[k] = v
        # Cap size defensively
        if len(out) > 25:
            out = dict(list(out.items())[:25])
        for k in list(out.keys()):
            if out[k] is not None and len(out[k]) > 256:
                out[k] = out[k][:256]
        return out

    def collect_mdns_signals(timeout_seconds: int = 6) -> dict[str, dict[str, object]]:
        """Collect best-effort mDNS identity/type signals.

        Returns a mapping: ip -> {
            "hostname": str|None,
            "service_types": list[str],
            "instances": list[str],
            "srv": list[dict],           # SRV target/port per instance
            "txt": dict[str,str],
        }
        """

        base_service_types = [
            "_googlecast._tcp.local.",
            "_hap._tcp.local.",
            "_airplay._tcp.local.",
            "_raop._tcp.local.",
            "_companion-link._tcp.local.",
            "_rdlink._tcp.local.",
            "_remotepairing._tcp.local.",
            "_ssh._tcp.local.",
            "_sftp-ssh._tcp.local.",
            "_workstation._tcp.local.",
            "_printer._tcp.local.",
            "_ipp._tcp.local.",
            "_ipps._tcp.local.",
            "_http._tcp.local.",
            "_https._tcp.local.",
            "_device-info._tcp.local.",
            "_spotify-connect._tcp.local.",
            "_sonos._tcp.local.",
            "_daap._tcp.local.",
            "_dlna._tcp.local.",
            "_smb._tcp.local.",
        ]

        zc = Zeroconf()
        results: dict[str, dict[str, object]] = {}
        discovered_types: set[str] = set()

        def upsert_ip(ip: str) -> dict[str, object]:
            if ip not in results:
                results[ip] = {"hostname": None, "service_types": [], "instances": [], "srv": [], "txt": {}}
            return results[ip]

        class _ServiceTypeListener:
            def add_service(self, zc_obj, stype: str, name: str):
                if name:
                    discovered_types.add(name)

            def remove_service(self, zc_obj, service_type: str, name: str):
                return

            def update_service(self, zc_obj, service_type: str, name: str):
                return

        class Listener:
            def add_service(self, zc_obj, service_type: str, name: str):
                info = zc_obj.get_service_info(service_type, name, timeout=1500)
                if not info:
                    return

                # Prefer IPv4 for device association; capture target/port for identity.
                ips: list[str] = []
                try:
                    for addr in info.addresses or []:
                        if len(addr) == 4:
                            ips.append(".".join(str(b) for b in addr))
                except Exception:
                    ips = []

                if not ips:
                    return

                hostname = _server_to_hostname(getattr(info, "server", None))
                raw_txt = _decode_txt(getattr(info, "properties", None))
                txt = _filter_mdns_txt(raw_txt)
                target = _server_to_hostname(getattr(info, "server", None))
                port = getattr(info, "port", None)

                for ip in ips:
                    rec = upsert_ip(ip)
                    # Merge hostname. The _workstation target is the machine's own name;
                    # Home Assistant add-ons announce under their container hostnames.
                    # The Orb app announces under its own made-up hostname ("localhost-j75vz").
                    if (hostname and not homeassistant.is_addon_host(hostname) and not _is_sdk_default(hostname)
                            and service_type != "_orb._tcp.local."):
                        if service_type == "_workstation._tcp.local." or not rec.get("hostname"):
                            rec["hostname"] = hostname

                    # Merge service types (unique)
                    st = rec.get("service_types")
                    if isinstance(st, list) and service_type not in st:
                        st.append(service_type)

                    # Merge instances (unique)
                    inst = rec.get("instances")
                    if isinstance(inst, list) and name not in inst:
                        inst.append(name)

                    # Merge SRV targets/ports
                    srv_list = rec.get("srv")
                    if isinstance(srv_list, list):
                        entry = {
                            "instance": name,
                            "service_type": service_type,
                            "target": target,
                            "port": port,
                            "txt": mdns_records.filter_service_txt(raw_txt),
                        }
                        if entry not in srv_list:
                            srv_list.append(entry)

                    # Merge TXT (prefer existing keys; fill missing)
                    t = rec.get("txt")
                    if isinstance(t, dict) and txt:
                        for k, v in txt.items():
                            if k not in t:
                                t[k] = v

            def remove_service(self, zc_obj, service_type: str, name: str):
                return

            def update_service(self, zc_obj, service_type: str, name: str):
                return

        listeners = []
        browsers = []
        try:
            # Discover additional service types first.
            type_listener = _ServiceTypeListener()
            browsers.append(ServiceBrowser(zc, "_services._dns-sd._udp.local.", type_listener))
            time.sleep(min(2, timeout_seconds))

            # Union base + discovered types (deduped).
            service_types = sorted(set(base_service_types).union(discovered_types))

            for stype in service_types:
                l = Listener()
                listeners.append(l)
                browsers.append(ServiceBrowser(zc, stype, l))
            time.sleep(timeout_seconds)
        finally:
            # Stop all browsers to avoid thread leaks across scans.
            for b in browsers:
                try:
                    b.cancel()
                except Exception:
                    pass
            try:
                zc.close()
            except Exception:
                pass

        # Add derived best_name into each record.
        for ip, rec in results.items():
            hostname = rec.get("hostname") if isinstance(rec.get("hostname"), str) else None
            instances = rec.get("instances") if isinstance(rec.get("instances"), list) else []
            best = _pick_best_name(hostname, [str(x) for x in instances])
            rec["best_name"] = best

        return results
    # Expose for testing/monkeypatching.
    sys.modules[__name__].collect_mdns_signals = collect_mdns_signals

    # update/insert device info into inventory
    def upsert_device_and_observation(
        db: Session,
        ip: str,
        hostname: str | None,
        mac: str | None,
        vendor: str | None,
        mdns: dict[str, object] | None = None,
    ) -> Device:
        mac = _normalize_mac(mac)
        # nmap's prefix list can lag; fall back to our own lookup.
        vendor = vendor or vendors.lookup_vendor(mac)

        device = None

        if mac:
            device = db.scalar(select(Device).where(Device.mac == mac))
            if device is None:
                # A merged device's other interfaces (a TV's Wi-Fi as well as its Ethernet).
                iface = db.scalar(select(Interface).where(Interface.mac == mac))
                device = iface.device if iface else None

        if device is None:
            now = _utcnow()
            device = Device(mac=mac, vendor=vendor, first_seen=now, last_seen=now)
            db.add(device)
            db.flush()

        if vendor and not device.vendor:
            device.vendor = vendor

        # Update last-known mDNS identity/type signals on the Device.
        if mdns:
            best_name = mdns.get("best_name")
            if _is_id_like(best_name) or homeassistant.is_addon_host(best_name) or _is_sdk_default(best_name):
                best_name = None
            txt = mdns.get("txt") if isinstance(mdns.get("txt"), dict) else {}
            model_name, friendly_name = _mdns_device_and_friendly(txt, best_name if isinstance(best_name, str) else None)
            model_name = None if _is_id_like(model_name) else model_name
            friendly_name = None if _is_id_like(friendly_name) else friendly_name
            if isinstance(best_name, str) and best_name:
                if not device.mdns_name:
                    device.mdns_name = best_name

            if model_name and not device.device_name:
                device.device_name = model_name

            if friendly_name:
                # Allow updates when a friendly name becomes available later.
                if device.friendly_name != friendly_name:
                    device.friendly_name = friendly_name

            # Keep display_name synced to best available signal (friendly > model > mdns best > hostname).
            preferred_display = (
                friendly_name
                or model_name
                or (best_name if isinstance(best_name, str) else None)
                or (hostname if isinstance(hostname, str) and hostname else None)
            )
            if preferred_display:
                device.display_name = preferred_display
            elif _is_id_like(device.display_name) and hostname:
                device.display_name = hostname
            # One entry per service (latest port/TXT), expiring after 30 days unseen.
            stored_srv = device.mdns_srv or []
            if mdns_records.needs_compaction(stored_srv):
                stored_srv = mdns_records.compact(stored_srv, device.first_seen, device.last_seen)
            srv = mdns.get("srv") if isinstance(mdns.get("srv"), list) else []
            merged_srv = mdns_records.merge_scan(stored_srv, srv, now=_utcnow())
            device.mdns_srv = merged_srv

            # Per-service TXT often names the exact model (printers' "ty", Cast "md", ...).
            service_model = device_info.model_from_services(merged_srv)
            if service_model and not _is_id_like(service_model):
                if device.device_name != service_model:
                    device.device_name = service_model
                has_real_friendly = bool(txt.get("fn") or txt.get("name")) or any(
                    (e.get("txt") or {}).get("fn") for e in merged_srv
                )
                display_is_default = (
                    not device.display_name
                    or _is_id_like(device.display_name)
                    or device_info.is_default_name(device.display_name, device.mac)
                )
                if not has_real_friendly and display_is_default and device_info.is_human_model(service_model):
                    device.display_name = service_model

            stypes = mdns.get("service_types") if isinstance(mdns.get("service_types"), list) else []
            device.mdns_service_types = mdns_records.base_service_types(
                mdns_records.service_types(merged_srv) + [str(x) for x in stypes if x]
            )

            inst = mdns.get("instances") if isinstance(mdns.get("instances"), list) else []
            scanned_stable = {
                str(x) for x in inst
                if x and not mdns_records.is_ephemeral_instance(str(x), _instance_service_type(str(x)))
            }
            device.mdns_instances = sorted(set(mdns_records.stable_instances(merged_srv)) | scanned_stable)

            txt = mdns.get("txt")
            if isinstance(txt, dict):
                current = dict(device.mdns_txt or {})
                for k, v in txt.items():
                    if k not in current and isinstance(v, str):
                        current[k] = v
                device.mdns_txt = current

            _apply_identity(device, hostname)

        else:
            # No mDNS data: fall back to hostname for display_name if empty.
            if hostname and not device.display_name:
                device.display_name = hostname

        # Opportunistically fetch Google Cast info if present.
        if ip:
            has_cast = False
            for st in device.mdns_service_types or []:
                if st and "_googlecast._tcp" in st:
                    has_cast = True
                    break
            if has_cast:
                _append_debug_text(_cast_debug_name(ip, "attempt"), "Attempting Cast info fetch\n")
                info = _try_googlecast_info(ip, device.mdns_srv)
                if info:
                    device.googlecast_info = info
                else:
                    _append_debug_text(_cast_debug_name(ip, "error"), "Cast fetch returned no data\n")

        # Use one timestamp so device fields stay consistent.
        now = _utcnow()
        device.last_seen = now
        device.ip = ip
        device.hostname = hostname
        for iface in device.interfaces:
            if iface.mac == mac:
                iface.last_seen, iface.ip, iface.hostname = now, ip, hostname
                if vendor and not iface.vendor:
                    iface.vendor = vendor

        return device

    def _set_phase(text: str | None) -> None:
        app.state.scan_state["phase"] = text

    def do_scan() -> bool:
        if not app.state.scan_lock.acquire(blocking=False):
            return False
        _run_locked_scan()
        return True

    def start_scan_in_background() -> bool:
        """Start a scan in a thread unless one is running. The lock is taken here, so the
        caller can report "running" right away. Returns False if a scan was already running."""
        if not app.state.scan_lock.acquire(blocking=False):
            return False
        app.state.scan_state["running"] = True
        app.state.scan_state["last_started"] = _utcnow()
        _set_phase("Starting")
        threading.Thread(target=_run_locked_scan, daemon=True).start()
        return True

    def _run_locked_scan() -> None:
        """Run one scan. The caller holds scan_lock; it's released here."""
        try:
            app.state.scan_state["running"] = True
            app.state.scan_state["last_error"] = None
            app.state.scan_state["last_started"] = _utcnow()
            app.state.scan_state["last_macless_hosts"] = []

            scan_tag = _utcnow().strftime("%Y%m%d-%H%M%S")

            db = SessionLocal()
            try:
                mdns_by_ip: dict[str, dict[str, object]] = {}
                if settings.enable_mdns:
                    _set_phase("Listening for mDNS announcements")
                    # Allow monkeypatching via module attribute in tests.
                    collect_fn = getattr(sys.modules[__name__], "collect_mdns_signals", collect_mdns_signals)
                    data = collect_fn(timeout_seconds=6)
                    if isinstance(data, dict):
                        mdns_by_ip = data
                _write_debug_json(f"{scan_tag}-mdns.json", mdns_by_ip)

                scan_summary = {
                    "cidrs": settings.cidr_list(),
                    "nmap_hosts": {},
                    "devices_upserted": 0,
                    "macless_hosts": [],
                    "fingerprinted": 0,
                }
                seen_ids: list[int] = []
                for cidr in settings.cidr_list():
                    _set_phase(f"Pinging {cidr}")
                    hosts = run_nmap_discovery(cidr)

                    # Debug: write the parsed nmap results (hosts list). Raw nmap XML is not available here
                    # without enhancing `scanner.py` to return stdout; this still helps diagnose "missing" devices.
                    safe_cidr = cidr.replace("/", "_").replace(":", "-")
                    _write_debug_json(
                        f"{scan_tag}-nmap-{safe_cidr}.json",
                        [
                            {"ip": h.ip, "hostname": h.hostname, "mac": h.mac, "vendor": h.vendor}
                            for h in hosts
                        ],
                    )
                    scan_summary["nmap_hosts"][cidr] = len(hosts)

                    for n, h in enumerate(hosts, 1):
                        _set_phase(f"Updating devices on {cidr} ({n}/{len(hosts)})")
                        normalized_mac = _normalize_mac(h.mac)
                        if not normalized_mac:
                            mdns = mdns_by_ip.get(h.ip, {})
                            scan_summary["macless_hosts"].append(
                                {
                                    "ip": h.ip,
                                    "hostname": h.hostname,
                                    "vendor": h.vendor,
                                    "mdns_name": mdns.get("best_name"),
                                }
                            )
                            continue

                        device = upsert_device_and_observation(
                            db,
                            h.ip,
                            h.hostname,
                            normalized_mac,
                            h.vendor,
                            mdns=mdns_by_ip.get(h.ip),
                        )
                        # Commit per device so the write lock is never held across
                        # nmap runs or network fetches (keeps the UI responsive).
                        db.commit()
                        seen_ids.append(device.id)
                        scan_summary["devices_upserted"] += 1
                db.commit()
                # New devices get probed in the scan that finds them; others once per interval.
                if settings.enable_fingerprint and seen_ids:
                    _set_phase("Probing ports")
                    scan_summary["fingerprinted"] = fingerprint_devices(db, seen_ids)
                app.state.scan_state["last_devices_seen"] = len(seen_ids)
                _write_debug_json(f"{scan_tag}-summary.json", scan_summary)
                # Keep a lightweight record of mac-less hosts in memory for visibility via /scan/status
                app.state.scan_state["last_macless_hosts"] = scan_summary["macless_hosts"]
            finally:
                db.close()

            app.state.scan_state["last_finished"] = _utcnow()
        except Exception as e:
            app.state.scan_state["last_error"] = str(e)
            _write_debug_text(f"{_utcnow().strftime('%Y%m%d-%H%M%S')}-error.txt", str(e))
        finally:
            app.state.scan_state["running"] = False
            _set_phase(None)
            app.state.scan_lock.release()

    @app.post("/scan")
    def trigger_scan(sync: bool = Query(False)):
        if sync:
            if app.state.background_scanner_enabled:
                raise HTTPException(
                    status_code=409,
                    detail="Sync scan not allowed while background scanner is enabled",
                )

            ran = do_scan()
            if not ran:
                raise HTTPException(status_code=409, detail="Scan already running")
            return {"ok": True, "mode": "sync"}

        if not start_scan_in_background():
            raise HTTPException(status_code=409, detail="Scan already running")
        return {"ok": True, "mode": "async"}

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/ui/devices", status_code=307)

    @app.get("/scan/status")
    def scan_status():
        st = app.state.scan_state
        return {
            "running": st["running"],
            "last_started": _dt_iso(st["last_started"]),
            "last_finished": _dt_iso(st["last_finished"]),
            "last_error": st["last_error"],
            "macless_hosts": st.get("last_macless_hosts", []),
        }

    @app.get("/devices")
    def list_devices(
        db: Session = Depends(get_db),
        limit: int | None = None,
        sort: Literal["name", "ip", "mac"] = "ip",
        direction: Literal["asc", "desc"] = Query("asc", alias="dir"),
    ):
        return _serialize_devices(db, limit=limit, sort=sort, direction=direction)

    @app.get("/devices/{device_id}")
    def device_detail(device_id: int, db: Session = Depends(get_db)):
        d = db.scalar(select(Device).where(Device.id == device_id))
        if not d:
            raise HTTPException(status_code=404, detail="device not found")
        return _device_to_dict(d, _proxmox_nodes(db))

    def _ui_scan_status() -> dict[str, object]:
        st = app.state.scan_state
        running = bool(st.get("running"))
        elapsed = None
        if running and st.get("last_started"):
            secs = max(0, int((_utcnow() - st["last_started"]).total_seconds()))
            elapsed = f"{secs // 60}:{secs % 60:02d}"
        last_finished = st.get("last_finished")
        if last_finished is None:
            # After a restart there's no record in memory; the newest sighting is close enough.
            with SessionLocal() as db:
                last_finished = db.scalar(select(func.max(Device.last_seen)))
        return {
            "running": running,
            "phase": st.get("phase"),
            "elapsed": elapsed,
            "last_started": _dt_iso(st.get("last_started")),
            "last_finished": _dt_iso(last_finished),
            "last_devices_seen": st.get("last_devices_seen"),
            "last_error": st.get("last_error"),
        }

    @app.get("/ui/scan-status", response_class=HTMLResponse)
    def ui_scan_status(request: Request, was_running: bool = False):
        status = _ui_scan_status()
        just_finished = was_running and not status["running"]
        resp = templates.TemplateResponse(
            request, "scan_status.html", {"scan_status": status, "just_finished": just_finished}
        )
        if just_finished:
            # Lets the page refresh what the scan changed (the device list reloads its table).
            resp.headers["HX-Trigger"] = "scan-finished"
        return resp

    @app.post("/ui/scan", response_class=HTMLResponse)
    def ui_start_scan(request: Request):
        if not _same_origin(request):
            raise HTTPException(status_code=403, detail="cross-site request refused")
        started = start_scan_in_background()  # if one is already running, just show it
        status = _ui_scan_status()
        # A scan with little to do can finish before this response is sent.
        just_finished = started and not status["running"]
        resp = templates.TemplateResponse(
            request, "scan_status.html", {"scan_status": status, "just_finished": just_finished}
        )
        if just_finished:
            resp.headers["HX-Trigger"] = "scan-finished"
        return resp

    def _is_randomized_mac(mac: str | None) -> bool:
        # Locally administered bit set: the 2nd hex digit is 2, 6, A or E.
        return bool(mac and len(mac) > 1 and mac[1].upper() in "26AE")

    def _service_key(service_type: str) -> str:
        return service_type.replace(".local.", "").rstrip(".")

    @app.get("/ui/devices", response_class=HTMLResponse)
    def ui_devices(
        request: Request,
        db: Session = Depends(get_db),
        limit: int | None = None,
        partial: bool = False,
        sort: Literal["name", "ip", "mac"] = "ip",
        direction: Literal["asc", "desc"] = Query("asc", alias="dir"),
        inactive: bool = False,
        deleted: str | None = None,
    ):
        devices = _serialize_devices(
            db, limit=limit, sort=sort, direction=direction, include_inactive=inactive
        )
        all_devices = db.scalars(select(Device)).all()
        total_devices = len(all_devices)
        inactive_count = sum(1 for d in all_devices if _is_inactive(d))
        scan_status = _ui_scan_status()
        template_name = "devices_table.html" if partial else "devices.html"
        return templates.TemplateResponse(
            request,
            template_name,
            {
                "devices": devices,
                "limit": limit,
                "sort": sort,
                "dir": direction,
                "inactive": inactive,
                "inactive_count": inactive_count,
                "inactive_days": INACTIVE_AFTER.days,
                "deleted": deleted,
                "count": len(devices),
                "total": total_devices or 0,
                "title": "Devices",
                "scan_status": scan_status,
                "service_labels": SERVICE_LABELS,
            },
        )

    @app.get("/ui/devices/{device_id}", response_class=HTMLResponse)
    def ui_device_detail(request: Request, device_id: int, db: Session = Depends(get_db)):
        d = db.scalar(select(Device).where(Device.id == device_id))
        context: dict[str, object] = {"scan_status": _ui_scan_status(), "service_labels": SERVICE_LABELS}
        if not d:
            context["title"] = "Device not found"
            context["device"] = None
            return templates.TemplateResponse(request, "device_detail.html", context, status_code=404)

        device = _device_to_dict(d, _proxmox_nodes(db))
        srv = device.get("mdns_srv") or []
        st_hub = smartthings.detect(srv)
        types_with_srv = {r.get("service_type") for r in srv if isinstance(r, dict)}
        services = [
            {
                "label": SERVICE_LABELS.get(_service_key(r.get("service_type") or ""), r.get("service_type")),
                "type": r.get("service_type"),
                "instance": r.get("instance"),
                "ephemeral": bool(r.get("ephemeral")),
                "target": r.get("target"),
                "port": r.get("port"),
                "txt": r.get("txt") or {},
                "last_seen": r.get("last_seen"),
                "seen_count": r.get("seen_count"),
                "subtypes": r.get("subtypes") or [],
            }
            for r in srv
            if isinstance(r, dict)
        ]
        # Named services first, then raw types like "_continuity._tcp.local.".
        services.sort(
            key=lambda r: ((r["label"] or "").startswith("_"), (r["label"] or "").casefold(), r["instance"] or "")
        )
        other_types = [
            {"label": SERVICE_LABELS.get(_service_key(t), t), "type": t}
            for t in device.get("mdns_service_types") or []
            if t not in types_with_srv
        ]
        raw_json = json.dumps(device, indent=2, ensure_ascii=False, sort_keys=True)
        context.update(
            {
                "title": device.get("display_name") or device.get("ip") or device.get("mac") or "Device",
                "device": device,
                "randomized_mac": _is_randomized_mac(d.mac),
                "inactive_days": INACTIVE_AFTER.days,
                "matter": matter.decode(srv),
                "printer": device_info.printer_info(srv, d.ip),
                "fp": fingerprint.identify(d.fingerprint),
                "suggestions": [
                    {
                        "id": c["device"].id,
                        "name": c["device"].display_name or c["device"].ip or c["device"].mac,
                        "mac": c["device"].mac,
                        "vendor": c["device"].vendor,
                        "ip": c["device"].ip,
                        "last_seen": _dt_iso(c["device"].last_seen),
                        "inactive": _is_inactive(c["device"]),
                        "reasons": c["reasons"],
                    }
                    for c in merge.candidates(list(db.scalars(select(Device)).all())).get(d.id, [])
                ],
                "notice": request.query_params.get("notice"),
                "ha": device["home_assistant"],
                "vm": device["virtual_machine"],
                "fp_ports": [
                    {**p, "label": fingerprint.PORTS.get(p.get("port"), "")}
                    for p in (d.fingerprint or {}).get("ports") or []
                    if isinstance(p, dict)
                ],
                "hardware_ids": [
                    {**h, "label": SERVICE_LABELS.get(_service_key(h["service_type"]), h["service_type"])}
                    for h in mdns_records.hardware_ids(srv)
                ] + [
                    {"key": key, "value": value, "label": "SmartThings"}
                    for key, value in (("Hub ID", (st_hub or {}).get("hub_id")), ("Hub EUI", (st_hub or {}).get("eui")))
                    if value
                ],
                "matter_controller": (
                    "Home Assistant's Matter controller (Matter Server)"
                    if (device["home_assistant"] or {}).get("matter_controller")
                    else "the SmartThings hub's Matter controller" if st_hub else None
                ),
                "services": services,
                "other_service_types": other_types,
                "raw_json": raw_json if len(raw_json) <= 100_000 else None,
                "raw_json_kb": len(raw_json) // 1024,
                "cast_json": json.dumps(device["googlecast_info"], indent=2, ensure_ascii=False, sort_keys=True)
                if device.get("googlecast_info")
                else None,
            }
        )
        return templates.TemplateResponse(request, "device_detail.html", context)

    def _same_origin(request: Request) -> bool:
        # Block cross-site form posts (no auth on this app, so this is the CSRF guard).
        origin = request.headers.get("origin") or request.headers.get("referer")
        if not origin:
            return True
        return urlsplit(origin).netloc == request.headers.get("host")

    @app.post("/ui/devices/{device_id}/fingerprint")
    def ui_fingerprint_device(request: Request, device_id: int, db: Session = Depends(get_db)):
        if not _same_origin(request):
            raise HTTPException(status_code=403, detail="cross-site request refused")
        d = db.scalar(select(Device).where(Device.id == device_id))
        if not d:
            raise HTTPException(status_code=404, detail="device not found")
        if not d.ip:
            raise HTTPException(status_code=409, detail="device has no IP address")
        fingerprint_devices(db, [device_id], force=True)
        return RedirectResponse(f"/ui/devices/{device_id}#fingerprint", status_code=303)

    def _two_devices(request: Request, db: Session, device_id: int, other_id: int) -> tuple[Device, Device]:
        if not _same_origin(request):
            raise HTTPException(status_code=403, detail="cross-site request refused")
        d = db.get(Device, device_id)
        other = db.get(Device, other_id)
        if not d or not other or d.id == other.id:
            raise HTTPException(status_code=404, detail="device not found")
        return d, other

    def _back_to(device_id: int, notice: str) -> RedirectResponse:
        return RedirectResponse(f"/ui/devices/{device_id}?{urlencode({'notice': notice})}", status_code=303)

    @app.post("/ui/devices/{device_id}/merge")
    def ui_merge_device(request: Request, device_id: int, other_id: int = Form(...), db: Session = Depends(get_db)):
        d, other = _two_devices(request, db, device_id, other_id)
        name = other.display_name or other.mac
        merge.merge(db, d, other)
        _apply_identity(d)
        db.commit()
        return _back_to(device_id, f"Merged “{name}” into this device.")

    @app.post("/ui/devices/{device_id}/not-same")
    def ui_not_same_device(request: Request, device_id: int, other_id: int = Form(...), db: Session = Depends(get_db)):
        d, other = _two_devices(request, db, device_id, other_id)
        merge.dismiss(d, other)
        db.commit()
        return _back_to(device_id, f"Won't suggest “{other.display_name or other.mac}” again.")

    @app.post("/ui/devices/{device_id}/split")
    def ui_split_device(request: Request, device_id: int, interface_id: int = Form(...), db: Session = Depends(get_db)):
        if not _same_origin(request):
            raise HTTPException(status_code=403, detail="cross-site request refused")
        d = db.get(Device, device_id)
        if not d:
            raise HTTPException(status_code=404, detail="device not found")
        try:
            new = merge.split(db, d, interface_id)
        except LookupError:
            raise HTTPException(status_code=404, detail="interface not found")
        except ValueError as e:
            raise HTTPException(status_code=409, detail=str(e))
        db.commit()
        return _back_to(device_id, f"Split {new.mac} off as its own device (#{new.id}).")

    @app.post("/ui/devices/{device_id}/delete")
    def ui_delete_device(
        request: Request,
        device_id: int,
        next_url: str = Form("/ui/devices", alias="next"),
        db: Session = Depends(get_db),
    ):
        if not _same_origin(request):
            raise HTTPException(status_code=403, detail="cross-site request refused")
        d = db.scalar(select(Device).where(Device.id == device_id))
        if not d:
            raise HTTPException(status_code=404, detail="device not found")
        name = d.display_name or d.ip or d.mac or f"device {device_id}"
        db.delete(d)
        db.commit()

        # Return to the list the user came from (keeping sort/filter), with a notice.
        parts = urlsplit(next_url)
        if parts.scheme or parts.netloc or parts.path != "/ui/devices":
            parts = urlsplit("/ui/devices")
        query = [kv for kv in parts.query.split("&") if kv and not kv.startswith(("deleted=", "partial="))]
        query.append(urlencode({"deleted": name}))
        return RedirectResponse(f"/ui/devices?{'&'.join(query)}", status_code=303)

    return app


# Default app instance for uvicorn/docker: `uvicorn app.main:app`
_is_pytest = ("pytest" in sys.modules) or ("PYTEST_CURRENT_TEST" in os.environ)
if _is_pytest:
    app = create_app(
        start_scanner=False,
        db_url=os.getenv("INVENTORY_DB_URL", "sqlite+pysqlite:///:memory:"),
    )
else:
    app = create_app()
