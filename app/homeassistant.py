"""Recognize a Home Assistant host and what runs on it.

Home Assistant announces itself (_home-assistant._tcp, with its version and
instance name). On Home Assistant OS each add-on runs in its own container and
announces its services under the container's hostname: "<8 hex repo id>-<slug>"
for community add-ons (d4953696-orb-..., 5c53de3b-esphome-...) or
"core-<slug>" for official ones. Those hostnames must never become the device's
name, and they reveal which add-ons are installed.

Add-ons that don't announce anything can still be spotted by their well-known
ports, probed only on Home Assistant hosts (see ADDON_PORTS).
"""

from __future__ import annotations

import re

HA_SERVICE = "_home-assistant._tcp.local."

# Container hostnames of add-ons: "d4953696-orb-homeassistant-xjvyw", "core-mosquitto".
_ADDON_HOST = re.compile(r"^(?:[0-9a-f]{8}|core|local)-([a-z0-9][a-z0-9_-]*)$", re.IGNORECASE)
# Home Assistant's own HomeKit Bridge target: "<32 hex uuid>-hap".
_HA_HAP_HOST = re.compile(r"^[0-9a-f]{32}-hap$", re.IGNORECASE)

# Well-known ports of add-ons that don't announce themselves. Probed only on
# Home Assistant hosts. http=False: just check the port is open (these speak MQTT,
# NUT or Wyoming, not HTTP, so a web request would only wait for a timeout).
ADDON_PORTS: dict[int, tuple[str, bool]] = {
    1880: ("Node-RED", True),
    1883: ("Mosquitto broker (MQTT)", False),
    3000: ("Z-Wave JS", True),
    3493: ("Network UPS Tools", False),
    5580: ("Matter Server", False),
    6052: ("ESPHome Device Builder", True),
    8091: ("Z-Wave JS UI", True),
    8095: ("Music Assistant", True),
    10200: ("Piper (text-to-speech)", False),
    10300: ("Whisper (speech-to-text)", False),
    10400: ("openWakeWord", False),
}

# Friendly names for add-on slugs seen in container hostnames.
_ADDON_SLUGS = {
    "esphome": "ESPHome Device Builder",
    "orb": "Orb",
    "mosquitto": "Mosquitto broker (MQTT)",
    "matter-server": "Matter Server",
    "matter_server": "Matter Server",
    "ssh": "Advanced SSH & Web Terminal",
    "nut": "Network UPS Tools",
    "piper": "Piper (text-to-speech)",
    "whisper": "Whisper (speech-to-text)",
    "openwakeword": "openWakeWord",
    "zwave-js": "Z-Wave JS",
    "zwave_js": "Z-Wave JS",
    "tailscale": "Tailscale",
    "nodered": "Node-RED",
    "music-assistant": "Music Assistant",
}


def is_addon_host(name: object) -> bool:
    """A name that is an add-on container's hostname (or HA's HomeKit Bridge target)."""
    if not isinstance(name, str):
        return False
    head = name.strip().rstrip(".").split(".", 1)[0].replace(" ", "-")
    return bool(_ADDON_HOST.match(head) or _HA_HAP_HOST.match(head))


def _addon_slug_name(host: str) -> str | None:
    m = _ADDON_HOST.match(host.split(".", 1)[0])
    if not m:
        return None
    rest = m.group(1).lower()
    # Longest known slug that starts the rest: "orb-homeassistant-xjvyw" -> "orb".
    for slug in sorted(_ADDON_SLUGS, key=len, reverse=True):
        if rest == slug or rest.startswith(slug + "-"):
            return _ADDON_SLUGS[slug]
    return rest.split("-", 1)[0].replace("_", " ").title()


def _entries(srv) -> list[dict]:
    return [e for e in srv or [] if isinstance(e, dict)]


def is_home_assistant(srv) -> bool:
    return any(e.get("service_type") == HA_SERVICE for e in _entries(srv))


def machine_hostname(srv) -> str | None:
    """The host's own name: the _workstation target ("homeassistant"), not an add-on's."""
    for e in _entries(srv):
        if e.get("service_type") == "_workstation._tcp.local." and e.get("target"):
            return str(e["target"])
    return None


def detect(srv, fingerprint: dict | None = None) -> dict | None:
    """Home Assistant details, or None if the device isn't a Home Assistant host."""
    entries = _entries(srv)
    core = next((e for e in entries if e.get("service_type") == HA_SERVICE), None)
    if core is None:
        return None
    txt = core.get("txt") or {}
    addons: dict[str, dict[str, str | None]] = {}
    integrations: dict[str, dict[str, str | None]] = {}
    supervisor = False  # add-ons exist only under the Supervisor (Home Assistant OS / Supervised)

    def add(bucket, name, reason, version=None, likely=False):
        cur = bucket.get(name)
        if cur is None:
            bucket[name] = {"name": name, "version": version, "reason": reason, "likely": likely}
            return
        # Several records can name the same add-on; keep the most informative.
        if version and not cur["version"]:
            cur["version"] = version
            cur["reason"] = reason
        if cur["likely"] and not likely:
            cur["likely"], cur["reason"] = False, reason

    for e in entries:
        st = e.get("service_type") or ""
        t = e.get("txt") or {}
        target = str(e.get("target") or "")
        if t.get("ha_addon") == "1" or (target and is_addon_host(target) and not _HA_HAP_HOST.match(target)):
            supervisor = True
        if st == "_esphomebuilder._tcp.local.":
            add(addons, "ESPHome Device Builder", "it announces _esphomebuilder" + (" (ha_addon=1)" if t.get("ha_addon") == "1" else ""),
                version=t.get("esphome_version"))
        elif st == "_orb._tcp.local.":
            add(addons, "Orb", "it announces _orb from an add-on container", version=t.get("v"))
        elif st == "_matter._tcp.local.":
            add(addons, "Matter Server", "Home Assistant is on a Matter fabric as a controller")
        elif st == "_hap._tcp.local." and (t.get("md") == "HASS Bridge" or _HA_HAP_HOST.match(target)):
            add(integrations, "HomeKit Bridge", f"it announces HomeKit as “{e.get('instance', '').split('._hap', 1)[0]}”")
        elif st == "_touch-remote._tcp.local.":
            add(integrations, "Apple TV", "it announces _touch-remote (pairing as a remote)", likely=True)
        if target and is_addon_host(target) and not _HA_HAP_HOST.match(target):
            name = _addon_slug_name(target)
            if name:
                add(addons, name, f"an add-on container ({target}) announces {st.split('.')[0]}")

    for p in (fingerprint or {}).get("ports") or []:
        port = p.get("port") if isinstance(p, dict) else None
        if port in ADDON_PORTS:
            name = ADDON_PORTS[port][0]
            title = p.get("title")
            add(addons, name, f"port {port} is open" + (f" (“{title}”)" if title else ""), likely=not title)

    os_name, os_reason = None, None
    if supervisor:
        os_name = "Home Assistant OS"
        os_reason = "it runs add-ons, which need the Supervisor (Home Assistant OS, or a Supervised install)"
    elif machine_hostname(entries) == "homeassistant":
        os_name, os_reason = "Home Assistant OS", "its hostname is the Home Assistant OS default"

    return {
        "version": txt.get("version"),
        "location_name": txt.get("location_name"),
        "url": txt.get("internal_url") or txt.get("base_url") or None,
        "os": os_name,
        "os_reason": os_reason,
        "hostname": machine_hostname(entries),
        "addons": sorted(addons.values(), key=lambda a: a["name"].casefold()),
        "integrations": sorted(integrations.values(), key=lambda a: a["name"].casefold()),
        "matter_controller": "Matter Server" in addons,
    }


def summary(info: dict | None) -> str | None:
    if not info:
        return None
    # The announced version is Home Assistant Core's (2026.12.3), not the OS release.
    return f"Home Assistant {info['version']}" if info.get("version") else "Home Assistant"
