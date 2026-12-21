"""MAC address -> manufacturer, from an nmap-mac-prefixes file.

nmap only reports a vendor when its own prefix list knows the MAC, and the list
shipped with the container's Debian nmap package lags behind. The Docker build
replaces it with nmap's current list, and this lookup fills in vendors nmap
didn't report (including the scanner host's own MAC, which nmap can't see).
"""

from __future__ import annotations

import os
import re
from functools import lru_cache

CANDIDATE_FILES = [
    "/usr/share/nmap/nmap-mac-prefixes",  # container (Debian nmap, refreshed at build)
    "/opt/homebrew/share/nmap/nmap-mac-prefixes",  # macOS (Homebrew)
    "/usr/local/share/nmap/nmap-mac-prefixes",
]

_HEX = re.compile(r"[^0-9A-F]")


def _prefix_file() -> str | None:
    override = os.environ.get("INVENTORY_OUI_FILE")
    for path in ([override] if override else []) + CANDIDATE_FILES:
        if path and os.path.isfile(path):
            return path
    return None


@lru_cache(maxsize=1)
def _load() -> dict[str, str]:
    path = _prefix_file()
    table: dict[str, str] = {}
    if not path:
        return table
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            if not line or line.startswith("#"):
                continue
            prefix, _, name = line.rstrip("\n").partition(" ")
            prefix = prefix.upper()
            if prefix and name and all(c in "0123456789ABCDEF" for c in prefix):
                table[prefix] = name.strip()
    return table


def is_randomized(mac: str | None) -> bool:
    """Locally administered (randomized/private) MACs have no registered vendor."""
    hexmac = _HEX.sub("", (mac or "").upper())
    return len(hexmac) >= 2 and hexmac[1] in "26AE"


def lookup_vendor(mac: str | None) -> str | None:
    hexmac = _HEX.sub("", (mac or "").upper())
    if len(hexmac) != 12 or is_randomized(hexmac):
        return None
    table = _load()
    # IEEE assigns 24-, 28- and 36-bit blocks; the longest match is the real owner.
    for n in (9, 7, 6):
        name = table.get(hexmac[:n])
        if name:
            return name
    return None


# MAC prefixes that hypervisors give their guests' network cards: prefix -> platform.
VM_PREFIXES: dict[str, str] = {
    "BC2411": "Proxmox VE",
    "525400": "QEMU/KVM",
    "005056": "VMware",
    "000C29": "VMware",
    "000569": "VMware",
    "080027": "VirtualBox",
    "00155D": "Hyper-V",
    "00163E": "Xen or LXD/Incus",
    "001C42": "Parallels",
}

# Platforms whose guests can be containers as well as VMs; a scan can't tell which.
CONTAINER_PLATFORMS = {"Proxmox VE", "Xen or LXD/Incus"}


def virtual_platform(mac: str | None) -> str | None:
    """'Proxmox VE' when the MAC is one a hypervisor gives its guests, else None."""
    if not mac:
        return None
    hexmac = _HEX.sub("", mac.upper())
    return VM_PREFIXES.get(hexmac[:6])


def guest_kind(platform: str | None) -> str | None:
    if not platform:
        return None
    return "VM or container" if platform in CONTAINER_PLATFORMS else "VM"
