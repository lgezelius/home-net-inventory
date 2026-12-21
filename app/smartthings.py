"""SmartThings hubs.

A hub announces its IDs but not its name ("Home Hub" lives in the SmartThings
cloud):

    _smartthings._tcp        TXT id=24FD5B000002FCE6 (Hub EUI), type=hubv2
    _smartthings-hedge._tcp  instance hub-78b19140b1204179bccd00ba2ebc6508 (Hub ID)
    _matter._tcp             it's a Matter controller
"""

from __future__ import annotations

import re

HUB_SERVICE = "_smartthings._tcp.local."
HEDGE_SERVICE = "_smartthings-hedge._tcp.local."

MODELS = {
    "hubv2": "SmartThings Hub v2",
    "hubv3": "SmartThings Hub v3",
}

_HUB_ID = re.compile(r"^hub-([0-9a-f]{32})$", re.IGNORECASE)


def _dashed(hex32: str) -> str:
    h = hex32.lower()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def detect(srv) -> dict[str, str | None] | None:
    """{"model", "type", "hub_id", "eui"} for a SmartThings hub, else None."""
    entries = [e for e in srv or [] if isinstance(e, dict)]
    hub = next((e for e in entries if e.get("service_type") == HUB_SERVICE), None)
    hedge = next((e for e in entries if e.get("service_type") == HEDGE_SERVICE), None)
    if hub is None and hedge is None:
        return None
    txt = (hub or {}).get("txt") or {}
    hub_type = txt.get("type")
    hub_id = None
    if hedge:
        m = _HUB_ID.match(str(hedge.get("instance") or "").split("._", 1)[0])
        if m:
            hub_id = _dashed(m.group(1))
    model = MODELS.get(hub_type or "", f"SmartThings Hub ({hub_type})" if hub_type else "SmartThings Hub")
    return {"model": model, "type": hub_type, "hub_id": hub_id, "eui": txt.get("id")}


def is_hub_id_name(name: object) -> bool:
    """'hub-78b19140b1204179bccd00ba2ebc6508' is the Hub ID, not a name."""
    return isinstance(name, str) and bool(_HUB_ID.match(name.strip().split(".", 1)[0]))
