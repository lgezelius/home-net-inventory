"""Samsung TVs: their device-info API and model codes.

Tizen TVs answer GET http://<ip>:8001/api/v2/ without pairing, with the
owner-given name and the full model number ("QN43LS03BDFXZA"). Model numbers
encode the panel type, size, series and year:

    QN 43 LS03 B DFXZA -> QLED, 43-inch, The Frame, 2022, (US region/revision)
"""

from __future__ import annotations

import re

API_PORT = 8001
API_PATH = "/api/v2/"

# Fields kept from the API's "device" object (it also reports Wi-Fi details we don't need).
API_FIELDS = ("name", "modelName", "model", "type", "OS", "resolution", "FrameTVSupport",
              "firmwareVersion", "networkType", "description")

# Year letter in the model code.
YEARS = {"M": 2017, "N": 2018, "R": 2019, "T": 2020, "A": 2021, "B": 2022, "C": 2023, "D": 2024, "F": 2025}

LIFESTYLE = {"LS03": "The Frame", "LS01": "The Serif", "LS05": "The Sero", "LST7": "The Terrace"}

_FULL = re.compile(r"^(?:QN|UN|QE|UE|GQ|GU|KQ|KU)(\d{2,3})([A-Z][A-Z0-9]+)$")
_SERIES = [
    # (pattern on the part after the size, family); group 1 = series code, group 2 = year letter
    (re.compile(r"^(LS0[135]|LST7)([A-Z])"), None),
    (re.compile(r"^(QN\d{2,3})([A-Z])"), "Neo QLED"),
    (re.compile(r"^(Q\d{2})([A-Z])"), "QLED"),
    (re.compile(r"^(S\d{2})([A-Z])"), "OLED"),
    (re.compile(r"^([A-Z])U(\d{4})"), "Crystal UHD"),
]


def api_info(data: object) -> dict[str, str] | None:
    """The useful part of an /api/v2/ response, or None if it isn't one."""
    if not isinstance(data, dict) or not isinstance(data.get("device"), dict):
        return None
    dev = data["device"]
    out = {k: str(dev[k]) for k in API_FIELDS if dev.get(k) not in (None, "")}
    return out or None


def info_from_fingerprint(fp: dict | None) -> dict[str, str] | None:
    for p in (fp or {}).get("ports") or []:
        if isinstance(p, dict) and isinstance(p.get("samsung"), dict):
            return p["samsung"]
    return None


def model_name(code: str | None) -> str | None:
    """'QN43LS03BDFXZA' -> 'Samsung The Frame 43-inch (2022)'; 'LS03B' -> 'Samsung The Frame (2022)'."""
    if not isinstance(code, str) or not code.strip():
        return None
    code = code.strip().upper()
    size = None
    rest = code
    m = _FULL.match(code)
    if m:
        size, rest = m.group(1), m.group(2)
    for pattern, family in _SERIES:
        sm = pattern.match(rest)
        if not sm:
            continue
        if family == "Crystal UHD":
            letter, number = sm.group(1), sm.group(2)
            series = f"{family} {letter}U{number}"
        elif family is None:
            letter = sm.group(2)
            series = LIFESTYLE[sm.group(1)]
        else:
            letter = sm.group(2)
            series = f"{family} {sm.group(1)}{letter}"
        year = YEARS.get(letter)
        name = f"Samsung {series}"
        if size:
            name += f" {size}-inch"
        if year:
            name += f" ({year})"
        return name
    return None
