"""LG TV model numbers.

    OLED 65 C 2 AUA   -> OLED, 65-inch, C series, 2022 (region/revision)
    43 U A 7000 PUB   -> 43-inch, UHD, 2025, 7000 series (region/revision)
    65 NANO 75 UPA    -> 65-inch, NanoCell 75, 2021 (year letter after the U)
    65 QNED 80 URA    -> 65-inch, QNED 80, 2023

AirPlay and Cast may append a software suffix ("43UA7000PUB.BUSFLKR"); it's ignored.
"""

from __future__ import annotations

import re

# OLED: the digit after the series letter is the year (X = 2020).
OLED_YEARS = {"6": 2016, "7": 2017, "8": 2018, "9": 2019, "X": 2020,
              "1": 2021, "2": 2022, "3": 2023, "4": 2024, "5": 2025}
# LED/LCD (UHD, NanoCell, QNED): a year letter.
LCD_YEARS = {"J": 2017, "K": 2018, "M": 2019, "N": 2020, "P": 2021, "Q": 2022,
             "R": 2023, "T": 2024, "A": 2025}

_OLED = re.compile(r"^OLED(\d{2})([A-Z])([0-9X])")
_UHD = re.compile(r"^(\d{2})U([A-Z])(\d{4})")
_NANO_QNED = re.compile(r"^(\d{2})(NANO|QNED)(\d{2,3})[A-Z]?U([A-Z])")


def model_name(code: str | None) -> str | None:
    """'OLED65C2AUA' -> 'LG OLED C2 65-inch (2022)'; unknown codes -> None."""
    if not isinstance(code, str) or not code.strip():
        return None
    code = code.strip().upper().split(".", 1)[0]

    m = _OLED.match(code)
    if m:
        size, series, y = m.groups()
        return _fmt(f"OLED {series}{y}", size, OLED_YEARS.get(y))
    m = _UHD.match(code)
    if m:
        size, letter, number = m.groups()
        return _fmt(f"UHD U{letter}{number}", size, LCD_YEARS.get(letter))
    m = _NANO_QNED.match(code)
    if m:
        size, family, number, letter = m.groups()
        label = "NanoCell" if family == "NANO" else "QNED"
        return _fmt(f"{label} {number}", size, LCD_YEARS.get(letter))
    return None


def _fmt(series: str, size: str, year: int | None) -> str:
    name = f"LG {series} {size}-inch"
    return f"{name} ({year})" if year else name
