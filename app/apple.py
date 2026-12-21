"""Names and models for Apple devices.

An Apple device announces the name its owner gave it ("Larry's iPhone 16 Pro")
as the instance name of several services (AirPlay, Companion Link, Screen
Sharing, ...). Its hostname is that name with the punctuation dropped
("Larrys-iPhone-16-Pro"), so the instance name is the one to show.

Hardware model identifiers ("MacBookPro18,3") map to marketing names
("MacBook Pro 14-inch (M1 Pro, 2021)") through MODELS.
"""

from __future__ import annotations

import re

# Services whose instance name is the device's own name, most reliable first.
NAME_SERVICES = [
    "_companion-link._tcp.local.",
    "_rdlink._tcp.local.",
    "_airplay._tcp.local.",
    "_rfb._tcp.local.",
    "_smb._tcp.local.",
    "_ssh._tcp.local.",
    "_sftp-ssh._tcp.local.",
    "_atc._tcp.local.",
    "_raop._tcp.local.",  # "EEE0F323900F@Larry's MacBook Pro 14"
]

# Bonjour adds " (2)", " (3)" to a name already in use on the network.
_CONFLICT_SUFFIX = re.compile(r"\s+\(\d+\)$")

_IDENTIFIER = re.compile(
    r"^(?:iPhone|iPad|iPod|Watch|AppleTV|AudioAccessory|Mac|iMac|MacBook|MacBookAir|MacBookPro|Macmini|MacPro)\d+,\d+$"
)

_PRODUCT_WORDS = {"iphone", "ipad", "ipod", "macbook", "imac", "mac", "apple", "watch", "airpods", "homepod"}


def _clean(name: str) -> str:
    s = name.replace("\u2019", "'").replace("\u2018", "'").strip()
    return _CONFLICT_SUFFIX.sub("", s).strip()


def name_from_services(entries) -> str | None:
    """The owner-given device name from service instance names, or None."""
    best: tuple[int, int, str] | None = None
    for e in entries or []:
        if not isinstance(e, dict) or e.get("ephemeral"):
            continue
        st = e.get("service_type")
        if st not in NAME_SERVICES:
            continue
        inst = str(e.get("instance") or "").split("._", 1)[0]
        if st == "_raop._tcp.local.":
            if "@" not in inst:
                continue
            inst = inst.split("@", 1)[1]
        name = _clean(inst)
        if not name:
            continue
        # A name with a conflict suffix ("Larry's iPad (3)") ranks below the plain one.
        conflicted = 1 if _CONFLICT_SUFFIX.search(inst.replace("\u2019", "'")) else 0
        rank = (conflicted, NAME_SERVICES.index(st), name)
        if best is None or rank < best:
            best = rank
    return best[2] if best else None


def name_from_hostname(hostname: str | None) -> str | None:
    """'Larrys-Apple-Watch.lan' -> "Larry's Apple Watch" (when there's nothing better)."""
    if not hostname:
        return None
    head = hostname.strip().rstrip(".").split(".", 1)[0]
    words = [w for w in re.split(r"[-_\s]+", head) if w]
    if not words:
        return None
    out = []
    for i, w in enumerate(words):
        nxt = words[i + 1].lower() if i + 1 < len(words) else ""
        # Apple drops the apostrophe: "Larrys-iPhone" was "Larry's iPhone".
        if len(w) > 2 and w.endswith("s") and w[0].isupper() and nxt in _PRODUCT_WORDS:
            w = w[:-1] + "'s"
        out.append(w)
    return " ".join(out)


def is_identifier(value: object) -> bool:
    return isinstance(value, str) and bool(_IDENTIFIER.match(value.strip()))


def identifier_from_services(entries) -> str | None:
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        for k in ("model", "rpMd", "am"):
            v = (e.get("txt") or {}).get(k)
            if is_identifier(v):
                return v.strip()
    return None


MODELS: dict[str, str] = {
    # Macs: Apple silicon
    "MacBookAir10,1": "MacBook Air (M1, 2020)",
    "MacBookPro17,1": "MacBook Pro 13-inch (M1, 2020)",
    "Macmini9,1": "Mac mini (M1, 2020)",
    "iMac21,1": "iMac 24-inch (M1, 2021)",
    "iMac21,2": "iMac 24-inch (M1, 2021)",
    "MacBookPro18,1": "MacBook Pro 16-inch (M1 Pro, 2021)",
    "MacBookPro18,2": "MacBook Pro 16-inch (M1 Max, 2021)",
    "MacBookPro18,3": "MacBook Pro 14-inch (M1 Pro, 2021)",
    "MacBookPro18,4": "MacBook Pro 14-inch (M1 Max, 2021)",
    "Mac13,1": "Mac Studio (M1 Max, 2022)",
    "Mac13,2": "Mac Studio (M1 Ultra, 2022)",
    "Mac14,2": "MacBook Air 13-inch (M2, 2022)",
    "Mac14,7": "MacBook Pro 13-inch (M2, 2022)",
    "Mac14,3": "Mac mini (M2, 2023)",
    "Mac14,12": "Mac mini (M2 Pro, 2023)",
    "Mac14,5": "MacBook Pro 14-inch (M2 Max, 2023)",
    "Mac14,9": "MacBook Pro 14-inch (M2 Pro, 2023)",
    "Mac14,6": "MacBook Pro 16-inch (M2 Max, 2023)",
    "Mac14,10": "MacBook Pro 16-inch (M2 Pro, 2023)",
    "Mac14,15": "MacBook Air 15-inch (M2, 2023)",
    "Mac14,13": "Mac Studio (M2 Max, 2023)",
    "Mac14,14": "Mac Studio (M2 Ultra, 2023)",
    "Mac14,8": "Mac Pro (M2 Ultra, 2023)",
    "Mac15,3": "MacBook Pro 14-inch (M3, 2023)",
    "Mac15,6": "MacBook Pro 14-inch (M3 Pro, 2023)",
    "Mac15,8": "MacBook Pro 14-inch (M3 Max, 2023)",
    "Mac15,10": "MacBook Pro 14-inch (M3 Max, 2023)",
    "Mac15,7": "MacBook Pro 16-inch (M3 Pro, 2023)",
    "Mac15,9": "MacBook Pro 16-inch (M3 Max, 2023)",
    "Mac15,11": "MacBook Pro 16-inch (M3 Max, 2023)",
    "Mac15,4": "iMac 24-inch (M3, 2023)",
    "Mac15,5": "iMac 24-inch (M3, 2023)",
    "Mac15,12": "MacBook Air 13-inch (M3, 2024)",
    "Mac15,13": "MacBook Air 15-inch (M3, 2024)",
    "Mac15,14": "Mac Studio (M3 Ultra, 2025)",
    "Mac16,1": "MacBook Pro 14-inch (M4, 2024)",
    "Mac16,8": "MacBook Pro 14-inch (M4 Pro, 2024)",
    "Mac16,6": "MacBook Pro 14-inch (M4 Max, 2024)",
    "Mac16,7": "MacBook Pro 16-inch (M4 Pro, 2024)",
    "Mac16,5": "MacBook Pro 16-inch (M4 Max, 2024)",
    "Mac16,2": "iMac 24-inch (M4, 2024)",
    "Mac16,3": "iMac 24-inch (M4, 2024)",
    "Mac16,10": "Mac mini (M4, 2024)",
    "Mac16,11": "Mac mini (M4 Pro, 2024)",
    "Mac16,12": "MacBook Air 13-inch (M4, 2025)",
    "Mac16,13": "MacBook Air 15-inch (M4, 2025)",
    "Mac16,9": "Mac Studio (M4 Max, 2025)",
    # Macs: recent Intel
    "iMac19,1": "iMac 27-inch (Retina 5K, 2019)",
    "iMac19,2": "iMac 21.5-inch (Retina 4K, 2019)",
    "iMac20,1": "iMac 27-inch (Retina 5K, 2020)",
    "iMac20,2": "iMac 27-inch (Retina 5K, 2020)",
    "MacBookAir9,1": "MacBook Air (Retina, 13-inch, 2020)",
    "MacBookPro16,1": "MacBook Pro 16-inch (2019)",
    "MacBookPro16,4": "MacBook Pro 16-inch (2019)",
    "MacBookPro16,2": "MacBook Pro 13-inch (2020, four Thunderbolt 3 ports)",
    "MacBookPro16,3": "MacBook Pro 13-inch (2020, two Thunderbolt 3 ports)",
    "Macmini8,1": "Mac mini (2018)",
    # iPhone
    "iPhone12,1": "iPhone 11",
    "iPhone12,3": "iPhone 11 Pro",
    "iPhone12,5": "iPhone 11 Pro Max",
    "iPhone12,8": "iPhone SE (2nd generation)",
    "iPhone13,1": "iPhone 12 mini",
    "iPhone13,2": "iPhone 12",
    "iPhone13,3": "iPhone 12 Pro",
    "iPhone13,4": "iPhone 12 Pro Max",
    "iPhone14,4": "iPhone 13 mini",
    "iPhone14,5": "iPhone 13",
    "iPhone14,2": "iPhone 13 Pro",
    "iPhone14,3": "iPhone 13 Pro Max",
    "iPhone14,6": "iPhone SE (3rd generation)",
    "iPhone14,7": "iPhone 14",
    "iPhone14,8": "iPhone 14 Plus",
    "iPhone15,2": "iPhone 14 Pro",
    "iPhone15,3": "iPhone 14 Pro Max",
    "iPhone15,4": "iPhone 15",
    "iPhone15,5": "iPhone 15 Plus",
    "iPhone16,1": "iPhone 15 Pro",
    "iPhone16,2": "iPhone 15 Pro Max",
    "iPhone17,3": "iPhone 16",
    "iPhone17,4": "iPhone 16 Plus",
    "iPhone17,1": "iPhone 16 Pro",
    "iPhone17,2": "iPhone 16 Pro Max",
    "iPhone17,5": "iPhone 16e",
    # iPad
    "iPad12,1": "iPad (9th generation)",
    "iPad12,2": "iPad (9th generation)",
    "iPad13,18": "iPad (10th generation)",
    "iPad13,19": "iPad (10th generation)",
    "iPad15,7": "iPad (A16)",
    "iPad15,8": "iPad (A16)",
    "iPad14,1": "iPad mini (6th generation)",
    "iPad14,2": "iPad mini (6th generation)",
    "iPad16,1": "iPad mini (A17 Pro)",
    "iPad16,2": "iPad mini (A17 Pro)",
    "iPad13,1": "iPad Air (4th generation)",
    "iPad13,2": "iPad Air (4th generation)",
    "iPad13,16": "iPad Air (5th generation)",
    "iPad13,17": "iPad Air (5th generation)",
    "iPad14,8": "iPad Air 11-inch (M2)",
    "iPad14,9": "iPad Air 11-inch (M2)",
    "iPad14,10": "iPad Air 13-inch (M2)",
    "iPad14,11": "iPad Air 13-inch (M2)",
    "iPad15,3": "iPad Air 11-inch (M3)",
    "iPad15,4": "iPad Air 11-inch (M3)",
    "iPad15,5": "iPad Air 13-inch (M3)",
    "iPad15,6": "iPad Air 13-inch (M3)",
    "iPad13,4": "iPad Pro 11-inch (3rd generation)",
    "iPad13,5": "iPad Pro 11-inch (3rd generation)",
    "iPad13,6": "iPad Pro 11-inch (3rd generation)",
    "iPad13,7": "iPad Pro 11-inch (3rd generation)",
    "iPad13,8": "iPad Pro 12.9-inch (5th generation)",
    "iPad13,9": "iPad Pro 12.9-inch (5th generation)",
    "iPad13,10": "iPad Pro 12.9-inch (5th generation)",
    "iPad13,11": "iPad Pro 12.9-inch (5th generation)",
    "iPad14,3": "iPad Pro 11-inch (4th generation)",
    "iPad14,4": "iPad Pro 11-inch (4th generation)",
    "iPad14,5": "iPad Pro 12.9-inch (6th generation)",
    "iPad14,6": "iPad Pro 12.9-inch (6th generation)",
    "iPad16,3": "iPad Pro 11-inch (M4)",
    "iPad16,4": "iPad Pro 11-inch (M4)",
    "iPad16,5": "iPad Pro 13-inch (M4)",
    "iPad16,6": "iPad Pro 13-inch (M4)",
    # Apple TV and HomePod
    "AppleTV3,1": "Apple TV (3rd generation)",
    "AppleTV3,2": "Apple TV (3rd generation)",
    "AppleTV5,3": "Apple TV HD",
    "AppleTV6,2": "Apple TV 4K",
    "AppleTV11,1": "Apple TV 4K (2nd generation)",
    "AppleTV14,1": "Apple TV 4K (3rd generation)",
    "AudioAccessory1,1": "HomePod",
    "AudioAccessory1,2": "HomePod",
    "AudioAccessory5,1": "HomePod mini",
    "AudioAccessory6,1": "HomePod (2nd generation)",
}

_FAMILIES = [
    ("MacBookPro", "MacBook Pro"), ("MacBookAir", "MacBook Air"), ("Macmini", "Mac mini"),
    ("MacPro", "Mac Pro"), ("iMac", "iMac"), ("Mac", "Mac"), ("iPhone", "iPhone"), ("iPad", "iPad"),
    ("iPod", "iPod touch"), ("Watch", "Apple Watch"), ("AppleTV", "Apple TV"), ("AudioAccessory", "HomePod"),
]


def model_name(identifier: str | None) -> str | None:
    """'MacBookPro18,3' -> 'MacBook Pro 14-inch (M1 Pro, 2021)'; unknown ones -> their family."""
    if not is_identifier(identifier):
        return None
    ident = identifier.strip()
    if ident in MODELS:
        return MODELS[ident]
    for prefix, family in _FAMILIES:
        if ident.startswith(prefix) and ident[len(prefix)].isdigit():
            return family
    return None
