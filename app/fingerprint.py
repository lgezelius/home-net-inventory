"""Service fingerprinting: identify what software a device runs.

The scan only listens (nmap ping sweep + mDNS), so devices that don't announce
themselves, like a Proxmox host, stay anonymous. This connects to a short list
of well-known management ports and records what answers: the SSH banner, the
HTTP Server header and page title, and the TLS certificate's subject and issuer.
It reads the first page only: no logins, no other paths, no form posts.

`probe_hosts` does the network work; `identify` turns a stored fingerprint into
names ("Proxmox VE", "Pi-hole", ...). Identification runs on display, so better
rules apply to old fingerprints without probing again.
"""

from __future__ import annotations

import html
import http.client
import json
import os
import re
import socket
import ssl
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import samsung

# port -> what usually listens there. Kept short: each port is a connection attempt per device.
PORTS: dict[int, str] = {
    22: "SSH",
    80: "HTTP",
    443: "HTTPS",
    3000: "Web app (Grafana, Homepage, ...)",
    5000: "Synology DSM / web app",
    5001: "Synology DSM (HTTPS)",
    8000: "Web app",
    8001: "Samsung TV API",
    8006: "Proxmox VE",
    8007: "Proxmox Backup Server",
    8080: "HTTP (alternate)",
    8123: "Home Assistant",
    8443: "HTTPS (alternate)",
    9443: "Portainer",
}

CONNECT_TIMEOUT = 1.5
READ_TIMEOUT = 3.0
MAX_BODY = 64 * 1024
MAX_REDIRECTS = 2

_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
# <meta http-equiv="refresh" content="0; URL=cgi-bin/luci/"> (OpenWrt's root page)
_META_REFRESH = re.compile(
    rb"""<meta[^>]+http-equiv=["']?refresh["']?[^>]+content=["'][^"';]*;\s*url=([^"'>]+)""",
    re.IGNORECASE,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# --- probing -----------------------------------------------------------------


def is_open(ip: str, port: int, timeout: float = CONNECT_TIMEOUT) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _unverified_ctx() -> ssl.SSLContext:
    # We're reading self-signed certs on the LAN to identify them, not trusting them.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _name_dict(rdns) -> dict[str, str]:
    out: dict[str, str] = {}
    for rdn in rdns or ():
        for k, v in rdn:
            out[k] = v
    return out


def decode_cert(der: bytes) -> dict[str, object] | None:
    """Subject, issuer, names and expiry from a DER certificate (stdlib only)."""
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode is None:
        return None
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        info = decode(path)
    except Exception:
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return {
        "subject": _name_dict(info.get("subject")),
        "issuer": _name_dict(info.get("issuer")),
        "san": [v for _k, v in info.get("subjectAltName", ())][:20],
        "not_after": info.get("notAfter"),
    }


def _ssh_banner(ip: str, port: int) -> str | None:
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(READ_TIMEOUT)
            data = s.recv(256)
    except OSError:
        return None
    line = data.split(b"\n", 1)[0].strip().decode("utf-8", "replace")
    return line if line.startswith("SSH-") else None


def _http_get(ip: str, port: int, tls: bool, path: str = "/", want_json: bool = False) -> dict[str, object]:
    """One GET; follows a couple of redirects that stay on this host and port."""
    result: dict[str, object] = {"tls": tls}
    for _ in range(MAX_REDIRECTS + 1):
        if tls:
            conn = http.client.HTTPSConnection(ip, port, timeout=READ_TIMEOUT, context=_unverified_ctx())
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=READ_TIMEOUT)
        try:
            conn.request("GET", path, headers={"User-Agent": "home-net-inventory", "Accept": "text/html,*/*"})
            if tls and "cert" not in result and conn.sock is not None:
                der = conn.sock.getpeercert(binary_form=True)
                cert = decode_cert(der) if der else None
                if cert:
                    result["cert"] = cert
            resp = conn.getresponse()
            body = resp.read(MAX_BODY)
        finally:
            conn.close()

        result["status"] = resp.status
        result["path"] = path
        server = resp.getheader("Server")
        if server:
            result["server"] = server[:200]
        location = resp.getheader("Location")
        if resp.status in (301, 302, 303, 307, 308) and location:
            result["location"] = location[:300]
            target = _same_host_path(location, ip, port, tls)
            if target and target != path:
                path = target
                continue
        if want_json:
            try:
                info = samsung.api_info(json.loads(body))
            except ValueError:
                info = None
            if info:
                result["samsung"] = info
            break
        m = _TITLE.search(body)
        if not m:
            refresh = _META_REFRESH.search(body)
            if refresh:
                target = refresh.group(1).decode("utf-8", "replace").strip()
                result["location"] = target[:300]
                if not target.startswith(("/", "http:", "https:")):
                    target = path.rsplit("/", 1)[0] + "/" + target
                target = _same_host_path(target, ip, port, tls)
                if target and target != path:
                    path = target
                    continue
        if m:
            title = re.sub(r"\s+", " ", html.unescape(m.group(1).decode("utf-8", "replace"))).strip()
            if title:
                result["title"] = title[:200]
        break
    return result


def _same_host_path(location: str, ip: str, port: int, tls: bool) -> str | None:
    if location.startswith("/"):
        return location
    m = re.match(r"^(https?)://([^/:]+)(?::(\d+))?(/.*)?$", location)
    if not m:
        return None
    scheme, host, p, rest = m.groups()
    p_int = int(p) if p else (443 if scheme == "https" else 80)
    if host == ip and p_int == port and (scheme == "https") == tls:
        return rest or "/"
    return None


def probe_port(ip: str, port: int) -> dict[str, object] | None:
    """What answers on an open port, or None if nothing useful."""
    if port == 22:
        banner = _ssh_banner(ip, port)
        return {"port": port, "banner": banner} if banner else {"port": port}
    if port == samsung.API_PORT:
        # Samsung TVs' device-info API: plain HTTP, JSON at a fixed path.
        try:
            return {"port": port, **_http_get(ip, port, False, samsung.API_PATH, want_json=True)}
        except (OSError, http.client.HTTPException, ValueError):
            return {"port": port}
    # Try TLS first (a plain-HTTP server rejects the handshake quickly), then plain HTTP.
    for tls in (True, False):
        try:
            return {"port": port, **_http_get(ip, port, tls)}
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            continue
    return {"port": port}


def probe_host(ip: str, open_ports: list[int], check_only: frozenset[int] | set[int] = frozenset()) -> dict[str, object]:
    ports = []
    for port in sorted(open_ports):
        if port in check_only:
            # Not a web port (MQTT, NUT, Wyoming): being open is the signal.
            ports.append({"port": port})
            continue
        try:
            info = probe_port(ip, port)
        except Exception:
            info = {"port": port}
        if info:
            ports.append(info)
    return {"probed_at": _now_iso(), "ip": ip, "ports": ports}


def probe_hosts(
    ips: list[str],
    ports: list[int] | None = None,
    workers: int = 32,
    extra_ports: dict[str, list[int]] | None = None,
    check_only: set[int] | frozenset[int] = frozenset(),
) -> dict[str, dict[str, object]]:
    """Fingerprint several hosts. Connect checks run in parallel, then each host's open ports are read.

    extra_ports adds ports for particular hosts (add-on ports on Home Assistant hosts);
    ports in check_only are only checked for being open.
    """
    ports = ports or list(PORTS)
    extra_ports = extra_ports or {}
    pairs = [(ip, p) for ip in ips for p in sorted(set(ports) | set(extra_ports.get(ip, [])))]
    open_by_ip: dict[str, list[int]] = {ip: [] for ip in ips}
    if pairs:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for (ip, p), ok in zip(pairs, pool.map(lambda ip_p: is_open(*ip_p), pairs)):
                if ok:
                    open_by_ip[ip].append(p)
    with ThreadPoolExecutor(max_workers=max(1, min(16, len(ips) or 1))) as pool:
        results = list(pool.map(lambda ip: probe_host(ip, open_by_ip[ip], check_only), ips))
    return dict(zip(ips, results))


# --- identification ----------------------------------------------------------

# (product, test) where test gets one port's record and returns a detail string, "" (match,
# no detail) or None (no match). First match per product wins.
def _title(p: dict) -> str:
    return str(p.get("title") or "")


def _server(p: dict) -> str:
    return str(p.get("server") or "")


def _cert_text(p: dict) -> str:
    c = p.get("cert") or {}
    parts = list((c.get("subject") or {}).values()) + list((c.get("issuer") or {}).values())
    return " ".join(str(x) for x in parts)


def _proxmox(p: dict) -> str | None:
    t, s, c = _title(p), _server(p), _cert_text(p)
    if "Proxmox Virtual Environment" in t or s.startswith("pve-api-daemon") or "PVE Cluster" in c:
        m = re.match(r"^(.+?) - Proxmox Virtual Environment", t)
        if m:
            return f"node {m.group(1)}"
        cn = ((p.get("cert") or {}).get("subject") or {}).get("commonName")
        return f"node {cn.split('.')[0]}" if cn else ""
    return None


def _orbi(p: dict) -> str | None:
    # Orbi pages are titled with the model: RBR750P (router), RBS750P (satellite).
    m = re.match(r"^(RB[RSKW])\d+\w*$", _title(p))
    if not m:
        return None
    return f"{'router' if m.group(1) == 'RBR' else 'satellite'} {m.group(0)}"


def _google_cast(p: dict) -> str | None:
    subj = (p.get("cert") or {}).get("subject") or {}
    ou = str(subj.get("organizationalUnitName") or "")
    if str(subj.get("organizationName") or "").startswith("Google") and ou.startswith("Cast"):
        return ou
    return None


def _contains(field, needle: str, flags=re.IGNORECASE):
    rx = re.compile(needle, flags)
    return lambda p: "" if rx.search(field(p)) else None


_RULES: list[tuple[str, object]] = [
    ("Proxmox VE", _proxmox),
    ("Proxmox Backup Server", _contains(_title, r"Proxmox Backup Server")),
    ("Home Assistant", _contains(_title, r"^Home Assistant")),
    ("Pi-hole", _contains(_title, r"Pi-hole")),
    ("OpenWrt", lambda p: "" if re.search(r"LuCI|OpenWrt", _title(p) + " " + _cert_text(p))
        or "luci" in str(p.get("location") or "") else None),
    ("Synology DSM", _contains(_title, r"Synology|DiskStation")),
    ("TrueNAS", _contains(_title, r"TrueNAS|FreeNAS")),
    ("Unraid", _contains(_title, r"Unraid")),
    ("Portainer", _contains(_title, r"Portainer")),
    ("UniFi", _contains(_title, r"UniFi")),
    ("Grafana", _contains(_title, r"^Grafana")),
    ("Plex", _contains(_title, r"^Plex")),
    ("Homepage", _contains(_title, r"^Homepage$")),
    ("Home Net Inventory", _contains(_title, r"Home Net Inventory")),
    ("Orb", _contains(_title, r"^Orb\b")),
    ("Netgear Orbi", _orbi),
    ("HP Embedded Web Server", _contains(_title, r"HP Embedded Web Server")),
    ("Google Cast", _google_cast),
    ("AirPlay receiver", _contains(_server, r"^AirTunes/")),
    ("Samsung Smart TV", lambda p: (", ".join(x for x in ((p["samsung"].get("OS")), p["samsung"].get("resolution")) if x))
        if isinstance(p.get("samsung"), dict) else None),
    ("TP-Link Kasa/Tapo", _contains(_server, r"^SHIP \d")),
]


# Certificate subject organizations that name the software or a placeholder, not a maker.
_NOT_A_MAKER = re.compile(
    r"proxmox|openwrt|pi-hole|internet widgits|^unknown$|^default|^none$|^localhost|^example|^acme|^test",
    re.IGNORECASE,
)
_MAKER_ALIASES = [(re.compile(r"^Netgear", re.I), "Netgear"), (re.compile(r"^Google", re.I), "Google")]


def cert_maker(fp: dict | None) -> tuple[str, int] | None:
    """The organization in a device's own TLS certificate, e.g. ("Rachio", 443)."""
    if not isinstance(fp, dict):
        return None
    for p in fp.get("ports") or []:
        if not isinstance(p, dict):
            continue
        org = str(((p.get("cert") or {}).get("subject") or {}).get("organizationName") or "").strip()
        if not org or _NOT_A_MAKER.search(org):
            continue
        for rx, name in _MAKER_ALIASES:
            if rx.search(org):
                org = name
                break
        return org, p.get("port")
    return None

_SSH_OS = [
    (re.compile(r"Raspbian", re.I), "Raspberry Pi OS"),
    (re.compile(r"Ubuntu", re.I), "Ubuntu"),
    (re.compile(r"Debian", re.I), "Debian"),
    (re.compile(r"FreeBSD", re.I), "FreeBSD"),
    (re.compile(r"dropbear", re.I), "Embedded Linux (Dropbear SSH)"),
]


def _where(p: dict) -> str:
    scheme = "https" if p.get("tls") else "http"
    return f"{scheme} port {p['port']}" if "tls" in p else f"port {p['port']}"


def identify(fp: dict | None) -> dict[str, object]:
    """{"products": [{"name", "detail", "reason"}], "os": str|None, "web_titles": [...]}"""
    out: dict[str, object] = {"products": [], "os": None, "web_titles": []}
    if not isinstance(fp, dict):
        return out
    ports = [p for p in fp.get("ports") or [] if isinstance(p, dict) and "port" in p]
    found: dict[str, dict[str, str]] = {}
    for p in ports:
        for name, test in _RULES:
            if name in found:
                continue
            detail = test(p)  # type: ignore[operator]
            if detail is not None:
                bits = [b for b in (
                    f"title “{_title(p)}”" if _title(p) else "",
                    f"server {_server(p)}" if _server(p) else "",
                ) if b]
                found[name] = {
                    "name": name,
                    "detail": detail,
                    "reason": f"{_where(p)}: " + (
                        "device-info API" if p.get("samsung") else (", ".join(bits) if bits else "certificate")
                    ),
                }
    out["products"] = list(found.values())
    for p in ports:
        banner = str(p.get("banner") or "")
        for rx, os_name in _SSH_OS:
            if rx.search(banner):
                out["os"] = os_name
                break
        if out["os"]:
            break
    titles = []
    for p in ports:
        t = _title(p)
        if t and t not in titles:
            titles.append(t)
    out["web_titles"] = titles
    return out


def summary(fp: dict | None) -> str | None:
    """Short label for lists: 'Proxmox VE (node f3)'."""
    ident = identify(fp)
    products = ident["products"]
    if not products:
        return None
    first = products[0]  # type: ignore[index]
    return f"{first['name']} ({first['detail']})" if first["detail"] else first["name"]
