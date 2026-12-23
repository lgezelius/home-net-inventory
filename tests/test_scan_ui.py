import threading
import time

import pytest

import app.main as main
from app.scanner import ScanHost


@pytest.fixture()
def slow_scan(monkeypatch):
    """A scan whose nmap step waits until released, so tests can see it running."""
    release = threading.Event()
    calls = []

    def fake_nmap(cidr):
        calls.append(cidr)
        release.wait(5)
        return [ScanHost(ip="192.168.1.10", hostname="a.lan", mac="AA:BB:CC:DD:EE:01", vendor="X")]

    monkeypatch.setattr("app.main.run_nmap_discovery", fake_nmap)
    monkeypatch.setattr(main.settings, "enable_mdns", False)
    monkeypatch.setattr(main.settings, "scan_cidrs", "192.168.1.0/24")
    return release, calls


def _wait_idle(client, timeout=5):
    lock = client.app.state.scan_lock
    assert lock.acquire(timeout=timeout)
    lock.release()


def test_idle_widget_offers_scan_now(client):
    html = client.get("/ui/scan-status").text
    assert "Scan now" in html and 'hx-post="/ui/scan"' in html
    assert "every 30s" in html
    assert "Scan now" in client.get("/ui/devices").text  # in the header of every page


def test_scan_now_starts_a_scan_and_shows_progress(client, slow_scan):
    release, calls = slow_scan
    r = client.post("/ui/scan")
    assert r.status_code == 200
    assert "Scanning" in r.text and "every 2s" in r.text and "Scan now" not in r.text

    # While nmap runs, the widget shows the phase.
    for _ in range(50):
        if calls:
            break
        time.sleep(0.05)
    html = client.get("/ui/scan-status?was_running=1").text
    assert "Pinging 192.168.1.0/24" in html

    # A second click doesn't start another scan.
    assert "Scanning" in client.post("/ui/scan").text

    release.set()
    _wait_idle(client)
    assert calls == ["192.168.1.0/24"]

    r = client.get("/ui/scan-status?was_running=1")
    assert r.headers.get("HX-Trigger") == "scan-finished"
    assert "Scan finished" in r.text and "1 devices seen" in r.text
    assert "HX-Trigger" not in client.get("/ui/scan-status").headers


def test_cross_site_scan_is_refused(client):
    r = client.post("/ui/scan", headers={"origin": "http://evil.example"})
    assert r.status_code == 403


def test_pages_react_when_a_scan_finishes(client):
    assert 'hx-trigger="scan-finished from:body"' in client.get("/ui/devices").text


def test_last_scan_falls_back_to_newest_sighting(client, monkeypatch):
    from datetime import datetime, timezone
    from app.models import Device

    with client.app.state.SessionLocal() as db:
        db.add(Device(mac="AA:BB:CC:00:00:01", last_seen=datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)))
        db.commit()
    html = client.get("/ui/scan-status").text
    assert "Last scan" in html and "2026-12-21T12:00:00" in html


def test_a_scan_that_finishes_at_once_still_reports_it(client, monkeypatch):
    class InlineThread:
        """Runs the scan before the response is built, like a scan with nothing to do."""
        def __init__(self, target, daemon=None):
            self.target = target

        def start(self):
            self.target()

    monkeypatch.setattr(main.threading, "Thread", InlineThread)
    monkeypatch.setattr(main.settings, "scan_cidrs", "")
    monkeypatch.setattr(main.settings, "enable_mdns", False)
    r = client.post("/ui/scan")
    assert "Scan finished" in r.text
    assert r.headers.get("HX-Trigger") == "scan-finished"
