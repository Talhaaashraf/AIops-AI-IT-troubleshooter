"""The server's LAN IP is detected automatically and used in install commands (SENTINEL_PUBLIC_URL=auto)."""
from types import SimpleNamespace

import pytest

from backend import main, public_url


@pytest.fixture
def host_ip(tmp_path, monkeypatch):
    path = tmp_path / "lan_ip"
    monkeypatch.setenv("HOST_IP_FILE", str(path))
    monkeypatch.setattr(public_url, "ngrok_url", lambda: None)
    return path


def request(port=None):
    return SimpleNamespace(url=SimpleNamespace(port=port), base_url="http://localhost:8000/")


def test_lan_ip_comes_from_the_helper_file_and_only_private_addresses_count(host_ip):
    host_ip.write_text("10.164.68.200\n")
    assert public_url.lan_ip() == "10.164.68.200" and public_url.lan_url() == "http://10.164.68.200"
    assert public_url.lan_url(8000) == "http://10.164.68.200:8000"
    for bad in ("8.8.8.8", "127.0.0.1", "169.254.1.1", "not-an-ip", "10.0.0.1; rm -rf /"):
        host_ip.write_text(bad)
        assert public_url.lan_ip() is None


def test_auto_uses_the_detected_ip_and_follows_a_change(host_ip, monkeypatch):
    monkeypatch.setenv("SENTINEL_PUBLIC_URL", "auto")
    monkeypatch.setattr(main, "_lan_url", lambda req: public_url.lan_url())
    host_ip.write_text("10.164.68.170")
    assert main._server_url(request()) == "http://10.164.68.170"
    host_ip.write_text("10.164.68.201")  # DHCP gave the server a new address
    assert main._server_url(request()) == "http://10.164.68.201"


def test_a_stale_lan_ip_in_the_setting_is_replaced_by_the_detected_one_and_flagged(host_ip, monkeypatch):
    # The real case: .env still says .170, the server is now .168. Agents must get .168, never the dead .170.
    monkeypatch.setenv("SENTINEL_PUBLIC_URL", "http://10.164.68.170")
    monkeypatch.setattr(main, "_lan_url", lambda req: public_url.lan_url())
    host_ip.write_text("10.164.68.168")
    assert main._server_url(request()) == "http://10.164.68.168"
    info = main.enrollment_info(request())
    assert info["server_url"] == "http://10.164.68.168" and "10.164.68.170" in info["lan_note"] and "auto" in info["lan_note"]
    host_ip.write_text("10.164.68.170")  # still the server's address: the setting is used as written
    assert main._server_url(request()) == "http://10.164.68.170" and main.enrollment_info(request())["lan_note"] is None


def test_a_fixed_name_or_public_address_still_wins(host_ip, monkeypatch):
    monkeypatch.setattr(main, "_lan_url", lambda req: public_url.lan_url())
    host_ip.write_text("10.164.68.168")
    for fixed in ("http://aiops.office.example", "https://abc.ngrok-free.app", "http://10.164.68.168:8080"):
        monkeypatch.setenv("SENTINEL_PUBLIC_URL", fixed)
        assert main._server_url(request()) == fixed


def test_without_a_detected_ip_the_address_the_device_used_replaces_a_stale_one(monkeypatch):
    monkeypatch.setattr(public_url, "ngrok_url", lambda: None)
    monkeypatch.setattr(main, "_lan_url", lambda req: None)
    monkeypatch.setenv("SENTINEL_PUBLIC_URL", "http://10.164.68.170")
    used = SimpleNamespace(url=SimpleNamespace(port=None, hostname="10.164.68.168"), base_url="http://10.164.68.168/")
    assert main._server_url(used) == "http://10.164.68.168"
    by_name = SimpleNamespace(url=SimpleNamespace(port=None, hostname="aiops.local"), base_url="http://aiops.local/")
    assert main._server_url(by_name) == "http://10.164.68.170"  # a name proves nothing about the old IP


def test_the_windows_install_script_carries_the_current_address(host_ip, monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setenv("SENTINEL_PUBLIC_URL", "http://10.164.68.170")
    monkeypatch.setattr(main, "_lan_url", lambda req: public_url.lan_url())
    host_ip.write_text("10.164.68.168")
    text = TestClient(main.app).get("/install/windows.ps1").text
    assert "$Server = 'http://10.164.68.168'" in text and "10.164.68.170" not in text


def test_without_a_setting_or_ngrok_the_detected_ip_beats_localhost(host_ip, monkeypatch):
    monkeypatch.delenv("SENTINEL_PUBLIC_URL", raising=False)
    monkeypatch.setattr(main, "_lan_url", lambda req: public_url.lan_url())
    host_ip.write_text("192.168.1.20")
    assert main._server_url(request()) == "http://192.168.1.20"
    host_ip.unlink()
    monkeypatch.setattr(main, "_lan_url", lambda req: None)
    assert main._server_url(request()) == "http://localhost:8000"
