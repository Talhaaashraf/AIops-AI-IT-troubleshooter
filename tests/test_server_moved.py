"""When the server's IP changes, agents find it again, but only a server that proves it is theirs."""
import hashlib
import hmac
from types import SimpleNamespace

import pytest
import requests
from fastapi.testclient import TestClient

from agent import monitor_agent as agent
from backend import device_store, main

TOKEN = "t" * 48


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setattr(device_store, "DB_PATH", tmp_path / "devices.db", raising=False)
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "devices.db"))
    device = device_store.register_device(TOKEN, "office-pc", "Windows", allow_open=True)
    return device["device_id"] if isinstance(device, dict) else device


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "CONFIG_PATH", tmp_path / "agent_config.json")
    monkeypatch.setattr(agent, "_finder", {"failures": 0, "last_try": 0.0})
    return {"server_url": "http://10.164.68.170", "AGENT_TOKEN": TOKEN, "device_id": "dev1"}


def proof(nonce, token=TOKEN):
    key = hashlib.sha256(token.encode()).hexdigest().encode()
    return hmac.new(key, nonce.encode(), hashlib.sha256).hexdigest()


def fake_servers(monkeypatch, answers):
    """answers: base URL -> function(nonce) giving the proof that address sends back."""
    def get(url, params=None, **kwargs):
        base = url.rsplit("/api/agents/hello", 1)[0]
        if base not in answers:
            raise requests.ConnectionError("no route")
        return SimpleNamespace(status_code=200, json=lambda: {"service": "aiops", "proof": answers[base](params["nonce"])})
    monkeypatch.setattr(agent.requests, "get", get)


def test_hello_proves_the_server_only_for_a_known_device(server):
    client = TestClient(main.app)
    nonce = "a" * 32
    assert client.get("/api/agents/hello", params={"device": server, "nonce": nonce}).json()["proof"] == proof(nonce)
    assert client.get("/api/agents/hello", params={"device": "unknown", "nonce": nonce}).json()["proof"] is None
    assert client.get("/api/agents/hello", params={"device": server, "nonce": "short"}).json()["proof"] is None


def test_the_agent_moves_to_a_reported_address_that_proves_itself(config, monkeypatch):
    config["server_candidates"] = ["http://10.164.68.153", "http://aiops.local"]
    fake_servers(monkeypatch, {"http://10.164.68.153": proof})
    monkeypatch.setattr(agent, "lan_hosts", lambda: pytest.fail("no LAN search needed"))
    assert agent.find_server(config)
    assert config["server_url"] == "http://10.164.68.153"
    assert '"server_url": "http://10.164.68.153"' in agent.CONFIG_PATH.read_text()


def test_a_lan_search_finds_the_server_and_ignores_an_impostor(config, monkeypatch):
    impostor = lambda nonce: "f" * 64  # answers like AIops, but cannot make the proof
    fake_servers(monkeypatch, {"http://10.164.68.9": impostor, "http://10.164.68.153": proof})
    monkeypatch.setattr(agent, "lan_hosts", lambda: ["10.164.68.9", "10.164.68.50", "10.164.68.153"])
    monkeypatch.setattr(agent, "_port_open", lambda ip, port: ip != "10.164.68.50")
    assert agent.find_server(config) and config["server_url"] == "http://10.164.68.153"


def test_nothing_changes_when_only_an_impostor_answers_or_the_server_is_just_down(config, monkeypatch):
    fake_servers(monkeypatch, {"http://10.164.68.9": lambda nonce: proof(nonce, token="x" * 48)})
    monkeypatch.setattr(agent, "lan_hosts", lambda: ["10.164.68.9"])
    monkeypatch.setattr(agent, "_port_open", lambda ip, port: True)
    assert not agent.find_server(config) and config["server_url"] == "http://10.164.68.170"
    assert not agent.find_server(config)  # rate-limited: one search every REDISCOVER_EVERY_SECONDS


def test_a_few_failures_in_a_row_start_the_search_and_the_request_goes_to_the_new_address(config, monkeypatch):
    fake_servers(monkeypatch, {"http://10.164.68.153": proof})
    config["server_candidates"] = ["http://10.164.68.153"]
    sent = []

    def request(method, url, **kwargs):
        sent.append(url)
        if url.startswith("http://10.164.68.170"):
            raise requests.ConnectionError("unreachable")
        return SimpleNamespace(status_code=200, raise_for_status=lambda: None, json=lambda: {})
    monkeypatch.setattr(agent.requests, "request", request)
    monkeypatch.setattr(agent.time, "sleep", lambda seconds: None)
    agent.request_with_retry("POST", "http://10.164.68.170/api/agents/report", config=config, json={})
    assert sent[-1] == "http://10.164.68.153/api/agents/report" and len(sent) == agent.REDISCOVER_AFTER_FAILURES + 1


def test_reports_carry_the_servers_addresses(monkeypatch):
    monkeypatch.setenv("SENTINEL_PUBLIC_URL", "http://10.164.68.153")
    monkeypatch.setattr(main.public_url, "ngrok_url", lambda: "https://abc.ngrok-free.app")
    monkeypatch.setattr(main, "_lan_url", lambda request: "http://10.164.68.153")
    monkeypatch.setattr(main.server_identity, "host_hostname", lambda: "aiops")
    urls = main._agent_server_urls(SimpleNamespace(url=SimpleNamespace(port=None)))
    assert urls[0] == "http://10.164.68.153" and "https://abc.ngrok-free.app" in urls
    assert any(url.startswith("http://aiops.local") for url in urls)


def test_lan_hosts_skip_loopback_link_local_and_cap_big_networks(monkeypatch):
    item = lambda address, netmask: SimpleNamespace(family=agent.socket.AF_INET, address=address, netmask=netmask)
    monkeypatch.setattr(agent.psutil, "net_if_addrs", lambda: {
        "wifi": [item("10.164.68.119", "255.255.252.0")], "lo": [item("127.0.0.1", "255.0.0.0")],
        "apipa": [item("169.254.3.4", "255.255.0.0")], "docker": [item("172.31.32.1", "255.255.240.0")]})
    hosts = agent.lan_hosts()
    assert "10.164.68.153" in hosts and "10.164.71.254" in hosts and "10.164.68.119" not in hosts
    assert not any(host.startswith(("127.", "169.254.")) for host in hosts)
    assert len([host for host in hosts if host.startswith("172.31.")]) == 253  # a /20 is searched as its /24 only
