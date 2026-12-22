"""Browser-facing protections (OWASP): expiring signed sessions, the login lockout, cross-site request refusal and
secure response headers."""

import time

import pytest
from fastapi.testclient import TestClient

from backend import auth, main


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("DASHBOARD_PASSWORD", "correct-horse-battery")
    monkeypatch.setattr(auth, "_failures", {})
    # No `with`: the app's startup loops (monitor, workers) are not needed to test the HTTP layer.
    return TestClient(main.app, base_url="http://aiops.test")


def test_sessions_are_signed_and_expire(client):
    assert auth.has_valid_session({auth.SESSION_COOKIE_NAME: auth.session_token()})
    old = auth.session_token(time.time() - auth.SESSION_MAX_AGE_SECONDS - 5)
    assert not auth.has_valid_session({auth.SESSION_COOKIE_NAME: old})
    issued, _, signature = auth.session_token().partition(".")
    assert not auth.has_valid_session({auth.SESSION_COOKIE_NAME: f"{int(issued) + 1}.{signature}"})  # tampered time
    assert not auth.has_valid_session({auth.SESSION_COOKIE_NAME: "garbage"})
    future = auth.session_token(time.time() + 3600)
    assert not auth.has_valid_session({auth.SESSION_COOKIE_NAME: future})


def test_a_new_password_ends_every_session(client, monkeypatch):
    cookie = {auth.SESSION_COOKIE_NAME: auth.session_token()}
    monkeypatch.setenv("DASHBOARD_PASSWORD", "a-different-password")
    assert not auth.has_valid_session(cookie)


def test_login_locks_out_after_repeated_wrong_passwords(client):
    for _ in range(auth.LOGIN_MAX_FAILURES):
        reply = client.post("/login", data={"password": "wrong"}, follow_redirects=False)
        assert reply.headers["location"] == "/login?error=1"
    locked = client.post("/login", data={"password": "correct-horse-battery"}, follow_redirects=False)
    assert locked.headers["location"] == "/login?error=locked"  # even the right password waits
    auth._failures.clear()
    ok = client.post("/login", data={"password": "correct-horse-battery"}, follow_redirects=False)
    assert ok.headers["location"] == "/" and auth.SESSION_COOKIE_NAME in ok.cookies
    cookie = ok.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and f"max-age={auth.SESSION_MAX_AGE_SECONDS}" in cookie


def test_cross_site_requests_are_refused(client):
    client.cookies.set(auth.SESSION_COOKIE_NAME, auth.session_token())
    body = {"issue": ""}
    assert client.post("/api/troubleshoot", json=body, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/troubleshoot", json=body, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/api/troubleshoot", json=body, headers={"Origin": "null"}).status_code == 403
    assert client.post("/api/troubleshoot", json=body, headers={"Origin": "null", "Sec-Fetch-Site": "same-site"}).status_code == 403
    assert client.post("/login", data={"password": "x"}, headers={"Origin": "https://evil.example"}).status_code == 403
    # A login form posted from a page without a referrer says "Origin: null"; the browser still marks it same-origin.
    login = client.post("/login", data={"password": "correct-horse-battery"}, headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"},
                        follow_redirects=False)
    assert login.status_code == 303 and login.headers["location"] == "/"
    # The dashboard itself (same origin) and agents (no Origin header) pass the check.
    assert client.post("/api/troubleshoot", json=body, headers={"Origin": "http://aiops.test"}).status_code == 400
    assert client.post("/api/troubleshoot", json=body).status_code == 400
    assert client.post("/api/agents/report", json={}).status_code == 401  # bearer-token route, reached normally


def test_secure_headers(client):
    client.cookies.set(auth.SESSION_COOKIE_NAME, auth.session_token())
    page = client.get("/login")
    csp = page.headers["content-security-policy"]
    assert "script-src 'self';" in csp and "frame-ancestors 'none'" in csp and "unsafe-eval" not in csp
    assert page.headers["x-frame-options"] == "DENY" and page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["referrer-policy"] == "same-origin"  # no-referrer makes browsers send "Origin: null" on the login form
    assert "<script>" not in page.text and "<script>" not in client.get("/").text  # nothing inline for the CSP to block
    api = client.get("/api/troubleshoot/playbooks")
    assert api.headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in page.headers  # plain http on the LAN
    secure = TestClient(main.app, base_url="https://aiops.test")
    assert secure.get("/login").headers["strict-transport-security"].startswith("max-age=")
