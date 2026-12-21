"""Shared-password session auth for the dashboard.

This is a single-operator local tool, not a multi-user system, so there is
no user table — just one shared password gating the whole dashboard. When
DASHBOARD_PASSWORD (or, as a fallback, ADMIN_API_KEY) is set in .env, a
signed session cookie is required to reach the UI and its APIs. When neither
is set, the dashboard stays open exactly as it always has, so a fresh clone
still works out of the box.
"""

import hashlib
import hmac
import os
import threading
import time

SESSION_COOKIE_NAME = "sentinel_session"
# A session cookie is "<issued unix time>.<signature>" and expires on the server after this long, so a copied
# cookie does not work forever. Changing the dashboard password ends every session at once.
SESSION_MAX_AGE_SECONDS = 60 * 60 * 24 * 7


def _dashboard_password():
    return os.getenv("DASHBOARD_PASSWORD", "").strip() or os.getenv("ADMIN_API_KEY", "").strip()


def auth_enabled():
    return bool(_dashboard_password())


def _signature(issued):
    key = hmac.new(_dashboard_password().encode("utf-8"), b"sentinel-dashboard-session-key", hashlib.sha256).digest()
    return hmac.new(key, f"session:{issued}".encode(), hashlib.sha256).hexdigest()


def session_token(issued=None):
    issued = int(time.time() if issued is None else issued)
    return f"{issued}.{_signature(issued)}"


def _same(provided, expected):
    """Constant-time comparison of bytes: compare_digest raises TypeError (a 500) on non-ASCII strings."""
    return hmac.compare_digest(provided.encode("utf-8", "surrogateescape"), expected.encode("utf-8", "surrogateescape"))


def check_password(candidate):
    password = _dashboard_password()
    return bool(password) and _same(candidate.strip(), password)


def has_valid_session(cookies):
    if not auth_enabled():
        return True
    issued, _, signature = cookies.get(SESSION_COOKIE_NAME, "").partition(".")
    if not issued.isdigit() or len(issued) > 12:
        return False
    age = time.time() - int(issued)
    return -60 <= age <= SESSION_MAX_AGE_SECONDS and _same(signature, _signature(int(issued)))


# Password guessing: after LOGIN_MAX_FAILURES wrong passwords from one address within LOGIN_WINDOW_SECONDS, that
# address must wait LOGIN_WINDOW_SECONDS. nginx limits the request rate too; this also holds without nginx.
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 15 * 60
_failures = {}
_failures_lock = threading.Lock()


def login_wait_seconds(address):
    """Seconds this address must wait before it may try a password again (0: it may try now)."""
    now = time.time()
    with _failures_lock:
        times = [stamp for stamp in _failures.get(address, []) if now - stamp < LOGIN_WINDOW_SECONDS]
        if times:
            _failures[address] = times
        else:
            _failures.pop(address, None)
        return int(LOGIN_WINDOW_SECONDS - (now - times[-1])) + 1 if len(times) >= LOGIN_MAX_FAILURES else 0


def record_login(address, ok):
    with _failures_lock:
        if ok:
            _failures.pop(address, None)
            return
        _failures.setdefault(address, []).append(time.time())
        if len(_failures) > 10000:  # never grows without bound under a spray of addresses
            for key in list(_failures)[:5000]:
                _failures.pop(key, None)


# Agent-facing endpoints authenticate with their own agent/enrollment token, not the
# dashboard cookie, so the session gate must let them through.
# Exact paths, plus prefixes that end in "/": a device id such as "report1" must never make
# /api/agents/report1/... public by sharing a prefix with an agent route.
PUBLIC_PATHS = frozenset({"/login", "/logout", "/api/agents/register", "/api/agents/report", "/api/agents/hello", "/api/agents/bundle", "/api/agents/security/events", "/api/agents/security/sample-transfer"})
PUBLIC_PATH_PREFIXES = ("/static/", "/install/", "/api/agents/tasks/", "/api/agents/binary/")


def is_public_path(path):
    return path in PUBLIC_PATHS or path.startswith(PUBLIC_PATH_PREFIXES)
