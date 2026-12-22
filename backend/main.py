"""FastAPI server for a local, Wazuh-inspired, AI-powered device health monitor."""

import asyncio
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import time
import zipfile
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from agent.toolkit import TOOLKIT_VERSION, describe_tools, get_tool

from . import decision_log, fleet_correlation, health_report, public_url, server_identity, software_store, task_queue, task_signals, threat_rules, threat_store, virustotal
from .agent_brain import events as troubleshoot_events
from .agent_brain import findings as rule_findings
from .agent_brain import session_store
from .agent_brain.executor import LOCAL_DEVICE_ID, execute, resolve_target
from .agent_brain.planner import apply_fix, decide_solution, default_mode, diagnosis_thinking, live_phase, normalize_mode, record_late_fix_result, run_diagnosis
from .agent_brain.playbooks import get_playbook, playbook_ids, public_playbooks
from .agent_brain import specialists
from . import chat_agent
from .learning import cloud_answers, model_builder
from .learning import store as learning_store
from .learning import vectors as learning_vectors
from .llm import catalog as llm_catalog
from .llm import answering_provider as llm_answering
from .llm import get_provider as get_llm_provider
from .ai_technician import AIModelUnavailableError, AIUnavailableError, ai_status, chat, diagnose, diagnose_logs, explain_threats, is_ai_available, normalize_chat_history, review_leftovers, threat_chat
from .alert_store import add_alert, get_alerts
from .auth import (SESSION_COOKIE_NAME, SESSION_MAX_AGE_SECONDS, auth_enabled, check_password, has_valid_session, is_public_path,
                   login_wait_seconds, record_login, session_token)
from .collectors import collect_report
from .device_store import MIN_SELF_TOKEN_LENGTH, claim_onboarding, create_pending_token, delete_device, get_device, get_device_by_token, get_latest_report, token_hash_for, is_valid_install_token, list_devices, mark_offline_devices, register_device, save_report, set_onboarding_session
from .event_logs import collect_event_log_report
from .rules_engine import evaluate_event_log_rules, evaluate_performance_rules, evaluate_rules, evaluate_security_rules, health_from_report
from .security_checks import collect_security_report
from .task_queue import claim_next_task, complete_task, get_task, list_tasks, pending_change
from .workers import diagnosis_limit, int_env, run_ai, run_monitor
from . import intelligence, security_agent, security_api, security_chat, security_store, security_samples

@asynccontextmanager
async def lifespan(_app):
    # start_monitor is defined further down; it is looked up when the server starts, not at import.
    await start_monitor()
    yield


app = FastAPI(title="AIops Device Health Monitor", lifespan=lifespan)
app.include_router(virustotal.router)
app.include_router(intelligence.router)
app.include_router(security_api.router)
app.include_router(security_samples.router)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False, allow_methods=["*"], allow_headers=["*"])

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
INSTALL_TEMPLATES_DIR = Path(__file__).resolve().parent / "install_templates"
app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")

logger = logging.getLogger(__name__)
# Uvicorn only configures its own loggers; without this the app's INFO lines (AI timings,
# model preload, session failures below ERROR) never reach `docker compose logs`.
logging.getLogger("backend").setLevel(logging.INFO)
if not logging.getLogger().handlers:
    logging.basicConfig(format="%(asctime)s %(levelname)s %(name)s: %(message)s")

# In-memory state for the local-server monitor loop and its dashboard-facing caches.
connections = set()
previous_report = None
previous_reports = {}
chat_sessions = {}
background_tasks = set()
latest_security_report = None
latest_event_log_report = None

SECURITY_REFRESH_SECONDS = 300
EVENT_LOG_REFRESH_SECONDS = 600
# The monitor refreshes every 5 s; a newer snapshot is served from here instead of collecting again.
SNAPSHOT_MAX_AGE_SECONDS = 15
latest_snapshot = {"at": 0.0, "report": None, "error_logged_at": 0.0}


# ============================================================================
# Auth
# ============================================================================

def require_admin(request):
    """Stricter, separate gate for revoking an agent (API only). Compared as bytes: a non-ASCII key must give
    401, not a TypeError (500)."""
    configured = os.getenv("ADMIN_API_KEY", "").strip()
    provided = request.headers.get("X-Admin-Key", "")
    if not configured or not secrets.compare_digest(provided.encode("utf-8", "surrogateescape"), configured.encode("utf-8", "surrogateescape")):
        raise HTTPException(status_code=401, detail="Admin authentication required")


def _content_security_policy(request):
    """Scripts only from this server's own files (no inline script, no eval): an injected <script> or onclick=
    in any rendered text cannot run. Inline styles stay allowed (progress bars set widths)."""
    host = request.headers.get("host", "")
    return ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
            f"media-src 'self' blob:; font-src 'self' data:; connect-src 'self' ws://{host} wss://{host}; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Browser protections on every response (OWASP secure headers). Without the cache rule, browsers keep serving
    a cached dashboard for hours after an update; no-cache still allows cheap ETag 304s."""
    response = await call_next(request)
    path = request.url.path
    headers = response.headers
    if path == "/" or path == "/login" or path.startswith("/static/"):
        headers["Cache-Control"] = "no-cache"
    elif path.startswith("/api/"):
        headers.setdefault("Cache-Control", "no-store")  # device data and keys' status never sit in a shared cache
    if not path.startswith(("/docs", "/redoc")):  # the API docs page loads its own scripts from a CDN
        headers["Content-Security-Policy"] = _content_security_policy(request)
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    # same-origin: other sites get no referrer. Not no-referrer: with it, browsers send "Origin: null" on the login
    # form's POST, which the cross-site check (same_origin) has to refuse.
    headers["Referrer-Policy"] = "same-origin"
    headers["Cross-Origin-Opener-Policy"] = "same-origin"
    headers["Permissions-Policy"] = "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()"
    if request.url.scheme == "https":
        headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def same_origin(headers):
    """False for a request another website made the browser send (cross-site request forgery). Agents and scripts
    send no Origin header and pass; browsers always say where a POST or a WebSocket comes from."""
    if headers.get("sec-fetch-site") == "cross-site":
        return False
    origin = headers.get("origin")
    if origin is None:
        return True
    if origin == "null":
        # A form POST from a page that hides its referrer (an old cached page, a privacy extension) says "null";
        # the browser's own Sec-Fetch-Site, which no page can set, still tells same-site apart from cross-site.
        return headers.get("sec-fetch-site") == "same-origin"
    return urlparse(origin).netloc.lower() == headers.get("host", "").lower()


@app.middleware("http")
async def dashboard_auth_middleware(request: Request, call_next):
    path = request.url.path
    if request.method in UNSAFE_METHODS and not same_origin(request.headers):
        logger.warning("Refused a cross-site %s %s from %s", request.method, path, request.headers.get("origin"))
        return JSONResponse(status_code=403, content={"detail": "Cross-site requests are not allowed"})
    if not auth_enabled() or is_public_path(path):
        return await call_next(request)
    if has_valid_session(request.cookies):
        return await call_next(request)
    if path.startswith("/api/"):
        return JSONResponse(status_code=401, content={"detail": "Login required"})
    return RedirectResponse(url="/login")


@app.get("/login", include_in_schema=False)
def login_page():
    return FileResponse(FRONTEND_DIR / "login.html")


@app.post("/login", include_in_schema=False)
async def login_submit(request: Request):
    address = request.client.host if request.client else "unknown"
    wait = login_wait_seconds(address)
    if wait:
        logger.warning("Login refused for %s: too many wrong passwords (wait %ss)", address, wait)
        return RedirectResponse(url="/login?error=locked", status_code=303)
    form = await request.form()
    ok = check_password(str(form.get("password", "")))
    record_login(address, ok)
    if not ok:
        logger.warning("Wrong dashboard password from %s", address)
        return RedirectResponse(url="/login?error=1", status_code=303)
    logger.info("Dashboard login from %s", address)
    response = RedirectResponse(url="/", status_code=303)
    # Secure over https (ngrok); plain http on the LAN still needs a non-secure cookie to work.
    response.set_cookie(SESSION_COOKIE_NAME, session_token(), httponly=True, samesite="lax", max_age=SESSION_MAX_AGE_SECONDS, secure=request.url.scheme == "https")
    return response


@app.get("/logout", include_in_schema=False)
def logout():
    response = RedirectResponse(url="/login")
    response.delete_cookie(SESSION_COOKIE_NAME)
    return response


# ============================================================================
# Startup and background loops
# ============================================================================

@app.exception_handler(Exception)
async def generic_exception_handler(request, exc):
    logger.exception("Unhandled server error for %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


def snapshot_with_alerts(report):
    global previous_report
    for alert in evaluate_rules(report, previous_report):
        add_alert(alert, "local-server")
    previous_report = report
    return report


def route_lines():
    """One log line per registered route. FastAPI 0.143 keeps an included router as one entry without a .path
    (its routes are in the OpenAPI schema); reading route.path there crashed the whole startup."""
    lines = []
    for route in app.routes:
        methods = ",".join(sorted(getattr(route, "methods", set()) or []))
        path = getattr(route, "path", None)
        if path is None:
            prefix = getattr(getattr(route, "router", None), "prefix", None)
            lines.append(f"  <included router>{f' {prefix}' if prefix else ''}")
            continue
        lines.append(f"  {methods or 'WEBSOCKET'} {path}")
    return lines


async def start_monitor():
    logger.info("Registered FastAPI routes:")
    for line in route_lines():
        logger.info(line)
    if auth_enabled():
        logger.info("Dashboard login is enabled (DASHBOARD_PASSWORD/ADMIN_API_KEY set).")
    else:
        logger.warning("Dashboard login is disabled: set DASHBOARD_PASSWORD or ADMIN_API_KEY in .env to require sign-in.")
    session_store.mark_interrupted_sessions()
    global main_loop
    main_loop = asyncio.get_running_loop()
    # AI work and the live monitor have pools of their own (backend/workers.py); this one serves the rest
    # (agent task polls, decision records), which the default min(32, CPUs + 4) threads made scarce.
    main_loop.set_default_executor(ThreadPoolExecutor(int_env("DEFAULT_WORKER_THREADS", 16), thread_name_prefix="aiops"))
    status = ai_status()
    logger.info("AI provider: %s / %s - %s", status.get("provider"), status.get("model"), status.get("message"))
    _spawn(run_ai(prepare_ai, "startup"))
    asyncio.create_task(monitor_loop())
    asyncio.create_task(offline_loop())
    asyncio.create_task(security_loop())
    asyncio.create_task(event_log_loop())
    asyncio.create_task(threat_loop())
    asyncio.create_task(security_agent.loop())
    asyncio.create_task(intelligence.worker())


def prepare_ai(reason):
    """Create or refresh the aiops-brain model for the selected base model, then load it into RAM."""
    try:
        info = model_builder.ensure_brain(reason)
        if info:
            logger.info("Built %s v%s on %s (%s)", info["model"], info["version"], info["base_model"], reason)
            getattr(get_llm_provider(), "refresh", lambda: None)()
    except Exception:
        logger.warning("Could not prepare the aiops-brain model", exc_info=True)
    warm_up_llm()


def _ai_label(device_id):
    target = resolve_target(device_id) if device_id else None
    return target.label if target else device_id


def _record_ai(kind, device_id, think, payload, used_ai=True):
    """Decision-log entry for a one-shot AI answer (health analysis, log analysis, chat). Answers written
    without the model (e.g. "no events to analyse") are recorded as rules, not credited to the AI."""
    decision_log.record(kind, device_id or LOCAL_DEVICE_ID, {
        "device": _ai_label(device_id or LOCAL_DEVICE_ID), "device_id": device_id or LOCAL_DEVICE_ID,
        "model": getattr(get_llm_provider(), "model", None) if used_ai else None, "thinking": bool(think) and used_ai,
        "answered_by": llm_answering(get_llm_provider()) if used_ai else None,
        "source": "ai" if used_ai else "rules", "approved_by": None, **payload,
    })


def warm_up_llm():
    """Preload the model so the first diagnosis does not wait for it to load from disk."""
    warm = getattr(get_llm_provider(), "warm_up", None)
    try:
        if warm and warm():
            logger.info("AI model preloaded")
    except Exception:
        logger.warning("Could not preload the AI model", exc_info=True)


def _server_snapshot():
    """This server's live report: the host agent's latest report, or this process's own view (the container,
    in Docker). Alerts are raised here only for the own view: an agent's reports raise their own."""
    report = server_identity.server_snapshot()
    return report if report["source"]["kind"] == "host-agent" else snapshot_with_alerts(report)


async def take_snapshot():
    report = await run_monitor(_server_snapshot)
    latest_snapshot.update(at=time.monotonic(), report=report)
    return report


async def current_snapshot():
    """The monitor's latest report when it is fresh, so a page load never waits for a new one."""
    if latest_snapshot["report"] and time.monotonic() - latest_snapshot["at"] < SNAPSHOT_MAX_AGE_SECONDS:
        return latest_snapshot["report"]
    return await take_snapshot()


async def monitor_loop():
    while True:
        try:
            payload = await take_snapshot()
        except Exception as error:
            # Shown in the dashboard footer instead of leaving it on "Waiting"; logged at most once a minute.
            if time.monotonic() - latest_snapshot["error_logged_at"] > 60:
                latest_snapshot["error_logged_at"] = time.monotonic()
                logger.exception("Live monitor could not read this server's status")
            payload = {"error": f"Could not read this server's status: {error}"}
        for connection in list(connections):
            try:
                await connection.send_json(payload)
            except Exception:
                connections.discard(connection)
        await asyncio.sleep(5)


async def offline_loop():
    while True:
        try:
            await asyncio.to_thread(mark_offline_devices)
        except Exception:
            logger.exception("Failed to update remote device statuses")
        await asyncio.sleep(10)


async def refresh_security():
    global latest_security_report
    report = await asyncio.to_thread(collect_security_report)
    for alert in evaluate_security_rules(report):
        add_alert(alert, "local-server")
    latest_security_report = report
    return report


async def security_loop():
    while True:
        try:
            await refresh_security()
        except Exception:
            logger.exception("Security check failed")
        await asyncio.sleep(SECURITY_REFRESH_SECONDS)


async def refresh_event_logs():
    global latest_event_log_report
    report = await asyncio.to_thread(collect_event_log_report)
    for alert in evaluate_event_log_rules(report):
        add_alert(alert, "local-server")
    latest_event_log_report = report
    return report


async def event_log_loop():
    while True:
        try:
            await refresh_event_logs()
        except Exception:
            logger.exception("Event log check failed")
        await asyncio.sleep(EVENT_LOG_REFRESH_SECONDS)


# ============================================================================
# Local device diagnostics
# ============================================================================

@app.get("/", include_in_schema=False)
def frontend():
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/api/diagnostics")
async def diagnostics():
    return await current_snapshot()


@app.get("/api/diagnostics/health")
async def health():
    return health_from_report(await current_snapshot())


@app.get("/api/server/identity")
def server_identity_endpoint():
    """Which machine "This server" is: the host's agent once it is installed, otherwise the AIops container."""
    return server_identity.identity()


@app.websocket("/ws/monitor")
async def monitor(websocket: WebSocket):
    await websocket.accept()
    # Origin too: another website must not open this socket with the operator's cookie (cross-site WebSocket hijacking).
    if not has_valid_session(websocket.cookies) or not same_origin(websocket.headers):
        await websocket.close(code=4401)
        return
    connections.add(websocket)
    try:
        try:
            first = await current_snapshot()
        except Exception as error:
            logger.warning("Live monitor: first snapshot failed", exc_info=True)
            first = {"error": f"Could not read this server's status: {error}"}
        await websocket.send_json(first)
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:
        logger.warning("Live monitor connection closed by an error", exc_info=True)
    finally:
        connections.discard(websocket)


# Security and event logs of "this server": the host agent's when it is installed, else this process's own.
@app.get("/api/diagnostics/security")
async def security():
    host = await asyncio.to_thread(server_identity.server_report_section, "security")
    if host:
        return host
    if latest_security_report is None:
        return await refresh_security()
    return latest_security_report


@app.get("/api/diagnostics/logs")
async def event_logs_endpoint():
    host = await asyncio.to_thread(server_identity.server_report_section, "event_logs")
    if host:
        return host
    if latest_event_log_report is None:
        return await refresh_event_logs()
    return latest_event_log_report


@app.post("/api/diagnostics/logs/diagnose")
def diagnose_event_logs_endpoint(think: bool = False):
    if not is_ai_available():
        raise HTTPException(status_code=503, detail=ai_status().get("message", "AI technician unavailable"))
    server = server_identity.server_device()
    logs = server_identity.server_report_section("event_logs") or latest_event_log_report
    if logs is None:
        raise HTTPException(status_code=404, detail="No event log data collected yet")
    try:
        result = diagnose_logs(logs, think=think)
    except (AIModelUnavailableError, AIUnavailableError) as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    _record_ai("log_analysis", server["device_id"] if server else LOCAL_DEVICE_ID, think, {"summary": result.get("summary"), "root_cause": result.get("root_cause"), "steps": result.get("steps")}, used_ai=result.get("source") != "rules")
    return result


@app.get("/api/alerts")
def alerts(limit: int = 100):
    """This server's alerts: the host agent's once it is installed, else the ones raised for this process."""
    server = server_identity.server_device()
    return {"alerts": get_alerts(max(1, min(limit, 500)), server["device_id"] if server else "local-server")}


# ============================================================================
# Remote agent provisioning and reporting
# ============================================================================

@app.post("/api/agents/generate-token")
def generate_agent_token(request: Request):
    """One-time enrollment token for the Add Agent page. The dashboard login is the gate (no separate admin key
    to paste). Without a login configured, anyone who reaches the server could mint tokens, so it is refused."""
    if not auth_enabled():
        raise HTTPException(status_code=403, detail="Set DASHBOARD_PASSWORD in .env to enroll agents with one-time tokens (or set OPEN_ENROLLMENT=true)")
    if not has_valid_session(request.cookies):
        raise HTTPException(status_code=401, detail="Login required")
    token, expires_at = create_pending_token()
    return JSONResponse({"token": token, "expires_at": expires_at, "message": "Use this token once when registering a new agent."}, headers={"Cache-Control": "no-store"})


@app.post("/api/agents/register")
def register_agent(payload: dict):
    token = str(payload.get("token", "")).strip()
    hostname = str(payload.get("hostname", "Unknown")).strip()
    if not token or not hostname:
        raise HTTPException(status_code=400, detail="token and hostname are required")
    try:
        return register_device(token, hostname, str(payload.get("os_type", "Unknown")), str(payload.get("nickname", "")), payload.get("device_id"), allow_open=open_enrollment())
    except ValueError as error:
        raise HTTPException(status_code=401, detail="Invalid or expired agent token") from error


def authenticated_device(request: Request):
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer agent token required")
    device = get_device_by_token(authorization[7:].strip())
    if not device:
        raise HTTPException(status_code=401, detail="Invalid agent token")
    return device


def _device_for_report(request, payload):
    """The reporting device. With open enrollment, an agent this server does not know yet (installed against
    another server, or the database was reset) is enrolled from its report, with the secret it already uses:
    open enrollment lets any agent register anyway, and otherwise it would retry with a rejected token forever."""
    try:
        return authenticated_device(request)
    except HTTPException:
        token = request.headers.get("Authorization", "")[7:].strip()
        if not open_enrollment() or len(token) < MIN_SELF_TOKEN_LENGTH or not isinstance(payload.get("diagnostics"), dict):
            raise
    system = payload["diagnostics"].get("system") or {}
    claimed = payload.get("device_id")
    # The id the agent remembers is reused unless another device holds it.
    device_id = claimed if isinstance(claimed, str) and not get_device(claimed) else None
    device = register_device(token, str(system.get("hostname") or "Unknown"), str(system.get("os_name") or "Unknown"), device_id=device_id, allow_open=True)
    logger.info("Enrolled %s (%s) from its first report: this server did not know its token", device["device_id"], device["hostname"])
    return device


@app.post("/api/agents/report")
def agent_report(payload: dict, request: Request):
    device = _device_for_report(request, payload)
    diagnostics_payload = payload.get("diagnostics")
    if not isinstance(diagnostics_payload, dict):
        raise HTTPException(status_code=400, detail="diagnostics object is required")

    device_id = device["device_id"]
    previous = previous_reports.get(device_id) or {}
    alerts_for_report = (
        evaluate_rules(diagnostics_payload, previous)
        + evaluate_security_rules(diagnostics_payload.get("security"))
        + evaluate_performance_rules(diagnostics_payload.get("performance"), previous.get("performance"))
        + evaluate_event_log_rules(diagnostics_payload.get("event_logs"))
    )
    for alert in alerts_for_report:
        add_alert(alert, device_id)
    previous_reports[device_id] = diagnostics_payload

    timestamp = datetime.now(timezone.utc).isoformat()  # received at; the agent's clock may be off
    save_report(device_id, timestamp, diagnostics_payload, payload.get("spike_detected", False))
    security_store.job_create(device_id, kind="baseline")
    if onboarding_enabled():
        _ensure_onboarding(device)
    return {"accepted": True, "device_id": device_id, "alerts_created": len(alerts_for_report),
            "server_urls": _agent_server_urls(request)}


AGENT_NONCE_PATTERN = re.compile(r"^[0-9a-f]{32,64}$")
MDNS_HOST_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _mdns_url(request):
    """http://<host name>.local: Windows 10+, macOS and most Linux desktops resolve it on the LAN (mDNS) whatever
    IP the router hands out, as long as the server runs avahi (Ubuntu desktop does by default)."""
    host = (server_identity.host_hostname() or "").split(".")[0]
    if not MDNS_HOST_PATTERN.fullmatch(host):
        return None
    port = None if Path("/.dockerenv").exists() else getattr(getattr(request, "url", None), "port", None)
    return f"http://{host.lower()}.local" + (f":{port}" if port not in (None, 80) else "")


def _agent_server_urls(request):
    """Every address this server can be reached at right now. Agents keep the list, and when their saved address
    stops answering (the server's IP changed) they try these, then search the LAN; each is checked with
    /api/agents/hello before it is used."""
    urls = []
    for source in (lambda: _configured_url(request), lambda: _lan_url(request), lambda: _mdns_url(request), public_url.ngrok_url):
        try:
            url = (source() or "").strip().rstrip("/")
        except Exception:  # a lookup that fails must never break a report
            continue
        if url and SERVER_URL_PATTERN.fullmatch(url) and url not in urls:
            urls.append(url)
    return urls[:5]


@app.get("/api/agents/hello")
def agent_hello(device: str = "", nonce: str = ""):
    """Lets an agent that lost its server (the server's IP changed) check that an address really is ITS AIops
    server before it sends its token there or runs a task from it. The proof is HMAC(sha256(agent token), nonce):
    only a server holding that device's token hash can make it, so a look-alike on the LAN cannot lure the agent
    away. It reveals nothing else; an unknown device or a bad nonce just gets no proof."""
    proof = None
    if AGENT_NONCE_PATTERN.fullmatch(nonce or "") and 0 < len(device or "") <= 100:
        key = token_hash_for(device)
        if key:
            proof = hmac.new(key.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"service": "aiops", "proof": proof}


ONBOARDING_ISSUE = "Onboarding health check: full diagnosis of a newly connected device"
main_loop = None
onboarding_rechecked = set()  # devices whose onboarding was checked for restart damage since this server started


def _ensure_onboarding(device):
    """Start the onboarding check on a device's first report, and re-run it once if a server
    restart cut it short (restarts mark running sessions failed, which would skip it forever)."""
    device_id, session_id = device["device_id"], device.get("onboarding_session_id")
    if not session_id:
        if claim_onboarding(device_id, "starting") and not start_onboarding_check(device_id):
            set_onboarding_session(device_id, None)  # retried on the next report
        return
    if device_id in onboarding_rechecked:
        return
    onboarding_rechecked.add(device_id)
    session = session_store.get_session(session_id, include_steps=False) if session_id != "starting" else None
    if session_id == "starting" or (session and session["status"] == "failed" and "server restart" in (session.get("error") or "")):
        start_onboarding_check(device_id)


def onboarding_enabled():
    return os.getenv("ONBOARDING_CHECK", "true").strip().lower() in ("1", "true", "yes")


def start_onboarding_check(device_id):
    """Run a full check-up with AI on a device, recorded as its onboarding report. Called from the
    report handler's worker thread, so the diagnosis is handed to the event loop."""
    target = resolve_target(device_id)
    if target is None or main_loop is None:
        return None
    session_id = session_store.create_session(target.device_id, target.label, target.os_type, ONBOARDING_ISSUE, "full_checkup")
    set_onboarding_session(device_id, session_id)
    main_loop.call_soon_threadsafe(lambda: _spawn(run_diagnosis(session_id, default_mode())))
    logger.info("Onboarding check %s started for %s", session_id, device_id)
    return session_id


@app.get("/api/agents/{device_id}/onboarding")
def onboarding_status(device_id: str):
    device = get_device(device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    session_id = device.get("onboarding_session_id")
    session = session_store.get_session(session_id, include_steps=False) if session_id and session_id != "starting" else None
    if not session:
        return {"session_id": None, "status": "starting" if session_id else "none"}
    report = session.get("report") or {}
    return {
        "session_id": session_id, "status": session["status"], "created_at": session.get("created_at"),
        "root_cause": report.get("root_cause"), "severity": report.get("severity"), "confidence": report.get("confidence"),
        "findings": [item.get("title") for item in report.get("quick_findings") or []][:8],
        "fixes": len(report.get("proposed_fixes") or []), "manual_steps": len(report.get("manual_steps") or []),
    }


@app.post("/api/agents/{device_id}/onboarding")
async def rerun_onboarding(device_id: str):
    if not get_device(device_id):
        raise HTTPException(status_code=404, detail="Device not found")
    session_id = await asyncio.to_thread(start_onboarding_check, device_id)
    if not session_id:
        raise HTTPException(status_code=409, detail="Could not start the health check")
    return {"session_id": session_id}


# ============================================================================
# Software tab: inventory, uninstall and update (long-running, so run as jobs)
# ============================================================================

software_jobs = {}
SOFTWARE_JOBS_KEPT = 200
# Tools whose result data the dashboard needs to show (the rest only report a summary).
JOB_DATA_TOOLS = {"find_leftovers", "quarantine_leftovers", "restore_quarantine", "list_quarantine", "install_os_updates",
                  "threat_scan", "threat_rescan", "quarantine_threat", "delete_threat",
                  "microsoft_products", "remove_microsoft", "fix_install_blocker"}
CANDIDATE_ID_PATTERN = re.compile(r"^c\d{1,3}$")
SCAN_ID_PATTERN = re.compile(r"^[0-9a-f]{12}$")
BATCH_ID_PATTERN = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
OLD_AGENT_MESSAGE = "This device's agent is too old for software management. Re-run the install command from Add Agent on the device to update it."


def _software_target(device_id, manage=False):
    target = resolve_target(device_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Device not found")
    if manage and target.is_local and os.getenv("SENTINEL_IN_DOCKER"):
        raise HTTPException(status_code=400, detail="The server container's packages come from its Docker image: rebuild the image instead of changing them here.")
    return target


def _change_in_progress(device_id):
    """What is changing this device right now (a Software/Performance job or an approved fix), or None.
    The agent runs changes one at a time: a second one would wait behind the first, and the server could
    report it as failed while the agent still runs it later."""
    for job in list(performance_jobs.values()):
        if job["device_id"] == device_id and job["state"] == "running" and job.get("risk", "read") != "read":
            return "hardware load test"
    for job in list(software_jobs.values()):
        if job["device_id"] == device_id and job["state"] == "running" and job.get("risk", "read") != "read":
            return f"{job['action']} of {job['name']}"
    if device_id in fixes_starting:
        return "approved fix"
    queued = pending_change(device_id)
    if queued:
        return f"change ({queued})"
    for session in session_store.list_sessions(device_id, 20):
        if session["status"] == "fixing":
            return f"an approved fix for \"{session['issue'][:80]}\""
    return None


fixes_starting = set()  # devices whose approved fix was accepted but has not finished yet


def _refuse_if_changing(device_id):
    busy = _change_in_progress(device_id)
    if busy:
        raise HTTPException(status_code=409, detail=f"Wait until the {busy} on this device has finished: changes run one at a time.")


def _start_software_job(target, action, name, tool_id, args, max_risk):
    if max_risk != "read":
        _refuse_if_changing(target.device_id)
    finished = [job_id for job_id, job in list(software_jobs.items()) if job["state"] != "running"]
    for job_id in finished[: max(0, len(software_jobs) - SOFTWARE_JOBS_KEPT + 1)]:
        software_jobs.pop(job_id, None)
    job = {"job_id": secrets.token_hex(8), "device_id": target.device_id, "device": target.label, "action": action, "name": name, "state": "running",
           "risk": max_risk, "summary": None, "started_at": datetime.now(timezone.utc).isoformat(), "finished_at": None}
    software_jobs[job["job_id"]] = job
    _spawn(_run_software_job(job, target, tool_id, args, max_risk))
    return job


def _record_change_result(device_id, label, tool_id, args, ok, summary, name=None, task_id=None):
    """Audit row, decision record and inventory update for a finished Software/Performance change. For an
    agent it runs when the result arrives (agent_task_result), so a server restart during a long change
    cannot lose it; for this server it runs at the end of the job."""
    if ok and tool_id == "uninstall_software":
        software_store.mark_uninstalled(device_id, args.get("id"))
    elif ok and tool_id == "update_software":
        software_store.mark_updated(device_id, args.get("package_id"))
    session_store.add_audit(None, device_id, tool_id, {**args, "name": name or tool_id}, "operator (Software/Performance tab)", ok, summary)
    decision_log.record("software_action", device_id, {
        "device": label, "device_id": device_id, "action": f"{tool_id} {name or ''}".strip(), "tool_id": tool_id, "args": args,
        "approved_by": "operator", "state": "finished", "task_id": task_id, "ok": ok, "result": summary})


def _change_name(device_id, tool_id, args):
    """A readable name for a change recorded from an agent's result (the job that knew it may be gone).
    Looked up before the inventory is updated, so an uninstalled program still has its name."""
    software = (software_store.get_inventory(device_id) or {}).get("software") or []
    if tool_id == "uninstall_software":
        return next((item.get("name") for item in software if item.get("id") == args.get("id")), args.get("id"))
    if tool_id == "update_software":
        return next((item.get("name") for item in software if item.get("update_id") == args.get("package_id")), args.get("package_id"))
    if tool_id == "install_os_updates":
        count = len([item for item in str(args.get("update_ids") or "").split(",") if item])
        return f"{count} OS update{'s' if count != 1 else ''}"
    return None


def _device_label(device_id):
    device = get_device(device_id) or {}
    return device.get("nickname") or device.get("hostname") or device_id


def _after_task_result(device, task_id, result):
    task = get_task(task_id)
    tool = get_tool(task["tool_id"]) if task else None
    if not task or tool is None or tool.risk == "read" or task["max_risk"] == "read":
        return
    label = device.get("nickname") or device.get("hostname") or device["device_id"]
    if task.get("session_id"):
        record_late_fix_result(task, result, label)  # no-op while the session is alive and records it itself
    else:
        args = task.get("args") or {}
        _record_change_result(device["device_id"], label, task["tool_id"], args, bool(result.get("ok")), result.get("summary") or "",
                              name=_change_name(device["device_id"], task["tool_id"], args), task_id=task_id)


def _record_expired_change(task):
    """A device-changing task whose result never arrived (the device went offline or rebooted, or the server
    was down too long): put on record that its outcome is unknown."""
    if not task:
        return
    label = _device_label(task["device_id"])
    outcome = " The change may or may not have happened: check the device." if task.get("claimed_at") else " It did not run."
    summary = ((task.get("result") or {}).get("summary") or "The device never reported a result.") + outcome
    if task.get("session_id"):
        record_late_fix_result(task, {"ok": False, "summary": summary}, label)  # only for a fix a restart interrupted
        return
    args = task.get("args") or {}
    name = _change_name(task["device_id"], task["tool_id"], args)
    session_store.add_audit(None, task["device_id"], task["tool_id"], {**args, "name": name or task["tool_id"]}, "operator (Software/Performance tab)", False, summary)
    decision_log.record("software_action", task["device_id"], {
        "device": label, "device_id": task["device_id"], "action": f"{task['tool_id']} {name or ''}".strip(), "tool_id": task["tool_id"], "args": args,
        "approved_by": "operator", "state": "no result", "task_id": task["task_id"], "ok": False, "result": summary})


task_queue.on_change_expired = _record_expired_change


async def _run_software_job(job, target, tool_id, args, max_risk):
    tool = get_tool(tool_id)
    changes_device = tool is not None and tool.risk != "read"
    if changes_device:
        # Recorded before it runs: an OS update can take an hour, and a restart meanwhile must not leave a
        # changed device without a record of who approved what.
        await asyncio.to_thread(decision_log.record, "software_action", target.device_id, {
            "device": target.label, "device_id": target.device_id, "action": f"{job['action']} {job['name']}", "tool_id": tool_id,
            "args": args, "approved_by": "operator", "state": "approved", "job_id": job["job_id"]})
    try:
        result = await execute(target, tool_id, args, max_risk)
    except Exception as error:  # the job must still finish in the dashboard
        logger.exception("Software job %s failed", job["job_id"])
        result = {"ok": False, "summary": f"{job['action']} failed: {error}"}
    ok = bool(result.get("ok"))
    summary = result.get("summary") or ""
    if not ok and "Unknown or disallowed tool" in summary:
        summary = NEW_AGENT_MESSAGE if tool_id in THREAT_TOOLS or tool_id in MS_TOOLS else OLD_AGENT_MESSAGE
    if ok and tool_id == "installed_software":
        await asyncio.to_thread(software_store.save_inventory, target.device_id, result.get("data") or {})
    if tool_id == "threat_scan":
        await asyncio.to_thread(_after_threat_scan, target, ok, summary, result.get("data"))
    if changes_device:
        # An agent's result is recorded when it arrives (_after_task_result) and an expired task by
        # _record_expired_change; only this server's own changes are recorded here.
        task = await asyncio.to_thread(get_task, result["remote_task_id"]) if result.get("remote_task_id") else None
        if task is None:
            await asyncio.to_thread(_record_change_result, target.device_id, target.label, tool_id, args, ok, summary, job["name"])
        elif task["status"] in ("queued", "running"):
            await asyncio.to_thread(decision_log.record, "software_action", target.device_id, {
                "device": target.label, "device_id": target.device_id, "action": f"{job['action']} {job['name']}", "tool_id": tool_id, "args": args,
                "approved_by": "operator", "state": "waiting", "job_id": job["job_id"], "task_id": task["task_id"],
                "result": "No result yet; the outcome is recorded when the device reports it."})
    data = result.get("data") if tool_id in JOB_DATA_TOOLS else None
    job.update(state="done" if ok else "failed", summary=summary, data=data, finished_at=datetime.now(timezone.utc).isoformat())


@app.get("/api/agents/{device_id}/software")
def device_software(device_id: str):
    target = _software_target(device_id)
    running = [job for job in list(software_jobs.values()) if job["device_id"] == target.device_id and job["state"] == "running"]
    return {"device_id": target.device_id, "device": target.label, "os_type": target.os_type, "inventory": software_store.get_inventory(target.device_id), "jobs": running}


@app.post("/api/agents/{device_id}/software/scan")
async def scan_device_software(device_id: str):
    target = _software_target(device_id)
    running = next((job for job in list(software_jobs.values()) if job["device_id"] == target.device_id and job["action"] == "scan" and job["state"] == "running"), None)
    return running or _start_software_job(target, "scan", "Software inventory", "installed_software", {"check_updates": True}, "read")


@app.post("/api/agents/{device_id}/software/uninstall")
async def uninstall_device_software(device_id: str, payload: dict):
    target = _software_target(device_id, manage=True)
    entry_id = str(payload.get("id") or "").strip()
    if not entry_id:
        raise HTTPException(status_code=400, detail="id is required")
    return _start_software_job(target, "uninstall", str(payload.get("name") or entry_id)[:200], "uninstall_software", {"id": entry_id}, "high")


@app.post("/api/agents/{device_id}/software/update")
async def update_device_software(device_id: str, payload: dict):
    target = _software_target(device_id, manage=True)
    package_id = str(payload.get("package_id") or "").strip()
    if not package_id:
        raise HTTPException(status_code=400, detail="package_id is required")
    return _start_software_job(target, "update", str(payload.get("name") or package_id)[:200], "update_software", {"package_id": package_id}, "medium")


@app.post("/api/agents/{device_id}/software/leftovers")
async def find_device_leftovers(device_id: str, payload: dict):
    """Preview what an uninstalled program left behind (read-only scan on the device)."""
    target = _software_target(device_id, manage=True)
    entry_id = str(payload.get("id") or "").strip()
    if not entry_id or len(entry_id) > 600:
        raise HTTPException(status_code=400, detail="id is required")
    return _start_software_job(target, "leftovers", str(payload.get("name") or entry_id)[:200], "find_leftovers", {"id": entry_id}, "read")


@app.post("/api/agents/{device_id}/software/quarantine")
async def quarantine_device_leftovers(device_id: str, payload: dict):
    """Move the leftovers a person ticked to the device's quarantine (restorable for 7 days)."""
    target = _software_target(device_id, manage=True)
    scan_id = str(payload.get("scan_id") or "")
    ids = payload.get("candidate_ids") or []
    if not SCAN_ID_PATTERN.fullmatch(scan_id) or not isinstance(ids, list) or not ids or len(ids) > 60 or not all(isinstance(item, str) and CANDIDATE_ID_PATTERN.fullmatch(item) for item in ids):
        raise HTTPException(status_code=400, detail="scan_id and a list of candidate ids are required")
    return _start_software_job(target, "quarantine", str(payload.get("name") or "leftovers")[:200], "quarantine_leftovers",
                               {"scan_id": scan_id, "candidate_ids": ",".join(ids)}, "high")


@app.post("/api/agents/{device_id}/software/restore")
async def restore_device_quarantine(device_id: str, payload: dict):
    target = _software_target(device_id, manage=True)
    batch_id = str(payload.get("batch_id") or "")
    if not BATCH_ID_PATTERN.fullmatch(batch_id):
        raise HTTPException(status_code=400, detail="batch_id is required")
    return _start_software_job(target, "restore", str(payload.get("name") or batch_id)[:200], "restore_quarantine", {"batch_id": batch_id}, "medium")


@app.post("/api/agents/{device_id}/software/quarantine-list")
async def list_device_quarantine(device_id: str):
    target = _software_target(device_id, manage=True)
    return _start_software_job(target, "quarantine-list", "Quarantine", "list_quarantine", {}, "read")


# --- Microsoft products: list, remove completely (registry too), fix a stuck installer ------------------------
# Removals land in the same quarantine as the Software tab, so /software/restore and /software/quarantine-list
# cover undoing them. Jobs show up in the Software tab too (same software_jobs store).
MS_TOOLS = {"microsoft_products", "remove_microsoft", "fix_install_blocker"}
MS_ID_PATTERN = re.compile(r"^(office\|[A-Za-z0-9]{1,8}|appx\|[A-Za-z0-9.+-]+_[0-9][0-9.]*_[A-Za-z0-9~]*_[A-Za-z0-9]*_[A-Za-z0-9]+|(HKLM64|HKLM32|HKCU|HKU:[^|]{1,60}|winget)\|[^|]{1,400})$")


@app.get("/api/microsoft/{device_id}")
def device_microsoft(device_id: str):
    target = _software_target(device_id, manage=True)
    running = [job for job in list(software_jobs.values()) if job["device_id"] == target.device_id and job["action"].startswith("ms-") and job["state"] == "running"]
    return {"device_id": target.device_id, "device": target.label, "os_type": target.os_type, "jobs": running}


@app.post("/api/microsoft/{device_id}/scan")
async def scan_device_microsoft(device_id: str):
    target = _software_target(device_id, manage=True)
    running = next((job for job in list(software_jobs.values()) if job["device_id"] == target.device_id and job["action"] == "ms-scan" and job["state"] == "running"), None)
    return running or _start_software_job(target, "ms-scan", "Microsoft products", "microsoft_products", {}, "read")


@app.post("/api/microsoft/{device_id}/remove")
async def remove_device_microsoft(device_id: str, payload: dict):
    """Completely remove one Microsoft product (Office/365 with registry cleanup, a Store app, or another program).
    The id must be one microsoft_products listed; the agent resolves the paths and keys on the device itself."""
    target = _software_target(device_id, manage=True)
    product_id = str(payload.get("id") or "").strip()
    if not MS_ID_PATTERN.match(product_id):
        raise HTTPException(status_code=400, detail="A valid product id from the Microsoft list is required")
    return _start_software_job(target, "ms-remove", str(payload.get("name") or product_id)[:200], "remove_microsoft", {"id": product_id}, "high")


@app.post("/api/microsoft/{device_id}/fix-installer")
async def fix_device_installer(device_id: str):
    """Fix a stuck Windows installer that blocks new installs (error 1618 / 'another installation in progress')."""
    target = _software_target(device_id, manage=True)
    return _start_software_job(target, "ms-fix", "Fix install blocker", "fix_install_blocker", {}, "medium")


@app.post("/api/agents/{device_id}/software/leftovers/review")
def review_device_leftovers(device_id: str, payload: dict):
    """AI advice on a finished leftover scan (which items look shared or risky). Advice only: nothing moves."""
    job = software_jobs.get(str(payload.get("job_id") or ""))
    if not job or job["device_id"] != device_id or job["action"] != "leftovers" or not (job.get("data") or {}).get("candidates"):
        raise HTTPException(status_code=404, detail="Run a leftover scan first")
    if not is_ai_available():
        raise HTTPException(status_code=503, detail=ai_status().get("message", "AI technician unavailable"))
    think = bool(payload.get("think"))
    try:
        result = review_leftovers(job["data"].get("program"), job["data"]["candidates"], think=think)
    except (AIModelUnavailableError, AIUnavailableError) as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    _record_ai("leftover_review", device_id, think, {"summary": result.get("summary"), "program": job["data"].get("program"), "advice": result.get("items")})
    return result


@app.get("/api/software/jobs/{job_id}")
def software_job(job_id: str):
    job = software_jobs.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found (the server may have restarted)")
    return job


# ============================================================================
# Endpoint threat detection (agent/toolkit/threats.py, backend/threat_rules.py)
# ============================================================================

THREAT_TOOLS = {"threat_scan", "threat_rescan", "quarantine_threat", "delete_threat"}
THREAT_SCAN_HOURS = 168
# Actions run on the agent's own scan file, which it keeps for 6 hours (threats.SCAN_TTL_SECONDS).
THREAT_SCAN_FRESH_SECONDS = 6 * 3600
threat_unsupported = {}  # device_id -> time until which its agent is known to be too old for threat scans


def _threat_target(device_id):
    target = resolve_target(device_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Device not found")
    if target.is_local and server_identity.in_docker():
        raise HTTPException(status_code=400, detail="The AIops container has no antivirus or Windows logs: install the agent on this server (Add Agent) to scan it.")
    return target


def _threat_jobs(device_id, running_only=True):
    return [job for job in list(software_jobs.values())
            if job["device_id"] == device_id and job["action"].startswith("threat-") and (job["state"] == "running" or not running_only)]


def _threat_analysis(target):
    latest = threat_store.latest_scan(target.device_id)
    if not latest:
        return None, None
    return threat_rules.analyze_threats(latest["data"], target.os_type, threat_store.get_marks(target.device_id)), latest


def _scan_age_seconds(analysis):
    try:
        return time.time() - datetime.fromisoformat(analysis["scanned_at"]).timestamp()
    except (KeyError, TypeError, ValueError):
        return float("inf")


def _after_threat_scan(target, ok, summary, data):
    """Store a finished scan; new critical and high findings become alerts (one per finding while it stays open)."""
    if not ok or not isinstance(data, dict):
        if summary == NEW_AGENT_MESSAGE:
            threat_unsupported[target.device_id] = time.time() + THREAT_SCAN_FRESH_SECONDS
        return
    threat_unsupported.pop(target.device_id, None)
    threat_store.save_scan(target.device_id, data)
    analysis = threat_rules.analyze_threats(data, target.os_type, threat_store.get_marks(target.device_id))
    for finding in analysis["findings"]:
        if finding["status"] == "active" and finding["severity"] in ("critical", "high"):
            add_alert({"severity": finding["severity"], "category": "Threat", "description": f"{finding['title']} ({finding['source']}): open Threat Detection"}, target.device_id)
    # External reputation is optional enrichment: it runs after alerting and can never suppress it.
    try:
        from .intelligence_jobs import observe
        observe(target.device_id, (data.get("intelligence_hashes") or {}).get("files", []))
    except Exception:
        logging.getLogger(__name__).exception("Recording threat-scan hashes for intelligence lookups failed")


def _start_threat_scan(target):
    running = next((job for job in _threat_jobs(target.device_id) if job["action"] == "threat-scan"), None)
    return running or _start_software_job(target, "threat-scan", "Threat scan", "threat_scan", {"hours": THREAT_SCAN_HOURS}, "read")


def threat_scan_minutes():
    """How often each online device is scanned on its own (THREAT_SCAN_MINUTES, 0 = only when someone clicks Scan now)."""
    try:
        return max(0, int(os.getenv("THREAT_SCAN_MINUTES", "60")))
    except ValueError:
        return 60


async def threat_loop():
    """Scans every online device every THREAT_SCAN_MINUTES (read-only), so detections show up without a click."""
    while True:
        await asyncio.sleep(300)
        minutes = threat_scan_minutes()
        if not minutes:
            continue
        try:
            scans = await asyncio.to_thread(threat_store.latest_scans)
            started = 0
            for device in await asyncio.to_thread(list_devices):
                device_id = device["device_id"]
                if device.get("status") != "online" or threat_unsupported.get(device_id, 0) > time.time() or _threat_jobs(device_id):
                    continue
                latest = scans.get(device_id)
                if latest and time.time() - datetime.fromisoformat(latest["created_at"]).timestamp() < minutes * 60:
                    continue
                target = resolve_target(device_id)
                if target is None or await asyncio.to_thread(_change_in_progress, device_id):
                    continue
                _start_threat_scan(target)
                started += 1
                if started >= 5:  # the rest get their turn in the next round
                    break
        except Exception:
            logger.exception("Scheduled threat scans failed")


@app.get("/api/threats")
def threats_overview():
    """Every device's latest threat scan in numbers, for the device list of the Threat Detection tab."""
    scans = threat_store.latest_scans()
    devices = []
    for device in list_devices():
        latest = scans.get(device["device_id"])
        entry = {"device_id": device["device_id"], "device": device.get("nickname") or device.get("hostname"), "os_type": device["os_type"],
                 "status": device["status"], "scanned_at": None, "open": 0, "worst": None, "scanning": bool(_threat_jobs(device["device_id"]))}
        if latest:
            analysis = threat_rules.analyze_threats(latest["data"], device["os_type"], threat_store.get_marks(device["device_id"]))
            open_ones = [finding for finding in analysis["findings"] if finding["status"] == "active"]
            entry.update(scanned_at=latest["created_at"], open=len(open_ones),
                         worst=max((finding["severity"] for finding in open_ones), key=threat_rules.SEVERITIES.index, default=None))
        devices.append(entry)
    return {"devices": devices, "scan_minutes": threat_scan_minutes()}


@app.get("/api/threats/{device_id}")
def device_threats(device_id: str):
    target = _threat_target(device_id)
    analysis, latest = _threat_analysis(target)
    return {"device_id": target.device_id, "device": target.label, "os_type": target.os_type, "scan": analysis,
            "stored_at": (latest or {}).get("created_at"), "stale": bool(analysis) and _scan_age_seconds(analysis) > THREAT_SCAN_FRESH_SECONDS,
            "jobs": _threat_jobs(target.device_id), "scan_minutes": threat_scan_minutes()}


@app.post("/api/threats/{device_id}/scan")
async def scan_device_threats(device_id: str):
    return _start_threat_scan(_threat_target(device_id))


def _current_finding(target, finding_id):
    analysis, _ = _threat_analysis(target)
    if not analysis:
        raise HTTPException(status_code=404, detail="Scan this device first")
    finding = threat_rules.find(analysis, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="That finding is not in the latest scan: scan again")
    return analysis, finding


@app.post("/api/threats/{device_id}/actions")
async def threat_action(device_id: str, payload: dict):
    """Run one approved action on one finding: rescan, quarantine, delete (its file) or kill (its running process).
    Only an action the finding offers, on the agent's own scan: the agent sends a scan id and an item id, and finds
    the path in its own scan file. Recorded in the decision log like every approved change."""
    target = _threat_target(device_id)
    analysis, finding = _current_finding(target, payload.get("finding_id"))
    action = str(payload.get("action") or "")
    card = threat_rules.proposal(analysis, finding["id"], action, payload.get("pid"))
    if not card:
        raise HTTPException(status_code=400, detail=f"{action or 'That action'} is not offered for {finding['id']}")
    if _scan_age_seconds(analysis) > THREAT_SCAN_FRESH_SECONDS:
        raise HTTPException(status_code=409, detail="This scan is more than 6 hours old: scan again, then approve the action.")
    if action == "kill":
        args = {"pid": card["pid"], "expected_name": next(item["name"] for item in finding["actions"] if item.get("pid") == card["pid"])}
    else:
        args = {"scan_id": analysis["scan_id"], "item_id": finding["item_id"]}
    if action == "delete":
        confirm = str(payload.get("confirm") or "").strip()
        if confirm.lower() != str(card["confirm"]).lower():
            raise HTTPException(status_code=400, detail=f"Type the file name ({card['confirm']}) to confirm the permanent delete")
        args["confirm"] = confirm
    if _change_in_progress(target.device_id):
        raise HTTPException(409, detail="Wait for the current device change to finish")
    if not security_store.approval_consume(str(payload.get("approval_id") or ""), target.device_id, _threat_binding(analysis, finding, card)):
        raise HTTPException(409, detail="Approval expired, was already used, or no longer matches this scan. Review the finding again.")
    name = f"{card['label']}: {finding['title']}"[:200]
    return _start_software_job(target, f"threat-{action}", name, threat_rules.ACTION_TOOLS[action], args, threat_rules.ACTION_RISK[action])


def _threat_binding(analysis, finding, card):
    return {"scan_id": analysis.get("scan_id"), "finding_key": finding["dedup_key"], "item_id": finding.get("item_id"),
            "path": finding.get("path"), "action": card["action"], "pid": card.get("pid"), "proof": finding.get("proof", [])}


def _bind_threat_card(device_id, analysis, card):
    finding = threat_rules.find(analysis, card["finding_id"])
    return {**card, "device_id": device_id, "scan_id": analysis.get("scan_id"),
            "approval_id": security_store.approval_issue(device_id, _threat_binding(analysis, finding, card))}


@app.post("/api/threats/{device_id}/proposal")
def threat_proposal(device_id: str, payload: dict):
    target = _threat_target(device_id)
    analysis, finding = _current_finding(target, payload.get("finding_id"))
    if payload.get("scan_id") != analysis.get("scan_id"):
        raise HTTPException(409, detail="The scan changed; refresh and review the finding")
    card = threat_rules.proposal(analysis, finding["id"], payload.get("action"), payload.get("pid"))
    if not card:
        raise HTTPException(400, detail="This action is not offered for the finding")
    return _bind_threat_card(target.device_id, analysis, card)


@app.post("/api/threats/{device_id}/marks")
def threat_mark(device_id: str, payload: dict):
    """Acknowledge a finding, mark it a false positive, or reopen it (status null). Kept across scans."""
    target = _threat_target(device_id)
    _, finding = _current_finding(target, payload.get("finding_id"))
    status = payload.get("status") or None
    if status not in (None, *threat_store.MARK_STATUSES):
        raise HTTPException(status_code=400, detail="status must be acknowledged, false_positive or null")
    note = " ".join(str(payload.get("note") or "").split())[:300] or None
    threat_store.set_mark(target.device_id, finding["dedup_key"], status, note)
    decision_log.record("threat_mark", target.device_id, {"device": target.label, "device_id": target.device_id, "action": f"{status or 'reopened'}: {finding['title']}",
                                                          "finding": finding["dedup_key"], "note": note, "decided_by": "operator"})
    return {"ok": True, "finding_id": finding["id"], "status": status}


@app.post("/api/threats/{device_id}/explain")
def threat_explain(device_id: str, payload: dict):
    """What the findings mean and what comes first: the AI's advice, or the rules' summary when it is off."""
    target = _threat_target(device_id)
    analysis, _ = _threat_analysis(target)
    if not analysis:
        raise HTTPException(status_code=404, detail="Scan this device first")
    if not analysis["findings"] or not is_ai_available():
        return {**threat_rules.rules_explanation(analysis), "source": "rules"}
    think = bool(payload.get("think"))
    try:
        result = explain_threats(analysis, think=think)
    except (AIModelUnavailableError, AIUnavailableError) as error:
        return {**threat_rules.rules_explanation(analysis), "source": "rules", "note": str(error)}
    if not result["summary"]:
        result = {**threat_rules.rules_explanation(analysis), "source": "rules", "note": "The AI gave no usable answer"}
    _record_ai("threat_analysis", target.device_id, think, {"summary": result["summary"], "priorities": result["priorities"], "steps": result["next_steps"]})
    if result.get("source") == "ai":  # the AI that wrote it never reviews itself (ai_verifier.reviewers)
        result = _reviewed_threat_explanation(target, analysis, think, result)
    return result


def _reviewed_threat_explanation(target, analysis, think, result):
    """Optional review loop (masked names; advice only, never an action): Gemini checks the local explanation, and when
    it disagrees the local AI writes it once more with Gemini's points, which Gemini then checks."""
    from . import ai_verifier
    question = "Which security findings matter most on this device, and why?"
    evidence = [{key: item.get(key) for key in ("id", "title", "severity", "status", "source", "path", "detail")} for item in analysis["findings"][:40]]
    names = (target.label, target.device_id)

    def answer(item):
        return {"summary": item["summary"], "priorities": item["priorities"]}

    opinion = ai_verifier.verify("threat_analysis", question, evidence, answer(result), names, "security", answered_by=result.get("answered_by"))
    if ai_verifier.needs_revision(opinion):
        try:
            revised = explain_threats(analysis, think=think, review=ai_verifier.review_note(opinion, answer(result)))
        except (AIModelUnavailableError, AIUnavailableError) as error:
            logger.warning("Threat explanation revision failed: %s", error)
            revised = None
        if revised and revised["summary"]:
            again = ai_verifier.verify("threat_analysis" + ai_verifier.REVISED, question, evidence, answer(revised), names, "security",
                                       answered_by=revised.get("answered_by") or result.get("answered_by"))
            _record_ai("threat_analysis", target.device_id, think, {"summary": revised["summary"], "priorities": revised["priorities"],
                                                                     "steps": revised["next_steps"], "revised_after_review": True})
            revised["review"] = ai_verifier.review_record(opinion, True, result["summary"])
            result, opinion = revised, again or {**opinion, "state": "unavailable", "reason": "The reviewer could not check the revised explanation."}
        else:
            result["review"] = ai_verifier.review_record(opinion, False, note="The local AI could not write a revised explanation; this is its first answer.")
    result["second_opinion"] = opinion
    return result


@app.post("/api/threats/{device_id}/chat")
def threat_chat_endpoint(device_id: str, payload: dict):
    """The action chat: answers about the findings and turns "quarantine T1" into an approval card. It never runs
    anything: the card's Approve calls /actions, which checks everything again."""
    target = _threat_target(device_id)
    message = " ".join(str(payload.get("message") or "").split())[:1000]
    if not message:
        raise HTTPException(status_code=400, detail="message is required")
    analysis, _ = _threat_analysis(target)
    analysis = analysis or {"findings": [], "unreadable": [], "platform": target.os_type, "scan_id": None}
    intent = security_chat.intent(message)
    asked_id, asked_action = threat_rules.parse_request(message, analysis)
    session_id, history_key, history = security_chat.history(payload, target.device_id, "threat")
    source, reply, card = "rules", None, None
    investigation = None
    if intent == "unrelated":
        reply = security_chat.REDIRECT
    elif intent == "greeting":
        reply = "Hello. I can help with IT and security questions, or investigate this device's security evidence."
    elif intent == "investigation":
        if target.status == "online":
            investigation = security_store.job_create(target.device_id, question=message)
            reply = "A read-only security investigation is queued. Its results will identify collected evidence and any missing checks."
        else:
            reply = "This device is offline, so I cannot gather fresh evidence. I can still explain technical questions and existing findings."
    elif is_ai_available():
        try:
            answer = threat_chat(message, analysis, history, think=bool(payload.get("think")))
            reply, source = answer["reply"], "ai"
            if intent == "action" and asked_action == answer["action"] and asked_id == answer["finding_id"]:
                card = threat_rules.proposal(analysis, answer["finding_id"], answer["action"], answer["pid"])
        except (AIModelUnavailableError, AIUnavailableError) as error:
            reply = f"The AI is not available ({error})."
    if intent == "action" and card is None and asked_action:
        card = threat_rules.proposal(analysis, asked_id, asked_action)
    if not reply:
        reply = (f"Ready to {card['label'].lower()} {card['finding_id']} ({card['title']}). Approve it below to run it." if card else
                 "The technical assistant is unavailable right now. Your question does not require an action command; try again when the model is available.")
    elif card is None and asked_action and asked_id:
        reply += f" ({asked_action} is not available for {asked_id}: see its suggested steps.)"
    if card:
        card = _bind_threat_card(target.device_id, analysis, card)
    security_chat.remember(history_key, history, message, reply)
    if source == "ai":
        _record_ai("threat_chat", target.device_id, bool(payload.get("think")), {"question": message[:500], "summary": reply, "proposal": card})
    return {"reply": reply, "proposal": card, "source": source, "session_id": session_id, "intent": intent,
            "evidence_refs": [row["id"] for row in analysis["findings"] if row["id"] in reply], "investigation": investigation}


@app.post("/api/agents/{device_id}/os-updates/install")
async def install_device_os_updates(device_id: str, payload: dict):
    """Install the OS updates a person ticked (ids from the device's own os_updates search). Never restarts."""
    target = _software_target(device_id, manage=True)
    ids = payload.get("update_ids") or []
    if not isinstance(ids, list) or not ids or len(ids) > MAX_OS_UPDATE_IDS or not all(isinstance(item, str) and OS_UPDATE_ID_PATTERN.fullmatch(item) for item in ids):
        raise HTTPException(status_code=400, detail="update_ids must list the updates to install (ids from the update search)")
    name = f"{len(ids)} OS update{'s' if len(ids) != 1 else ''}"
    return _start_software_job(target, "os-update", name, "install_os_updates", {"update_ids": ",".join(ids)}, "high")


# ---------------------------------------------------------------------------
# Performance tab: one full test per device, shown section by section as each check finishes
# ---------------------------------------------------------------------------

performance_jobs = {}
PERFORMANCE_JOBS_KEPT = 50
MAX_OS_UPDATE_IDS = 50
OS_UPDATE_ID_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9][A-Za-z0-9.+_:~-]{0,199})$")
# Phases run one after another and the checks inside a phase run side by side. Live CPU and memory readings
# come first and the benchmark runs alone, so the other checks' PowerShell work skews neither.
PERFORMANCE_PHASES = (
    (("system", "system_overview", {}), ("processes", "top_processes", {"sort_by": "cpu"}), ("memory", "top_processes", {"sort_by": "memory"})),
    (("benchmark", "performance_benchmark", {}),),
    (("os_updates", "os_updates", {}), ("apps", "installed_software", {"check_updates": True}), ("boot", "boot_performance", {}),
     ("hardware", "hardware_health", {}), ("disks", "disk_health", {}), ("battery", "battery_health", {}), ("input", "input_devices", {})),
    (("cpu", "component_observation", {"component": "cpu"}), ("ram", "component_observation", {"component": "ram"}),
     ("power", "component_observation", {"component": "power"}), ("peripherals", "component_observation", {"component": "peripherals"})),
)
# Keyboard and mouse status is shown, but it has nothing to do with speed, so the AI analysis leaves it out.
ANALYSIS_SKIPPED_SECTIONS = {"input"}
NEW_AGENT_MESSAGE = "This check needs the newer agent: re-run the install command from Add Agent on the device."


IMAGE_MANAGED_NOTE = "The server container's packages come from its Docker image: rebuild the image to update them."


def _image_managed(target):
    return target.is_local and bool(os.getenv("SENTINEL_IN_DOCKER"))


def _app_updates(inventory, can_update=True):
    """The Performance tab only needs the programs with an update (the full list is in the Software tab)."""
    software = (inventory or {}).get("software") or []
    updates = [{key: item.get(key) for key in ("id", "name", "version", "available_version", "update_id", "update_source")} for item in software if item.get("update_available") and item.get("update_id")]
    note = (inventory or {}).get("updates_note") if can_update else IMAGE_MANAGED_NOTE
    return {"count": len(software), "updates_available": len(updates), "updates": updates[:100], "updates_note": note, "can_update": can_update}


async def _run_performance_check(job, target, section, tool_id, args):
    entry = job["sections"][section]
    tool = get_tool(tool_id)
    if tool is None or target.os_type not in tool.os:
        entry.update(state="skipped", ok=False, summary=f"Not available on {target.os_type}")
        return
    entry["state"] = "running"
    try:
        result = await execute(target, tool_id, args, job.get("risk", "read"))
    except Exception as error:  # one broken check must not stop the others
        logger.exception("Performance check %s failed", tool_id)
        result = {"ok": False, "summary": f"{tool_id} failed: {error}"}
    ok, summary, data = bool(result.get("ok")), result.get("summary") or "", result.get("data")
    if not ok and "Unknown or disallowed tool" in summary:
        summary = NEW_AGENT_MESSAGE
    if ok and tool_id == "installed_software":
        await asyncio.to_thread(software_store.save_inventory, target.device_id, data or {})
        data = _app_updates(data, can_update=not _image_managed(target))
    elif ok and tool_id == "os_updates" and isinstance(data, dict) and _image_managed(target):
        data = {**data, "can_install": False, "install_note": IMAGE_MANAGED_NOTE}
    entry.update(state="done" if ok else "failed", ok=ok, summary=summary, data=data, duration_ms=result.get("duration_ms"))
    if tool_id == "bounded_stress":
        _record_ai("software_action", target.device_id, False, {"action": tool_id, "state": "completed", "result": summary, "ok": ok}, used_ai=False)
    # Instant rule findings (milliseconds) so each card can show what is wrong while the rest still runs.
    evidence = [(item["tool_id"], item["args"], {"ok": item["ok"], "summary": item["summary"], "data": item["data"]}) for item in list(job["sections"].values()) if item["state"] == "done"]
    job["findings"] = [{key: item[key] for key in ("key", "severity", "title", "detail", "source")} for item in rule_findings.analyze(evidence, target.os_type)]


async def _run_performance_job(job, target, phases=None):
    try:
        for phase in phases or PERFORMANCE_PHASES:
            await asyncio.gather(*(_run_performance_check(job, target, section, tool_id, args) for section, tool_id, args in phase))
    except Exception:
        logger.exception("Performance test %s failed", job["job_id"])
    finally:
        job.update(state="done", finished_at=datetime.now(timezone.utc).isoformat())


def _performance_target(device_id):
    # In Docker "this server" is the host's agent; the AIops container's own numbers would mislead.
    if server_identity.is_container_target(device_id):
        server = server_identity.server_device()
        if not server:
            raise HTTPException(status_code=400, detail="That is the AIops container, not the server: install the agent on the server (Add Agent) to test it.")
        device_id = server["device_id"]
    target = resolve_target(device_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return target


@app.post("/api/agents/{device_id}/performance/test")
async def start_performance_test(device_id: str, payload: dict | None = None):
    """Run every read-only performance, hardware and update check on the device. Nothing is changed."""
    target = _performance_target(device_id)
    payload = payload or {}
    section = payload.get("section")
    checks = {entry[0]: entry for phase in PERFORMANCE_PHASES for entry in phase}
    checks["security"] = ("security", "security_snapshot", {})
    stress = section in ("stress_cpu", "stress_ram", "stress_storage")
    if stress:
        if payload.get("approved") is not True:
            raise HTTPException(400, detail="Approve the bounded load test first")
        checks[section] = (section, "bounded_stress", {"component": section.removeprefix("stress_"), "approved": True})
    if section is not None and section not in checks:
        raise HTTPException(400, detail="Unknown test section")
    phases = ((checks[section],),) if section else PERFORMANCE_PHASES
    running = next((job for job in list(performance_jobs.values()) if job["device_id"] == target.device_id and job["state"] == "running"), None)
    if running:
        if not section and not running.get("requested_section"):
            return running
        raise HTTPException(409, detail="Wait for the current device test to finish")
    if not target.is_local and target.status != "online":
        # Its checks would only time out one by one (minutes) while nobody picks them up.
        raise HTTPException(status_code=409, detail=f"{target.label} is offline: start the device (its agent connects by itself), then run the test")
    if stress and _change_in_progress(target.device_id):
        raise HTTPException(409, detail="Wait for the current device change to finish")
    finished = [job_id for job_id, job in list(performance_jobs.items()) if job["state"] != "running"]
    for job_id in finished[: max(0, len(performance_jobs) - PERFORMANCE_JOBS_KEPT + 1)]:
        performance_jobs.pop(job_id, None)
    sections = {name: {"tool_id": tool_id, "args": args, "state": "queued", "ok": None, "summary": None, "data": None} for phase in phases for name, tool_id, args in phase}
    job = {"job_id": secrets.token_hex(8), "device_id": target.device_id, "device": target.label, "os_type": target.os_type, "state": "running",
           "started_at": datetime.now(timezone.utc).isoformat(), "finished_at": None, "sections": sections, "findings": [], "analysis_session_id": None,
           "requested_section": section, "risk": "medium" if stress else "read"}
    if stress:
        _record_ai("software_action", target.device_id, False, {"action": "bounded_stress", "state": "approved", "component": checks[section][2]["component"], "approved_by": "dashboard user"}, used_ai=False)
    performance_jobs[job["job_id"]] = job
    _spawn(_run_performance_job(job, target, phases))
    return job


@app.get("/api/performance/jobs/{job_id}")
def performance_job(job_id: str):
    job = performance_jobs.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Test not found (the server may have restarted). Run it again.")
    return job


@app.get("/api/agents/{device_id}/performance/latest")
def latest_performance_test(device_id: str):
    target = _performance_target(device_id)
    jobs = [job for job in list(performance_jobs.values()) if job["device_id"] == target.device_id]
    if not jobs:
        return Response(status_code=204)  # no test since the server started (not an error)
    return max(jobs, key=lambda job: job["started_at"])


@app.post("/api/agents/{device_id}/performance/analyse")
async def analyse_performance_test(device_id: str, payload: dict):
    """Deep AI analysis of a finished full test: a diagnosis session (3-4 ranked solutions, suggest-only)
    that starts from the test's results instead of running the checks again."""
    target = _performance_target(device_id)
    job = performance_jobs.get(str(payload.get("job_id") or ""))
    if not job or job["device_id"] != target.device_id:
        raise HTTPException(status_code=404, detail="Run the full test first")
    if job["state"] == "running":
        raise HTTPException(status_code=409, detail="Wait for the full test to finish")
    if job.get("requested_section"):
        raise HTTPException(400, detail="Run a full performance test before requesting full-device analysis")
    previous = session_store.get_session(job["analysis_session_id"], include_steps=False) if job.get("analysis_session_id") else None
    if previous and previous["status"] in ("queued", "running"):
        return {"session_id": previous["session_id"], "status": previous["status"], "device": target.label, "mode": None}
    evidence = [(entry["tool_id"], entry["args"], {"ok": entry["ok"], "summary": entry["summary"], "data": entry["data"]})
                for section, entry in job["sections"].items() if section not in ANALYSIS_SKIPPED_SECTIONS and entry["state"] in ("done", "failed")]
    if not any(result["ok"] for _tool_id, _args, result in evidence):
        raise HTTPException(status_code=400, detail="The test returned no results to analyse")
    mode = "deep" if payload.get("think") else "fast"
    playbook = get_playbook("performance")
    session_id = session_store.create_session(target.device_id, target.label, target.os_type, playbook["issue"], playbook["id"])
    job["analysis_session_id"] = session_id
    _spawn(run_diagnosis(session_id, mode, preset_evidence=evidence))
    return {"session_id": session_id, "status": "queued", "device": target.label, "mode": mode}


@app.get("/api/agents")
def agents():
    result = []
    for device in list_devices():
        latest = get_latest_report(device["device_id"])
        health_result = health_from_report(latest["diagnostics"]) if latest else {"status": "unknown", "message": "No report received yet.", "issues": []}
        result.append({**device, "health": health_result})
    return {"agents": result}


@app.get("/api/agents/{device_id}/diagnostics")
def agent_diagnostics(device_id: str):
    latest = get_latest_report(device_id)
    if not latest:
        raise HTTPException(status_code=404, detail="No diagnostics found for device")
    return latest


def _device_diagnostics_field(device_id, field, missing_message):
    latest = get_latest_report(device_id)
    if not latest:
        raise HTTPException(status_code=404, detail="No diagnostics found for device")
    value = latest["diagnostics"].get(field)
    if value is None:
        raise HTTPException(status_code=404, detail=missing_message)
    return value


@app.get("/api/agents/{device_id}/security")
def agent_security(device_id: str):
    return _device_diagnostics_field(device_id, "security", "This device has not reported security data yet")


@app.get("/api/agents/{device_id}/performance")
def agent_performance(device_id: str):
    return _device_diagnostics_field(device_id, "performance", "This device has not reported performance data yet")


@app.get("/api/agents/{device_id}/logs")
def agent_logs(device_id: str):
    return _device_diagnostics_field(device_id, "event_logs", "This device has not reported event log data yet")


@app.post("/api/agents/{device_id}/logs/diagnose")
def diagnose_device_event_logs(device_id: str, think: bool = False):
    latest = get_latest_report(device_id)
    if not latest:
        raise HTTPException(status_code=404, detail="This device has not reported event log data yet")
    event_logs = latest["diagnostics"].get("event_logs") or {}
    if event_logs.get("available") and event_logs.get("events") and not is_ai_available():
        raise HTTPException(status_code=503, detail=ai_status().get("message", "AI technician unavailable"))
    try:
        result = diagnose_logs(event_logs, think=think)
    except (AIModelUnavailableError, AIUnavailableError) as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    _record_ai("log_analysis", device_id, think, {"summary": result.get("summary"), "root_cause": result.get("root_cause"), "steps": result.get("steps")}, used_ai=result.get("source") != "rules")
    return result


@app.get("/api/agents/{device_id}/alerts")
def agent_alerts(device_id: str, limit: int = 100):
    return {"alerts": get_alerts(max(1, min(limit, 500)), device_id)}


@app.delete("/api/agents/{device_id}")
def revoke_agent(device_id: str, request: Request):
    require_admin(request)
    if not delete_device(device_id):
        raise HTTPException(status_code=404, detail="Device not found")
    return {"deleted": True, "device_id": device_id}


@app.get("/api/agents/{device_id}/health-report")
def device_health_report(device_id: str):
    """Instant rule-based report: score, every detected issue and the full system details."""
    latest = get_latest_report(device_id)
    if not latest:
        raise HTTPException(status_code=404, detail="No diagnostics found for device")
    return health_report.build(latest["diagnostics"], latest.get("timestamp"))


@app.post("/api/agents/{device_id}/agent-diagnose")
def diagnose_device(device_id: str, think: bool = False):
    if not is_ai_available():
        raise HTTPException(status_code=503, detail=ai_status().get("message", "AI technician unavailable"))
    latest = get_latest_report(device_id)
    if not latest:
        raise HTTPException(status_code=404, detail="No diagnostics found for device")
    try:
        report = latest["diagnostics"]
        issues = health_report.detect_issues(report)
        result = diagnose(report, get_alerts(20, device_id), issues, think=think)
    except (AIModelUnavailableError, AIUnavailableError) as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    _record_ai("health_analysis", device_id, think, {"summary": result.get("summary"), "root_cause": result.get("root_cause"),
               "issues": [item["title"] for item in issues], "explanations": result.get("issues"), "steps": result.get("steps")})
    return result


@app.get("/api/agents/download/{platform}")
def download_agent(platform: str):
    safe_platform = platform.lower()
    if safe_platform not in {"windows", "mac", "linux"}:
        raise HTTPException(status_code=404, detail="Platform must be windows, mac, or linux")

    builds = Path(__file__).resolve().parent.parent / "agent_builds"
    candidates = {
        "windows": ("DeviceHealthAgent.exe", "application/vnd.microsoft.portable-executable"),
        "mac": ("DeviceHealthAgent", "application/octet-stream"),
        "linux": ("DeviceHealthAgent", "application/octet-stream"),
    }
    folder = "macos" if safe_platform == "mac" else safe_platform
    filename, media_type = candidates[safe_platform]

    root = os.path.realpath(builds)
    path = Path(os.path.realpath(builds / folder / filename))
    if os.path.commonpath([root, str(path)]) != root:
        raise HTTPException(status_code=400, detail="Invalid download path")

    if not path.exists():
        messages = {
            "windows": "Windows installer not built yet. See agent/README.md",
            "mac": "macOS installer not built yet. See agent/README.md",
            "linux": "Linux installer not built yet. See agent/README.md",
        }
        return JSONResponse(status_code=404, content={
            "available": False,
            "message": messages[safe_platform],
            "manual_install": "pip install -r agent_requirements.txt && python monitor_agent.py",
        })
    return FileResponse(path, filename=filename, media_type=media_type)


# ============================================================================
# AI technician
# ============================================================================

@app.post("/api/agent/diagnose")
def agent_diagnose(payload: dict):
    if not is_ai_available():
        raise HTTPException(status_code=503, detail=ai_status().get("message", "AI technician unavailable"))
    try:
        result = diagnose(payload.get("diagnostics") or payload.get("report") or collect_report(), payload.get("alert_history") or get_alerts(20))
    except AIModelUnavailableError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except AIUnavailableError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    _record_ai("health_analysis", LOCAL_DEVICE_ID, False, {"summary": result.get("summary"), "root_cause": result.get("root_cause"), "steps": result.get("steps")})
    return result


@app.get("/api/agent/chat")
def chat_status():
    return ai_status()


@app.post("/api/agent/chat")
def agent_chat(payload: dict):
    message = str(payload.get("message", "")).strip()
    if not message:
        raise HTTPException(status_code=400, detail="message is required")
    if len(message) > 8000:
        raise HTTPException(status_code=400, detail="Please keep the question under 8000 characters")
    if "conversation_history" in payload and not isinstance(payload["conversation_history"], list):
        raise HTTPException(status_code=400, detail="conversation_history must be a list")
    device_id, report, context = _chat_device(payload)
    # The browser owns its history. Legacy callers can instead reuse an opaque session id;
    # never let unrelated tabs/users silently share a device's "default" conversation.
    session_id = str(payload.get("session_id") or secrets.token_urlsafe(24))
    if len(session_id) > 128:
        raise HTTPException(status_code=400, detail="session_id is too long")
    session_key = ("technician", device_id, session_id)
    client_history = "conversation_history" in payload
    history = normalize_chat_history(payload["conversation_history"] if client_history else chat_sessions.get(session_key, []))
    try:
        think = bool(payload.get("think"))
        intent = security_chat.intent(message)
        if intent in ("unrelated", "greeting") or not is_ai_available():
            reply = _chat_without_ai(intent)
        else:
            reply = chat(message, report, history, think=think, context=context)
        if not client_history:
            history.extend([{"role": "user", "content": message}, {"role": "assistant", "content": reply}])
            chat_sessions[session_key] = normalize_chat_history(history)
        _record_ai("chat_answer", device_id or LOCAL_DEVICE_ID, think, {"question": message[:500], "summary": reply.get("plain_explanation"),
                   "root_cause": reply.get("technical_root_cause"), "steps": reply.get("recommendations"), "device_context": context})
        return {"reply": reply, "session_id": session_id, "device_context": context, "intent": intent, "evidence_refs": [], "investigation": None}
    except AIModelUnavailableError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except AIUnavailableError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


def _chat_without_ai(intent):
    answer = (security_chat.REDIRECT if intent == "unrelated" else "Hello. I can help with technical IT and security questions." if intent == "greeting"
              else "The technical assistant is unavailable right now. Please try again when the model is available; no device action has been performed.")
    return {"plain_explanation": answer, "technical_root_cause": "", "recommendations": []}


def _chat_device(payload):
    """(device_id, latest snapshot, device context) for a chat about the chosen device. "This server" is the host's
    agent once it is installed; until then, in Docker, it is only the container."""
    device_id = str(payload.get("device_id") or "").strip()
    server = server_identity.server_device() if device_id in ("", LOCAL_DEVICE_ID, "local-server") else None
    if server:
        device_id = server["device_id"]
    report = None
    if device_id and device_id not in (LOCAL_DEVICE_ID, "local-server"):
        device = get_device(device_id)
        if not device:
            raise HTTPException(status_code=404, detail="Device not found")
        latest = get_latest_report(device_id)
        report = latest.get("diagnostics") if latest else None
        received_at = latest.get("timestamp") if latest else None
        age = server_identity._age_seconds(received_at)
        context = {"source": "agent", "device_id": device_id, "status": device.get("status"),
                   "received_at": received_at, "age_seconds": round(age) if age is not None else None,
                   "stale": age is None or age > server_identity.STALE_SECONDS or device.get("status") != "online",
                   "has_snapshot": bool(report), "os_type": device.get("os_type")}
    else:
        device_id = LOCAL_DEVICE_ID
        report = collect_report()
        context = {"source": "container" if server_identity.in_docker() else "local",
                   "device_id": device_id, "received_at": datetime.now(timezone.utc).isoformat(),
                   "status": "online", "stale": False, "has_snapshot": bool(report)}
    return device_id, report, context


# ---- AI Chat: the chatbot that can run read-only checks (LLM + tools); fixes only after approval ----

@app.post("/api/chat")
async def chat_start(payload: dict):
    """Start one chat turn. Read-only checks may run on the device; the reply arrives through GET /api/chat/turns/{id}."""
    message = " ".join(str(payload.get("message") or "").split())
    if not message:
        raise HTTPException(status_code=400, detail="message is required")
    if len(message) > 8000:
        raise HTTPException(status_code=400, detail="Please keep the message under 8000 characters")
    history = payload.get("conversation_history", [])
    if not isinstance(history, list):
        raise HTTPException(status_code=400, detail="conversation_history must be a list")
    device_id, report, context = await asyncio.to_thread(_chat_device, payload)
    target = await asyncio.to_thread(resolve_target, device_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Device not found")
    turn = chat_agent.create_turn(message, target, report, context, history, payload.get("think"))
    intent = security_chat.intent(message)
    if intent in ("unrelated", "greeting") or not await asyncio.to_thread(is_ai_available):
        chat_agent.finish(turn, _chat_without_ai(intent))
    else:
        _spawn(chat_agent.run_turn(turn))
    return chat_agent.public(turn)


@app.get("/api/chat/turns/{turn_id}")
def chat_turn(turn_id: str):
    turn = chat_agent.get_turn(turn_id)
    if not turn:
        raise HTTPException(status_code=404, detail="This chat answer is no longer available")
    return chat_agent.public(turn)


@app.post("/api/chat/turns/{turn_id}/approve")
async def chat_approve(turn_id: str, payload: dict):
    """A person approved the fix on a chat card: it runs once, is recorded, and is checked again."""
    turn = chat_agent.get_turn(turn_id)
    if not turn:
        raise HTTPException(status_code=404, detail="This chat answer is no longer available")
    _refuse_if_changing(turn["device_id"])
    try:
        turn, proposal = chat_agent.claim(turn_id, payload.get("proposal_id"))
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    fixes_starting.add(turn["device_id"])  # only now: a refused request must not lock the device
    _spawn(_apply_chat_fix(turn, proposal))
    return chat_agent.public(turn)


async def _apply_chat_fix(turn, proposal):
    try:
        await chat_agent.apply_proposal(turn, proposal, approved_by="operator")
    finally:
        fixes_starting.discard(turn["device_id"])


@app.post("/api/chat/turns/{turn_id}/reject")
def chat_reject(turn_id: str, payload: dict):
    try:
        chat_agent.reject(turn_id, payload.get("proposal_id"))
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    return chat_agent.public(chat_agent.get_turn(turn_id))


@app.get("/api/ai/status")
def ai_status_endpoint():
    return {**ai_status(), "load_error": getattr(get_llm_provider(), "last_load_error", None), "suggest_only": True, "diagnosis_thinking": diagnosis_thinking(default_mode()),
            "diagnosis_mode": default_mode(), "learned_model": model_builder.version_info()}


def _ollama_provider():
    provider = get_llm_provider()
    if provider.name != "ollama":
        raise HTTPException(status_code=400, detail="Model switching needs LLM_PROVIDER=ollama")
    return provider


def _catalog_model(payload):
    name = str(payload.get("model", "")).strip()
    known = llm_catalog.known_model(name)
    if not known:
        raise HTTPException(status_code=400, detail=f"Unknown model '{name}'. Choose one of: {', '.join(sorted(llm_catalog.CATALOG_NAMES))}, "
                                                    "or add a Hugging Face model (hf.co/<owner>/<repo>) first")
    return known["name"]


def _installed(name, installed):
    names = {item.casefold() for item in installed}
    return name.casefold() in names or f"{name}:latest".casefold() in names


@app.get("/api/ai/models")
def ai_models():
    provider = get_llm_provider()
    if provider.name != "ollama":
        return {"provider": provider.name, "switchable": False, "current": getattr(provider, "model", None), "models": []}
    status = provider.status()
    installed = set(status.get("installed_models") or [])
    pulls = llm_catalog.pull_progress()
    models = [
        {
            **item,
            # A finished download counts at once; Ollama's model list is cached for a few seconds.
            "installed": _installed(item["name"], installed) or (pulls.get(item["name"]) or {}).get("state") == "done",
            "active": item["name"].casefold() == provider.base_model.casefold(),
            "pull": pulls.get(item["name"]),
        }
        for item in llm_catalog.all_models()
    ]
    return {"provider": "ollama", "switchable": True, "current": provider.base_model, "running_model": status.get("model"), "available": status.get("available"), "load_error": provider.last_load_error, "models": models}


@app.post("/api/ai/models/select")
async def ai_select_model(payload: dict):
    provider = _ollama_provider()
    name = _catalog_model(payload)
    catalog = await asyncio.to_thread(ai_models)
    if not next(model for model in catalog["models"] if model["name"] == name)["installed"]:
        raise HTTPException(status_code=409, detail=f"{name} is not downloaded yet")
    previous = provider.base_model
    llm_catalog.save_selected_model(name)
    await run_ai(provider.use_model, name)
    logger.info("AI model switched to %s", name)
    await asyncio.to_thread(decision_log.record, "model_switch", name, {"action": f"Switched the AI base model from {previous} to {name}", "previous": previous, "model": name, "approved_by": "operator"})
    _spawn(run_ai(prepare_ai, "model switch"))
    return await asyncio.to_thread(ai_models)


@app.post("/api/ai/models/pull")
def ai_pull_model(payload: dict):
    provider = _ollama_provider()
    requested = str(payload.get("model", "")).strip()
    if requested.lower().startswith("hf.co/") and not llm_catalog.known_model(requested):
        # A Hugging Face model: check the repository on the Hub before Ollama downloads anything.
        try:
            entry = llm_catalog.check_hf_model(requested)
        except LookupError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        llm_catalog.remember_custom(entry)
        decision_log.record("model_switch", entry["name"], {"action": f"Added {entry['name']} from the Hugging Face Hub and started its download",
                                                            "model": entry["name"], "license": entry["license"], "size_gb": entry["size_gb"], "approved_by": "operator"})
    name = _catalog_model({"model": requested})
    return {"model": name, "started": llm_catalog.start_pull(provider.host, name)}


@app.get("/api/ai/brain")
def ai_brain():
    """The AI chain at a glance (decision board gate 4 and 5): who answers now, each provider's state and why, who
    reviews, and meaning search. Labels and states only: no key, prompt or answer text."""
    from .ai_verifier import enabled as second_opinion_enabled, reviewers
    from .learning import vectors
    from .llm.backup import BACKUPS, NAMES, backup_order, last_answer

    def entry(provider_id, role, status, in_chain=True):
        available = bool(status.get("available"))
        state = "ready" if available else status.get("state") or "down"
        return {"id": provider_id, "name": NAMES.get(provider_id, provider_id), "role": role, "in_chain": in_chain, "available": available,
                "state": state, "model": status.get("model"), "message": status.get("message"), "retry_in_seconds": status.get("retry_in_seconds")}

    provider = get_llm_provider()
    chain = [{"id": "rules", "name": "Rules + playbooks", "role": "always", "in_chain": True, "available": True, "state": "ready", "model": None,
              "message": "Instant findings from the checks; answers on its own when every AI is down."}]
    primary = getattr(provider, "primary", None)
    if primary is not None:
        chain.append(entry("ollama", "brain", primary.status()))
        order = backup_order()
        for name in sorted(BACKUPS, key=lambda item: order.index(item) if item in order else len(order)):
            try:
                chain.append(entry(name, "backup", provider.backup(name).status(), name in order))
            except Exception as error:  # one broken backup must not hide the others
                chain.append({"id": name, "name": NAMES.get(name, name), "role": "backup", "in_chain": name in order, "available": False,
                              "state": "down", "message": f"Status failed: {type(error).__name__}"})
    else:
        chain.append(entry(provider.name, "brain", provider.status()))
    try:
        vector = vectors.stats()
    except Exception as error:
        vector = {"available": False, "last_error": type(error).__name__}
    hf = intelligence.status("huggingface")
    return {"answering": llm_answering(provider), "last_answer": last_answer(), "chain": chain,
            "second_opinion": {"enabled": second_opinion_enabled(), "order": reviewers(None), "names": {key: NAMES.get(key, key) for key in reviewers(None)}},
            "vector_search": {key: vector.get(key) for key in ("enabled", "available", "model", "min_similarity", "embedded_cases", "last_error")},
            "huggingface": {"configured": hf["configured"], "enabled": hf["enabled"], "connection": hf["connection"].get("state")},
            "suggest_only": True}


# ============================================================================
# Agentic troubleshooting ("What's the issue?")
# ============================================================================

def _spawn(coroutine):
    task = asyncio.create_task(coroutine)
    background_tasks.add(task)
    task.add_done_callback(background_tasks.discard)
    return task


@app.get("/api/troubleshoot/playbooks")
def troubleshoot_playbooks():
    return {"playbooks": public_playbooks()}


@app.get("/api/troubleshoot/specialists")
def troubleshoot_specialists():
    """The specialist agents (Hardware, OS, Network, General) and the playbooks each one handles. All of them use
    the same AI brain; a specialist only adds its own instructions and read-only checks."""
    return {"specialists": specialists.public_specialists()}


@app.get("/api/troubleshoot/targets")
def troubleshoot_targets(include_container: bool = False):
    """Devices to diagnose. The agent on this server's host is labelled "This server". In Docker the AIops
    container itself is left out unless asked for: diagnosing it instead of a real machine gave reports about
    the wrong computer (and taught the AI wrong lessons)."""
    server = server_identity.server_device()
    targets = []
    for device in list_devices():
        is_server = bool(server) and device["device_id"] == server["device_id"]
        label = f"This server ({device['hostname']})" if is_server else f"{device['nickname']} ({device['hostname']})"
        targets.append({"device_id": device["device_id"], "label": label, "os_type": device["os_type"], "status": device["status"], "server": is_server})
    if include_container or not server_identity.in_docker():
        local = resolve_target(LOCAL_DEVICE_ID)
        targets.insert(0, {"device_id": local.device_id, "label": local.label, "os_type": local.os_type, "status": "online", "server": False})
    return {"targets": targets}


def _default_target_id():
    """The device a request without one is about: the server's own agent, else (outside Docker) this server."""
    server = server_identity.server_device()
    if server:
        return server["device_id"]
    if server_identity.in_docker():
        raise HTTPException(status_code=400, detail="Pick a device. To diagnose this server, install the agent on it (Add Agent).")
    return LOCAL_DEVICE_ID


@app.get("/api/troubleshoot/tools")
def troubleshoot_tools(device_id: str = LOCAL_DEVICE_ID):
    target = resolve_target(device_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return {"os_type": target.os_type, "tools": describe_tools(target.os_type)}


MAX_DEVICES_PER_START = 2


def _requested_device_ids(payload):
    """device_ids (up to MAX_DEVICES_PER_START, duplicates dropped), or the older single device_id."""
    raw = payload.get("device_ids")
    if raw is None:
        return [str(payload.get("device_id") or "").strip() or _default_target_id()]
    if not isinstance(raw, list) or not raw or not all(isinstance(item, str) and item.strip() for item in raw):
        raise HTTPException(status_code=400, detail="device_ids must be a list of device ids")
    ids = list(dict.fromkeys(item.strip() for item in raw))
    if len(ids) > MAX_DEVICES_PER_START:
        raise HTTPException(status_code=400, detail=f"At most {MAX_DEVICES_PER_START} devices at once")
    return ids


def _session_source(session):
    if session.get("issue") == ONBOARDING_ISSUE:
        return "Onboarding check"
    if session.get("playbook_id") == "performance":
        return "Performance test"
    return "What's the issue?"


@app.post("/api/troubleshoot")
async def start_troubleshoot(payload: dict):
    """Diagnose one or two devices for the same issue: one session each. At most MAX_CONCURRENT_DIAGNOSES run at
    once across the server; the others wait in line (backend/workers.py:diagnosis_slots)."""
    issue = str(payload.get("issue", "")).strip()[:1000]
    # One common problem (playbook_id) or several picked together (playbook_ids, at most 3): stored "+"-joined.
    picked = payload.get("playbook_ids") if isinstance(payload.get("playbook_ids"), list) else payload.get("playbook_id")
    playbook_id = "+".join(playbook_ids(picked)) or None
    if not issue:
        raise HTTPException(status_code=400, detail="Describe the issue first")
    targets = []
    for device_id in _requested_device_ids(payload):
        target = resolve_target(device_id)
        if target is None:
            raise HTTPException(status_code=404, detail=f"Device not found: {device_id}")
        targets.append(target)
    # Checked before any session is created, so a refused request starts nothing.
    active = {session["device_id"]: session for session in session_store.list_active_sessions() if session["status"] in ("queued", "running")}
    for target in targets:
        if target.device_id in active:
            raise HTTPException(status_code=409, detail=f"{target.label} is already being diagnosed: open it from the Live Troubleshooting tab.")
    # Without a working AI the session still runs and returns the instant rule-based diagnosis.
    mode = normalize_mode(payload.get("mode"))
    started = []
    for target in targets:
        session_id = session_store.create_session(target.device_id, target.label, target.os_type, issue, playbook_id)
        _spawn(run_diagnosis(session_id, mode))
        started.append({"session_id": session_id, "status": "queued", "device": target.label, "device_id": target.device_id, "mode": mode})
    return {**started[0], "sessions": started}


@app.get("/api/troubleshoot/sessions")
def troubleshoot_sessions(device_id: str | None = None, limit: int = 30):
    return {"sessions": session_store.list_sessions(device_id, max(1, min(limit, 200)))}


@app.get("/api/troubleshoot/active")
def troubleshoot_active():
    """The Live Troubleshooting tab: every device being diagnosed, fixed or re-checked now, what it is doing, and
    the sessions that finished in the last hour. Declared before /api/troubleshoot/{session_id}."""
    now = time.time()
    sessions, waiting = [], []
    for session in session_store.list_active_sessions():
        phase = live_phase(session["session_id"]) or {}
        started = datetime.fromisoformat(session["created_at"]).timestamp()
        session.update(source=_session_source(session), phase=phase.get("phase"), waiting=bool(phase.get("waiting")),
                       phase_seconds=round(now - phase["since"]) if phase.get("since") else None, elapsed_seconds=round(now - started), queue_position=None)
        if session["waiting"]:
            waiting.append(session)
        sessions.append(session)
    for position, session in enumerate(waiting, start=1):
        session["queue_position"] = position
    in_use = sum(1 for session in sessions if session["status"] in ("queued", "running") and not session["waiting"] and session["phase"])
    recent = [{**session, "source": _session_source(session)} for session in session_store.list_recent_finished()]
    return {"limit": diagnosis_limit(), "in_use": in_use, "sessions": sessions, "recent": recent}


@app.get("/api/troubleshoot/audit")
def troubleshoot_audit(device_id: str | None = None, limit: int = 100):
    return {"audit": session_store.list_audit(max(1, min(limit, 500)), device_id)}


@app.get("/api/troubleshoot/{session_id}")
def troubleshoot_session(session_id: str):
    session = session_store.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return session


@app.post("/api/troubleshoot/{session_id}/fixes/{index}/apply")
async def troubleshoot_apply_fix(session_id: str, index: int):
    session = session_store.get_session(session_id, include_steps=False)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    fixes = (session.get("report") or {}).get("proposed_fixes", [])
    if not 0 <= index < len(fixes):
        raise HTTPException(status_code=404, detail="Fix not found")
    if session["status"] in ("queued", "running", "fixing", "verifying"):
        raise HTTPException(status_code=409, detail="The agent is busy with this session; wait for it to finish")
    _refuse_if_changing(session["device_id"])
    if fixes[index]["status"] in ("running", "applied"):
        raise HTTPException(status_code=409, detail="This fix was already applied")
    solutions = (session.get("report") or {}).get("solutions") or []
    if any(item.get("fix_index") == index and item.get("status") in ("rejected", "done") for item in solutions):
        raise HTTPException(status_code=409, detail="This solution was rejected or done by hand; it will not be run")
    fixes_starting.add(session["device_id"])  # only now: a refused request must not lock the device
    _spawn(_apply_approved_fix(session_id, index, session["device_id"]))
    return {"accepted": True, "session_id": session_id, "index": index}


async def _apply_approved_fix(session_id, index, device_id):
    try:
        await apply_fix(session_id, index, approved_by="operator")
    finally:
        fixes_starting.discard(device_id)


@app.post("/api/troubleshoot/{session_id}/recheck")
async def troubleshoot_recheck(session_id: str):
    """Run the finished diagnosis's read-only checks again and compare the findings. Changes nothing on the device."""
    from .agent_brain.planner import recheck
    try:
        return await recheck(session_id)
    except LookupError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@app.post("/api/troubleshoot/{session_id}/solutions/{index}/decision")
async def troubleshoot_solution_decision(session_id: str, index: int, payload: dict):
    """A person marks a suggested solution as done by hand, or rejects it (recorded, never executed)."""
    try:
        solution = await decide_solution(session_id, index, str(payload.get("decision") or ""), decided_by="operator")
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    return {"session_id": session_id, "index": index, "solution": solution}


@app.get("/api/decisions")
def decisions_feed(limit: int = 50):
    """Newest AI decisions and human approvals from the decisions folder."""
    # In Docker the folder is the project's ./decisions, mounted into the container.
    folder = "decisions/ in the AIops project folder" if os.getenv("SENTINEL_IN_DOCKER") else str(decision_log.decisions_dir())
    return {"folder": folder, "decisions": decision_log.recent(max(1, min(limit, 500)))}


@app.get("/api/fleet")
def fleet_overview():
    """Possible fleet-wide (common-cause) incidents: the same kind of problem diagnosed on several devices
    recently. Read-only, built from the learned-cases store; nothing is scanned or changed."""
    return {"clusters": fleet_correlation.fleet_clusters()}


@app.websocket("/ws/troubleshoot/{session_id}")
async def troubleshoot_stream(websocket: WebSocket, session_id: str):
    await websocket.accept()
    if not has_valid_session(websocket.cookies) or not same_origin(websocket.headers):
        await websocket.close(code=4401)
        return
    queue = troubleshoot_events.subscribe(session_id)
    try:
        session = session_store.get_session(session_id)
        if not session:
            await websocket.send_json({"type": "error", "message": "Session not found"})
            return
        await websocket.send_json({"type": "snapshot", "session": session})
        while True:
            await websocket.send_json(await queue.get())
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        troubleshoot_events.unsubscribe(session_id, queue)


# ============================================================================
# Remote task channel (agents long-poll with their bearer token)
# ============================================================================

TASK_RESULT_KEYS = ("tool_id", "risk", "args", "ok", "summary", "data", "changed", "rollback_hint", "duration_ms")
TASK_RESULT_MAX_BYTES = 200_000


@app.get("/api/agents/tasks/next")
async def agent_next_task(request: Request, wait: int = 25):
    # Every agent polls here: its SQLite lookup must not hold up the event loop (a locked database waits up to 5 s).
    device = await asyncio.to_thread(authenticated_device, request)
    deadline = asyncio.get_running_loop().time() + max(1, min(wait, 30))
    while True:
        # Listen before claiming so a task enqueued in between still wakes this poll at once.
        with task_signals.listen(task_signals.device_key(device["device_id"])) as queued:
            task = await asyncio.to_thread(claim_next_task, device["device_id"])
            if task:
                return {"task": {key: task[key] for key in ("task_id", "tool_id", "args", "max_risk", "timeout_seconds")}}
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                return {"task": None}
            await task_signals.wait(queued, min(remaining, 5))


@app.post("/api/agents/tasks/{task_id}/result")
async def agent_task_result(task_id: str, payload: dict, request: Request):
    device = await asyncio.to_thread(authenticated_device, request)
    result = {key: payload.get(key) for key in TASK_RESULT_KEYS}
    result["ok"] = bool(result["ok"])
    result["summary"] = str(result["summary"] or "")[:2000]
    if len(json.dumps(result.get("data"), default=str)) > TASK_RESULT_MAX_BYTES:
        result["data"] = "(result data too large; truncated by server)"
    if not await asyncio.to_thread(complete_task, task_id, device["device_id"], result):
        raise HTTPException(status_code=409, detail="Task is not running for this device (expired or unknown)")
    try:
        await asyncio.to_thread(_after_task_result, device, task_id, result)
    except Exception:  # the result itself is saved; never fail the agent's post because of the records
        logger.exception("Could not record the result of task %s", task_id)
    finally:
        task_signals.notify(task_signals.task_key(task_id))
    return {"accepted": True}


@app.get("/api/agents/{device_id}/tasks")
def agent_tasks(device_id: str, limit: int = 50):
    return {"tasks": list_tasks(device_id, max(1, min(limit, 200)))}


# ============================================================================
# One-line agent enrollment (install scripts + agent bundle)
# ============================================================================

TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_\-]{20,128}$")
SERVER_URL_PATTERN = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._\-/]*)?$")
INSTALL_SCRIPTS = {
    "windows.ps1": True, "linux.sh": True, "macos.sh": True,
    "uninstall-windows.ps1": False, "uninstall-linux.sh": False, "uninstall-macos.sh": False,
}
BINARY_BUILDS = {"windows": ("windows", "DeviceHealthAgent.exe"), "linux": ("linux", "DeviceHealthAgent"), "mac": ("macos", "DeviceHealthAgent")}


def _lan_url(request):
    """The server's detected LAN address. In Docker nginx answers on port 80; run directly, the app's own port."""
    port = None if Path("/.dockerenv").exists() else getattr(getattr(request, "url", None), "port", None)
    return public_url.lan_url(port)


def _configured_url(request):
    """SENTINEL_PUBLIC_URL as set; "auto" means the detected LAN address (follows a DHCP change by itself).

    A LAN IP that this server no longer has (DHCP moved it) is never handed to agents: it would install them
    pointing at a dead address. The detected LAN address replaces it, or, when that is unknown, the private
    address the device itself just used to reach this server (the install script came from there, so it works)."""
    value = os.getenv("SENTINEL_PUBLIC_URL", "").strip()
    lan = _lan_url(request)
    if value.lower() == "auto":
        return lan or ""
    if lan and _stale_lan_note(value, lan):
        return lan
    if not lan:
        configured_host = urlparse(value).hostname or ""
        used = getattr(getattr(request, "url", None), "hostname", None) or ""
        if public_url._usable(configured_host) and public_url._usable(used) and used != configured_host:
            return str(request.base_url).rstrip("/")
    return value


def _server_url(request, override=None):
    """Address agents should use: an explicit override, then the configured SENTINEL_PUBLIC_URL (stable, or
    "auto" for the detected LAN IP), then the live ngrok URL (free URLs change when ngrok restarts, which strands
    installed agents), then the detected LAN IP, then the address the browser used."""
    sources = (lambda: override, lambda: _configured_url(request), public_url.ngrok_url, lambda: _lan_url(request))
    for source in sources:  # in order, and only as far as needed
        candidate = (source() or "").strip().rstrip("/")
        if candidate:
            if not SERVER_URL_PATTERN.fullmatch(candidate):
                raise HTTPException(status_code=400, detail="Invalid server URL")
            return candidate
    return str(request.base_url).rstrip("/")


def _stale_lan_note(configured, lan):
    """SENTINEL_PUBLIC_URL names a LAN IP the server no longer has (DHCP gave it a new one): agents can't connect."""
    host = urlparse(configured).hostname or ""
    if lan and public_url._usable(host) and host != urlparse(lan).hostname:
        return (f"SENTINEL_PUBLIC_URL points at {host}, but this server's LAN IP is now {urlparse(lan).hostname}. "
                "AIops gives devices the detected address instead. To stop this note, set SENTINEL_PUBLIC_URL=auto in .env.")
    return None


def open_enrollment():
    """On by default: Add Agent shows an install command with no token; each agent generates its own secret, so
    every device is a separate device and a re-install keeps its identity. OPEN_ENROLLMENT=false brings back the
    one-time tokens (for a public address, where anyone who knows the URL could otherwise add a device)."""
    return os.getenv("OPEN_ENROLLMENT", "true").strip().lower() in ("1", "true", "yes")


@app.get("/api/agents/enrollment")
def enrollment_info(request: Request):
    ngrok = public_url.ngrok_url()
    lan = _lan_url(request)
    return {"open": open_enrollment(), "server_url": _server_url(request), "ngrok_url": ngrok,
            "ngrok_note": "Use it for devices outside this network. Free ngrok URLs change when ngrok restarts, so devices installed with it must re-run the install command after a change." if ngrok else None,
            "lan_url": lan, "lan_note": _stale_lan_note(os.getenv("SENTINEL_PUBLIC_URL", "").strip(), lan)}


def _require_install_token(token):
    if open_enrollment() and not token:
        return
    if not TOKEN_PATTERN.fullmatch(token or "") or not is_valid_install_token(token):
        raise HTTPException(status_code=401, detail="Invalid or expired enrollment token. Generate a new one in the dashboard.")


@app.get("/install/{script_name}", include_in_schema=False)
def install_script(script_name: str, request: Request, token: str = "", server: str = ""):
    needs_token = INSTALL_SCRIPTS.get(script_name)
    if needs_token is None:
        raise HTTPException(status_code=404, detail="Unknown install script")
    if needs_token:
        _require_install_token(token)
    text = (INSTALL_TEMPLATES_DIR / script_name).read_text(encoding="utf-8")
    text = text.replace("__SERVER_URL__", _server_url(request, server)).replace("__TOKEN__", token if needs_token and token else "")
    text = text.replace("\r\n", "\n")
    if script_name.endswith(".ps1"):
        text = text.replace("\n", "\r\n")
    return PlainTextResponse(text, headers={"Cache-Control": "no-store"})


@app.get("/api/agents/bundle", include_in_schema=False)
def agent_bundle(token: str = ""):
    _require_install_token(token)
    agent_dir = PROJECT_ROOT / "agent"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(agent_dir / "monitor_agent.py", "monitor_agent.py")
        for path in sorted((agent_dir / "toolkit").glob("*.py")):
            archive.write(path, f"toolkit/{path.name}")
    headers = {"Content-Disposition": f'attachment; filename="sentinel-agent-{TOOLKIT_VERSION}.zip"', "Cache-Control": "no-store"}
    return Response(buffer.getvalue(), media_type="application/zip", headers=headers)


@app.get("/api/agents/binary/{platform}", include_in_schema=False)
def agent_binary(platform: str, token: str = ""):
    _require_install_token(token)
    if platform not in BINARY_BUILDS:
        raise HTTPException(status_code=404, detail="Unknown platform")
    folder, filename = BINARY_BUILDS[platform]
    path = PROJECT_ROOT / "agent_builds" / folder / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="No prebuilt binary; the installer will use the Python bundle")
    return FileResponse(path, filename=filename, media_type="application/octet-stream")


# ============================================================================
# Self-improvement (learned cases and the aiops-brain model)
# ============================================================================

@app.post("/api/troubleshoot/{session_id}/feedback")
def troubleshoot_feedback(session_id: str, payload: dict):
    session = session_store.get_session(session_id, include_steps=False)
    if not session or not session.get("report"):
        raise HTTPException(status_code=404, detail="No diagnosis to rate for this session")
    if server_identity.is_container_target(session.get("device_id")):
        # Such a rating once became the AI's only trusted lesson and leaked into unrelated tickets.
        raise HTTPException(status_code=400, detail="Diagnoses of the AIops container are not used for learning. Install the agent on the server or PC and rate its diagnoses instead.")
    if not learning_store.get_case(session_id):
        learning_store.record_session(session)
    learning_store.set_feedback(session_id, bool(payload.get("helpful")), str(payload.get("note") or ""), str(payload.get("corrected_root_cause") or ""))
    rebuilt = model_builder.maybe_rebuild()
    if rebuilt:
        getattr(get_llm_provider(), "refresh", lambda: None)()
    return {"case": learning_store.get_case(session_id), "model_rebuilt": bool(rebuilt)}


@app.get("/api/learning/stats")
def learning_stats():
    from . import ai_verifier
    return {**learning_store.stats(), "second_opinion": ai_verifier.agreement_stats(), "model": model_builder.version_info(), "rebuild_every": model_builder.rebuild_every(), "learned_model_name": model_builder.learned_model_name(), "base_model": model_builder.base_model_name(),
            "backup_answers": cloud_answers.stats(), "vector_search": learning_vectors.stats()}


@app.get("/api/learning/cases")
def learning_cases(limit: int = 50):
    return {"cases": learning_store.list_cases(max(1, min(limit, 500)))}


@app.get("/api/learning/lessons")
def learning_lessons():
    return {"lessons": model_builder.lessons(learning_store.list_cases(5000))}


@app.post("/api/learning/rebuild")
async def learning_rebuild():
    info = await run_ai(model_builder.build, "manual")
    getattr(get_llm_provider(), "refresh", lambda: None)()
    return info


@app.get("/api/learning/dataset", include_in_schema=False)
def learning_dataset():
    data = model_builder.export_training_data(learning_store.list_cases(5000))
    return Response(data, media_type="application/jsonl", headers={"Content-Disposition": 'attachment; filename="sentinel_training_data.jsonl"'})


@app.get("/api/learning/backup-dataset", include_in_schema=False)
def learning_backup_dataset(include_gemini: bool = False):
    """Answers the backup AI (Groq, Gemini) gave while Ollama was unavailable, masked, as chat JSONL for a fine-tune.
    Gemini's answers are left out unless asked: Gemini's terms restrict using its output to build other models."""
    data = cloud_answers.export_jsonl(include_gemini=include_gemini)
    return Response(data, media_type="application/jsonl", headers={"Content-Disposition": 'attachment; filename="aiops_backup_ai_answers.jsonl"'})
