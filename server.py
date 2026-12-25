"""
AI Recall Relay Server
======================
Bridges AI clients (Claude, ChatGPT, etc.) to an AI Recall app running on someone's computer.

The app keeps a WebSocket open to this server. AI clients speak plain MCP over HTTPS to
/{connection}/mcp, and each request is passed down that WebSocket and answered by the app.

Who can do what:
  - The license key proves the app's side. It's sent only in the Authorization header of
    /register and /tunnel, never in a URL.
  - The connection ID is the public part: it's in the MCP URL. It's a hash of the key and a
    random number the app keeps, so only that app can open its tunnel, and knowing it gives
    away nothing. The app can change it by picking a new number.
  - Each AI client gets its own access token, created and checked by the app, and only after
    someone clicks Allow in the app. The relay passes tokens along and never stores them.

Endpoints:
  POST /register                               App checks its key, gets its MCP URL
  WS   /tunnel                                 App opens its tunnel
  GET  /.well-known/oauth-*                    OAuth 2.1 discovery (also per connection)
  POST /register/client[/{connection}]         Dynamic client registration (RFC 7591)
  GET  [/{connection}]/authorize               "Approve this in AI Recall" page
  GET  /authorize/status                       That page asks for the answer here
  POST /token                                  Exchange the code for the app's access token
  *    /{connection}/mcp[/...]                 AI clients reach the app
  GET  /health

Modes:
  Public (default): any well-formed license key is accepted.
  Private: set TOKENS_FILE=/path/to/tokens.txt and ADMIN_SECRET=<secret>. Only listed keys are
           accepted; add more with POST /admin/tokens, without a restart.

State is in memory only: live tunnels, and logins in progress. A restart loses nothing that
matters: apps reconnect by themselves, and client IDs are signed rather than stored.
Deploy on Fly.io or any platform that terminates TLS upstream.
"""

import asyncio
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Union
from urllib.parse import parse_qs, urlencode, urlparse

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect
import uvicorn

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("relay")

# ---------------------------------------------------------------------------
# Log privacy: license keys never appear in logs, not even partly.
# ---------------------------------------------------------------------------
# Logs name a key by a short keyed hash instead. The same key always gives the same
# ID, so log lines can still be matched up, but the ID reveals nothing about the key.
# To find a customer's ID during support, run ai-recall-ops/log_id.py with ops.env.
_LOG_ID_SECRET = (os.getenv("LOG_ID_SECRET") or os.getenv("ADMIN_SECRET") or "").encode()


def key_id(key: str | None) -> str:
    if not key:
        return "none"
    return "k-" + hmac.new(_LOG_ID_SECRET, key.encode(), hashlib.sha256).hexdigest()[:10]


# Every fixed path segment the relay serves. Any other segment is a key (or junk from a
# scanner), so it's logged as an ID rather than as text.
_ROUTE_WORDS = {
    "", ".well-known", "oauth-authorization-server", "oauth-protected-resource",
    "authorize", "token", "register", "client", "tunnel", "license", "activate",
    "heartbeat", "admin", "tokens", "stats", "status", "health", "mcp", "messages", "favicon.ico",
}


def _looks_like_key(segment: str) -> bool:
    return segment not in _ROUTE_WORDS


def redact_path(path: str) -> str:
    """Drop the query string (OAuth parameters) and replace any path segment that isn't one of
    ours with its ID: connection IDs, and license keys from URLs in the old format."""
    path = path.split("?", 1)[0]
    parts = path.split("/")
    return "/".join(key_id(p) if p and _looks_like_key(p) else p for p in parts)


class _AccessLogRedactor(logging.Filter):
    """uvicorn's access log prints the client IP and the request path, and relay paths
    contain the connection ID. Redact the path and drop the IP address."""

    def filter(self, record: logging.LogRecord) -> bool:
        # uvicorn.error also carries the WebSocket handshake lines ("WebSocket /tunnel");
        # leave its other messages alone.
        if record.name == "uvicorn.error" and "WebSocket" not in str(record.msg):
            return True
        if isinstance(record.args, tuple) and record.args:
            args = list(record.args)
            args[0] = "-"  # client address
            record.args = tuple(
                redact_path(a) if isinstance(a, str) and a.startswith("/") else a for a in args
            )
        return True


_redactor = _AccessLogRedactor()
logging.getLogger("uvicorn.access").addFilter(_redactor)
logging.getLogger("uvicorn.error").addFilter(_redactor)

AUTH_CODE_TTL = 300       # 5 minutes

# ---------------------------------------------------------------------------
# Docker license tracking (in-memory; clears on relay restart)
# ---------------------------------------------------------------------------
# license_key → instance_id of the currently active deployment
_docker_activations: dict[str, str] = {}

# Pending slots are either a Future (regular request) or Queue (SSE stream)
Pending = Union[asyncio.Future, asyncio.Queue]


@dataclass
class Tunnel:
    """A connected app. Only live ones are kept."""
    id: str                     # connection ID
    key: str                    # license key
    ws: WebSocket
    pending: dict[str, Pending] = field(default_factory=dict)
    # Hashes of access tokens the app has accepted since it connected (see _allow_request).
    proven: set[str] = field(default_factory=set)
    # Rate limits for requests with other tokens, per sender (see _allow_request).
    unproven: dict[str, list[float]] = field(default_factory=dict)


tunnels: dict[str, Tunnel] = {}      # connection ID → tunnel
_live_by_key: dict[str, Tunnel] = {}  # license key → its one live tunnel

# WebSocket close codes the app understands.
CLOSE_BAD_KEY = 4001      # the license key isn't valid (any more)
CLOSE_REPLACED = 4002     # the same license connected from another computer
CLOSE_IN_USE = 4003       # another computer has this license connected, and we didn't ask to take over


@dataclass
class Approval:
    """A login waiting for someone to click Allow in the app."""
    id: str                     # secret: only the browser page that started it has it
    connection: str
    redirect_uri: str
    code_challenge: str
    state: str
    client_id: str
    number: str
    expires_at: float
    status: str = "waiting"     # waiting, allowed, refused, expired, busy, paused, offline
    minutes: int = 0            # with "paused": how long
    last_poll: float = field(default_factory=time.time)
    redirect: str = ""          # where the page goes next, once decided


APPROVAL_TTL = 300        # 5 minutes to answer
# The app's window opens on top of the browser, so the page gets a few seconds to be read first.
HEAD_START = float(os.getenv("APPROVAL_HEAD_START", "4"))
PAGE_GONE_AFTER = 75      # no poll for this long = the browser page was closed (hidden tabs poll slowly)
approvals: dict[str, Approval] = {}

# Short-lived auth codes: code → {approval, expires_at}
auth_codes: dict[str, dict] = {}

# ---------------------------------------------------------------------------
# Private mode — token whitelist
# ---------------------------------------------------------------------------

_TOKENS_FILE = os.getenv("TOKENS_FILE", "")
_ADMIN_SECRET = os.getenv("ADMIN_SECRET", "")
_valid_tokens: set[str] | None = None  # None = public mode


def _load_whitelist() -> None:
    global _valid_tokens
    if not _TOKENS_FILE:
        return  # public mode
    _valid_tokens = set()
    try:
        with open(_TOKENS_FILE) as f:
            for line in f:
                t = line.strip()
                if t:
                    _valid_tokens.add(t)
        log.info(f"Private mode: {len(_valid_tokens)} tokens loaded from {_TOKENS_FILE}")
    except FileNotFoundError:
        log.info(f"Private mode: {_TOKENS_FILE} not found, starting with empty whitelist")


def _save_whitelist() -> None:
    """Replaces the file in one step, so an interrupted write leaves the old list, never part of one."""
    if not _TOKENS_FILE:
        return
    os.makedirs(os.path.dirname(_TOKENS_FILE) or ".", exist_ok=True)
    tmp = _TOKENS_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write("".join(f"{t}\n" for t in sorted(_valid_tokens)))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, _TOKENS_FILE)


_load_whitelist()

# ---------------------------------------------------------------------------
# Per-token stats and rate limiting
# ---------------------------------------------------------------------------

RATE_LIMIT_RPM = int(os.getenv("RATE_LIMIT_RPM", "30"))
LOGIN_RPM = int(os.getenv("LOGIN_RPM", "6"))   # login pages per license (each asks its owner)
MAX_BODY_BYTES = int(os.getenv("MAX_BODY_BYTES", str(1024 * 1024)))  # 1MB default, for MCP and admin
SMALL_BODY_BYTES = 32 * 1024                   # everything else: logins, registrations, license checks
STATS_TOP_N = int(os.getenv("STATS_TOP_N", "100"))

# token → {"requests": int, "last_seen": float, "issued_at": float, "total_bytes": int}
_token_stats: dict[str, dict] = {}

# Token bucket rate limiter — O(1) memory per token regardless of request rate.
# Each entry is [allowance: float, last_refill: float].
# Refill rate: RATE_LIMIT_RPM tokens per 60s. Bucket capacity = RATE_LIMIT_RPM.
_rate_buckets: dict[str, list[float]] = {}


def _record_request(token: str, body_bytes: int = 0) -> None:
    now = time.time()
    stats = _token_stats.setdefault(token, {"requests": 0, "last_seen": 0.0, "issued_at": now, "total_bytes": 0})
    stats["requests"] += 1
    stats["last_seen"] = now
    stats["total_bytes"] += body_bytes


def _check_rate_limit(bucket_id: str, rpm: int | None = None, buckets: dict[str, list[float]] | None = None) -> bool:
    """Return True if the request is allowed, False if rate limit exceeded."""
    rpm = rpm or RATE_LIMIT_RPM
    now = time.time()
    bucket = (_rate_buckets if buckets is None else buckets).setdefault(bucket_id, [float(rpm), now])
    bucket[0] = min(rpm, bucket[0] + (now - bucket[1]) * (rpm / 60.0))
    bucket[1] = now
    if bucket[0] < 1.0:
        return False
    bucket[0] -= 1.0
    return True


def _allow_request(tunnel: Tunnel, access_token: str, sender: str) -> bool:
    """Rate limit. Tokens the app hasn't accepted since it connected have small allowances of their
    own, one per sender, so someone who only has the URL can't use up the owner's by sending made-up
    tokens, or keep the owner's own apps out just after a reconnect."""
    if _sha(access_token) in tunnel.proven:
        return _check_rate_limit(tunnel.key)
    if len(tunnel.unproven) > 500:
        tunnel.unproven.clear()
    return (_check_rate_limit(f"from:{sender}", 20, tunnel.unproven)
            and _check_rate_limit("all", 120, tunnel.unproven))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _relay_base(request: Request) -> str:
    """Return the relay's public base URL, respecting X-Forwarded-Proto."""
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    return str(request.base_url).rstrip("/").replace(
        f"{request.url.scheme}://", f"{proto}://", 1
    )


def _sender(request: Request) -> str:
    """Who sent a request, for rate limits only: never logged or saved. Fly sets the header itself."""
    return request.headers.get("fly-client-ip") or (request.client.host if request.client else "")


def _verify_pkce(verifier: str, challenge: str) -> bool:
    digest = hashlib.sha256(verifier.encode()).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return hmac.compare_digest(computed, challenge)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


_NONCE = re.compile(r"[A-Za-z0-9_-]{22,64}")
_OLD_FORMAT = re.compile(r"(air|bwz)-", re.I)


def connection_id(key: str, nonce: str) -> str:
    """The public ID in the MCP URL. The app computes the same (airecall/app/connection.py)."""
    return "c-" + _b64(hashlib.sha256(f"airecall-connection:{key}:{nonce}".encode()).digest()[:24])


def _bearer(headers) -> str:
    auth = headers.get("authorization", "")
    return auth[7:].strip() if auth[:7].lower() == "bearer " else ""


def _app_identity(headers) -> tuple[str, str] | None:
    """(license key, connection ID) from an app's request, or None if the key isn't valid."""
    key, nonce = _bearer(headers), headers.get("x-connection-nonce", "")
    if not _NONCE.fullmatch(nonce) or len(key) < 16:
        return None
    if _valid_tokens is not None and key not in _valid_tokens:
        return None
    return key, connection_id(key, nonce)


def _connection_from_resource(resource: str) -> str:
    """The connection ID in a resource URL like https://relay.../CONNECTION/mcp."""
    return next((p for p in urlparse(resource).path.split("/") if p), "")


def _unauthorized(request: Request, connection: str) -> JSONResponse:
    # Name the connection in the metadata URL, so the client discovers this connection's own
    # login (and passes the resource back to /authorize).
    metadata_url = f"{_relay_base(request)}/{connection}/.well-known/oauth-protected-resource"
    return JSONResponse(
        {"error": "unauthorized"},
        status_code=401,
        headers={"WWW-Authenticate": f'Bearer realm="AI Recall", resource_metadata="{metadata_url}"'},
    )


def _old_format() -> JSONResponse:
    return JSONResponse(
        {"error": "This AI Recall URL is in an old format. Copy the new one from the AI Recall app."},
        status_code=404,
    )


_OFFLINE = "This AI Recall app is currently offline. The user's computer may be asleep or the app is closed."


# For the AI to read out when it calls a tool. AI apps hide the text of an HTTP error: ChatGPT
# turns a 503 into "internal error", which doesn't tell anyone to open AI Recall.
_OFFLINE_FOR_AI = (
    "AI Recall isn't running on the user's computer, or the computer is asleep or offline, so nothing "
    "was looked up or saved. Tell the user to open AI Recall on their computer and then ask again. "
    "(If it is already open, its MCP URL may have changed: they can copy the current one from the app.)"
)
_NO_ANSWER_FOR_AI = (
    "AI Recall on the user's computer didn't answer, so the result is unknown. Tell the user to check that "
    "AI Recall is open on their computer. If something was being saved, search for it before saving it again."
)


def _tool_error(body: bytes, text: str) -> JSONResponse | None:
    """The answer to an MCP tool call that couldn't reach the app: a tool error with a message the
    AI can read. None if the body isn't a single tool call (then the HTTP error is right)."""
    try:
        call = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(call, dict) or call.get("method") != "tools/call" or not isinstance(call.get("id"), (str, int)):
        return None
    return JSONResponse({
        "jsonrpc": "2.0", "id": call["id"],
        "result": {"content": [{"type": "text", "text": text}], "isError": True},
    })


async def _ask(tunnel: Tunnel, message: dict, timeout: float) -> dict:
    """Send the app a message and wait for its answer (matched by id)."""
    future: asyncio.Future = asyncio.get_running_loop().create_future()
    tunnel.pending[message["id"]] = future
    try:
        await tunnel.ws.send_text(json.dumps(message))
        return await asyncio.wait_for(future, timeout=timeout)
    except (RuntimeError, WebSocketDisconnect) as e:   # the socket closed under us
        raise ConnectionError("Tunnel disconnected") from e
    finally:
        tunnel.pending.pop(message["id"], None)


async def _tell(tunnel: Tunnel | None, message: dict) -> None:
    if tunnel:
        try:
            await tunnel.ws.send_text(json.dumps(message))
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

async def register(request: Request) -> JSONResponse:
    """The app checks its license key and learns its MCP URL. Nothing is stored."""
    if not request.headers.get("x-connection-nonce"):
        return JSONResponse({"error": "This version of AI Recall is too old for the relay. Please update it."}, status_code=426)
    identity = _app_identity(request.headers)
    if not identity:
        return JSONResponse({"error": "Invalid or missing license key"}, status_code=403)
    return JSONResponse({"connection_id": identity[1], "mcp_url": f"{_relay_base(request)}/{identity[1]}/mcp"})


async def _license_request(request: Request) -> tuple[str, str]:
    try:
        body = await request.json()
        return str(body.get("license_key") or "").strip(), str(body.get("instance_id") or "").strip()
    except (ValueError, AttributeError, RecursionError):
        return "", ""


async def license_activate(request: Request) -> JSONResponse:
    """
    Called by a Docker container on every startup. Registers the instance as
    the active deployment for this license key, displacing any previous one.
    The displaced instance will be rejected on its next heartbeat.
    """
    license_key, instance_id = await _license_request(request)
    if not license_key or not instance_id:
        return JSONResponse({"error": "license_key and instance_id are required"}, status_code=400)

    if _valid_tokens is not None and license_key not in _valid_tokens:
        return JSONResponse({"error": "Invalid license key"}, status_code=403)

    previous = _docker_activations.get(license_key)
    _docker_activations[license_key] = instance_id

    if previous and previous != instance_id:
        log.info(f"Docker license re-registered (kicked instance {previous[:8]}...): key={key_id(license_key)} instance={instance_id[:8]}...")
    else:
        log.info(f"Docker license registered: key={key_id(license_key)} instance={instance_id[:8]}...")

    return JSONResponse({"ok": True})


async def license_heartbeat(request: Request) -> JSONResponse:
    """
    Called daily by a running Docker container. Confirms this is still the
    active instance. Returns 403 with reason='kicked' if another deployment
    has since registered the same key.
    """
    license_key, instance_id = await _license_request(request)
    if not license_key or not instance_id:
        return JSONResponse({"error": "license_key and instance_id are required"}, status_code=400)

    if _valid_tokens is not None and license_key not in _valid_tokens:
        return JSONResponse({"valid": False, "reason": "invalid_key"}, status_code=403)

    active = _docker_activations.get(license_key)

    # Relay restarted and lost state — accept and re-register this instance.
    if active is None:
        _docker_activations[license_key] = instance_id
        log.info(f"Docker heartbeat re-registered after relay restart: key={key_id(license_key)} instance={instance_id[:8]}...")
        return JSONResponse({"valid": True})

    if active != instance_id:
        log.info(f"Docker heartbeat kicked: key={key_id(license_key)} instance={instance_id[:8]}...")
        return JSONResponse({"valid": False, "reason": "kicked"}, status_code=403)

    log.debug(f"Docker heartbeat OK: key={key_id(license_key)} instance={instance_id[:8]}...")
    return JSONResponse({"valid": True})


def _is_admin(request: Request) -> bool:
    return bool(_ADMIN_SECRET) and hmac.compare_digest(_bearer(request.headers).encode(), _ADMIN_SECRET.encode())


async def admin_add_tokens(request: Request) -> JSONResponse:
    if _valid_tokens is None:
        return JSONResponse({"error": "Not in private mode"}, status_code=404)
    if not _is_admin(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    body = await request.json()
    new_tokens = body.get("tokens", [])
    if not isinstance(new_tokens, list):
        return JSONResponse({"error": "tokens must be a list"}, status_code=400)
    added = []
    now = time.time()
    for t in new_tokens:
        t = str(t).strip()
        if t and not any(c.isspace() for c in t) and t not in _valid_tokens:
            _valid_tokens.add(t)
            _token_stats.setdefault(t, {"requests": 0, "last_seen": 0.0, "issued_at": now, "total_bytes": 0})
            added.append(t)
    if added:
        _save_whitelist()
    log.info(f"Admin: added {len(added)} tokens ({len(_valid_tokens)} total)")
    return JSONResponse({"added": len(added), "total": len(_valid_tokens)})


async def admin_remove_tokens(request: Request) -> JSONResponse:
    if _valid_tokens is None:
        return JSONResponse({"error": "Not in private mode"}, status_code=404)
    if not _is_admin(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    body = await request.json()
    remove = body.get("tokens", [])
    if not isinstance(remove, list):
        return JSONResponse({"error": "tokens must be a list"}, status_code=400)
    removed = [t for t in (str(t).strip() for t in remove) if t and t in _valid_tokens]
    for t in removed:
        _valid_tokens.discard(t)
        if tunnel := _live_by_key.get(t):
            await _drop(tunnel, CLOSE_BAD_KEY, "License key removed")
        _token_stats.pop(t, None)
        _rate_buckets.pop(t, None)
    if removed:
        _save_whitelist()
    log.info(f"Admin: removed {len(removed)} tokens ({len(_valid_tokens)} total)")
    return JSONResponse({"removed": len(removed), "total": len(_valid_tokens)})


async def admin_stats(request: Request) -> JSONResponse:
    if _valid_tokens is None:
        return JSONResponse({"error": "Not in private mode"}, status_code=404)
    if not _is_admin(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    now = time.time()
    rows = []
    for token in _valid_tokens:
        stats = _token_stats.get(token, {})
        requests = stats.get("requests", 0)
        total_bytes = stats.get("total_bytes", 0)
        issued_at = stats.get("issued_at") or now
        days_active = max((now - issued_at) / 86400.0, 1 / 1440.0)
        rows.append({
            "token": token,
            "connected": token in _live_by_key,
            "requests": requests,
            "requests_per_day": round(requests / days_active, 2),
            "avg_bytes_per_request": round(total_bytes / requests, 1) if requests else 0,
            "last_seen": stats.get("last_seen") or None,
            "issued_at": issued_at,
        })
    return JSONResponse({
        "total_tokens": len(_valid_tokens),
        "active_tunnels": len(tunnels),
        "top_by_requests_per_day": sorted(rows, key=lambda r: r["requests_per_day"], reverse=True)[:STATS_TOP_N],
        "top_by_avg_bytes": sorted(rows, key=lambda r: r["avg_bytes_per_request"], reverse=True)[:STATS_TOP_N],
    })


# ---------------------------------------------------------------------------
# WebSocket tunnel endpoint
# ---------------------------------------------------------------------------

def _forget(tunnel: Tunnel) -> None:
    """Take a tunnel out of service and fail whatever was waiting on it."""
    if tunnels.get(tunnel.id) is tunnel:
        del tunnels[tunnel.id]
    if _live_by_key.get(tunnel.key) is tunnel:
        del _live_by_key[tunnel.key]
    for slot in list(tunnel.pending.values()):
        if isinstance(slot, asyncio.Queue):
            slot.put_nowait({"type": "sse_end"})
        elif not slot.done():
            slot.set_exception(ConnectionError("Tunnel disconnected"))
    tunnel.pending.clear()


async def _drop(tunnel: Tunnel, code: int, reason: str) -> None:
    _forget(tunnel)
    try:
        await tunnel.ws.close(code=code, reason=reason)
    except Exception:
        pass   # already gone


async def tunnel_endpoint(ws: WebSocket) -> None:
    identity = _app_identity(ws.headers)
    await ws.accept()   # first, so the app gets the close code rather than a bare HTTP error
    if not identity:
        await ws.close(code=CLOSE_BAD_KEY, reason="Invalid license key")
        return
    key, conn = identity

    # One computer per license at a time. The other one is told, so it doesn't go on saying
    # "connected" while nothing reaches it.
    if other := _live_by_key.get(key):
        if other.id != conn and ws.headers.get("x-connection-takeover") != "1":
            await ws.close(code=CLOSE_IN_USE, reason="In use on another computer")
            return
        await _drop(other, CLOSE_REPLACED, "Connected from another computer")

    tunnel = Tunnel(id=conn, key=key, ws=ws)
    tunnels[conn] = _live_by_key[key] = tunnel
    log.info(f"Tunnel connected: {key_id(key)} (connection {key_id(conn)})")

    try:
        while True:
            msg = json.loads(await ws.receive_text())
            if msg.get("type") == "approval":
                _approval_answer(tunnel, msg)
                continue
            slot = tunnel.pending.get(msg.get("id"))
            if isinstance(slot, asyncio.Queue):
                slot.put_nowait(msg)      # SSE stream: each event chunk
            elif slot is not None and not slot.done():
                slot.set_result(msg)
    except (WebSocketDisconnect, RuntimeError):
        log.info(f"Tunnel disconnected: {key_id(key)}")
    finally:
        _forget(tunnel)


# ---------------------------------------------------------------------------
# OAuth 2.1 (PKCE) — discovery, authorization, token exchange
# ---------------------------------------------------------------------------

async def oauth_server_metadata(request: Request) -> JSONResponse:
    base = _relay_base(request)
    return JSONResponse({
        "issuer": base,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "registration_endpoint": f"{base}/register/client",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    })


async def oauth_protected_resource(request: Request) -> JSONResponse:
    base = _relay_base(request)
    return JSONResponse({
        "resource": base,
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
    })


async def oauth_protected_resource_connection(request: Request) -> JSONResponse:
    """Per-connection resource metadata — resource identifies the specific MCP URL.

    Points authorization_servers at the per-connection issuer ({base}/{connection}) so
    clients follow RFC 8414 path-based discovery to /{connection}/authorize instead
    of falling back to the root /authorize (which may not know the connection).
    """
    base = _relay_base(request)
    token = request.path_params["connection"]
    if _OLD_FORMAT.match(token):
        return _old_format()
    return JSONResponse({
        "resource": f"{base}/{token}/mcp",
        "authorization_servers": [f"{base}/{token}"],
        "bearer_methods_supported": ["header"],
    })


# ── Client registration ─────────────────────────────────────────────────────
# A client ID carries what the client registered, signed, so there's nothing to store and it
# still works after a restart (clients keep theirs for months).

_CLIENT_SECRET = hashlib.sha256(b"client-id:" + (_LOG_ID_SECRET or secrets.token_bytes(32))).digest()
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _sign(payload: str) -> str:
    return _b64(hmac.new(_CLIENT_SECRET, payload.encode(), hashlib.sha256).digest()[:16])


def _make_client_id(name: str, redirect_uris: list[str], connection: str) -> str:
    payload = _b64(json.dumps({"n": name, "r": redirect_uris, "c": connection}, separators=(",", ":")).encode())
    return f"air.{payload}.{_sign(payload)}"


def _read_client_id(client_id: str) -> dict | None:
    try:
        prefix, payload, signature = client_id.split(".")
        if prefix != "air" or not hmac.compare_digest(signature, _sign(payload)):
            return None
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, TypeError):
        return None


# Schemes that run code or open a website, so they aren't an app's own.
_NOT_APPS = {"javascript", "data", "vbscript", "file", "blob", "about", "view-source", "ftp", "ws", "wss", "intent",
             "microsoft-edge", "googlechrome", "googlechromes", "firefox", "x-safari-https", "x-safari-http"}


def _valid_redirect(uri: object) -> bool:
    """https anywhere, http only to this computer, or an app's own scheme (cursor://...).

    AI Recall shows people the site name we read here, and the browser then goes where *it* reads.
    So anything the two could read differently is refused: backslashes, a user name before an @, and
    host names with unusual characters."""
    if not isinstance(uri, str) or len(uri) > 512 or not uri.isascii() or not uri.isprintable() or " " in uri or "\\" in uri:
        return False
    try:
        u = urlparse(uri)
        if u.fragment or not uri.lower().startswith(f"{u.scheme}://"):
            return False
        if u.scheme in ("http", "https"):
            if "@" in u.netloc or (u.port or 1) < 1:
                return False
            if u.scheme == "http":
                return u.hostname in _LOOPBACK
            return bool(re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*", u.hostname or ""))
        return bool(re.fullmatch(r"[a-z][a-z0-9+.-]{2,}", u.scheme)) and u.scheme not in _NOT_APPS
    except ValueError:
        return False


def _redirect_matches(uri: str, registered: list[str]) -> bool:
    if uri in registered:
        return True
    # Apps on the computer listen on whatever port is free (RFC 8252 §7.3).
    try:
        u = urlparse(uri)
        if u.scheme != "http" or u.hostname not in _LOOPBACK:
            return False
        return any(
            (r.scheme, r.hostname, r.path, r.query) == (u.scheme, u.hostname, u.path, u.query)
            for r in map(urlparse, registered)
        )
    except ValueError:
        return False


def _where(redirect_uri: str) -> str:
    """Where the login goes back to, for the person deciding: "claude.ai", or "" for an app on
    a computer (any computer: a loopback address doesn't say whose)."""
    u = urlparse(redirect_uri)
    return (u.hostname or "") if u.scheme == "https" else ""


def _clean_name(name: object) -> str:
    text = "".join(c for c in str(name or "") if c.isprintable()).strip()
    return text[:60] or "An AI app"


async def client_registration(request: Request) -> JSONResponse:
    """RFC 7591 dynamic client registration, for the relay or for one connection."""
    connection = request.path_params.get("connection", "")
    if _OLD_FORMAT.match(connection):
        return _old_format()
    try:
        body = await request.json()
        uris = body.get("redirect_uris")
    except (ValueError, AttributeError, RecursionError):
        body, uris = {}, None
    if not isinstance(uris, list) or not 1 <= len(uris) <= 10 or not all(map(_valid_redirect, uris)):
        return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)
    name = _clean_name(body.get("client_name"))
    log.info(f"Client registration: {name}")
    return JSONResponse({
        "client_id": _make_client_id(name, uris, connection),
        "client_id_issued_at": int(time.time()),
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "redirect_uris": uris,
        "client_name": name,
        "scope": str(body.get("scope") or ""),
    }, status_code=201)


# ── The page people see in the browser ──────────────────────────────────────

_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Connect to AI Recall</title>
<style nonce="{nonce}">
  body {{ font-family: system-ui, sans-serif; background: #000; color: #e8e9f5; display: flex;
          align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 1rem; box-sizing: border-box; }}
  .card {{ background: #0b0c1a; border: 1px solid #2b2d55; border-radius: 16px; padding: 2rem 2.5rem;
           max-width: 440px; width: 100%; text-align: center; box-sizing: border-box; }}
  h1 {{ font-size: 1.4rem; margin: 0 0 .75rem; color: #fff; }}
  p {{ color: #b4b7d9; font-size: 1rem; margin: 0 0 1.25rem; line-height: 1.5; }}
  p:last-child {{ margin-bottom: 0; }}
  .number {{ font-size: 3.5rem; font-weight: 700; letter-spacing: .08em; color: #2cf5ff; margin: 0 0 1.25rem; }}
  .small {{ font-size: .875rem; }}
  button {{ background: #2cf5ff; color: #000; border: 0; border-radius: 10px; padding: .7rem 1.5rem;
            font: inherit; font-weight: 600; cursor: pointer; }}
</style>
</head>
<body>
<main class="card" aria-live="polite">
  <h1 id="title">{title}</h1>
  <p id="message">{message}</p>
  {body}
</main>
{script}
</body>
</html>
"""

_WAIT_SCRIPT = """<script nonce="{nonce}">
  const id = {id}, title = document.getElementById("title"), message = document.getElementById("message");
  const show = (t, m, retry) => {{
    title.textContent = t; message.textContent = m;
    document.querySelectorAll(".waiting").forEach(e => e.remove());
    if (retry) {{
      const b = document.createElement("button");
      b.textContent = "Try again"; b.onclick = () => location.reload();
      message.after(b);
    }}
  }};
  const done = {{
    allowed: ["Connected", "You can go back to your AI app."],
    refused: ["Not connected", "You chose not to allow this app."],
    expired: ["No answer in time", "Nobody answered in AI Recall, so the app wasn't connected."],
    busy: ["Another app is waiting", "AI Recall is already asking about another app. Answer that one first.", true],
    offline: ["AI Recall is offline", "Make sure the AI Recall app is open on your computer and says it's connected.", true],
  }};
  async function check() {{
    let r;
    try {{ r = await (await fetch("/authorize/status", {{ headers: {{ "X-Approval": id }}, cache: "no-store" }})).json(); }}
    catch (e) {{ return setTimeout(check, 3000); }}
    if (r.status === "waiting") return setTimeout(check, 1500);
    if (r.status === "paused") show("Try again later", "AI Recall isn't accepting new apps for about " + r.minutes
      + " more minutes, after several requests that weren't allowed. You can lift this in AI Recall's settings.", true);
    else show(...(done[r.status] || done.expired));
    if (r.redirect) setTimeout(() => location.replace(r.redirect), r.status === "allowed" ? 300 : 2500);
  }}
  setTimeout(check, 1000);
</script>"""


def _page(title: str, message: str, status: int = 200, body: str = "", approval_id: str = "") -> HTMLResponse:
    nonce = secrets.token_urlsafe(16)
    script = _WAIT_SCRIPT.format(nonce=nonce, id=json.dumps(approval_id)) if approval_id else ""
    return HTMLResponse(
        _PAGE.format(nonce=nonce, title=html.escape(title), message=html.escape(message), body=body, script=script),
        status_code=status,
        headers={
            "Content-Security-Policy": f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
                                       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )


# ── Login: ask the app, wait for Allow ──────────────────────────────────────

def _finish(approval: Approval, status: str) -> None:
    """Record the answer, once, and work out where the browser goes next."""
    if approval.status != "waiting":
        return
    approval.status = status
    if status == "allowed":
        code = secrets.token_urlsafe(24)
        auth_codes[code] = {"approval": approval, "expires_at": time.time() + AUTH_CODE_TTL}
        answer = {"code": code}
    elif status in ("refused", "expired"):
        answer = {"error": "access_denied"}   # so the AI app stops waiting too
    else:
        return   # busy, paused, offline: stay on the page and offer to try again
    if approval.state:
        answer["state"] = approval.state
    uri = approval.redirect_uri
    approval.redirect = f"{uri}{'&' if urlparse(uri).query else '?'}{urlencode(answer)}"


def _approval_answer(tunnel: Tunnel, msg: dict) -> None:
    """The app says what happened to a request: allowed, refused, expired, busy or paused."""
    # Matched by its public ID; an app can only answer for its own connection.
    approval = next((a for a in approvals.values() if _sha(a.id) == msg.get("id") and a.connection == tunnel.id), None)
    if approval and msg.get("status") in ("allowed", "refused", "expired", "busy", "paused"):
        approval.minutes = max(1, min(60, int(msg.get("minutes") or 1)))
        _finish(approval, msg["status"])


async def _watch(approval: Approval, request: dict) -> None:
    """Put the request to the app, then withdraw it if nobody answers, the page is closed, or the app goes away."""
    try:
        await asyncio.sleep(HEAD_START)
        await _tell(tunnels.get(approval.connection), request)
        while approval.status == "waiting":
            await asyncio.sleep(1)
            now, tunnel = time.time(), tunnels.get(approval.connection)
            if not tunnel:
                _finish(approval, "offline")
            elif now > approval.expires_at or now - approval.last_poll > PAGE_GONE_AFTER:
                _finish(approval, "expired")
                await _tell(tunnel, {"type": "approval_cancel", "id": _sha(approval.id)})
        await asyncio.sleep(60)   # the page still has to pick up the answer
    finally:
        approvals.pop(approval.id, None)


_watchers: set[asyncio.Task] = set()


async def authorize(request: Request) -> Response:
    """The page an AI app opens in the browser. Asks the app to show "X wants to connect"."""
    q = request.query_params
    if request.method == "HEAD" or "prefetch" in (request.headers.get("sec-purpose") or request.headers.get("purpose") or ""):
        return Response(status_code=204)   # a link preview, not a person

    client = _read_client_id(q.get("client_id", ""))
    connection = (request.path_params.get("connection") or _connection_from_resource(q.get("resource", ""))
                  or (client or {}).get("c", ""))
    if not connection:
        return _page("Which AI Recall?", "This link doesn't say which AI Recall to connect to. Make sure you "
                     "copied the full URL from the AI Recall app.", 400)
    if _OLD_FORMAT.match(connection):
        return _page("This URL is out of date", "Copy the new MCP URL from the AI Recall app, and replace the "
                     "old one in your AI app.", 404)
    redirect_uri = q.get("redirect_uri", "")
    # Don't send anyone to an address the app didn't register: that's how codes get stolen.
    # (Checked again here because client IDs made before a rule changed stay valid.)
    if (not client or (client["c"] and client["c"] != connection) or not _valid_redirect(redirect_uri)
            or not _redirect_matches(redirect_uri, client["r"])):
        return _page("This login can't be used", "Remove AI Recall from your AI app, then add it again with the "
                     "URL from the AI Recall app.", 400)
    challenge = q.get("code_challenge", "")
    if q.get("response_type") != "code" or q.get("code_challenge_method") != "S256" or not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge):
        return _page("This login can't be used", "Your AI app didn't use the secure login AI Recall needs. "
                     "Check that it's up to date.", 400)
    tunnel = tunnels.get(connection)
    if not tunnel:
        return _page("AI Recall is offline", "Make sure the AI Recall app is open on your computer and says it's "
                     "connected, then reload this page.", 503)
    if not _check_rate_limit(f"login:{tunnel.key}", LOGIN_RPM):
        return _page("Too many tries", "Wait a minute, then reload this page.", 429)

    approval = Approval(
        id=secrets.token_urlsafe(24), connection=connection, redirect_uri=redirect_uri, code_challenge=challenge,
        state=q.get("state", ""), client_id=q["client_id"], number=str(secrets.randbelow(90) + 10),
        expires_at=time.time() + APPROVAL_TTL,
    )
    approvals[approval.id] = approval
    task = asyncio.create_task(_watch(approval, {
        # The app gets a hash: only the browser page has the ID that collects the answer.
        "type": "approval_request", "id": _sha(approval.id), "app": client["n"],
        "where": _where(redirect_uri), "number": approval.number, "expires_in": APPROVAL_TTL,
    }))
    _watchers.add(task); task.add_done_callback(_watchers.discard)
    log.info(f"Login waiting for approval: connection {key_id(connection)}")
    return _page(
        "Remember this number",
        f"{client['n']} wants to use your memories. In a few seconds, AI Recall will open on your computer "
        "and ask you about it. Click Allow there if it shows the same number.",
        body=f'<div class="number waiting">{approval.number}</div>'
             '<p class="small waiting">Didn\'t open? Open AI Recall yourself on the computer it\'s installed on. '
             'Keep this page open.</p>',
        approval_id=approval.id,
    )


async def authorize_status(request: Request) -> JSONResponse:
    approval = approvals.get(request.headers.get("x-approval", ""))
    if not approval:
        return JSONResponse({"status": "expired"}, headers={"Cache-Control": "no-store"})
    approval.last_poll = time.time()
    return JSONResponse(
        {"status": approval.status, "redirect": approval.redirect, "minutes": approval.minutes},
        headers={"Cache-Control": "no-store"},
    )


def _token_error(error: str, description: str) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": description}, status_code=400,
                        headers={"Cache-Control": "no-store"})


async def token_exchange(request: Request) -> JSONResponse:
    """Exchange an auth code + PKCE verifier for an access token, which the app creates now."""
    now = time.time()
    for expired in [c for c, e in auth_codes.items() if e["expires_at"] < now]:
        del auth_codes[expired]

    if "form" in request.headers.get("content-type", ""):
        params = {k: str(v) for k, v in (await request.form()).items()}
    else:
        params = {k: v[0] for k, v in parse_qs((await request.body()).decode(errors="replace")).items()}

    if params.get("grant_type") != "authorization_code":
        return _token_error("unsupported_grant_type", "Only authorization_code is supported")
    entry = auth_codes.pop(params.get("code", ""), None)   # one use, even if a check below fails
    if not entry:
        return _token_error("invalid_grant", "Unknown or expired code")
    approval: Approval = entry["approval"]
    if not _verify_pkce(params.get("code_verifier", ""), approval.code_challenge):
        return _token_error("invalid_grant", "PKCE verification failed")
    if params.get("redirect_uri", approval.redirect_uri) != approval.redirect_uri:
        return _token_error("invalid_grant", "redirect_uri doesn't match")
    if params.get("client_id", approval.client_id) != approval.client_id:
        return _token_error("invalid_grant", "client_id doesn't match")

    tunnel = tunnels.get(approval.connection)
    try:
        if not tunnel:
            raise ConnectionError
        answer = await _ask(tunnel, {"type": "issue_token", "id": str(uuid.uuid4()), "approval": _sha(approval.id)}, 15)
    except (ConnectionError, asyncio.TimeoutError):
        return _token_error("invalid_grant", "The AI Recall app went offline. Please try again.")
    if not answer.get("token"):
        return _token_error("invalid_grant", "The approval is no longer valid. Please try again.")
    log.info(f"Access token issued by the app: connection {key_id(approval.connection)}")
    return JSONResponse(
        {"access_token": answer["token"], "token_type": "Bearer", "scope": "mcp"},
        headers={"Cache-Control": "no-store"},
    )


# ---------------------------------------------------------------------------
# Per-connection OAuth metadata (for clients that do path-based discovery)
# ---------------------------------------------------------------------------

async def oauth_server_metadata_connection(request: Request) -> JSONResponse:
    """Per-connection OAuth authorization server metadata.

    Points authorization_endpoint at /{connection}/authorize so clients that do
    path-based discovery (RFC 8414 §3) learn the connection without needing a
    resource parameter in the /authorize request.

    Handles multiple discovery URL patterns that different clients try:
      /.well-known/oauth-authorization-server/{connection}
      /.well-known/oauth-authorization-server/{connection}/mcp   (Codex appends full path)
      /{connection}/mcp/.well-known/oauth-authorization-server   (Codex also tries this)
      /{connection}/.well-known/oauth-authorization-server
    """
    base = _relay_base(request)
    # Compute the issuer as the URL with the .well-known segment removed.
    # RFC 8414 requires the returned issuer to exactly match the issuer URL
    # that was used to construct the discovery URL — clients validate this.
    #
    # Patterns handled:
    #   /.well-known/oauth-authorization-server/{connection}/mcp  → issuer = {base}/{connection}/mcp
    #   /{connection}/mcp/.well-known/oauth-authorization-server  → issuer = {base}/{connection}/mcp
    #   /{connection}/.well-known/oauth-authorization-server      → issuer = {base}/{connection}
    path = request.url.path
    wk = "/.well-known/oauth-authorization-server"
    if path.startswith(wk):
        issuer_path = path[len(wk):]          # e.g. "/{connection}/mcp"
    elif wk in path:
        issuer_path = path[:path.index(wk)]   # e.g. "/{connection}/mcp"
    else:
        issuer_path = ""
    issuer_path = issuer_path.rstrip("/")
    issuer = f"{base}{issuer_path}" if issuer_path else base

    # Extract the connection ID (first path component of issuer_path)
    connection = next((p for p in issuer_path.split("/") if p), "")
    if _OLD_FORMAT.match(connection):
        return _old_format()
    return JSONResponse({
        "issuer": issuer,
        # Use the connection's own authorize endpoint so Codex (which caches by
        # authorization_endpoint) treats this as a new server and re-registers
        # via /register/client/{connection}, giving it a client_id for this connection.
        "authorization_endpoint": f"{base}/{connection}/authorize",
        "token_endpoint": f"{base}/token",
        "registration_endpoint": f"{base}/register/client/{connection}",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    })


# ---------------------------------------------------------------------------
# MCP proxy
# ---------------------------------------------------------------------------
# The app checks every access token itself. The relay only passes it down, apart from the
# other headers, and turns the app's "no" into a 401 that starts a new login.

# All that the app's MCP server answers on. The path is passed on to a server that also has the app's
# own controls, so it's compared whole: a check on how it starts would let "/mcp/../" through.
_MCP_PATHS = {"/mcp", "/mcp/", "/mcp/messages", "/mcp/messages/"}


def _enter(request: Request) -> tuple[Tunnel, str] | Response:
    """The tunnel and access token for an AI client's request, or the error to answer with."""
    connection = request.path_params["connection"]
    if _OLD_FORMAT.match(connection):
        return _old_format()
    access_token = _bearer(request.headers)
    if not access_token:
        return _unauthorized(request, connection)
    if request.url.path.removeprefix(f"/{connection}") not in _MCP_PATHS:
        return JSONResponse({"error": "Not found"}, status_code=404)
    tunnel = tunnels.get(connection)
    if not tunnel:
        # Not a 401: the client's token may be fine, and it shouldn't throw it away.
        return JSONResponse({"error": _OFFLINE}, status_code=503)
    if not _allow_request(tunnel, access_token, _sender(request)):
        return JSONResponse({"error": "Rate limit exceeded."}, status_code=429)
    return tunnel, access_token


def _envelope(request: Request, tunnel: Tunnel, access_token: str, kind: str, body: str = "") -> dict:
    return {
        "id": str(uuid.uuid4()),
        "type": kind,
        "method": request.method,
        "path": request.url.path.removeprefix(f"/{tunnel.id}") or "/",
        "query": str(request.url.query),
        "headers": {k: v for k, v in request.headers.items() if k.lower() != "authorization"},
        "token": access_token,
        "body": body,
    }


def _judge(tunnel: Tunnel, access_token: str, status: int) -> bool:
    """Remember whether the app accepted this token. False: it didn't."""
    if status == 401:
        tunnel.proven.discard(_sha(access_token))
        return False
    tunnel.proven.add(_sha(access_token))
    return True


async def proxy_request(request: Request) -> Response:
    entered = _enter(request)
    if isinstance(entered, Response):
        size = request.headers.get("content-length", "")
        if entered.status_code == 503 and size.isdecimal() and int(size) <= SMALL_BODY_BYTES:
            return _tool_error(await request.body(), _OFFLINE_FOR_AI) or entered
        return entered
    tunnel, access_token = entered

    body = await request.body()   # BodyLimit stops it at MAX_BODY_BYTES
    envelope = _envelope(request, tunnel, access_token, "request", body.decode("utf-8", errors="replace"))
    try:
        answer = await _ask(tunnel, envelope, 30)
    except asyncio.TimeoutError:
        return _tool_error(body, _NO_ANSWER_FOR_AI) or JSONResponse(
            {"error": "The AI Recall app did not respond in time."}, status_code=504)
    except ConnectionError:
        return _tool_error(body, _NO_ANSWER_FOR_AI) or JSONResponse(
            {"error": "The AI Recall app went offline during the request."}, status_code=503)

    status = answer.get("status", 200)
    if not _judge(tunnel, access_token, status):
        return _unauthorized(request, tunnel.id)
    _record_request(tunnel.key, body_bytes=len(body))
    headers = answer.get("headers", {})
    return Response(
        content=answer.get("body", ""),
        status_code=status,
        media_type=headers.get("content-type", "text/plain"),
        headers={k: v for k, v in headers.items() if k.lower() != "content-type"},
    )


async def proxy_sse(request: Request) -> Response:
    """MCP GET /mcp: a stream of events from the app."""
    entered = _enter(request)
    if isinstance(entered, Response):
        return entered
    tunnel, access_token = entered

    envelope = _envelope(request, tunnel, access_token, "sse_request")
    queue: asyncio.Queue = asyncio.Queue()
    tunnel.pending[envelope["id"]] = queue
    try:
        await tunnel.ws.send_text(json.dumps(envelope))
        first = await asyncio.wait_for(queue.get(), timeout=30)   # the app's yes or no
    except Exception:
        tunnel.pending.pop(envelope["id"], None)
        return JSONResponse({"error": _OFFLINE}, status_code=503)
    if first.get("type") != "sse_start":
        tunnel.pending.pop(envelope["id"], None)
        if first.get("status") == 401:
            _judge(tunnel, access_token, 401)
            return _unauthorized(request, tunnel.id)
        return JSONResponse({"error": "The AI Recall app couldn't open the stream."}, status_code=first.get("status") or 503)
    _judge(tunnel, access_token, 200)
    _record_request(tunnel.key)

    async def event_stream():
        try:
            while True:
                msg = await asyncio.wait_for(queue.get(), timeout=300)
                if msg.get("type") == "sse_end":
                    break
                if msg.get("type") == "sse_event":
                    line = msg["data"]
                    # Put the connection back in the MCP messages path, so AI clients POST to
                    # the relay rather than the bare path.
                    if line.startswith("data: /"):
                        line = f"data: /{tunnel.id}" + line[len("data: "):]
                    yield line
        except asyncio.TimeoutError:
            pass
        finally:
            tunnel.pending.pop(envelope["id"], None)
            await _tell(tunnels.get(tunnel.id), {"type": "sse_cancel", "id": envelope["id"]})

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

async def health(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "tunnels_active": len(tunnels)})


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

routes = [
    Route("/health", health, methods=["GET"]),
    Route("/register", register, methods=["POST"]),
    Route("/license/activate", license_activate, methods=["POST"]),
    Route("/license/heartbeat", license_heartbeat, methods=["POST"]),
    Route("/admin/tokens", admin_add_tokens, methods=["POST"]),
    Route("/admin/tokens", admin_remove_tokens, methods=["DELETE"]),
    Route("/admin/stats", admin_stats, methods=["GET"]),
    # OAuth 2.1 discovery + flow (must come before the /{connection}/... routes)
    Route("/.well-known/oauth-authorization-server", oauth_server_metadata, methods=["GET"]),
    # RFC 8414 path-based discovery: Codex appends the full MCP path (e.g. /{connection}/mcp)
    Route("/.well-known/oauth-authorization-server/{path:path}", oauth_server_metadata_connection, methods=["GET"]),
    Route("/.well-known/oauth-protected-resource", oauth_protected_resource, methods=["GET"]),
    # RFC 9728 puts the resource's path after the well-known part
    Route("/.well-known/oauth-protected-resource/{connection}/mcp", oauth_protected_resource_connection, methods=["GET"]),
    Route("/authorize", authorize, methods=["GET"]),
    Route("/authorize/status", authorize_status, methods=["GET"]),
    Route("/token", token_exchange, methods=["POST"]),
    Route("/register/client", client_registration, methods=["POST"]),
    Route("/register/client/{connection}", client_registration, methods=["POST"]),
    # Tunnel WebSocket
    WebSocketRoute("/tunnel", tunnel_endpoint),
    # Per-connection OAuth (must be before the catch-all)
    Route("/{connection}/.well-known/oauth-authorization-server", oauth_server_metadata_connection, methods=["GET"]),
    Route("/{connection}/mcp/.well-known/oauth-authorization-server", oauth_server_metadata_connection, methods=["GET"]),
    Route("/{connection}/.well-known/oauth-protected-resource", oauth_protected_resource_connection, methods=["GET"]),
    Route("/{connection}/authorize", authorize, methods=["GET"]),
    # MCP
    Route("/{connection}/mcp", proxy_sse, methods=["GET"]),
    Route("/{connection}/mcp", proxy_request, methods=["POST", "DELETE"]),
    Route("/{connection}/mcp/{path:path}", proxy_request, methods=["GET", "POST", "DELETE"]),
]

class BodyLimit:
    """Refuses oversized requests before they fill the memory. Counts bytes as they arrive, because a
    chunked request doesn't say how long it is, and leaves reading to the handlers, so that they can
    turn a request away without reading it."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        parts = scope["path"].split("/")
        limit = MAX_BODY_BYTES if parts[1:2] == ["admin"] or parts[2:3] == ["mcp"] else SMALL_BODY_BYTES
        too_large = HTTPException(413, "Payload too large.", headers={"Connection": "close"})
        length = next((v for k, v in scope["headers"] if k == b"content-length"), b"0")
        if length.isdigit() and int(length) > limit:
            return await JSONResponse({"error": too_large.detail}, 413, too_large.headers)(scope, receive, send)
        size = 0

        async def limited():
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > limit:
                raise too_large
            return message

        await self.app(scope, limited, send)


app = Starlette(routes=routes)
app.add_middleware(BodyLimit)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://admin.airecall.app"],
    allow_methods=["*"],
    allow_headers=["*"],
)

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="AI Recall Relay Server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    uvicorn.run(app, host=args.host, port=args.port, access_log=False)
