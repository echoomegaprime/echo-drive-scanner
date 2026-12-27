"""Intelligent Drive Scanner v2.1 Ã¢â‚¬â€ governed dashboard and API service."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import time
import uuid
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from loguru import logger
from pydantic import ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from config import LOG_DIR, PROJECT_ROOT, ScanConfig, validate_scan_path
from dashboard import tier2
from dashboard.api_models import (
    DatabasesQueryRequest,
    ErrorCode,
    RecommendationExecuteRequest,
    ScanCancelRequest,
    ScanStartRequest,
)
from dashboard.security import (
    API_VERSION,
    authorized_client,
    is_public_inventory_path,
    max_request_bytes,
    public_connection_record,
    public_database_record,
    public_file_record,
    public_function_record,
    public_proposal,
    public_response,
    public_scan_record,
    redact_path,
    ui_session_token,
)
from storage.db import IntelligenceDB, public_inventory
from storage.models import Recommendation, ScanProgress

DASHBOARD_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR = DASHBOARD_DIR / "static"

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://d3js.org; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "font-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}

AUDIT_LOG_PATH = LOG_DIR / "actions_audit.jsonl"
QUARANTINE_DIR = PROJECT_ROOT / "quarantine"
_request_id: ContextVar[str] = ContextVar("scanner_request_id", default="")


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _json(payload: dict[str, Any], status_code: int = 200) -> JSONResponse:
    """Return a versioned JSON response without mutating the source payload."""
    body = {"api_version": API_VERSION, **payload}
    if status_code >= 400:
        body["error"] = ErrorCode(body["error"])
        if _request_id.get():
            body.setdefault("request_id", _request_id.get())
    return JSONResponse(public_response(body), status_code=status_code)


class Tier2BodyGuard:
    """Prove a Tier-2 body, then hand those same bytes to the route.

    The scanner's other checks live in ``BaseHTTPMiddleware``. Reading the body
    there and then calling ``call_next`` drops the signed bytes on Starlette
    0.36 (the floor ``fastapi>=0.110`` allows): the route sees an empty body and
    applies ``DatabasesQueryRequest`` defaults the signature never covered.
    This guard sits inside that middleware, reads the ASGI stream once, and
    replays the verified body. A key that is set but shorter than 32 bytes is
    refused before the stream is read.
    """

    def __init__(self, app: ASGIApp, verifier: tier2.Verifier) -> None:
        self.app = app
        self.verifier = verifier

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = scope.get("method", "")
        path = scope.get("path", "")
        if not tier2.tier2_required() or not tier2.is_tier2(method, path):
            await self.app(scope, receive, send)
            return
        request_id = str((scope.get("state") or {}).get("request_id") or "")
        key = tier2.tier2_key()
        if not key:
            self._deny(method, path, "key_too_short", request_id)
            await self._deny_response(scope, send, request_id)
            return
        body, complete = await _read_request_body(receive, max_request_bytes())
        if body is None:
            payload: dict[str, Any] = {
                "error": "request_too_large",
                "detail": "request body exceeds policy",
            }
            if request_id:
                payload["request_id"] = request_id
            response = _json(payload, 413)
            await response(scope, _disconnect, send)
            return
        if not complete:
            self._deny(method, path, "incomplete_body", request_id)
            await self._deny_response(scope, send, request_id)
            return
        headers = {
            name.decode("latin-1").lower(): value.decode("latin-1")
            for name, value in scope.get("headers", [])
        }
        query = scope.get("query_string", b"").decode()
        problem = self.verifier.problem(key, headers, method, path, query, body)
        if problem:
            self._deny(method, path, problem, request_id)
            await self._deny_response(scope, send, request_id)
            return
        replayed = False

        async def replay() -> dict[str, Any]:
            nonlocal replayed
            if replayed:
                return {"type": "http.disconnect"}
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)

    def _deny(self, method: str, path: str, reason: str, request_id: str) -> None:
        logger.warning(
            "Denied unsigned tier-2 request {} {} reason={} request_id={}",
            method, path, reason, request_id,
        )

    async def _deny_response(self, scope: Scope, send: Send, request_id: str) -> None:
        payload: dict[str, Any] = {
            "error": "access_denied",
            "detail": "tier-2 signature required",
        }
        if request_id:
            payload["request_id"] = request_id
        await _json(payload, 403)(scope, _disconnect, send)


async def _disconnect() -> dict[str, Any]:
    return {"type": "http.disconnect"}


async def _read_request_body(receive: Receive, limit: int) -> tuple[bytes | None, bool]:
    """Return ``(body, complete)``. ``body`` is None when ``limit`` is exceeded."""
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return b"".join(chunks), False
        if message["type"] != "http.request":
            continue
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > limit:
            return None, False
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks), True


def _token_from_headers(headers: Any) -> str:
    direct = headers.get("x-drivescan-token", "")
    if direct:
        return direct
    authorization = headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return ""


def _audit_action(
    rec_id: int,
    category: str | None,
    decision: str,
    reason: str,
    path_count: int,
) -> None:
    """Append a content-free action audit record."""
    entry = {
        "ts": _now_iso(),
        "rec_id": rec_id,
        "category": category,
        "decision": decision,
        "reason": reason[:500],
        "path_count": path_count,
    }
    try:
        AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_LOG_PATH.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
    except OSError as exc:
        logger.error("Failed to write action audit entry: {}", exc)


def _affected_paths(db: IntelligenceDB, rec: Recommendation) -> list[str]:
    if not rec.affected_files:
        return []
    try:
        ids = json.loads(rec.affected_files)
    except (json.JSONDecodeError, TypeError):
        return []
    paths: list[str] = []
    for file_id in ids:
        try:
            file = db.get_file(int(file_id))
        except (TypeError, ValueError):
            file = None
        if file and file.path:
            paths.append(file.path)
    return paths


def _quarantine_files(paths: list[str], scan_id: int) -> list[dict[str, str]]:
    """Move files to a reversible quarantine journal; never delete."""
    qdir = QUARANTINE_DIR / str(scan_id)
    qdir.mkdir(parents=True, exist_ok=True)
    moved: list[dict[str, str]] = []
    for raw_path in paths:
        src = Path(raw_path)
        if not src.is_file():
            continue
        dest = qdir / src.name
        suffix = 1
        while dest.exists():
            dest = qdir / f"{src.stem}_{suffix}{src.suffix}"
            suffix += 1
        try:
            shutil.move(str(src), str(dest))
        except OSError as exc:
            logger.error("Quarantine move failed for path_id={}: {}", src.name, exc)
            continue
        moved.append({"original": str(src), "quarantined": str(dest)})
    if moved:
        with (qdir / "manifest.jsonl").open("a", encoding="utf-8") as handle:
            for item in moved:
                handle.write(json.dumps(item, sort_keys=True) + "\n")
    return moved


def _oldest_running_scan_id(db: IntelligenceDB) -> int | None:
    """Return the oldest running scan ID if one survives a restart.

    ``active_tasks`` only protects the current process. If the dashboard is
    restarted while a scan is still active, the in-memory map goes empty and
    the UI can start an overlapping scan unless we consult persisted scan
    state as well.
    """
    try:
        for scan in db.list_scans(limit=50):
            if getattr(scan, "status", "") == "running" and getattr(scan, "id", None):
                return int(scan.id)
    except Exception as exc:
        logger.opt(exception=exc).warning("Unable to inspect persisted scan state")
    return None


class ConnectionManager:
    """Manage scan-progress WebSocket clients."""

    def __init__(self) -> None:
        self.active: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active:
            self.active.remove(websocket)

    async def broadcast(self, data: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        message = public_response({"api_version": API_VERSION, **data})
        for websocket in self.active:
            try:
                await websocket.send_json(message)
            except Exception:
                dead.append(websocket)
        for websocket in dead:
            self.disconnect(websocket)


ws_manager = ConnectionManager()



# ── Read-cap rate limiting ──────────────────────────────────────────────────
# A populated index of every function and file on a drive is a codebase map;
# auth now gates who can ask, this bounds how fast they can drain it. Sized well
# above real use: the dashboard bursts on load and only keeps a 30s WebSocket
# ping, and FORGE's registered caps are low-volume. 0 disables.
_RATE_LIMIT_PER_MIN = int(os.environ.get("DRIVESCAN_RATE_LIMIT_PER_MIN", "300"))
_RATE_BUCKETS: dict[str, list[float]] = {}


def _rate_limited(client_key: str) -> tuple[bool, int]:
    """Sliding 60s window. Returns (limited, retry_after_seconds)."""
    if _RATE_LIMIT_PER_MIN <= 0:
        return False, 0
    now = time.monotonic()
    hits = _RATE_BUCKETS.setdefault(client_key, [])
    cutoff = now - 60.0
    hits[:] = [t for t in hits if t > cutoff]
    if len(hits) >= _RATE_LIMIT_PER_MIN:
        return True, max(1, int(60 - (now - hits[0])))
    hits.append(now)
    # Bound memory: a rotating client key must not grow this without limit.
    if len(_RATE_BUCKETS) > 512:
        for k in [k for k, v in _RATE_BUCKETS.items() if not v or v[-1] < cutoff]:
            _RATE_BUCKETS.pop(k, None)
    return False, 0


def create_app(
    db_path: str | Path | None = None,
    *,
    enforce_access: bool | None = None,
) -> FastAPI:
    """Create the governed scanner API.

    Custom database instances default to access enforcement off for isolated
    tests. The production singleton always enables it.
    """
    from config import DB_PATH

    db = IntelligenceDB(Path(db_path or DB_PATH))
    enforce = (db_path is None) if enforce_access is None else enforce_access
    active_tasks: dict[int, asyncio.Task[None]] = {}

    app = FastAPI(
        title="Intelligent Drive Scanner",
        version="2.2.0",
        description="Governed filesystem intelligence and build proposals",
    )
    app.state.db = db
    app.state.active_tasks = active_tasks
    app.state.enforce_access = enforce

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    def resolve_scan_id(scan_id: int | None, *, allow_running: bool = False) -> int | None:
        if scan_id is not None:
            return scan_id
        scan = db.latest_completed_scan()
        if scan:
            return scan.id
        if allow_running:
            scans = db.list_scans(limit=1)
            return scans[0].id if scans else None
        return None

    tier2_verifier = tier2.Verifier()
    # Inside the HTTP middleware (added next) so auth runs before the body is read.
    app.add_middleware(Tier2BodyGuard, verifier=tier2_verifier)

    @app.middleware("http")
    async def boundary_and_observability(request: Request, call_next: Any) -> Any:
        supplied_id = request.headers.get("x-request-id", "")
        request_id = supplied_id if re.fullmatch(r"[\w.-]{1,128}", supplied_id, re.ASCII) else str(uuid.uuid4())
        # Stash it so the exception handlers below emit the SAME id the
        # access log recorded, instead of minting a second one that
        # correlates with nothing.
        request.state.request_id = request_id
        start = time.perf_counter()
        response: JSONResponse | Any | None = None
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > max_request_bytes():
                    response = _json(
                        {"error": "request_too_large", "detail": "request body exceeds policy",
                         "request_id": request_id},
                        413,
                    )
            except ValueError:
                response = _json(
                    {"error": "invalid_content_length", "detail": "invalid header",
                     "request_id": request_id}, 400
                )

        # Rate limit read caps. Placed after size validation and before the
        # auth check is irrelevant either way -- what matters is that /, /static
        # and /health are exempt so a throttled client can still load the page
        # and probes keep working.
        if (
            response is None
            and _RATE_LIMIT_PER_MIN > 0
            and request.url.path.startswith("/api/")
        ):
            _key = request.client.host if request.client else "unknown"
            _limited, _retry = _rate_limited(_key)
            if _limited:
                logger.warning(
                    "Rate limited {} {} request_id={}",
                    request.method, request.url.path, request_id,
                )
                response = _json(
                    {"error": "rate_limited", "retry_after_s": _retry,
                     "request_id": request_id}, 429,
                )
                response.headers["Retry-After"] = str(_retry)

        # Bootstrap exemptions. The dashboard page is what DELIVERS the token to
        # the browser, so gating it behind that same token makes the UI
        # unloadable -- the page 403s, no token is ever issued, and every
        # subsequent call fails. /health stays open because the prompt scopes
        # auth to "every non-health cap" and liveness probes must not need a
        # credential. Static assets carry no data. Nothing here reads the
        # intelligence DB.
        # ONLY the page and its assets. /health is deliberately NOT here: the
        # bootstrap problem is that the page DELIVERS the token, so gating it
        # makes the UI unloadable. /health has no such circularity, this repo's
        # own tests assert it stays behind the boundary, and FORGE reaches it by
        # trusted IP anyway. Exempting it as well was over-reach on my part.
        _open_path = (
            request.url.path == "/"
            or request.url.path.startswith("/static/")
        )
        if (
            response is None
            and enforce
            and not _open_path
            and not authorized_client(
                request.client.host if request.client else None,
                _token_from_headers(request.headers),
            )
        ):
            logger.warning(
                "Denied scanner request {} {} request_id={}",
                request.method,
                request.url.path,
                request_id,
            )
            response = _json(
                {
                    "error": "access_denied",
                    "detail": "scanner service access denied",
                    "request_id": request_id,
                },
                403,
            )
        # Tier-2 proof is Tier2BodyGuard, inside this middleware. It must not
        # read the body here: BaseHTTPMiddleware on Starlette 0.36 does not
        # replay those bytes to the route.

        if response is None:
            token = _request_id.set(request_id)
            try:
                if request.method in {"GET", "HEAD"} or request.url.path == "/api/databases":
                    logger.bind(event="scanner.public_inventory", request_id=request_id).debug(
                        "Applying public inventory projection"
                    )
                    with public_inventory(is_public_inventory_path):
                        response = await call_next(request)
                else:
                    response = await call_next(request)
            finally:
                _request_id.reset(token)

        duration_ms = (time.perf_counter() - start) * 1000.0
        logger.log(
            "WARNING" if duration_ms > 2000 else "INFO",
            "{} {} -> {} ({:.1f}ms) client={} request_id={}",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            request.client.host if request.client else "-",
            request_id,
        )
        response.headers["X-Request-ID"] = request_id
        for header, value in SECURITY_HEADERS.items():
            response.headers[header] = value
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.opt(exception=exc).error(
            "Unhandled error on {} {}", request.method, request.url.path
        )
        request_id = getattr(request.state, "request_id", None) or str(uuid.uuid4())
        response = _json({"error": "internal_error", "detail": "An internal error occurred.",
                          "request_id": request_id}, 500)
        response.headers["X-Request-ID"] = request_id
        for header, value in SECURITY_HEADERS.items():
            response.headers[header] = value
        return response


    # ── Structured errors across the boundary ───────────────────────────────
    # The middleware already emitted {api_version, error, detail, request_id};
    # route-level failures did not — they returned bare FastAPI {"detail": ...}
    # with no error code and no correlation id, so a support question could not
    # be tied to a log line. These handlers give every error the same shape.
    # `detail` is PRESERVED verbatim so existing callers and tests keep working;
    # this is additive, not a reshape.

    _ERROR_CODES = {
        400: "bad_request", 401: "unauthorized", 403: "access_denied",
        404: "not_found", 409: "conflict", 413: "payload_too_large",
        422: "validation_failed", 429: "rate_limited", 500: "internal_error",
        503: "unavailable", 504: "upstream_timeout",
    }

    def _structured_error_response(request: Request, status: int, detail: Any) -> JSONResponse:
        return _json(
            {
                "error": _ERROR_CODES.get(status, "error"),
                "detail": detail,
                "request_id": getattr(request.state, "request_id", None) or str(uuid.uuid4()),
            },
            status,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_exc_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return _structured_error_response(request, exc.status_code, exc.detail)

    @app.exception_handler(RequestValidationError)
    async def _validation_exc_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Field/loc/msg only. pydantic's raw errors carry `input` (the caller's
        # value) and `ctx`; echoing those back is free reflection of whatever was
        # sent, which is worth avoiding on an authenticated data service.
        safe = [
            {"loc": list(e.get("loc", [])), "msg": e.get("msg", ""), "type": e.get("type", "")}
            for e in exc.errors()
        ]
        return _structured_error_response(request, 422, safe)

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        # The page carries its own token so UI fetches authenticate without
        # relying on 127.0.0.1 being implicitly trusted.
        return templates.TemplateResponse(
            request=request, name="index.html",
            context={"drivescan_token": ui_session_token()},
        )

    @app.post("/api/scan/start", status_code=202)
    async def start_scan(body: ScanStartRequest) -> JSONResponse:
        for path in body.paths:
            ok, reason = validate_scan_path(path)
            if not ok:
                return _json(
                    {"error": "path_rejected", "path_id": "redacted", "reason": reason}, 400
                )

        running = [scan_id for scan_id, task in active_tasks.items() if not task.done()]
        if not running:
            persisted_running = _oldest_running_scan_id(db)
            if persisted_running is not None:
                running = [persisted_running]
        if running:
            return _json(
                {
                    "error": "scan_already_running",
                    "detail": "only one active scan is allowed",
                    "scan_id": running[0],
                },
                409,
            )

        scan_id = db.create_scan(drives=body.paths, profile=body.profile)
        orchestrator = __import__("scanner").IntelligenceScanOrchestrator(ScanConfig(), db=db)
        loop = asyncio.get_running_loop()

        def progress_callback(progress: ScanProgress) -> None:
            loop.create_task(ws_manager.broadcast(progress.model_dump()))

        orchestrator.add_progress_callback(progress_callback)

        async def run_owned_scan() -> None:
            try:
                await orchestrator.run_scan(body.paths, body.profile, scan_id=scan_id)
            finally:
                active_tasks.pop(scan_id, None)

        active_tasks[scan_id] = asyncio.create_task(run_owned_scan(), name=f"drivescan-{scan_id}")
        return _json(
            {
                "status": "accepted",
                "scan_id": scan_id,
                "run_id": f"drivescan-{scan_id}",
                "profile": body.profile,
                "normalized_roots": [redact_path(path)["display_path"] for path in body.paths
                                     if is_public_inventory_path(path)],
                "status_url": f"/api/scans/{scan_id}/status",
                "stages_url": f"/api/scans/{scan_id}/stages",
                "accepted_at": _now_iso(),
            },
            202,
        )

    @app.get("/api/scan/status")
    async def scan_status() -> JSONResponse:
        scans = db.list_scans(limit=1)
        if not scans:
            return _json({"status": "no_scans"})
        return _json(public_scan_record(scans[0]))

    @app.get("/api/scans/latest")
    async def latest_scan() -> JSONResponse:
        scan = db.latest_completed_scan()
        if not scan:
            raise HTTPException(404, "No completed scans found")
        return _json(public_scan_record(scan))

    @app.get("/api/scans/{scan_id}/status")
    async def specific_scan_status(scan_id: int) -> JSONResponse:
        scan = db.get_scan(scan_id)
        if not scan:
            raise HTTPException(404, "Scan not found")
        return _json({**public_scan_record(scan), "stages": db.get_scan_stages(scan_id)})

    @app.get("/api/scans/{scan_id}/stages")
    async def scan_stages(scan_id: int) -> JSONResponse:
        if not db.get_scan(scan_id):
            raise HTTPException(404, "Scan not found")
        return _json({"scan_id": scan_id, "stages": db.get_scan_stages(scan_id)})

    @app.post("/api/scans/{scan_id}/cancel")
    async def cancel_scan(scan_id: int, body: ScanCancelRequest) -> JSONResponse:
        task = active_tasks.get(scan_id)
        if task is None or task.done():
            return _json({"error": "scan_not_active", "detail": "scan is not active"}, 409)
        task.cancel(body.reason)
        db.cancel_scan(scan_id)
        _audit_action(scan_id, "scan", "cancelled", body.reason, 0)
        return _json({"status": "cancellation_requested", "scan_id": scan_id})

    @app.get("/api/scan/{scan_id}/results")
    async def scan_results(scan_id: int) -> JSONResponse:
        summary = db.get_scan_summary(scan_id)
        if not summary:
            raise HTTPException(404, "Scan not found")
        return _json({**public_scan_record(summary), "stages": db.get_scan_stages(scan_id)})

    @app.get("/api/files")
    async def list_files(
        scan_id: int | None = None,
        domain: str | None = None,
        extension: str | None = None,
        min_score: float | None = None,
        search: str | None = None,
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        del min_score  # reserved for a versioned score-filter contract
        sid = resolve_scan_id(scan_id)
        if sid is None:
            return _json({"scan_id": None, "files": [], "count": 0})
        if search:
            rows = db.search_files(search, limit=limit)
            items = []
            for row in rows:
                record = db.get_file(int(row.get("id", 0))) if isinstance(row, dict) else None
                if record and record.scan_id == sid:
                    items.append({"file": public_file_record(record), "score": None})
        else:
            files = db.list_files(
                scan_id=sid, extension=extension, domain=domain, limit=limit, offset=offset
            )
            items = []
            for file in files:
                score = db.get_score(file.id or 0, sid)
                items.append(
                    {
                        "file": public_file_record(file),
                        "score": score.model_dump() if score and score.scan_id == sid else None,
                    }
                )
        return _json({"scan_id": sid, "files": items, "count": len(items)})

    @app.get("/api/files/{file_id}")
    async def get_file_detail(
        file_id: int, scan_id: int | None = None, limit: int = Query(default=1000, ge=1, le=1000)
    ) -> JSONResponse:
        sid = resolve_scan_id(scan_id)
        file = db.get_file(file_id)
        if not file or sid is None:
            raise HTTPException(404, "File not found")
        observed_ids = {item.id for item in db.list_files(scan_id=sid, limit=100000)}
        if file_id not in observed_ids:
            raise HTTPException(404, "File not found")
        score = db.get_score(file_id, sid)
        return _json(
            {
                "scan_id": sid,
                "file": public_file_record(file),
                "score": score.model_dump() if score and score.scan_id == sid else None,
                "classifications": [
                    c.model_dump() for c in db.get_classifications(file_id, scan_id=sid, limit=limit)
                ],
                "relationships": [
                    r.model_dump() for r in db.get_file_relationships(file_id, scan_id=sid, limit=limit)
                ],
            }
        )

    @app.get("/api/domains")
    async def list_domains(scan_id: int | None = None) -> JSONResponse:
        sid = resolve_scan_id(scan_id)
        stats = db.get_domain_stats(sid) if sid else []
        return _json(
            {
                "scan_id": sid,
                "domains": [item.model_dump() for item in stats],
                "total_domains": len(stats),
            }
        )

    @app.get("/api/functions")
    async def list_functions(
        scan_id: int | None = None,
        limit: int = Query(default=500, ge=1, le=1000),
        min_quality: int | None = Query(default=None, ge=0, le=100),
    ) -> JSONResponse:
        """Read-only code-intelligence: the AST-extracted function/reuse library.

        Advisory only — no filesystem access, no extraction, nothing destructive.
        Every record is path-redacted through the same contract as file findings.

        The library is a cross-scan deduplicated corpus (``copy_count`` accumulates
        across scans), so this returns the whole catalogued corpus rather than a
        single scan's delta. ``scan_id`` is accepted as informational context and
        echoed back for audit; it does not restrict the corpus. When a scan touched
        no code files the corpus can still be non-empty from prior scans.
        """
        del min_quality  # accepted for a future versioned quality-floor contract
        rows = db.list_functions(scan_id=None, limit=limit)
        functions = [public_function_record(row) for row in rows]
        return _json(
            {
                "scan_id": scan_id if scan_id is not None else resolve_scan_id(None),
                "functions": functions,
                "count": len(functions),
                "total": db.count_functions(None),
            }
        )

    @app.post("/api/databases")
    async def list_databases(body: DatabasesQueryRequest | None = Body(default=None)) -> JSONResponse:
        """Read-only database discovery: database files + connection references.

        Tier-2. Advisory only — no filesystem access, no database opening at this
        boundary, nothing destructive; it reads only what prior scans persisted.
        This is a reconnaissance-grade map (where data + credentials live), so it
        is gated above tier-0 even though it never mutates.

        Two inventories cross the boundary, both fully redacted:
          • ``databases`` — discovered database FILES with STRUCTURE ONLY for
            SQLite (table/column names, row COUNTS, page geometry). Row VALUES are
            never read or surfaced.
          • ``connections`` — connection strings / DSNs found in code and config,
            with the username/password ALWAYS scrubbed
            (``postgres://[redacted]@host:5432/db``).

        Every raw ``file_path`` is replaced by an opaque path identity; protected
        and ``/personal/`` paths are flagged and rendered redacted.
        """
        query = body or DatabasesQueryRequest()
        db_rows = db.list_databases(limit=query.limit)
        cx_rows = db.list_db_connections(limit=query.limit)
        databases = [public_database_record(row) for row in db_rows]
        if not query.include_schema:
            for record in databases:
                record["schema"] = []
        connections = [public_connection_record(row) for row in cx_rows]
        return _json(
            {
                "scan_id": query.scan_id
                if query.scan_id is not None
                else resolve_scan_id(None),
                "databases": databases,
                "connections": connections,
                "database_count": len(databases),
                "connection_count": len(connections),
                "database_total": db.count_databases(),
                "connection_total": db.count_db_connections(),
            }
        )

    @app.get("/api/duplicates")
    async def list_duplicates(scan_id: int | None = None) -> JSONResponse:
        sid = resolve_scan_id(scan_id)
        clusters = db.get_duplicate_clusters(scan_id=sid) if sid else []
        return _json(
            {
                "scan_id": sid,
                "clusters": clusters,
                "total_clusters": len(clusters),
                "total_wasted_bytes": sum(item.get("total_wasted_bytes") or 0 for item in clusters),
            }
        )

    @app.get("/api/recommendations")
    async def list_recommendations(scan_id: int | None = None) -> JSONResponse:
        sid = resolve_scan_id(scan_id)
        recs = db.get_recommendations(sid) if sid else []
        return _json(
            {
                "scan_id": sid,
                "recommendations": [rec.model_dump() for rec in recs],
                "total": len(recs),
            }
        )

    @app.post("/api/recommendations/{rec_id}/execute")
    async def execute_recommendation(
        rec_id: int,
        body: dict[str, Any] | None = Body(default=None),
    ) -> JSONResponse:
        def refuse(reason: str, category: str | None = None, path_count: int = 0) -> JSONResponse:
            _audit_action(rec_id, category, "refused", reason, path_count)
            return _json({"error": "action_disabled", "reason": reason}, 403)

        if os.environ.get("DRIVESCAN_ALLOW_FILE_ACTIONS") != "1":
            return refuse("file actions are disabled by policy")
        try:
            confirmation = RecommendationExecuteRequest.model_validate(body or {})
        except ValidationError:
            return refuse("missing, invalid, or unexpected confirmation fields")
        if confirmation.confirm != rec_id:
            return refuse("confirmation does not match recommendation")
        rec = db.get_recommendation(rec_id)
        if rec is None:
            raise HTTPException(404, "Recommendation not found")
        paths = _affected_paths(db, rec)
        for path in paths:
            ok, _ = validate_scan_path(path)
            if not ok or not is_public_inventory_path(path):
                return refuse("affected path rejected", rec.category, len(paths))
        if rec.category == "delete":
            moved = _quarantine_files(paths, rec.scan_id)
            if len(moved) != len(paths) or not moved:
                _audit_action(
                    rec_id, rec.category, "partial_failure", "quarantine incomplete", len(paths)
                )
                return _json(
                    {"error": "quarantine_incomplete", "moved": len(moved), "expected": len(paths)},
                    409,
                )
            db.update_recommendation_status(rec_id, "executed")
            _audit_action(rec_id, rec.category, "executed", "all files quarantined", len(paths))
            return _json({"status": "executed", "id": rec_id, "quarantined": len(moved)})
        db.update_recommendation_status(rec_id, "executed")
        _audit_action(rec_id, rec.category, "executed", "status updated", len(paths))
        return _json({"status": "executed", "id": rec_id})

    @app.get("/api/proposals")
    async def list_proposals(
        request: Request,
        scan_id: int | None = None,
        kind: str | None = Query(default=None, pattern="^(completion|new_build)$"),
        limit: int = Query(default=100, ge=1, le=1000),
    ) -> JSONResponse:
        allowed_query = {"scan_id", "kind", "limit"}
        unknown_query = set(request.query_params) - allowed_query
        if unknown_query:
            return _json(
                {
                    "error": "unknown_query_parameter",
                    "detail": f"unsupported query parameters: {', '.join(sorted(unknown_query))}",
                },
                400,
            )
        sid = resolve_scan_id(scan_id)
        proposals = db.get_proposals(scan_id=sid, kind=kind, limit=limit) if sid else []
        public = [public_proposal(item) for item in proposals]
        return _json(
            {
                "scan_id": sid,
                "kind": kind,
                "proposals": public,
                "count": len(public),
                "completion": sum(1 for item in public if item.get("kind") == "completion"),
                "new_build": sum(1 for item in public if item.get("kind") == "new_build"),
                "queue_supported": False,
            }
        )

    @app.get("/api/scan/{scan_id}/proposals")
    async def scan_proposals(
        scan_id: int,
        kind: str | None = Query(default=None, pattern="^(completion|new_build)$"),
        limit: int = Query(default=100, ge=1, le=1000),
    ) -> JSONResponse:
        proposals = [
            public_proposal(item)
            for item in db.get_proposals(scan_id=scan_id, kind=kind, limit=limit)
        ]
        return _json(
            {
                "scan_id": scan_id,
                "proposals": proposals,
                "count": len(proposals),
                "completion": sum(1 for item in proposals if item.get("kind") == "completion"),
                "new_build": sum(1 for item in proposals if item.get("kind") == "new_build"),
            }
        )

    @app.get("/api/storage/summary")
    async def storage_summary(scan_id: int | None = None) -> JSONResponse:
        sid = resolve_scan_id(scan_id)
        scan = db.get_scan(sid) if sid else None
        if not scan:
            return _json({"scan_id": None, "drives": [], "health_source": "filesystem_only"})
        try:
            roots = json.loads(scan.drives) if isinstance(scan.drives, str) else scan.drives
        except json.JSONDecodeError:
            roots = []
        seen: set[str] = set()
        drives: list[dict[str, Any]] = []
        for raw_root in roots:
            if not is_public_inventory_path(str(raw_root)):
                continue
            anchor = Path(str(raw_root)).anchor
            label = redact_path(str(raw_root))["drive"] or "[volume]"
            key = anchor.casefold()
            if key in seen:
                continue
            seen.add(key)
            if not anchor or anchor.startswith(("\\\\", "//")):
                drives.append({"drive": label, "state": "unavailable", "health": "unknown"})
                continue
            try:
                usage = shutil.disk_usage(anchor)
            except OSError:
                drives.append({"drive": label, "state": "unavailable", "health": "unknown"})
                continue
            used_percent = round((usage.used / usage.total) * 100, 1) if usage.total else 0.0
            state = (
                "critical"
                if used_percent >= 95
                else "warning"
                if used_percent >= 85
                else "available"
            )
            drives.append(
                {
                    "drive": label,
                    "total_bytes": usage.total,
                    "used_bytes": usage.used,
                    "free_bytes": usage.free,
                    "used_percent": used_percent,
                    "state": state,
                    "health": "unknown",
                    "health_reason": "SMART/device health is not collected by this service",
                }
            )
        return _json({"scan_id": sid, "drives": drives, "health_source": "filesystem_capacity"})

    @app.get("/api/scores/distribution")
    async def score_distribution(
        scan_id: int | None = None, dimension: str = "overall_score"
    ) -> JSONResponse:
        sid = resolve_scan_id(scan_id)
        return _json(
            {
                "scan_id": sid,
                "dimension": dimension,
                "buckets": db.get_score_distribution(dimension=dimension, scan_id=sid)
                if sid
                else [],
            }
        )

    @app.get("/api/scores/top")
    async def top_scores(
        scan_id: int | None = None,
        dimension: str = "overall_score",
        limit: int = Query(default=20, ge=1, le=1000),
    ) -> JSONResponse:
        sid = resolve_scan_id(scan_id)
        rows = db.get_top_scores(dimension=dimension, limit=limit, scan_id=sid) if sid else []
        for row in rows:
            if "path" in row:
                row.update(public_file_record(row))
                row.pop("path", None)
        return _json({"scan_id": sid, "files": rows})

    @app.get("/api/scores/risk")
    async def high_risk_files(scan_id: int | None = None, min_risk: float = 50.0) -> JSONResponse:
        sid = resolve_scan_id(scan_id)
        rows = db.get_high_risk_files(threshold=min_risk, scan_id=sid) if sid else []
        for row in rows:
            if "path" in row:
                row.update(public_file_record(row))
                row.pop("path", None)
        return _json({"scan_id": sid, "files": rows})

    @app.get("/api/export/report")
    async def export_report(scan_id: int | None = None) -> JSONResponse:
        sid = resolve_scan_id(scan_id)
        if not sid:
            raise HTTPException(404, "No completed scans found")
        summary = db.get_scan_summary(sid)
        return _json(
            {
                "report_version": "2.1",
                "scan_summary": public_scan_record(summary) if summary else None,
                "domain_stats": [item.model_dump() for item in db.get_domain_stats(sid)],
                "recommendations": [item.model_dump() for item in db.get_recommendations(sid)],
                "high_risk_files": [],
                "stages": db.get_scan_stages(sid),
            }
        )

    @app.get("/api/timeline")
    async def timeline() -> JSONResponse:
        return _json({"scans": [public_scan_record(scan) for scan in db.list_scans(limit=20)]})

    @app.get("/health")
    async def health() -> JSONResponse:
        try:
            scans = db.list_scans(limit=1)
            total_scans = db.count_scans()
            latest = scans[0] if scans else None
            database_state = "healthy"
        except Exception as exc:
            logger.opt(exception=exc).error("Health check database access failed")
            return _json(
                {
                    "status": "degraded",
                    "version": "2.2.0",
                    "subsystems": {"database": "failed", "api": "healthy"},
                    "error": "database_unavailable",
                }
            )
        active = [scan_id for scan_id, task in active_tasks.items() if not task.done()]
        latest_status = latest.status if latest else "none"
        status = "degraded" if latest_status in {"failed", "degraded"} else "healthy"
        return _json(
            {
                "status": status,
                "version": "2.2.0",
                "database": db.db_path.name,
                "total_scans": total_scans,
                "latest_scan": public_scan_record(latest) if latest else None,
                "active_scan_ids": active,
                "subsystems": {
                    "api": "healthy",
                    "database": database_state,
                    "scanner": "busy" if active else "idle",
                    "classification_engine": "configured"
                    if os.environ.get("DRIVESCAN_ENGINE_URL")
                    else "not_configured",
                    "file_actions": "enabled"
                    if os.environ.get("DRIVESCAN_ALLOW_FILE_ACTIONS") == "1"
                    else "disabled",
                },
            }
        )

    @app.websocket("/api/ws/scan")
    async def ws_scan_progress(websocket: WebSocket) -> None:
        # A browser WebSocket cannot send custom headers, so the query
        # parameter is the only way the UI can present a token. Without this,
        # dropping implicit loopback trust closes the socket 4403 and silently
        # kills live scan progress in the dashboard.
        _ws_token = (_token_from_headers(websocket.headers)
                     or websocket.query_params.get("token", ""))
        if enforce and not authorized_client(
            websocket.client.host if websocket.client else None,
            _ws_token,
        ):
            await websocket.close(code=4403, reason="access denied")
            return
        await ws_manager.connect(websocket)
        try:
            while True:
                data = await websocket.receive_text()
                if data == "ping":
                    await websocket.send_json({"api_version": API_VERSION, "type": "pong"})
        except WebSocketDisconnect:
            ws_manager.disconnect(websocket)

    return app


app = create_app()
