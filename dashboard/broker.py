"""Loopback relay in front of the scanner.

The relay is the only thing that holds the scanner's service token. It

* forwards only the routes listed in ``contracts/sdk_capability_schemas.json``;
* requires its own bearer token on every route except ``/health``;
* requires a Tier-2 signature (:mod:`dashboard.tier2`) where the route needs one,
  checked here rather than taken from anything the caller asserts;
* binds to, and talks to, loopback addresses only.

Run: ``python -m dashboard.broker`` with ``DRIVESCAN_BROKER_TOKEN`` and
``DRIVESCAN_SERVICE_TOKEN`` set.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from loguru import logger

from dashboard import tier2
from dashboard.security import max_request_bytes, service_token

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts" / "sdk_capability_schemas.json"
DEFAULT_UPSTREAM = "http://127.0.0.1:8460"
DEFAULT_PORT = 8461
MIN_TOKEN_LENGTH = 32
UPSTREAM_TIMEOUT_SECONDS = 60
_SAFE_PATH = re.compile(r"/[A-Za-z0-9_/-]*")


def _routes() -> list[tuple[str, re.Pattern[str]]]:
    capabilities = json.loads(CONTRACTS.read_text(encoding="utf-8"))["capabilities"]
    routes = []
    for capability in capabilities.values():
        pattern = re.sub(r"\\\{[a-z_]+\\\}", "[0-9A-Za-z_-]+", re.escape(capability["path"]))
        routes.append((capability["method"], re.compile(pattern)))
    return routes


def broker_token() -> str:
    token = os.environ.get("DRIVESCAN_BROKER_TOKEN", "").strip()
    return token if len(token) >= MIN_TOKEN_LENGTH else ""


def require_loopback(host: str) -> str:
    """Return ``host`` if it names this machine only, otherwise refuse to start."""
    if host == "localhost":
        return host
    try:
        if ipaddress.ip_address(host).is_loopback:
            return host
    except ValueError:
        pass
    raise ValueError(f"loopback address required, got {host!r}")


def _error(status: int, code: str) -> JSONResponse:
    return JSONResponse({"error": code}, status_code=status)


def create_broker(upstream: str | None = None) -> FastAPI:
    base = (upstream or os.environ.get("DRIVESCAN_BROKER_UPSTREAM", DEFAULT_UPSTREAM)).rstrip("/")
    parts = urlsplit(base)
    if parts.scheme != "http" or parts.username or parts.path:
        raise ValueError("upstream must be a plain http://host:port origin")
    require_loopback(parts.hostname or "")
    routes = _routes()
    verifier = tier2.Verifier()
    app = FastAPI(title="Drive Scanner broker", docs_url=None, redoc_url=None, openapi_url=None)

    @app.api_route("/{_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
    async def relay(request: Request, _path: str) -> Any:
        method, path = request.method, request.url.path
        query = request.url.query
        if path != "/health":
            expected = broker_token()
            header = request.headers.get("authorization", "")
            supplied = header[7:].strip() if header.lower().startswith("bearer ") else ""
            if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
                return _error(401, "unauthorized")
        # Percent-escapes and dot segments are refused so both ends read the same path.
        raw_path = request.scope.get("raw_path", b"").decode("latin-1").split("?")[0]
        if raw_path != path or not _SAFE_PATH.fullmatch(path) or "//" in path:
            return _error(404, "not_found")
        if not any(method == verb and pattern.fullmatch(path) for verb, pattern in routes):
            return _error(404, "not_found")
        upstream_token = service_token()
        if not upstream_token:
            return _error(503, "scanner_token_not_configured")

        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > max_request_bytes():
                return _error(413, "request_too_large")
        # Nothing the caller sent about identity or tier is passed on.
        headers = {"x-drivescan-token": upstream_token}
        for name in ("content-type", "accept", "x-request-id"):
            if name in request.headers:
                headers[name] = request.headers[name]
        if tier2.is_tier2(method, path):
            problem = verifier.problem(tier2.tier2_key(), request.headers, method, path, query, bytes(body))
            if problem:
                logger.warning("broker refused tier-2 {} {}: {}", method, path, problem)
                return _error(403, "tier2_signature_required")
            # The scanner checks the same proof again with its own nonce table.
            headers.update({name: request.headers[name] for name in tier2.SIGNATURE_HEADERS})

        url = f"{base}{path}" + (f"?{query}" if query else "")
        timeout = aiohttp.ClientTimeout(total=UPSTREAM_TIMEOUT_SECONDS)
        try:
            async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
                async with session.request(
                    method, url, data=bytes(body) or None, headers=headers, allow_redirects=False
                ) as reply:
                    content = await reply.read()
                    status = reply.status
                    media_type = reply.headers.get("content-type", "application/json")
        except (aiohttp.ClientError, TimeoutError):
            return _error(502, "scanner_unreachable")
        if 300 <= status < 400:
            return _error(502, "scanner_redirect_refused")
        return Response(content, status_code=status, media_type=media_type)

    return app


def main() -> int:
    import uvicorn

    host = require_loopback(os.environ.get("DRIVESCAN_BROKER_HOST", "127.0.0.1"))
    port = int(os.environ.get("DRIVESCAN_BROKER_PORT", str(DEFAULT_PORT)))
    if not broker_token() or not service_token():
        logger.error(
            "DRIVESCAN_BROKER_TOKEN (at least {} characters) and DRIVESCAN_SERVICE_TOKEN are required",
            MIN_TOKEN_LENGTH,
        )
        return 2
    uvicorn.run(create_broker(), host=host, port=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
