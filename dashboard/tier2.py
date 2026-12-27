"""Server-side proof for Tier-2 scanner requests.

A caller's claim about its tier is never trusted. A Tier-2 request must carry an
HMAC-SHA256 over the method, path, query string, body, timestamp and a one-time
nonce, made with a key only the signing side and this service hold
(``DRIVESCAN_TIER2_HMAC_KEY``).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections.abc import Mapping

TIMESTAMP_HEADER = "x-drivescan-timestamp"
NONCE_HEADER = "x-drivescan-nonce"
SIGNATURE_HEADER = "x-drivescan-signature"
SIGNATURE_HEADERS = (TIMESTAMP_HEADER, NONCE_HEADER, SIGNATURE_HEADER)
MAX_SKEW_SECONDS = 60
MIN_KEY_BYTES = 32
_NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}")
_TIER2_ROUTES = (
    ("POST", re.compile(r"/api/databases")),
    ("POST", re.compile(r"/api/secrets")),
    ("POST", re.compile(r"/api/recommendations/[^/]+/execute")),
)


def tier2_key() -> bytes:
    """The key to sign with, or empty when it is unset or too short to use.

    An empty result is not a reason to skip the check. ``tier2_required`` is
    that decision: a short configured key must fail closed.
    """
    key = os.environ.get("DRIVESCAN_TIER2_HMAC_KEY", "").strip().encode()
    return key if len(key) >= MIN_KEY_BYTES else b""


def tier2_required() -> bool:
    """True when a signing key is set, including one too short to sign with."""
    return bool(os.environ.get("DRIVESCAN_TIER2_HMAC_KEY", "").strip())


def is_tier2(method: str, path: str) -> bool:
    """Whether this request needs a signature. A trailing slash does not change the answer."""
    normalized = path.rstrip("/") or "/"
    return any(method.upper() == verb and pattern.fullmatch(normalized) for verb, pattern in _TIER2_ROUTES)


def _signature(key: bytes, method: str, path: str, query: str, body: bytes, timestamp: str, nonce: str) -> str:
    message = "\n".join(
        [method.upper(), path, query, hashlib.sha256(body).hexdigest(), timestamp, nonce]
    ).encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def sign(
    key: bytes, method: str, path: str, query: str = "", body: bytes = b"",
    *, now: float | None = None, nonce: str | None = None,
) -> dict[str, str]:
    """Headers that prove one request."""
    timestamp = str(int(time.time() if now is None else now))
    nonce = nonce or secrets.token_urlsafe(18)
    return {
        TIMESTAMP_HEADER: timestamp,
        NONCE_HEADER: nonce,
        SIGNATURE_HEADER: _signature(key, method, path, query, body, timestamp, nonce),
    }


class Verifier:
    """Checks signatures and refuses a nonce a second time. State is per process."""

    def __init__(self, max_nonces: int = 10_000) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._max_nonces = max_nonces

    def problem(
        self, key: bytes, headers: Mapping[str, str], method: str, path: str,
        query: str, body: bytes, *, now: float | None = None,
    ) -> str | None:
        """None when the request is proven, otherwise a short reason for the log."""
        if not key:
            return "no_signing_key"
        timestamp = headers.get(TIMESTAMP_HEADER, "")
        nonce = headers.get(NONCE_HEADER, "")
        supplied = headers.get(SIGNATURE_HEADER, "")
        if not (timestamp.isascii() and timestamp.isdigit() and _NONCE.fullmatch(nonce) and supplied):
            return "missing_or_malformed"
        current = time.time() if now is None else now
        if abs(current - int(timestamp)) > MAX_SKEW_SECONDS:
            return "stale"
        expected = _signature(key, method, path, query, body, timestamp, nonce)
        if not hmac.compare_digest(expected.encode(), supplied.encode()):
            return "bad_signature"
        # Only a genuine request may use up a nonce, so strangers cannot fill the table.
        with self._lock:
            self._seen = {n: expiry for n, expiry in self._seen.items() if expiry > current}
            if nonce in self._seen:
                return "replayed"
            if len(self._seen) >= self._max_nonces:
                return "nonce_table_full"
            self._seen[nonce] = current + 2 * MAX_SKEW_SECONDS
        return None
