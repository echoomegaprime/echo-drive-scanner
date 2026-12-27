"""Read caps are rate limited; the page, assets and health probe are not.

A populated scan index is a searchable map of every function and file on a drive.
Authentication now gates *who* may ask; this bounds *how fast* they can drain it.

The limit is deliberately generous (300/min default). The failure mode of setting
it too low is invisible and awful — the operator's dashboard half-loads, or
FORGE's 14 registered caps start intermittently 429ing — so these tests pin both
directions: that it triggers at all, and that it never touches the bootstrap
paths.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def app_factory(tmp_path, monkeypatch):
    def _make(limit: int):
        monkeypatch.setenv("DRIVESCAN_RATE_LIMIT_PER_MIN", str(limit))
        import importlib

        import dashboard.server as srv

        importlib.reload(srv)
        return srv.create_app(tmp_path / f"rl{limit}.db")

    return _make


def test_read_caps_are_limited(app_factory) -> None:
    client = TestClient(app_factory(5))
    codes = [client.get("/api/domains").status_code for _ in range(9)]
    assert 429 in codes, f"limiter never triggered: {codes}"
    first_429 = codes.index(429)
    assert first_429 >= 5, f"triggered too early at request {first_429}: {codes}"


def test_limited_response_carries_retry_after(app_factory) -> None:
    client = TestClient(app_factory(2))
    last = None
    for _ in range(6):
        last = client.get("/api/domains")
    assert last is not None and last.status_code == 429
    assert last.headers.get("Retry-After"), "429 without Retry-After is unactionable"
    assert last.json()["error"] == "rate_limited"


def test_bootstrap_paths_are_never_limited(app_factory) -> None:
    """The page must stay loadable even for a client that is being throttled.

    Limiting "/" would mean a burst of API calls locks the operator out of the
    UI entirely — including out of the page that carries the auth token.
    """
    client = TestClient(app_factory(2))
    for _ in range(8):
        client.get("/api/domains")  # burn the budget
    assert client.get("/").status_code == 200
    assert client.get("/health").status_code in (200, 403)  # never 429


def test_disabled_when_set_to_zero(app_factory) -> None:
    client = TestClient(app_factory(0))
    codes = [client.get("/api/domains").status_code for _ in range(12)]
    assert 429 not in codes, f"limiter fired while disabled: {codes}"
