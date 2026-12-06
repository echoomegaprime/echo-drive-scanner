"""Every error crossing the boundary carries a code and a correlation id.

The middleware already emitted {api_version, error, detail, request_id} for
access denials and rate limits. Route-level failures did not — they returned bare
FastAPI {"detail": "File not found"}, with no error code and no correlation id,
so a support question ("I got an error at 14:02") could not be tied to a log
line.

`detail` is preserved verbatim, so this is additive: existing callers and the
799 pre-existing tests keep working unchanged.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client(tmp_path_factory: pytest.TempPathFactory) -> TestClient:
    from dashboard.server import create_app

    return TestClient(create_app(tmp_path_factory.mktemp("errs") / "e.db"))


def test_route_404_is_structured(client: TestClient) -> None:
    resp = client.get("/api/files/999999")
    assert resp.status_code == 404
    body = resp.json()
    assert body["error"] == "not_found"
    assert body["request_id"]
    assert body["detail"], "detail must survive — callers depend on it"


def test_unknown_path_is_structured(client: TestClient) -> None:
    body = client.get("/api/nonexistent").json()
    assert body["error"] == "not_found"
    assert body["request_id"]


def test_validation_error_is_structured(client: TestClient) -> None:
    resp = client.get("/api/files", params={"limit": 99999})
    assert resp.status_code == 422
    body = resp.json()
    assert body["error"] == "validation_failed"
    assert body["request_id"]
    assert isinstance(body["detail"], list) and body["detail"]
    assert {"loc", "msg", "type"} >= set(body["detail"][0])


def test_validation_error_does_not_echo_caller_input(client: TestClient) -> None:
    """pydantic's raw errors carry `input` and `ctx`.

    Reflecting the caller's own value back is free reflection on an
    authenticated data service, and `ctx` exposes internal constraint wiring.
    Neither adds anything a client cannot already infer from loc+msg.
    """
    import json

    raw = json.dumps(client.get("/api/files", params={"limit": 99999}).json())
    assert "99999" not in raw, "response echoed the caller's input back"
    assert "ctx" not in raw, "response leaked pydantic constraint context"


def test_correlation_id_is_honoured_when_supplied(client: TestClient) -> None:
    """A caller-supplied x-request-id must survive into the error body.

    Otherwise the id in the client's log and the id in ours never match, which
    defeats the point of having one.
    """
    body = client.get(
        "/api/files/999999", headers={"x-request-id": "trace-me-1234"}
    ).json()
    assert body["request_id"] == "trace-me-1234"
