"""Tests for the read-only code-intelligence endpoint (`echo.drivescan.functions`).

Covers the `/api/functions` route that surfaces the AST-extracted function/reuse
library. The endpoint is advisory and read-only: it never touches the filesystem
and every record is path-redacted through the same boundary contract as file
findings — the raw ``file_path`` must never leave the service.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dashboard.server import create_app
from storage.db import IntelligenceDB


def _client(app) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("DRIVESCAN_ALLOW_FILE_ACTIONS", raising=False)
    return create_app(db_path=tmp_path / "functions.db")


def _seed_function(
    db: IntelligenceDB,
    scan_id: int,
    *,
    name: str,
    raw_path: str,
    body_hash: str,
    quality: int = 80,
) -> None:
    """Insert one library function row via the governed store path."""
    db.store_library_batch(
        scan_id,
        {
            "functions": [
                {
                    "name": name,
                    "language": "python",
                    "signature": f"def {name}(x: int) -> int",
                    "docstring": "does a thing",
                    "body": f"def {name}(x):\n    return x",
                    "body_hash": body_hash,
                    "file_path": raw_path,
                    "line_number": 3,
                    "is_async": False,
                    "quality_score": quality,
                    "patterns": ["factory"],
                    "arg_count": 1,
                }
            ]
        },
    )


def test_functions_endpoint_returns_redacted_corpus(app):
    db = app.state.db
    scan_id = db.create_scan(["C:/code/proj"], "INTELLIGENCE")
    _seed_function(
        db, scan_id, name="build_widget", raw_path="C:/code/proj/factory.py", body_hash="h1", quality=90
    )
    _seed_function(
        db,
        scan_id,
        name="load_secret",
        raw_path="C:/Users/bobmc/personal/secrets.py",
        body_hash="h2",
        quality=40,
    )
    db.complete_scan(scan_id, 2, 200, 2, 0, 0.2, status="completed")

    with _client(app) as client:
        resp = client.get("/api/functions")
    assert resp.status_code == 200
    body = resp.json()
    assert body["api_version"] == "2.1"
    assert body["count"] == 2
    assert body["total"] == 2
    assert {fn["name"] for fn in body["functions"]} == {"build_widget", "load_secret"}
    # Highest quality first.
    assert body["functions"][0]["name"] == "build_widget"

    required = {
        "name", "type", "language", "signature", "line_number", "is_async",
        "quality_score", "patterns", "copies", "path_id", "display_path",
        "drive", "protected",
    }
    for fn in body["functions"]:
        assert required.issubset(fn.keys())
        assert fn["type"] == "function"
        # The raw filesystem path never leaves the boundary.
        assert "file_path" not in fn
        assert fn["display_path"].startswith(("…", "[protected]")) or "\\" not in fn["display_path"]

    # A personal path is flagged protected and its raw form never appears.
    protected = next(fn for fn in body["functions"] if fn["name"] == "load_secret")
    assert protected["protected"] is True
    assert "secrets.py" in protected["display_path"]
    assert "Users" not in json.dumps(body)
    assert "bobmc" not in json.dumps(body)


def test_functions_endpoint_empty_when_no_corpus(app):
    with _client(app) as client:
        resp = client.get("/api/functions")
    assert resp.status_code == 200
    body = resp.json()
    assert body["functions"] == []
    assert body["count"] == 0
    assert body["total"] == 0


def test_functions_endpoint_respects_limit(app):
    db = app.state.db
    scan_id = db.create_scan(["C:/code/proj"], "INTELLIGENCE")
    for index in range(5):
        _seed_function(
            db,
            scan_id,
            name=f"fn_{index}",
            raw_path=f"C:/code/proj/mod_{index}.py",
            body_hash=f"hash_{index}",
            quality=50 + index,
        )
    db.complete_scan(scan_id, 5, 500, 5, 0, 0.5, status="completed")

    with _client(app) as client:
        resp = client.get("/api/functions", params={"limit": 2})
    body = resp.json()
    assert body["count"] == 2
    assert body["total"] == 5


def test_functions_endpoint_scan_id_is_informational(app):
    """An explicit scan_id is echoed for audit but never restricts the corpus."""
    db = app.state.db
    scan_id = db.create_scan(["C:/code/proj"], "INTELLIGENCE")
    _seed_function(db, scan_id, name="alpha", raw_path="C:/code/proj/a.py", body_hash="ha")
    db.complete_scan(scan_id, 1, 100, 1, 0, 0.1, status="completed")

    with _client(app) as client:
        resp = client.get("/api/functions", params={"scan_id": 999})
    body = resp.json()
    assert body["scan_id"] == 999
    assert body["count"] == 1
    assert body["functions"][0]["name"] == "alpha"
