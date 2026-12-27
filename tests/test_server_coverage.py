"""Endpoint-level coverage for dashboard.server.

Exercises app creation/lifespan, the security/observability middleware, the
exception handler, authorization + trusted-client boundaries, and every read
and mutation endpoint with isolated temporary databases. No real network is
used: the scanner orchestrator's ``run_scan`` is monkeypatched per test and the
quarantine root is redirected into ``tmp_path`` for file-action tests.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

import pytest
from starlette.websockets import WebSocketDisconnect

from tests.tier2_client import SignedTestClient as TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dashboard.server as server  # noqa: E402
from dashboard.server import SECURITY_HEADERS, create_app  # noqa: E402
from storage.db import IntelligenceDB  # noqa: E402
from storage.models import (  # noqa: E402
    DomainStats,
    DuplicateCluster,
    DuplicateMember,
    FileRecord,
    IntelligenceScore,
    Recommendation,
)

PROTECTED_TARGET = r"C:\Windows\Temp\protected.txt"


# Ã¢â€â‚¬Ã¢â€â‚¬ Helpers Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def make_client(app) -> TestClient:
    """TestClient that surfaces 500s as responses rather than re-raising."""
    return TestClient(app, raise_server_exceptions=False)


def make_file(
    db: IntelligenceDB,
    path: str,
    scan_id: int,
    *,
    size: int = 100,
    content: str | None = None,
) -> int:
    p = Path(path)
    record = FileRecord(
        path=str(p),
        filename=p.name,
        extension=p.suffix,
        size_bytes=size,
        drive=p.drive or str(p.anchor),
        parent_dir=str(p.parent),
        depth=len(p.parts),
        content_sample=content,
        scan_id=scan_id,
    )
    return db.upsert_file(record)


def seed_completed_scan(
    db: IntelligenceDB,
    root: Path,
    *,
    status: str = "completed",
    filename: str = "doc.txt",
) -> dict:
    """Seed one completed scan with a file, score, domain stat, recommendation."""
    scan_id = db.create_scan([str(root)], "INTEL_FAST")
    fpath = str(root / filename)
    file_id = make_file(db, fpath, scan_id, size=100, content="alpha keyword bravo")
    db.upsert_score(
        IntelligenceScore(
            file_id=file_id,
            scan_id=scan_id,
            overall_score=80.0,
            quality_score=70.0,
            importance_score=60.0,
            sensitivity_score=40.0,
            risk_score=60.0,
            primary_domain="PROG",
            scored_at="2026-07-16T00:00:00Z",
        )
    )
    db.upsert_domain_stats(
        DomainStats(
            scan_id=scan_id,
            domain="PROG",
            domain_label="Programming",
            file_count=1,
            total_size_bytes=100,
            avg_score=80.0,
        )
    )
    rec_id = db.insert_recommendation(
        Recommendation(
            scan_id=scan_id,
            category="archive",
            severity="low",
            title="Archive stale file",
            description="Evidence-backed archival recommendation.",
        )
    )
    db.complete_scan(scan_id, 1, 100, 1, 0, 0.1, status=status)
    return {"scan_id": scan_id, "file_id": file_id, "rec_id": rec_id, "path": fpath}


def insert_proposal(db: IntelligenceDB, scan_id: int, raw_path: str) -> None:
    with db._connect() as conn:
        conn.execute(
            """INSERT INTO project_proposals
               (scan_id, proposal_type, category, domain, title, summary, rationale,
                suggested_stack, suggested_name, effort_estimate, priority_score,
                source_files, existing_functions, existing_classes, capabilities,
                duplicate_functions, file_count, total_bytes, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                scan_id,
                "PROJECT",
                "PROMOTE_PARTIAL",
                "PROG",
                "Finish scanner helper",
                f"Proposal derived from {raw_path}",
                json.dumps([f"TODO marker in {raw_path}"]),
                json.dumps(["Python"]),
                "scanner-helper",
                "small",
                80.0,
                json.dumps([raw_path]),
                json.dumps([]),
                json.dumps([]),
                json.dumps([]),
                json.dumps([]),
                1,
                100,
                "2026-07-16T00:00:00Z",
            ),
        )
        conn.commit()


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("DRIVESCAN_ALLOW_FILE_ACTIONS", raising=False)
    return create_app(db_path=tmp_path / "server.db")


@pytest.fixture()
def client(app):
    with make_client(app) as c:
        yield c


# Ã¢â€â‚¬Ã¢â€â‚¬ App creation / lifespan Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_create_app_wires_state_and_disables_enforcement_for_custom_db(tmp_path):
    app = create_app(db_path=tmp_path / "state.db")
    assert app.title == "Intelligent Drive Scanner"
    assert isinstance(app.state.db, IntelligenceDB)
    assert app.state.active_tasks == {}
    assert app.state.enforce_access is False


def test_lifespan_startup_and_shutdown(app):
    with make_client(app) as c:
        assert c.get("/health").status_code == 200


def test_index_route_serves_html(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]


# Ã¢â€â‚¬Ã¢â€â‚¬ Middleware: security headers, request-id, boundaries Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_security_headers_and_request_id_on_every_response(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    for header in SECURITY_HEADERS:
        assert header in resp.headers, header
    assert resp.headers["X-Request-ID"]
    assert resp.json()["api_version"] == "2.1"


def test_client_supplied_request_id_is_echoed(client):
    resp = client.get("/health", headers={"X-Request-ID": "trace-123"})
    assert resp.headers["X-Request-ID"] == "trace-123"


def test_request_too_large_is_rejected(client):
    resp = client.get("/health", headers={"Content-Length": "9000000"})
    assert resp.status_code == 413
    assert resp.json()["error"] == "request_too_large"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_invalid_content_length_is_rejected(client):
    resp = client.get("/health", headers={"Content-Length": "not-a-number"})
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_content_length"


# Ã¢â€â‚¬Ã¢â€â‚¬ Exception handler / 500 mapping Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_unhandled_exception_is_redacted_500(tmp_path, monkeypatch):
    app = create_app(db_path=tmp_path / "boom.db")

    def explode(*_args, **_kwargs):
        raise RuntimeError("sensitive-internal-detail")

    monkeypatch.setattr(app.state.db, "list_scans", explode)
    with make_client(app) as c:
        resp = c.get("/api/timeline")
    assert resp.status_code == 500
    assert resp.json()["error"] == "internal_error"
    assert "sensitive-internal-detail" not in resp.text
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_http_exception_is_not_swallowed_as_500(client):
    resp = client.get("/api/files/999999")
    assert resp.status_code == 404


# Ã¢â€â‚¬Ã¢â€â‚¬ Authorization / trusted-client boundary Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_enforced_boundary_denies_untrusted_client(tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_TRUSTED_CLIENTS", "127.0.0.1,::1")
    monkeypatch.delenv("DRIVESCAN_SERVICE_TOKEN", raising=False)
    app = create_app(tmp_path / "deny.db", enforce_access=True)
    with make_client(app) as c:
        resp = c.get("/health")
    assert resp.status_code == 403
    body = resp.json()
    assert body["error"] == "access_denied"
    assert body["request_id"]
    assert resp.headers["Content-Security-Policy"]


def test_enforced_boundary_allows_trusted_client_host(tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_TRUSTED_CLIENTS", "testclient")
    app = create_app(tmp_path / "trust.db", enforce_access=True)
    with make_client(app) as c:
        resp = c.get("/health")
    assert resp.status_code == 200


def test_enforced_boundary_allows_service_token(tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_TRUSTED_CLIENTS", "127.0.0.1")
    monkeypatch.setenv("DRIVESCAN_SERVICE_TOKEN", "a-long-internal-service-token")
    app = create_app(tmp_path / "token.db", enforce_access=True)
    with make_client(app) as c:
        ok = c.get("/health", headers={"X-DriveScan-Token": "a-long-internal-service-token"})
        bearer = c.get("/health", headers={"Authorization": "Bearer a-long-internal-service-token"})
        bad = c.get("/health", headers={"X-DriveScan-Token": "wrong"})
    assert ok.status_code == 200
    assert bearer.status_code == 200
    assert bad.status_code == 403


# Ã¢â€â‚¬Ã¢â€â‚¬ Health Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_health_healthy_reports_subsystems(client):
    payload = client.get("/health").json()
    assert payload["status"] == "healthy"
    assert payload["version"] == "2.2.0"
    subs = payload["subsystems"]
    assert subs["api"] == "healthy"
    assert subs["database"] == "healthy"
    assert subs["scanner"] == "idle"
    assert subs["file_actions"] == "disabled"


def test_health_reports_exact_scan_count(app):
    db: IntelligenceDB = app.state.db
    for index in range(3):
        sid = db.create_scan([str(app.state.db.db_path.parent)], "INTEL_FAST")
        db.complete_scan(sid, index, 0, 0, 0, 0.1)
    with make_client(app) as c:
        payload = c.get("/health").json()
    assert payload["total_scans"] == 3


def test_health_degraded_when_latest_scan_failed(app):
    db: IntelligenceDB = app.state.db
    sid = db.create_scan([str(db.db_path.parent)], "INTEL_FAST")
    db.fail_scan(sid)
    with make_client(app) as c:
        payload = c.get("/health").json()
    assert payload["status"] == "degraded"


def test_health_degraded_when_database_unavailable(app, monkeypatch):
    def explode(*_a, **_k):
        raise RuntimeError("db down")

    monkeypatch.setattr(app.state.db, "list_scans", explode)
    with make_client(app) as c:
        payload = c.get("/health").json()
    assert payload["status"] == "degraded"
    assert payload["subsystems"]["database"] == "failed"
    assert payload["error"] == "database_unavailable"


def test_health_reports_enabled_file_actions(app, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_ALLOW_FILE_ACTIONS", "1")
    monkeypatch.setenv("DRIVESCAN_ENGINE_URL", "http://engine.internal")
    with make_client(app) as c:
        subs = c.get("/health").json()["subsystems"]
    assert subs["file_actions"] == "enabled"
    assert subs["classification_engine"] == "configured"


# Ã¢â€â‚¬Ã¢â€â‚¬ Status / scan lookup endpoints Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_scan_status_no_scans(client):
    assert client.get("/api/scan/status").json()["status"] == "no_scans"


def test_scan_status_returns_latest(app, tmp_path):
    seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        payload = c.get("/api/scan/status").json()
    assert payload["status"] == "completed"


def test_latest_scan_404_then_found(app, tmp_path):
    with make_client(app) as c:
        assert c.get("/api/scans/latest").status_code == 404
        seed_completed_scan(app.state.db, tmp_path)
        assert c.get("/api/scans/latest").status_code == 200


def test_specific_scan_status_404_and_found(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        assert c.get("/api/scans/999999/status").status_code == 404
        payload = c.get(f"/api/scans/{ids['scan_id']}/status").json()
    assert payload["id"] == ids["scan_id"]
    assert "stages" in payload


def test_scan_stages_404_and_found(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    app.state.db.record_stage(ids["scan_id"], "preflight", "passed", "ready")
    with make_client(app) as c:
        assert c.get("/api/scans/999999/stages").status_code == 404
        payload = c.get(f"/api/scans/{ids['scan_id']}/stages").json()
    assert payload["stages"][0]["stage"] == "preflight"


def test_scan_results_404_and_found(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        assert c.get("/api/scan/999999/results").status_code == 404
        payload = c.get(f"/api/scan/{ids['scan_id']}/results").json()
    assert payload["scan_id"] == ids["scan_id"]
    assert "stages" in payload


def test_export_report_404_then_found(app, tmp_path):
    with make_client(app) as c:
        assert c.get("/api/export/report").status_code == 404
        seed_completed_scan(app.state.db, tmp_path)
        payload = c.get("/api/export/report").json()
    assert payload["report_version"] == "2.1"
    assert payload["scan_summary"]["scan_id"]


def test_timeline_lists_scans(app, tmp_path):
    seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        payload = c.get("/api/timeline").json()
    assert len(payload["scans"]) == 1


# Ã¢â€â‚¬Ã¢â€â‚¬ Files Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_files_empty_when_no_scans(client):
    payload = client.get("/api/files").json()
    assert payload == {"api_version": "2.1", "scan_id": None, "files": [], "count": 0}


def test_files_lists_redacted_records(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        resp = c.get(f"/api/files?scan_id={ids['scan_id']}")
    assert resp.status_code == 200
    item = resp.json()["files"][0]
    assert item["file"]["path_id"]
    assert "content_sample" not in item["file"]
    assert ids["path"] not in resp.text
    assert item["score"]["overall_score"] == 80.0


def test_files_search_branch(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path, filename="report.txt")
    with make_client(app) as c:
        payload = c.get(f"/api/files?scan_id={ids['scan_id']}&search=report").json()
    assert payload["count"] == 1
    assert payload["files"][0]["file"]["filename"] == "report.txt"


def test_files_pagination(app, tmp_path):
    scan_id = app.state.db.create_scan([str(tmp_path)], "INTEL_FAST")
    make_file(app.state.db, str(tmp_path / "a.txt"), scan_id)
    make_file(app.state.db, str(tmp_path / "b.txt"), scan_id)
    app.state.db.complete_scan(scan_id, 2, 0, 2, 0, 0.1)
    with make_client(app) as c:
        payload = c.get(f"/api/files?scan_id={scan_id}&limit=1&offset=0").json()
    assert payload["count"] == 1


def test_files_reject_invalid_limit_and_offset(client):
    assert client.get("/api/files?limit=2000").status_code == 422
    assert client.get("/api/files?offset=-1").status_code == 422


def test_file_detail_404_for_unknown_id(app, tmp_path):
    seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        assert c.get("/api/files/999999").status_code == 404


def test_file_detail_found(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        payload = c.get(f"/api/files/{ids['file_id']}?scan_id={ids['scan_id']}").json()
    assert payload["file"]["path_id"]
    assert payload["score"]["overall_score"] == 80.0
    assert payload["classifications"] == []
    assert payload["relationships"] == []


# Ã¢â€â‚¬Ã¢â€â‚¬ Domains / duplicates / recommendations Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_domains_endpoint(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        payload = c.get(f"/api/domains?scan_id={ids['scan_id']}").json()
    assert payload["total_domains"] == 1
    assert payload["domains"][0]["domain"] == "PROG"


def test_domains_empty_without_scan(client):
    payload = client.get("/api/domains").json()
    assert payload["scan_id"] is None
    assert payload["domains"] == []


def test_duplicates_endpoint(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    cluster = DuplicateCluster(
        cluster_hash="abc",
        file_count=2,
        total_wasted_bytes=64,
        best_file_id=ids["file_id"],
        members=[DuplicateMember(file_id=ids["file_id"], is_keeper=1)],
    )
    app.state.db.insert_duplicate_cluster(cluster, scan_id=ids["scan_id"])
    with make_client(app) as c:
        payload = c.get(f"/api/duplicates?scan_id={ids['scan_id']}").json()
    assert payload["total_clusters"] == 1
    assert payload["total_wasted_bytes"] == 64


def test_recommendations_endpoint(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        payload = c.get(f"/api/recommendations?scan_id={ids['scan_id']}").json()
    assert payload["total"] == 1
    assert payload["recommendations"][0]["category"] == "archive"


# Ã¢â€â‚¬Ã¢â€â‚¬ Proposals Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_proposals_redacts_and_reports_no_queue(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    raw_path = r"C:\fixture\public\unfinished.py"
    insert_proposal(app.state.db, ids["scan_id"], raw_path)
    with make_client(app) as c:
        resp = c.get(f"/api/proposals?scan_id={ids['scan_id']}")
    assert resp.status_code == 200
    body = resp.json()
    assert raw_path not in resp.text
    assert body["queue_supported"] is False
    assert body["completion"] == 1
    proposal = body["proposals"][0]
    assert "source_files" not in proposal
    assert proposal["source_evidence"][0]["path_id"]


def test_proposals_rejects_unknown_query(client):
    resp = client.get("/api/proposals?queue=true")
    assert resp.status_code == 400
    assert resp.json()["error"] == "unknown_query_parameter"


def test_proposals_rejects_invalid_kind(client):
    assert client.get("/api/proposals?kind=bogus").status_code == 422


def test_scan_scoped_proposals(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    insert_proposal(app.state.db, ids["scan_id"], r"C:\Users\bobmc\personal\x.py")
    with make_client(app) as c:
        payload = c.get(f"/api/scan/{ids['scan_id']}/proposals").json()
    assert payload["count"] == 0
    assert payload["completion"] == 0
    assert payload["proposals"] == []


# Ã¢â€â‚¬Ã¢â€â‚¬ Storage / scores Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_storage_summary_without_scan(client):
    payload = client.get("/api/storage/summary").json()
    assert payload["health_source"] == "filesystem_only"
    assert payload["drives"] == []


def test_storage_summary_with_scan(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        payload = c.get(f"/api/storage/summary?scan_id={ids['scan_id']}").json()
    assert payload["health_source"] == "filesystem_capacity"
    assert payload["drives"]
    assert payload["drives"][0]["health"] == "unknown"


def test_score_distribution(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        payload = c.get(f"/api/scores/distribution?scan_id={ids['scan_id']}").json()
    assert payload["dimension"] == "overall_score"
    assert isinstance(payload["buckets"], list)


def test_top_scores_redacts_paths(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        resp = c.get(f"/api/scores/top?scan_id={ids['scan_id']}")
    payload = resp.json()
    assert payload["files"]
    assert "path" not in payload["files"][0]
    assert payload["files"][0]["path_id"]
    assert ids["path"] not in resp.text


def test_high_risk_files(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        resp = c.get(f"/api/scores/risk?scan_id={ids['scan_id']}&min_risk=50")
    payload = resp.json()
    assert payload["files"]
    assert "path" not in payload["files"][0]
    assert ids["path"] not in resp.text


# Ã¢â€â‚¬Ã¢â€â‚¬ Recommendation execution (file-action lane) Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_execute_disabled_by_default(client):
    resp = client.post("/api/recommendations/1/execute", json={"confirm": 1})
    assert resp.status_code == 403
    assert resp.json()["error"] == "action_disabled"


def test_execute_rejects_invalid_confirmation(app, tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_ALLOW_FILE_ACTIONS", "1")
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        missing = c.post(f"/api/recommendations/{ids['rec_id']}/execute", json={})
        extra = c.post(
            f"/api/recommendations/{ids['rec_id']}/execute",
            json={"confirm": ids["rec_id"], "unexpected": 1},
        )
    assert missing.status_code == 403
    assert extra.status_code == 403
    assert extra.json()["error"] == "action_disabled"


def test_execute_confirmation_mismatch(app, tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_ALLOW_FILE_ACTIONS", "1")
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        resp = c.post(
            f"/api/recommendations/{ids['rec_id']}/execute",
            json={"confirm": ids["rec_id"] + 1},
        )
    assert resp.status_code == 403
    assert resp.json()["reason"] == "confirmation does not match recommendation"


def test_execute_recommendation_not_found(app, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_ALLOW_FILE_ACTIONS", "1")
    with make_client(app) as c:
        resp = c.post("/api/recommendations/424242/execute", json={"confirm": 424242})
    assert resp.status_code == 404


def test_execute_non_delete_updates_status(app, tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_ALLOW_FILE_ACTIONS", "1")
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        resp = c.post(
            f"/api/recommendations/{ids['rec_id']}/execute",
            json={"confirm": ids["rec_id"]},
        )
    assert resp.status_code == 200
    assert resp.json()["status"] == "executed"
    assert app.state.db.get_recommendation(ids["rec_id"]).status == "executed"


def test_execute_rejects_protected_affected_path(app, tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_ALLOW_FILE_ACTIONS", "1")
    scan_id = app.state.db.create_scan([str(tmp_path)], "INTEL_FAST")
    protected_id = make_file(app.state.db, PROTECTED_TARGET, scan_id)
    rec_id = app.state.db.insert_recommendation(
        Recommendation(
            scan_id=scan_id,
            category="archive",
            severity="high",
            title="Archive protected",
            description="d",
            affected_files=json.dumps([protected_id]),
        )
    )
    app.state.db.complete_scan(scan_id, 1, 0, 1, 0, 0.1)
    with make_client(app) as c:
        resp = c.post(f"/api/recommendations/{rec_id}/execute", json={"confirm": rec_id})
    assert resp.status_code == 403
    assert "affected path rejected" in resp.json()["reason"]
    assert PROTECTED_TARGET not in resp.text


def test_execute_delete_quarantines_files(app, tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_ALLOW_FILE_ACTIONS", "1")
    monkeypatch.setattr(server, "QUARANTINE_DIR", tmp_path / "quarantine")
    real_file = tmp_path / "delete_me.txt"
    real_file.write_text("disposable", encoding="utf-8")
    scan_id = app.state.db.create_scan([str(tmp_path)], "INTEL_FAST")
    file_id = make_file(app.state.db, str(real_file), scan_id)
    rec_id = app.state.db.insert_recommendation(
        Recommendation(
            scan_id=scan_id,
            category="delete",
            severity="high",
            title="Delete duplicate",
            description="d",
            affected_files=json.dumps([file_id]),
        )
    )
    app.state.db.complete_scan(scan_id, 1, 0, 1, 0, 0.1)
    with make_client(app) as c:
        resp = c.post(f"/api/recommendations/{rec_id}/execute", json={"confirm": rec_id})
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "executed"
    assert body["quarantined"] == 1
    assert not real_file.exists()


def test_execute_delete_reports_quarantine_incomplete(app, tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_ALLOW_FILE_ACTIONS", "1")
    monkeypatch.setattr(server, "QUARANTINE_DIR", tmp_path / "quarantine")
    missing = tmp_path / "not_on_disk.txt"
    scan_id = app.state.db.create_scan([str(tmp_path)], "INTEL_FAST")
    file_id = make_file(app.state.db, str(missing), scan_id)
    rec_id = app.state.db.insert_recommendation(
        Recommendation(
            scan_id=scan_id,
            category="delete",
            severity="high",
            title="Delete missing",
            description="d",
            affected_files=json.dumps([file_id]),
        )
    )
    app.state.db.complete_scan(scan_id, 1, 0, 1, 0, 0.1)
    with make_client(app) as c:
        resp = c.post(f"/api/recommendations/{rec_id}/execute", json={"confirm": rec_id})
    assert resp.status_code == 409
    assert resp.json()["error"] == "quarantine_incomplete"


# Ã¢â€â‚¬Ã¢â€â‚¬ Scan start / cancel lifecycle Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_scan_start_rejects_protected_path(client):
    resp = client.post("/api/scan/start", json={"paths": [PROTECTED_TARGET]})
    assert resp.status_code == 400
    body = resp.json()
    assert body["error"] == "path_rejected"
    assert body["path_id"] == "redacted"
    assert PROTECTED_TARGET not in resp.text


def test_scan_start_rejects_unknown_fields(client, tmp_path):
    resp = client.post(
        "/api/scan/start",
        json={"paths": [str(tmp_path)], "profile": "INTEL_FAST", "capability": "x"},
    )
    assert resp.status_code == 422


def test_scan_start_accepts_and_completes(app, tmp_path, monkeypatch):
    async def quick_run(self, paths, profile="INTELLIGENCE", scan_id=None):
        self.db.record_stage(scan_id, "preflight", "passed", "test")
        self.db.complete_scan(scan_id, 0, 0, 0, 0, 0.01)
        return scan_id

    monkeypatch.setattr("scanner.IntelligenceScanOrchestrator.run_scan", quick_run)
    with make_client(app) as c:
        resp = c.post("/api/scan/start", json={"paths": [str(tmp_path)], "profile": "INTEL_FAST"})
        assert resp.status_code == 202
        payload = resp.json()
        assert payload["scan_id"] > 0
        assert payload["run_id"] == f"drivescan-{payload['scan_id']}"
        for _ in range(50):
            status = c.get(payload["status_url"]).json()
            if status["status"] != "running":
                break
            time.sleep(0.01)
    assert status["status"] == "completed"


def test_scan_start_conflicts_when_already_running(app, tmp_path, monkeypatch):
    release = asyncio.Event()

    async def slow_run(self, paths, profile="INTELLIGENCE", scan_id=None):
        await release.wait()
        self.db.complete_scan(scan_id, 0, 0, 0, 0, 0.01)
        return scan_id

    monkeypatch.setattr("scanner.IntelligenceScanOrchestrator.run_scan", slow_run)
    with make_client(app) as c:
        first = c.post("/api/scan/start", json={"paths": [str(tmp_path)], "profile": "INTEL_FAST"})
        second = c.post("/api/scan/start", json={"paths": [str(tmp_path)], "profile": "INTEL_FAST"})
        assert first.status_code == 202
        assert second.status_code == 409
        assert second.json()["error"] == "scan_already_running"
        release.set()


def test_scan_start_conflicts_when_persisted_scan_is_running(app, tmp_path, monkeypatch):
    class FakeScan:
        def __init__(self, scan_id: int, status: str) -> None:
            self.id = scan_id
            self.status = status

    monkeypatch.setattr(app.state.db, "list_scans", lambda limit=20: [FakeScan(42, "running")])
    with make_client(app) as c:
        resp = c.post("/api/scan/start", json={"paths": [str(tmp_path)], "profile": "INTEL_FAST"})
    assert resp.status_code == 409
    assert resp.json()["error"] == "scan_already_running"
    assert resp.json()["scan_id"] == 42


def test_scan_start_500_when_orchestrator_unavailable(app, tmp_path, monkeypatch):
    def broken_ctor(*_args, **_kwargs):
        raise RuntimeError("scanner subsystem down")

    monkeypatch.setattr("scanner.IntelligenceScanOrchestrator", broken_ctor)
    with make_client(app) as c:
        resp = c.post("/api/scan/start", json={"paths": [str(tmp_path)], "profile": "INTEL_FAST"})
    assert resp.status_code == 500
    assert resp.json()["error"] == "internal_error"
    assert "scanner subsystem down" not in resp.text


def test_cancel_409_when_not_active(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        resp = c.post(
            f"/api/scans/{ids['scan_id']}/cancel",
            json={"reason": "Operator requested cancellation during regression testing."},
        )
    assert resp.status_code == 409
    assert resp.json()["error"] == "scan_not_active"


def test_cancel_rejects_short_reason(app, tmp_path):
    ids = seed_completed_scan(app.state.db, tmp_path)
    with make_client(app) as c:
        resp = c.post(f"/api/scans/{ids['scan_id']}/cancel", json={"reason": "too short"})
    assert resp.status_code == 422


def test_cancel_active_scan(app, tmp_path, monkeypatch):
    async def never_finish(self, paths, profile="INTELLIGENCE", scan_id=None):
        await asyncio.sleep(3600)
        return scan_id

    monkeypatch.setattr("scanner.IntelligenceScanOrchestrator.run_scan", never_finish)
    with make_client(app) as c:
        started = c.post(
            "/api/scan/start", json={"paths": [str(tmp_path)], "profile": "INTEL_FAST"}
        ).json()
        resp = c.post(
            f"/api/scans/{started['scan_id']}/cancel",
            json={"reason": "Operator requested cancellation during regression testing."},
        )
    assert resp.status_code == 200
    assert resp.json()["scan_id"] == started["scan_id"]


# Ã¢â€â‚¬Ã¢â€â‚¬ WebSocket Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_websocket_progress_ping_pong(client):
    with client.websocket_connect("/api/ws/scan") as ws:
        ws.send_text("ping")
        message = ws.receive_json()
    assert message["type"] == "pong"
    assert message["api_version"] == "2.1"


def test_websocket_denied_when_enforced(tmp_path, monkeypatch):
    monkeypatch.setenv("DRIVESCAN_TRUSTED_CLIENTS", "127.0.0.1")
    monkeypatch.delenv("DRIVESCAN_SERVICE_TOKEN", raising=False)
    app = create_app(tmp_path / "ws-deny.db", enforce_access=True)
    with make_client(app) as c:
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect("/api/ws/scan") as ws:
                ws.receive_text()
