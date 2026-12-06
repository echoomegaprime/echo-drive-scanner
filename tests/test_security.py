"""Tests for service-boundary authorization and response redaction."""

from __future__ import annotations

import pytest

from dashboard.security import (
    API_VERSION,
    authorized_client,
    max_request_bytes,
    path_fingerprint,
    public_file_record,
    public_proposal,
    public_source_paths,
    redact_path,
    service_token,
    trusted_clients,
)
from storage.models import FileRecord

# ── Request size bounds ──────────────────────────────────────────────────────


def test_max_request_bytes_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DRIVESCAN_MAX_REQUEST_BYTES", raising=False)
    assert max_request_bytes() == 1_048_576


def test_max_request_bytes_invalid_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DRIVESCAN_MAX_REQUEST_BYTES", "not-a-number")
    assert max_request_bytes() == 1_048_576


def test_max_request_bytes_clamps_low_and_high(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DRIVESCAN_MAX_REQUEST_BYTES", "100")
    assert max_request_bytes() == 16_384
    monkeypatch.setenv("DRIVESCAN_MAX_REQUEST_BYTES", "999999999")
    assert max_request_bytes() == 8_388_608


# ── Authorization ────────────────────────────────────────────────────────────


def test_authorized_client_trusted_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DRIVESCAN_TRUSTED_CLIENTS", "10.0.0.5")
    assert authorized_client("10.0.0.5", None) is True


def test_authorized_client_token_match(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DRIVESCAN_TRUSTED_CLIENTS", "127.0.0.1")
    monkeypatch.setenv("DRIVESCAN_SERVICE_TOKEN", "secret-token")
    assert authorized_client("8.8.8.8", "secret-token") is True
    assert authorized_client("8.8.8.8", "wrong") is False


def test_authorized_client_rejects_without_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DRIVESCAN_TRUSTED_CLIENTS", "127.0.0.1")
    monkeypatch.delenv("DRIVESCAN_SERVICE_TOKEN", raising=False)
    assert authorized_client("8.8.8.8", None) is False
    assert authorized_client(None, None) is False


def test_trusted_clients_and_service_token_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DRIVESCAN_TRUSTED_CLIENTS", raising=False)
    monkeypatch.delenv("DRIVESCAN_SERVICE_TOKEN", raising=False)
    assert trusted_clients() == {"127.0.0.1", "::1"}
    assert service_token() == ""


# ── Path fingerprints + redaction ────────────────────────────────────────────


def test_path_fingerprint_stable_and_normalized() -> None:
    first = path_fingerprint("O:/data/x.txt")
    assert first == path_fingerprint("O:/data/x.txt")
    assert len(first) == 20
    assert path_fingerprint("O:/data/./x.txt") == first


def test_redact_path_leaf_only() -> None:
    info = redact_path("standalone.txt")
    assert info["display_path"] == "standalone.txt"
    assert info["protected"] is False


def test_redact_path_with_parent() -> None:
    info = redact_path("O:/reports/q1/summary.pdf")
    assert info["display_path"].startswith("…/")
    assert info["display_path"].endswith("q1/summary.pdf")


def test_redact_path_protected() -> None:
    info = redact_path("O:/secrets/passwords.txt")
    assert info["protected"] is True
    assert info["display_path"].startswith("[protected]/")


def test_redact_path_empty() -> None:
    info = redact_path("")
    assert info["display_path"] == "unknown"
    assert info["protected"] is False


def test_public_source_paths_redacts_each() -> None:
    out = public_source_paths(["O:/a/b.txt", "O:/secrets/x"])
    assert len(out) == 2
    assert out[1]["protected"] is True


# ── DTO conversion ───────────────────────────────────────────────────────────


def test_public_file_record_from_model() -> None:
    rec = FileRecord(
        id=3,
        scan_id=1,
        path="O:/secrets/card.txt",
        filename="card.txt",
        extension=".txt",
        size_bytes=10,
        is_binary=0,
    )
    dto = public_file_record(rec)
    assert dto["id"] == 3
    assert dto["filename"] == "card.txt"
    assert "path" not in dto
    assert dto["protected"] is True
    assert dto["path_id"] == path_fingerprint("O:/secrets/card.txt")
    assert dto["is_binary"] is False


def test_public_file_record_from_dict() -> None:
    dto = public_file_record(
        {"id": 1, "path": "O:/a/b.txt", "filename": "b.txt", "size_bytes": 5}
    )
    assert dto["id"] == 1
    assert dto["is_binary"] is False


# ── Proposal redaction ───────────────────────────────────────────────────────


def test_public_proposal_strips_evidence_and_redacts_paths() -> None:
    proposal = {
        "title": "T",
        "summary": 'See "C:\\Users\\bob\\data.py" and O:\\evidence\\file.csv',
        "source_files": ["O:/evidence/file.csv"],
        "existing_functions": ["fn"],
        "existing_classes": ["C"],
        "duplicate_functions": ["d"],
        "rationale": ["mentions C:\\Windows\\notes.txt here"],
    }
    out = public_proposal(proposal)
    assert "source_files" not in out
    assert "existing_functions" not in out
    assert "existing_classes" not in out
    assert "duplicate_functions" not in out
    assert out["api_version"] == API_VERSION
    assert "source_evidence" in out
    # Quoted Windows path replaced with an opaque fingerprint token.
    assert "data.py" not in out["summary"]
    assert "[path:" in out["summary"]
    # Known source path removed from prose.
    assert "file.csv" not in out["summary"]
    # Unquoted absolute path in a nested list redacted too.
    assert "notes.txt" not in out["rationale"][0]
