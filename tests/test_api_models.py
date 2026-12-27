"""Tests for the strict service API contracts."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from dashboard.api_models import (
    ErrorResponse,
    RecommendationExecuteRequest,
    ScanAcceptedResponse,
    ScanCancelRequest,
    ScanStartRequest,
)


def test_scan_start_request_dedupes_casefold_and_strips() -> None:
    req = ScanStartRequest(paths=["  O:/a  ", "O:/A", "O:/b"], profile="INTELLIGENCE")
    assert req.paths == ["O:/a", "O:/b"]
    assert req.profile == "INTELLIGENCE"


def test_scan_start_request_default_profile() -> None:
    assert ScanStartRequest(paths=["O:/a"]).profile == "INTEL_FAST"


def test_scan_start_request_rejects_empty_path() -> None:
    with pytest.raises(ValidationError):
        ScanStartRequest(paths=["   "])


def test_scan_start_request_rejects_overlong_path() -> None:
    with pytest.raises(ValidationError):
        ScanStartRequest(paths=["x" * 1025])


def test_scan_start_request_rejects_empty_list() -> None:
    with pytest.raises(ValidationError):
        ScanStartRequest(paths=[])


def test_scan_start_request_rejects_bad_profile() -> None:
    with pytest.raises(ValidationError):
        ScanStartRequest(paths=["O:/a"], profile="NOPE")


def test_strict_model_forbids_extra_fields() -> None:
    with pytest.raises(ValidationError):
        ScanStartRequest(paths=["O:/a"], bogus=1)


def test_scan_cancel_request_length_bounds() -> None:
    with pytest.raises(ValidationError):
        ScanCancelRequest(reason="too short")
    ok = ScanCancelRequest(reason="operator requested stop now")
    assert ok.reason == "operator requested stop now"


def test_recommendation_execute_request() -> None:
    assert RecommendationExecuteRequest(confirm=1).confirm == 1
    with pytest.raises(ValidationError):
        RecommendationExecuteRequest(confirm="not-an-int")


def test_scan_accepted_response_defaults() -> None:
    resp = ScanAcceptedResponse(
        scan_id=1,
        run_id="r",
        profile="INTEL_FAST",
        normalized_roots=["O:/a"],
        status_url="/s",
        stages_url="/st",
        accepted_at="t",
    )
    assert resp.api_version == "2.1"
    assert resp.status == "accepted"


def test_error_response_defaults() -> None:
    err = ErrorResponse(error="bad_request", detail="d")
    assert err.api_version == "2.1"
    assert err.request_id is None
    with pytest.raises(ValidationError):
        ErrorResponse(error="unregistered_error_code", detail="d")
