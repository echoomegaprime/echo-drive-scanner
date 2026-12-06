"""Strict API contracts for the Intelligent Drive Scanner service."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ScanProfile = Literal[
    "INTELLIGENCE",
    "INTEL_FAST",
    "INTEL_SECURITY",
    "INTEL_COMPLIANCE",
    "INTEL_OILFIELD",
    "DEDUP",
]


class StrictModel(BaseModel):
    """Reject unknown fields at every mutation boundary."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ScanStartRequest(StrictModel):
    """Validated request to start one scanner run."""

    paths: list[str] = Field(min_length=1, max_length=32)
    profile: ScanProfile = "INTEL_FAST"

    @field_validator("paths")
    @classmethod
    def validate_paths(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        seen: set[str] = set()
        for raw in value:
            path = raw.strip()
            if not path:
                raise ValueError("scan paths cannot be empty")
            if len(path) > 1024:
                raise ValueError("scan path exceeds 1024 characters")
            key = path.casefold()
            if key not in seen:
                normalized.append(path)
                seen.add(key)
        if not normalized:
            raise ValueError("at least one unique scan path is required")
        return normalized


class DatabasesQueryRequest(StrictModel):
    """Read-only query for the governed database-discovery inventory.

    Tier-2: schema/connection inventory is a reconnaissance-grade map of where
    the fleet's data and credentials live, so the cap is gated above tier-0 even
    though it performs no mutation. Every field is optional and bounded.
    """

    limit: int = Field(default=500, ge=1, le=1000)
    scan_id: int | None = Field(default=None, ge=1)
    include_schema: bool = True


class ScanCancelRequest(StrictModel):
    """Auditable cancellation request."""

    reason: str = Field(min_length=20, max_length=500)


class RecommendationExecuteRequest(StrictModel):
    """Explicit confirmation for the disabled-by-default file-action lane."""

    confirm: int


class ScanAcceptedResponse(BaseModel):
    api_version: str = "2.1"
    status: Literal["accepted"] = "accepted"
    scan_id: int
    run_id: str
    profile: ScanProfile
    normalized_roots: list[str]
    status_url: str
    stages_url: str
    accepted_at: str


class ErrorCode(StrEnum):
    BAD_REQUEST = "bad_request"
    UNAUTHORIZED = "unauthorized"
    ACCESS_DENIED = "access_denied"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    VALIDATION_FAILED = "validation_failed"
    RATE_LIMITED = "rate_limited"
    INTERNAL_ERROR = "internal_error"
    UNAVAILABLE = "unavailable"
    UPSTREAM_TIMEOUT = "upstream_timeout"
    ERROR = "error"
    ACTION_DISABLED = "action_disabled"
    DATABASE_UNAVAILABLE = "database_unavailable"
    INVALID_CONTENT_LENGTH = "invalid_content_length"
    PATH_REJECTED = "path_rejected"
    QUARANTINE_INCOMPLETE = "quarantine_incomplete"
    REQUEST_TOO_LARGE = "request_too_large"
    SCAN_ALREADY_RUNNING = "scan_already_running"
    SCAN_NOT_ACTIVE = "scan_not_active"
    UNKNOWN_QUERY_PARAMETER = "unknown_query_parameter"


class ErrorResponse(BaseModel):
    api_version: str = "2.1"
    error: ErrorCode
    detail: str
    request_id: str | None = None
