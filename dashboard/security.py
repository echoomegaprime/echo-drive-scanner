"""Service-boundary authorization and response redaction helpers."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from config import PROTECTED_PATHS

API_VERSION = "2.1"
DEFAULT_MAX_REQUEST_BYTES = 1_048_576


def _csv_env(name: str, default: str = "") -> set[str]:
    """Parse a comma-delimited environment variable into normalized values."""
    return {item.strip() for item in os.environ.get(name, default).split(",") if item.strip()}


def trusted_clients() -> set[str]:
    """Return IPs allowed to call the service without a bearer token."""
    return _csv_env("DRIVESCAN_TRUSTED_CLIENTS", "127.0.0.1,::1")


def service_token() -> str:
    """Return the optional internal-service token."""
    return os.environ.get("DRIVESCAN_SERVICE_TOKEN", "").strip()


def max_request_bytes() -> int:
    """Return the bounded HTTP request size."""
    raw = os.environ.get("DRIVESCAN_MAX_REQUEST_BYTES", str(DEFAULT_MAX_REQUEST_BYTES))
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_REQUEST_BYTES
    return min(max(value, 16_384), 8_388_608)


def authorized_client(client_host: str | None, supplied_token: str | None) -> bool:
    """Authorize a client by exact source IP or constant-time token comparison."""
    host = (client_host or "").strip()
    if host in trusted_clients():
        return True
    expected = service_token()
    supplied = (supplied_token or "").strip()
    return bool(expected and supplied and hmac.compare_digest(expected, supplied))


_EPHEMERAL_UI_TOKEN = ""


def ui_session_token() -> str:
    """Token handed to the served dashboard page so its own fetches authenticate.

    Returns DRIVESCAN_SERVICE_TOKEN when configured; otherwise a per-process
    random token, so the UI keeps working on a box that has not set one. This
    exists so implicit loopback trust can eventually be dropped: today any local
    process reads the whole surface unauthenticated because 127.0.0.1 is in the
    trusted list, and the UI is the only thing that actually needs that.
    """
    configured = service_token()
    if configured:
        return configured
    global _EPHEMERAL_UI_TOKEN
    if not _EPHEMERAL_UI_TOKEN:
        _EPHEMERAL_UI_TOKEN = secrets.token_urlsafe(32)
    return _EPHEMERAL_UI_TOKEN


def path_fingerprint(path: str) -> str:
    """Create a stable opaque identity for a filesystem path."""
    normalized = os.path.normcase(os.path.normpath(path))
    return hashlib.sha256(normalized.encode("utf-8", "replace")).hexdigest()[:20]


def _protected_names() -> set[str]:
    names: set[str] = set()
    for entry in PROTECTED_PATHS:
        value = entry.strip().rstrip("\\/")
        if value and not value.startswith("__"):
            names.add(Path(value).name.casefold())
    names.update({"personal", "private", "secrets", "credentials", "vault"})
    return names


def redact_path(path: str) -> dict[str, Any]:
    """Return an opaque path identity and a non-sensitive display label."""
    raw = str(path or "")
    normalized = os.path.normpath(raw) if raw else ""
    parts = [part for part in Path(normalized).parts if part not in ("\\", "/")]
    protected_names = _protected_names()
    protected = any(part.casefold() in protected_names for part in parts)
    leaf = parts[-1] if parts else "unknown"
    parent = parts[-2] if len(parts) > 1 else ""
    if protected:
        display = f"[protected]/{leaf}"
    elif parent:
        display = f"…/{parent}/{leaf}"
    else:
        display = leaf
    drive = Path(normalized).drive or (parts[0] if parts else "")
    return {
        "path_id": path_fingerprint(raw),
        "display_path": display,
        "drive": drive,
        "protected": protected,
    }


def public_scan_record(record: Any) -> dict[str, Any]:
    """Redact a scan row/summary so no raw filesystem path crosses the boundary.

    The scan's ``drives`` field (the operator's real scan roots, stored as a list
    or a JSON-encoded string in SQLite) is replaced by a list of opaque, redacted
    path DTOs — preserved as data, never amputated — and any absolute-path prose
    left in other string fields is scrubbed. This is the read-side redaction the
    scan-serialising GET routes apply before emitting a scan.
    """
    data = record.model_dump() if hasattr(record, "model_dump") else dict(record)
    # Only records that actually carry scan roots expose a ``drives`` field; never
    # synthesize one (summary payloads have no drives and forbid the key).
    if "drives" in data:
        drives = data.get("drives")
        if isinstance(drives, str):
            try:
                import json as _json

                drives = _json.loads(drives)
            except (ValueError, TypeError):
                drives = [drives] if drives else []
        if not isinstance(drives, list):
            drives = [drives] if drives else []
        data["drives"] = [redact_path(str(drive)) for drive in drives]
    return _redact_known_paths(data, {})


def public_file_record(record: Any) -> dict[str, Any]:
    """Convert a FileRecord/dict into a renderer-safe DTO."""
    data = record.model_dump() if hasattr(record, "model_dump") else dict(record)
    path_info = redact_path(str(data.get("path") or ""))
    return {
        "id": data.get("id"),
        "scan_id": data.get("scan_id"),
        "path_id": path_info["path_id"],
        "display_path": path_info["display_path"],
        "drive": path_info["drive"],
        "protected": path_info["protected"],
        "filename": data.get("filename"),
        "extension": data.get("extension"),
        "size_bytes": data.get("size_bytes", 0),
        "created_at": data.get("created_at"),
        "modified_at": data.get("modified_at"),
        "accessed_at": data.get("accessed_at"),
        "mime_type": data.get("mime_type"),
        "is_binary": bool(data.get("is_binary")),
    }


def public_function_record(record: Any) -> dict[str, Any]:
    """Convert a library function row into a renderer-safe, path-redacted DTO.

    The raw ``file_path`` never leaves the service: it is replaced by an opaque
    path identity, a non-sensitive display label, drive, and a protected flag —
    the same redaction contract enforced on file findings. Advisory/read-only.
    """
    data = record.model_dump() if hasattr(record, "model_dump") else dict(record)
    path_info = redact_path(str(data.get("file_path") or ""))
    patterns = data.get("patterns")
    if isinstance(patterns, str):
        try:
            import json as _json

            patterns = _json.loads(patterns)
        except (ValueError, TypeError):
            patterns = []
    if not isinstance(patterns, list):
        patterns = []
    return {
        "name": data.get("name"),
        "type": "function",
        "language": data.get("language"),
        "signature": str(data.get("signature") or "")[:500],
        "docstring": str(data.get("docstring") or "")[:500],
        "line_number": data.get("line_number"),
        "is_async": bool(data.get("is_async")),
        "quality_score": data.get("quality_score", 0),
        "patterns": patterns,
        "arg_count": data.get("arg_count", 0),
        "copies": data.get("copy_count", 1),
        "path_id": path_info["path_id"],
        "display_path": path_info["display_path"],
        "drive": path_info["drive"],
        "protected": path_info["protected"],
    }


def public_database_record(record: Any) -> dict[str, Any]:
    """Convert a discovered database-file row into a renderer-safe DTO.

    The raw ``file_path`` never leaves the service: it is replaced by an opaque
    path identity, a non-sensitive display label, drive, and a protected flag —
    the same redaction contract enforced on file and function findings. Only
    STRUCTURE crosses the boundary (engine, size, mtime, table/column names,
    row COUNTS, page geometry). Row VALUES are never present in the source row
    and never surfaced here. Advisory/read-only.
    """
    data = record.model_dump() if hasattr(record, "model_dump") else dict(record)
    path_info = redact_path(str(data.get("file_path") or ""))
    schema = data.get("schema_json")
    if isinstance(schema, str):
        try:
            import json as _json

            schema = _json.loads(schema)
        except (ValueError, TypeError):
            schema = []
    if not isinstance(schema, list):
        schema = []
    # Bound the surfaced schema so an enormous database can't balloon a response;
    # each table exposes only its name, column names+types, and row COUNT.
    safe_schema = [
        {
            "name": str(table.get("name", ""))[:200],
            "columns": [
                {
                    "name": str(col.get("name", ""))[:200],
                    "type": str(col.get("type", ""))[:100],
                }
                for col in (table.get("columns") or [])[:200]
                if isinstance(col, dict)
            ],
            "row_count": table.get("row_count"),
        }
        for table in schema[:500]
        if isinstance(table, dict)
    ]
    return {
        "type": "database",
        "engine": data.get("engine"),
        "size_bytes": data.get("size_bytes", 0),
        "mtime": data.get("mtime"),
        "table_count": data.get("table_count"),
        "total_rows": data.get("total_rows"),
        "page_size": data.get("page_size"),
        "page_count": data.get("page_count"),
        "schema_readable": bool(data.get("schema_readable")),
        "schema_error": data.get("schema_error"),
        "schema": safe_schema,
        "path_id": path_info["path_id"],
        "display_path": path_info["display_path"],
        "drive": path_info["drive"],
        "protected": path_info["protected"],
    }


def public_connection_record(record: Any) -> dict[str, Any]:
    """Convert a discovered connection reference into a renderer-safe DTO.

    The ``redacted_uri`` was credential-scrubbed at discovery time (no username
    or password), and here the raw ``file_path`` where it was found is replaced
    by the opaque path identity. As a final defense the URI is re-scrubbed of any
    absolute path prose. Only engine + host + port + database + location survive.
    """
    data = record.model_dump() if hasattr(record, "model_dump") else dict(record)
    path_info = redact_path(str(data.get("file_path") or ""))
    redacted_uri = _redact_absolute_paths(str(data.get("redacted_uri") or ""))[:200]
    return {
        "type": "connection",
        "engine": data.get("engine"),
        "host": str(data.get("host") or "")[:200],
        "port": data.get("port"),
        "database_name": str(data.get("database_name") or "")[:200],
        "redacted_uri": redacted_uri,
        "line_number": data.get("line_number"),
        "path_id": path_info["path_id"],
        "display_path": path_info["display_path"],
        "drive": path_info["drive"],
        "protected": path_info["protected"],
    }


def public_source_paths(paths: Iterable[str]) -> list[dict[str, Any]]:
    """Redact a collection of evidence paths."""
    return [redact_path(str(path)) for path in paths]


_QUOTED_WINDOWS_PATH = re.compile(r"(?i)(?P<quote>['\"])(?P<path>[A-Z]:\\[^'\"\r\n]+)(?P=quote)")
_UNQUOTED_WINDOWS_PATH = re.compile(r"(?i)\b[A-Z]:\\(?:[^\\\s]+\\)*[^\\\s,;:)]+")


def _redact_absolute_paths(text: str) -> str:
    """Replace Windows absolute paths in arbitrary proposal prose."""

    def replace_quoted(match: re.Match[str]) -> str:
        raw_path = match.group("path")
        return f"{match.group('quote')}[path:{path_fingerprint(raw_path)}]{match.group('quote')}"

    def replace_unquoted(match: re.Match[str]) -> str:
        raw_path = match.group(0)
        return f"[path:{path_fingerprint(raw_path)}]"

    text = _QUOTED_WINDOWS_PATH.sub(replace_quoted, text)
    return _UNQUOTED_WINDOWS_PATH.sub(replace_unquoted, text)


def _redact_known_paths(value: Any, replacements: dict[str, str]) -> Any:
    """Recursively replace known and embedded absolute paths in proposal prose."""
    if isinstance(value, str):
        redacted = value
        for raw_path, replacement in replacements.items():
            redacted = redacted.replace(raw_path, replacement)
            redacted = redacted.replace(raw_path.replace("\\", "/"), replacement)
        return _redact_absolute_paths(redacted)
    if isinstance(value, list):
        return [_redact_known_paths(item, replacements) for item in value]
    if isinstance(value, dict):
        return {key: _redact_known_paths(item, replacements) for key, item in value.items()}
    return value


def public_proposal(proposal: dict[str, Any]) -> dict[str, Any]:
    """Return a proposal without raw paths, source bodies, or embedded path prose."""
    result = dict(proposal)
    sources = [str(path) for path in (result.pop("source_files", []) or [])]
    replacements = {source: f"[path:{path_fingerprint(source)}]" for source in sources if source}
    result = _redact_known_paths(result, replacements)
    result["source_evidence"] = public_source_paths(sources)
    result.pop("existing_functions", None)
    result.pop("existing_classes", None)
    result.pop("duplicate_functions", None)
    result["api_version"] = API_VERSION
    return result
