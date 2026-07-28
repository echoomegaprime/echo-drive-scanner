"""Tests for read-only database discovery (`echo.drivescan.databases`).

Covers the `POST /api/databases` route and the discovery layer that feeds it:
database-file discovery, SQLite structure extraction (schema + row COUNTS, never
row VALUES), connection-string detection with credential scrubbing PROVEN, the
protected/personal path guard, and corrupt/locked-database resilience.

The endpoint is advisory and Tier-2 (reconnaissance-grade): it never touches the
filesystem at request time, and every record is path-redacted through the same
boundary contract as file and function findings — the raw ``file_path`` and any
credential must never leave the service.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dashboard.security import public_connection_record, public_database_record
from dashboard.server import create_app
from intelligence import database_discovery as dd
from storage.db import IntelligenceDB


def _client(app) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("DRIVESCAN_ALLOW_FILE_ACTIONS", raising=False)
    return create_app(db_path=tmp_path / "databases.db")


def _make_sqlite(path: Path) -> None:
    """Create a small real SQLite database with two tables and rows."""
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, secret TEXT)")
    conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, total REAL)")
    conn.executemany(
        "INSERT INTO users (email, secret) VALUES (?, ?)",
        [("a@example.com", "hunter2"), ("b@example.com", "swordfish")],
    )
    conn.execute("INSERT INTO orders (total) VALUES (42.5)")
    conn.commit()
    conn.close()


# ── Discovery layer ────────────────────────────────────────────────────────
def test_sqlite_schema_extraction_structure_only(tmp_path):
    db_file = tmp_path / "app.db"
    _make_sqlite(db_file)
    schema = dd.extract_sqlite_schema(db_file)

    assert schema["readable"] is True
    assert schema["error"] is None
    assert schema["table_count"] == 2
    tables = {t["name"]: t for t in schema["tables"]}
    assert set(tables) == {"users", "orders"}
    # Column names + types present.
    user_cols = {c["name"] for c in tables["users"]["columns"]}
    assert user_cols == {"id", "email", "secret"}
    # Row COUNTS present and correct.
    assert tables["users"]["row_count"] == 2
    assert tables["orders"]["row_count"] == 1
    assert schema["total_rows"] == 3
    # Page geometry surfaced.
    assert schema["page_size"] and schema["page_count"]

    # PROVE no row VALUES leaked into the extracted structure.
    blob = json.dumps(schema)
    for value in ("a@example.com", "b@example.com", "hunter2", "swordfish", "42.5"):
        assert value not in blob


def test_discover_database_file_engine_and_size(tmp_path):
    db_file = tmp_path / "data.sqlite3"
    _make_sqlite(db_file)
    record = dd.discover_database_file(db_file)
    assert record is not None
    assert record["engine"] == "sqlite"
    assert record["size_bytes"] > 0
    assert record["mtime"] is not None
    assert record["schema_readable"] is True
    assert record["table_count"] == 2


def test_non_database_file_returns_none(tmp_path):
    txt = tmp_path / "notes.txt"
    txt.write_text("hello")
    assert dd.discover_database_file(txt) is None


def test_non_sqlite_engine_inventoried_by_metadata_only(tmp_path):
    # A .parquet file is inventoried but never opened for structure.
    pq = tmp_path / "events.parquet"
    pq.write_bytes(b"PAR1garbage")
    record = dd.discover_database_file(pq)
    assert record is not None
    assert record["engine"] == "parquet"
    assert record["schema"] is None
    assert record["schema_readable"] is False


def test_corrupt_sqlite_does_not_raise(tmp_path):
    corrupt = tmp_path / "broken.db"
    corrupt.write_bytes(b"this is not a valid sqlite header at all")
    # Must not raise — resilience contract.
    schema = dd.extract_sqlite_schema(corrupt)
    assert schema["readable"] is False
    assert schema["error"] is not None
    # And the file-level discovery still yields a metadata record.
    record = dd.discover_database_file(corrupt)
    assert record is not None
    assert record["engine"] == "sqlite"
    assert record["schema_readable"] is False


def test_locked_database_is_still_readable_immutable(tmp_path):
    """An open write connection must not block immutable read extraction."""
    db_file = tmp_path / "live.db"
    _make_sqlite(db_file)
    holder = sqlite3.connect(str(db_file))
    holder.execute("BEGIN EXCLUSIVE")  # hold a lock
    try:
        schema = dd.extract_sqlite_schema(db_file)
        # immutable=1 bypasses locking; extraction still succeeds and never raises.
        assert schema["readable"] is True
        assert schema["table_count"] == 2
    finally:
        holder.rollback()
        holder.close()


def test_personal_path_is_never_opened(tmp_path, monkeypatch):
    db_file = tmp_path / "personal" / "diary.db"
    db_file.parent.mkdir()
    _make_sqlite(db_file)
    # The path contains a `personal` segment → guarded, never opened.
    assert dd.is_scannable_db_path(db_file) is False
    record = dd.discover_database_file(db_file)
    assert record is not None
    # Metadata is inventoried, but structure is NOT extracted (never opened).
    assert record["schema"] is None
    assert record["schema_readable"] is False


# ── Connection-string scrubbing (the core security property) ───────────────
def test_connection_string_credentials_are_scrubbed():
    findings = dd.discover_connection_strings(
        'DATABASE_URL="postgres://myuser:s3cr3tpass@db.example.com:5432/prod"',
        Path("C:/code/app/.env"),
    )
    assert len(findings) == 1
    record = findings[0]
    assert record["engine"] == "postgresql"
    assert record["host"] == "db.example.com"
    assert record["port"] == 5432
    assert record["database_name"] == "prod"
    assert record["redacted_uri"] == "postgres://[redacted]@db.example.com:5432/prod"
    # PROVE the credential never appears anywhere in the output record.
    blob = json.dumps(record)
    assert "s3cr3tpass" not in blob
    assert "myuser" not in blob


def test_credential_scrub_across_all_engines():
    cases = {
        "mysql://root:toor@10.0.0.5:3306/shop": ("mysql", "toor"),
        "mongodb://admin:letmein@mongo:27017/records": ("mongodb", "letmein"),
        "redis://user:passw0rd@cache.local:6379/0": ("redis", "passw0rd"),
    }
    for uri, (engine, secret) in cases.items():
        record = dd.scrub_connection_uri(uri)
        assert record is not None
        assert record["engine"] == engine
        assert "[redacted]@" in record["redacted_uri"]
        assert secret not in json.dumps(record)


def test_jdbc_url_drops_credential_query_params():
    findings = dd.discover_connection_strings(
        "url=jdbc:postgresql://host.internal:5432/warehouse?user=svc&password=topsecret",
        Path("C:/code/app/config.properties"),
    )
    assert len(findings) == 1
    record = findings[0]
    assert record["engine"] == "postgresql"
    assert record["host"] == "host.internal"
    assert record["database_name"] == "warehouse"
    assert "topsecret" not in json.dumps(record)
    assert "svc" not in record["redacted_uri"]


def test_sqlite_url_basename_only_no_path_leak():
    record = dd.scrub_connection_uri("sqlite:////home/bob/personal/secret_ledger.db")
    assert record is not None
    assert record["engine"] == "sqlite"
    assert record["database_name"] == "secret_ledger.db"
    # The full absolute path must not be present.
    assert "/home/bob/personal" not in json.dumps(record)


def test_non_database_uri_ignored():
    findings = dd.discover_connection_strings(
        "see https://example.com/docs and http://localhost:8080",
        Path("C:/code/readme.md"),
    )
    assert findings == []


# ── Boundary redaction DTOs ────────────────────────────────────────────────
def test_public_database_record_redacts_path():
    row = {
        "engine": "sqlite",
        "file_path": "C:/Users/bobmc/personal/vault.db",
        "size_bytes": 4096,
        "mtime": "123.0",
        "table_count": 1,
        "total_rows": 3,
        "page_size": 4096,
        "page_count": 1,
        "schema_readable": 1,
        "schema_error": None,
        "schema_json": json.dumps([{"name": "t", "columns": [{"name": "c", "type": "TEXT"}], "row_count": 3}]),
    }
    dto = public_database_record(row)
    assert dto["type"] == "database"
    assert "file_path" not in dto
    assert dto["protected"] is True
    assert "Users" not in json.dumps(dto)
    assert "bobmc" not in json.dumps(dto)
    assert dto["schema"][0]["name"] == "t"


def test_public_connection_record_redacts_path():
    row = {
        "engine": "postgresql",
        "host": "db.example.com",
        "port": 5432,
        "database_name": "prod",
        "redacted_uri": "postgres://[redacted]@db.example.com:5432/prod",
        "file_path": "C:/Users/bobmc/code/.env",
        "line_number": 12,
    }
    dto = public_connection_record(row)
    assert dto["type"] == "connection"
    assert "file_path" not in dto
    assert "[redacted]@" in dto["redacted_uri"]
    assert "bobmc" not in json.dumps(dto)


# ── End-to-end route ───────────────────────────────────────────────────────
def _seed(db: IntelligenceDB):
    scan_id = db.create_scan(["C:/code/proj"], "INTELLIGENCE")
    db.store_database_discovery(
        scan_id,
        {
            "databases": [
                {
                    "engine": "sqlite",
                    "file_path": "C:/code/proj/app.db",
                    "size_bytes": 8192,
                    "mtime": "100.0",
                    "table_count": 1,
                    "total_rows": 5,
                    "page_size": 4096,
                    "page_count": 2,
                    "schema": [{"name": "users", "columns": [{"name": "id", "type": "INTEGER"}], "row_count": 5}],
                    "schema_readable": True,
                    "schema_error": None,
                },
                {
                    "engine": "sqlite",
                    "file_path": "C:/Users/bobmc/personal/diary.db",
                    "size_bytes": 100,
                    "mtime": "50.0",
                    "table_count": None,
                    "total_rows": None,
                    "page_size": None,
                    "page_count": None,
                    "schema": None,
                    "schema_readable": False,
                    "schema_error": None,
                },
            ],
            "connections": [
                {
                    "engine": "postgresql",
                    "host": "db.example.com",
                    "port": 5432,
                    "database_name": "prod",
                    "redacted_uri": "postgres://[redacted]@db.example.com:5432/prod",
                    "file_path": "C:/code/proj/.env",
                    "line_number": 3,
                }
            ],
        },
    )
    db.complete_scan(scan_id, 3, 300, 3, 0, 0.3, status="completed")
    return scan_id


def test_databases_endpoint_returns_redacted_inventory(app):
    _seed(app.state.db)
    with _client(app) as client:
        resp = client.post("/api/databases", json={})
    assert resp.status_code == 200
    body = resp.json()
    assert body["api_version"] == "2.1"
    assert body["database_count"] == 2
    assert body["connection_count"] == 1
    assert body["database_total"] == 2
    assert body["connection_total"] == 1

    blob = json.dumps(body)
    # No raw path fragment ever crosses the boundary.
    assert "Users" not in blob
    assert "bobmc" not in blob
    # The personal database is flagged protected.
    protected = [d for d in body["databases"] if d["protected"]]
    assert len(protected) == 1

    conn = body["connections"][0]
    assert conn["engine"] == "postgresql"
    assert conn["redacted_uri"] == "postgres://[redacted]@db.example.com:5432/prod"
    assert "file_path" not in conn


def test_databases_endpoint_empty_when_no_corpus(app):
    with _client(app) as client:
        resp = client.post("/api/databases", json={})
    assert resp.status_code == 200
    body = resp.json()
    assert body["databases"] == []
    assert body["connections"] == []
    assert body["database_count"] == 0
    assert body["connection_count"] == 0


def test_databases_endpoint_include_schema_false(app):
    _seed(app.state.db)
    with _client(app) as client:
        resp = client.post("/api/databases", json={"include_schema": False})
    body = resp.json()
    for record in body["databases"]:
        assert record["schema"] == []


def test_databases_endpoint_rejects_unknown_fields(app):
    with _client(app) as client:
        resp = client.post("/api/databases", json={"bogus": 1})
    assert resp.status_code == 422


def test_databases_endpoint_bad_body_is_defaulted(app):
    _seed(app.state.db)
    with _client(app) as client:
        resp = client.post("/api/databases")
    assert resp.status_code == 200
    assert resp.json()["database_count"] == 2
