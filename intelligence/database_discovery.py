"""
Echo Database Discovery — Scanner Intelligence Module

Finds databases across scanned drives in two forms, read-only and governed:

1. Database FILES (.db/.sqlite/.sqlite3/.db3/.duckdb/.mdb/.accdb/.fdb/.realm/
   .parquet). For each: engine, size, mtime, raw path (redacted at the service
   boundary). For SQLite specifically the file is opened READ-ONLY / immutable
   and only STRUCTURE is extracted — table names, per-table column names+types,
   row COUNTS, and page/size. Row VALUES are NEVER read. Every open is wrapped so
   a corrupt/locked/encrypted database can never crash a scan.

2. Database CONNECTION references in code/config — connection strings and DSNs
   (postgres://, postgresql://, mysql://, mongodb://, redis://, sqlite:///, JDBC
   URLs, and connection blocks in .env/.ini/.json/.yaml/.toml). Reported as
   engine + host + port + database + file location, with the username/password
   ALWAYS credential-scrubbed: ``postgres://user:pass@host`` becomes
   ``postgres://[redacted]@host:5432/dbname``. This maps the fleet's data
   infrastructure without ever leaking a credential.

This module performs no writes and nothing destructive. It refuses to open any
database that resolves inside a protected/personal subtree.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from config import is_protected_path

# Reuse the backend's existing secret scrubber as a final safety net so no raw
# credential can survive into a surfaced connection record.
from intelligence.function_library import SECRET_PATTERNS

# ── Database file engines ──────────────────────────────────────────────────
DATABASE_FILE_EXTENSIONS: dict[str, str] = {
    ".db": "sqlite",
    ".sqlite": "sqlite",
    ".sqlite3": "sqlite",
    ".db3": "sqlite",
    ".duckdb": "duckdb",
    ".mdb": "access",
    ".accdb": "access",
    ".fdb": "firebird",
    ".realm": "realm",
    ".parquet": "parquet",
}

# Engines whose files we may open read-only for structure extraction. Only
# SQLite-family files (which share the SQLite on-disk format) are opened; every
# other engine is inventoried by metadata alone.
_SQLITE_ENGINES = {"sqlite"}

# ── Connection string / DSN detection ──────────────────────────────────────
# Map every recognized URL scheme to a normalized engine name.
_SCHEME_TO_ENGINE: dict[str, str] = {
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "mysql": "mysql",
    "mariadb": "mysql",
    "mongodb": "mongodb",
    "mongodb+srv": "mongodb",
    "redis": "redis",
    "rediss": "redis",
    "sqlite": "sqlite",
    "mssql": "mssql",
    "sqlserver": "mssql",
    "oracle": "oracle",
    "cockroachdb": "postgresql",
    "cassandra": "cassandra",
    "clickhouse": "clickhouse",
    "amqp": "amqp",
}

_DEFAULT_PORTS: dict[str, int] = {
    "postgresql": 5432,
    "mysql": 3306,
    "mongodb": 27017,
    "redis": 6379,
    "mssql": 1433,
    "oracle": 1521,
    "cassandra": 9042,
    "clickhouse": 8123,
}

# A URI whose scheme (before ``://``) is one we recognize as a database engine.
_URI_RE = re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*)://[^\s\"'<>)\]}]+")
# JDBC connection URLs: jdbc:postgresql://host:5432/db?user=..&password=..
_JDBC_RE = re.compile(r"jdbc:(?P<sub>[a-zA-Z0-9]+)://[^\s\"'<>)\]}]+", re.IGNORECASE)

_CONFIG_LIKE_SUFFIXES = {".env", ".ini", ".cfg", ".conf", ".json", ".yaml", ".yml", ".toml"}
_MAX_FIELD = 200


def is_scannable_db_path(path: Path | str) -> bool:
    """Whether a database file may be opened — never inside a protected subtree.

    Rejects anything the scanner treats as protected (system trees and the
    personal-data tree(s)) plus any path containing a ``personal`` segment. This
    is the belt-and-suspenders read-time guard demanded of database discovery:
    a personal database is never opened, even if traversal reached it.
    """
    try:
        resolved = Path(path)
    except (OSError, ValueError):
        return False
    parts = {part.casefold() for part in resolved.parts}
    if "personal" in parts:
        return False
    try:
        if is_protected_path(resolved):
            return False
    except Exception:
        return False
    return True


def _mask_if_secret(value: str) -> str:
    """Blank a value if the existing secret scrubber flags any secret in it.

    Final safety net: even after structured credential removal, if the shared
    ``SECRET_PATTERNS`` match anything in the string we refuse to surface it.
    """
    for pattern, _label in SECRET_PATTERNS:
        if re.search(pattern, value):
            return "[redacted]"
    return value


def extract_sqlite_schema(path: Path) -> dict[str, Any]:
    """Open a SQLite database READ-ONLY / immutable and extract STRUCTURE ONLY.

    Returns table names, per-table column names+types, row COUNTS, and page/size.
    Row VALUES are never selected. The connection is opened immutable with
    ``PRAGMA query_only`` so the file on disk can never be modified, and every
    step is defended so a corrupt/locked/encrypted database yields a partial or
    empty result instead of raising.
    """
    result: dict[str, Any] = {
        "tables": [],
        "table_count": 0,
        "total_rows": 0,
        "page_size": None,
        "page_count": None,
        "readable": False,
        "error": None,
    }
    uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        conn.execute("PRAGMA query_only = ON")
        try:
            result["page_size"] = int(conn.execute("PRAGMA page_size").fetchone()[0])
            result["page_count"] = int(conn.execute("PRAGMA page_count").fetchone()[0])
        except (sqlite3.Error, TypeError, ValueError):
            pass
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        tables: list[dict[str, Any]] = []
        total_rows = 0
        for (table_name,) in rows:
            table_info: dict[str, Any] = {
                "name": str(table_name),
                "columns": [],
                "row_count": None,
            }
            # Columns: names + declared types only (PRAGMA exposes no row data).
            try:
                cols = conn.execute(
                    f'PRAGMA table_info("{str(table_name).replace(chr(34), "")}")'
                ).fetchall()
                table_info["columns"] = [
                    {"name": str(col[1]), "type": str(col[2] or "")} for col in cols
                ]
            except sqlite3.Error:
                table_info["columns"] = []
            # Row COUNT only — never the rows themselves.
            try:
                count_row = conn.execute(
                    f'SELECT COUNT(*) FROM "{str(table_name).replace(chr(34), "")}"'
                ).fetchone()
                if count_row is not None:
                    table_info["row_count"] = int(count_row[0])
                    total_rows += int(count_row[0])
            except sqlite3.Error:
                table_info["row_count"] = None
            tables.append(table_info)
        result["tables"] = tables
        result["table_count"] = len(tables)
        result["total_rows"] = total_rows
        result["readable"] = True
    except sqlite3.Error as exc:
        result["error"] = type(exc).__name__
    except Exception as exc:  # pragma: no cover - defensive; never crash a scan
        result["error"] = type(exc).__name__
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
    return result


def discover_database_file(path: Path) -> dict[str, Any] | None:
    """Inventory one database file; extract SQLite structure when safe.

    Returns ``None`` for non-database files. For SQLite-family files that live
    outside every protected/personal subtree the on-disk STRUCTURE is extracted
    (schema/counts, no values); all other engines are inventoried by metadata.
    """
    ext = path.suffix.lower()
    engine = DATABASE_FILE_EXTENSIONS.get(ext)
    if engine is None:
        return None

    record: dict[str, Any] = {
        "engine": engine,
        "file_path": str(path),
        "size_bytes": 0,
        "mtime": None,
        "table_count": None,
        "total_rows": None,
        "page_size": None,
        "page_count": None,
        "schema": None,
        "schema_readable": False,
        "schema_error": None,
    }
    try:
        stat = path.stat()
        record["size_bytes"] = int(stat.st_size)
        record["mtime"] = str(stat.st_mtime)
    except OSError:
        pass

    if engine in _SQLITE_ENGINES and is_scannable_db_path(path):
        schema = extract_sqlite_schema(path)
        record["schema"] = schema["tables"]
        record["table_count"] = schema["table_count"]
        record["total_rows"] = schema["total_rows"]
        record["page_size"] = schema["page_size"]
        record["page_count"] = schema["page_count"]
        record["schema_readable"] = schema["readable"]
        record["schema_error"] = schema["error"]
    return record


def _normalize_scheme(scheme: str) -> str | None:
    """Return the engine name for a URI scheme, stripping any ``+driver`` tail."""
    base = scheme.lower().split("+", 1)[0]
    if scheme.lower() in _SCHEME_TO_ENGINE:
        return _SCHEME_TO_ENGINE[scheme.lower()]
    return _SCHEME_TO_ENGINE.get(base)


def scrub_connection_uri(raw_uri: str) -> dict[str, Any] | None:
    """Parse a DB connection URI and return it with credentials removed.

    The returned ``redacted`` string NEVER contains the username or password:
    any userinfo becomes ``[redacted]``. For file-based engines (sqlite/duckdb)
    only the database file's basename is surfaced so an absolute path can't leak.
    Returns ``None`` if the scheme is not a recognized database engine.
    """
    raw_uri = raw_uri.strip().strip("\"'`,;")
    try:
        parsed = urlsplit(raw_uri)
    except ValueError:
        return None
    engine = _normalize_scheme(parsed.scheme)
    if engine is None:
        return None

    host = (parsed.hostname or "")[:_MAX_FIELD]
    port = parsed.port if parsed.port else _DEFAULT_PORTS.get(engine)
    database = parsed.path.lstrip("/")
    # File-based engines encode a filesystem path as the "database" — surface
    # only the basename so a full path never leaks through the DSN.
    if engine in {"sqlite", "duckdb"} or not host:
        database = Path(database).name if database else ""
    database = database.split("?", 1)[0][:_MAX_FIELD]

    has_userinfo = bool(parsed.username or parsed.password)
    if host:
        authority = f"[redacted]@{host}" if has_userinfo else host
        if port:
            authority = f"{authority}:{port}"
        redacted = f"{parsed.scheme}://{authority}/{database}" if database else f"{parsed.scheme}://{authority}"
    else:
        # sqlite:///name.db style — no network authority.
        redacted = f"{parsed.scheme}:///{database}"

    redacted = _mask_if_secret(redacted)
    return {
        "engine": engine,
        "host": host,
        "port": int(port) if port else None,
        "database_name": database,
        "redacted_uri": redacted[:_MAX_FIELD],
    }


def _scrub_jdbc(raw: str) -> dict[str, Any] | None:
    """Scrub a ``jdbc:engine://...`` URL, dropping all query credentials."""
    raw = raw.strip().strip("\"'`,;")
    match = _JDBC_RE.match(raw)
    if not match:
        return None
    sub = match.group("sub")
    engine = _SCHEME_TO_ENGINE.get(sub.lower(), sub.lower())
    inner = raw[len("jdbc:") :]
    parsed = urlsplit(inner)
    host = (parsed.hostname or "")[:_MAX_FIELD]
    port = parsed.port if parsed.port else _DEFAULT_PORTS.get(engine)
    database = parsed.path.lstrip("/").split("?", 1)[0][:_MAX_FIELD]
    authority = host
    if port and host:
        authority = f"{host}:{port}"
    # JDBC carries user/password in the query string; we drop the query wholesale.
    redacted = f"jdbc:{sub.lower()}://{authority}/{database}" if database else f"jdbc:{sub.lower()}://{authority}"
    redacted = _mask_if_secret(redacted)
    return {
        "engine": engine,
        "host": host,
        "port": int(port) if port else None,
        "database_name": database,
        "redacted_uri": redacted[:_MAX_FIELD],
    }


def discover_connection_strings(content: str, path: Path) -> list[dict[str, Any]]:
    """Detect DB connection strings/DSNs in code or config text, creds scrubbed.

    Every returned record carries engine + host + port + database + line number,
    and a ``redacted_uri`` from which the username/password have been removed.
    De-duplicated per (engine, host, port, database, redacted_uri).
    """
    if not content:
        return []
    findings: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()

    def _add(record: dict[str, Any] | None, start: int) -> None:
        if not record:
            return
        key = (
            record["engine"],
            record["host"],
            record["port"],
            record["database_name"],
            record["redacted_uri"],
        )
        if key in seen:
            return
        seen.add(key)
        record["file_path"] = str(path)
        record["line_number"] = content[:start].count("\n") + 1
        findings.append(record)

    jdbc_spans: list[tuple[int, int]] = []
    for match in _JDBC_RE.finditer(content):
        jdbc_spans.append((match.start(), match.end()))
        _add(_scrub_jdbc(match.group(0)), match.start())
    for match in _URI_RE.finditer(content):
        if match.group("scheme").lower() == "jdbc":
            continue
        # A JDBC URL embeds an inner ``engine://…`` — don't double-count it.
        if any(start <= match.start() < end for start, end in jdbc_spans):
            continue
        if _normalize_scheme(match.group("scheme")) is None:
            continue
        _add(scrub_connection_uri(match.group(0)), match.start())
    return findings


def is_config_like(path: Path) -> bool:
    """Whether a path is a config file we scan for connection blocks."""
    name = path.name.lower()
    if name.startswith(".env") or name == ".env":
        return True
    return path.suffix.lower() in _CONFIG_LIKE_SUFFIXES


def discover_databases(path: Path, content: str) -> dict[str, Any]:
    """Run both discovery forms on one file.

    Returns ``{"databases": [...], "connections": [...]}``. Database-file
    inventory is driven by extension; connection-string detection runs over the
    provided text sample (code and config alike). Never raises — discovery must
    never break a scan.
    """
    databases: list[dict[str, Any]] = []
    connections: list[dict[str, Any]] = []
    try:
        db_file = discover_database_file(path)
        if db_file is not None:
            databases.append(db_file)
    except Exception:
        pass
    try:
        connections = discover_connection_strings(content or "", path)
    except Exception:
        connections = []
    return {"databases": databases, "connections": connections}
