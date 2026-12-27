"""Synthetic regressions for writes, legacy database upgrades and the pending broker contract."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from dashboard.server import create_app
from intelligence.function_library import SECRET_PROVIDERS, extract_all, scrub_source
from storage.db import SCHEMA_SQL, IntelligenceDB
from tools.sdk_registry_deployment import (
    DEFAULT_MANIFEST,
    load_manifest,
    render_migration,
    validate_manifest,
)


def test_excerpts_are_scrubbed_before_clipping_and_at_storage(tmp_path):
    token = "sk-" + "A" * 36
    value = "fixture with spaces and punctuation!"
    source = (
        f"API_TOKEN = '{value}'\n"
        f"system_prompt = 'Keep this ordinary prompt preface and its length for the test: {token}'\n"
        f"def example():\n    \"\"\"Useful docstring with {token}\"\"\"\n    return 'ordinary result'\n"
    )
    extracted = extract_all(Path("synthetic.py"), source)
    assert token not in json.dumps(extracted) and value not in json.dumps(extracted)
    assert "ordinary result" in extracted["functions"][0]["body"]
    assert "[redacted]" in extracted["prompts"][0]["content"]
    assert extracted["configs"][0]["value_preview"] == "[redacted]"

    # The token starts before the prompt output limit and ends after it.
    crossing = extract_all(Path("synthetic.py"), "system_prompt = '" + "a" * 995 + token + "'")
    assert "sk-" not in crossing["prompts"][0]["content"]

    db = IntelligenceDB(tmp_path / "fresh.db")
    db.initialize()
    # Older callers may supply unprocessed extracts and legacy match previews.
    extracted["functions"][0]["body"] = source
    extracted["configs"][0]["value_preview"] = value
    extracted["prompts"][0]["content"] = "demo " + token
    extracted["secrets"].append({"file_path": "synthetic.py", "line_number": 4,
                                 "secret_type": "github_token", "match_preview": "AB…YZ (len~32-63)"})
    db.store_library_batch(1, extracted)
    with closing(sqlite3.connect(db.db_path)) as conn:
        dump = "\n".join(conn.iterdump())
    assert all(s not in dump for s in (token, value, "AB…YZ"))
    assert "ordinary result" in dump
    records = db.secret_finding_summaries(1)
    assert {"provider": "github_token", "line": 4, "length_bucket": "32-63"} in records
    assert all(set(row) == {"provider", "line", "length_bucket"} for row in records)
    assert db.secret_finding_summaries(9) == []
    with pytest.raises(ValueError):
        db.secret_finding_summaries(1, limit=1001)


def test_legacy_db_is_scrubbed_atomically_and_can_reopen(tmp_path):
    path = tmp_path / "legacy.db"
    secret = "ghp_" + "X" * 36
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executescript(SCHEMA_SQL)
        conn.execute("INSERT INTO lib_prompts(prompt_type,content,file_path) VALUES ('demo',?,'a')",
                     ("safe prefix " + secret,))
        conn.execute("INSERT INTO lib_configs(key,value_preview,file_path) VALUES ('MODE',?,'a')",
                     ("ab…yz (len~16-31)",))
        conn.execute("INSERT INTO sensitive_findings(file_path,secret_type,line_number,match_preview,scan_id) "
                     "VALUES ('a','openai_key',2,'ab…yz (len~16-31)',1), ('a','unknown',3,'old raw',1)")
    db = IntelligenceDB(path)
    for _ in range(2):
        db.initialize()
        with closing(sqlite3.connect(path)) as conn:
            dump = "\n".join(conn.iterdump())
            assert "safe prefix [redacted]" in dump
            assert all(s not in dump for s in (secret, "ab…yz", "old raw"))
        assert [f["length_bucket"] for f in db.secret_finding_summaries(1)] == ["16-31", "unknown"]


def test_multiline_and_escaped_literals_never_leave_a_suffix():
    for text in (
        'password = r"first second-FIXTURE"', 'TOKEN = """head\ntail-FIXTURE"""',
        'password = "escaped\\"tail-FIXTURE"', 'password = "partial-FIXTURE',
        "-----BEGIN PRIVATE KEY-----\nmaterial-FIXTURE\n-----END PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----\npartial-FIXTURE",
    ):
        safe = scrub_source(text)
        assert "FIXTURE" not in safe and "[redacted]" in safe
        assert scrub_source(safe) == safe


def test_secrets_contract_requires_tier_two_and_has_no_unsigned_route(tmp_path):
    manifest = load_manifest(DEFAULT_MANIFEST)
    validate_manifest(manifest)
    cap = manifest["capabilities"]["echo.drivescan.secrets"]
    assert (cap["danger_tier"], cap["required_scope"]) == (2, "tier:2")
    item = cap["output_schema"]["properties"]["findings"]["items"]
    assert set(item["properties"]["provider"]["enum"]) == SECRET_PROVIDERS | {"unknown"}
    validator = Draft202012Validator(cap["output_schema"])
    row = {"provider": "openai_key", "line": 4, "length_bucket": "32-63"}
    assert validator.is_valid({"findings": [row]})
    for extra in ("path", "value", "preview"):
        assert not validator.is_valid({"findings": [{**row, extra: "demo"}]})
    assert "echo.drivescan.secrets" not in render_migration(manifest)
    client = TestClient(create_app(tmp_path / "dashboard.db"))
    assert client.post(cap["path"], json={"scan_id": 1}).status_code == 403
    from tests.tier2_client import SignedTestClient
    with SignedTestClient(client.app) as signed:
        assert signed.post(cap["path"], json={"scan_id": 1}).status_code == 404



def test_null_definition_preserves_schema_identity(tmp_path):
    db = IntelligenceDB(tmp_path / "fixture.db")
    scan_id = db.create_scan([str(tmp_path)], "INTEL_FAST")
    db.store_library_batch(scan_id, {"schemas": [{
        "name": "example", "schema_type": "class", "file_path": "example.py", "definition": None
    }]})
    with db._connect() as conn:
        row = conn.execute("SELECT name, definition FROM lib_schemas WHERE scan_id=?", (scan_id,)).fetchone()
    assert row is not None and tuple(row) == ("example", "")
