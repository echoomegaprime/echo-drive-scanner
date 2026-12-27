"""RED CI: no unredacted path may cross any capability in the SDK contract.

test_path_redaction_boundary.py sweeps the app's GET routes. This sweeps the
capability contract instead, including the POST capabilities, with synthetic
paths planted in every stored free-text field. Each capability in the contract
must have a case here, so adding one without boundary coverage fails the build.
"""

from __future__ import annotations

import json
import random
import re
from pathlib import Path
from urllib.parse import unquote

import pytest

from dashboard.security import public_response
from dashboard.server import create_app
from storage.models import (
    DomainStats,
    DuplicateCluster,
    DuplicateMember,
    FileRecord,
    IntelligenceScore,
    Recommendation,
)
from tests.tier2_client import SignedTestClient as TestClient

ROOT = Path(__file__).resolve().parents[1]
CAPABILITIES = json.loads(
    (ROOT / "contracts" / "sdk_capability_schemas.json").read_text(encoding="utf-8")
)["capabilities"]

# The service keeps a "…/parent/leaf" display label on purpose, so the marker sits
# above the parent directory, where only an unredacted path would carry it.
MARKER = "zzmarker"
PATHS = (
    rf"Q:\{MARKER}dir\sub\notes.txt",
    f"Q:/{MARKER}dir/sub/notes.txt",
    rf"\\{MARKER}host\share\notes.txt",
    f"/srv/{MARKER}dir/sub/notes.txt",
    rf"Q:\{MARKER}dir\personal\notes.txt",
)

# In the contract but with no route on this service. Serving one fails the test
# below until it gets a real case.
UNSERVED = {"echo.drivescan.secrets"}

# capability -> (JSON body or None, expected status)
CASES: dict[str, tuple[dict | None, int]] = {
    "echo.drivescan.health": (None, 200),
    "echo.drivescan.status": (None, 200),
    "echo.drivescan.scan_status": (None, 200),
    "echo.drivescan.stages": (None, 200),
    "echo.drivescan.results": (None, 200),
    "echo.drivescan.files": (None, 200),
    "echo.drivescan.domains": (None, 200),
    "echo.drivescan.duplicates": (None, 200),
    "echo.drivescan.recommendations": (None, 200),
    "echo.drivescan.proposals": (None, 200),
    "echo.drivescan.storage": (None, 200),
    "echo.drivescan.functions": (None, 200),
    "echo.drivescan.databases": ({"include_schema": True}, 200),
    # Refusals must not echo the path they refuse.
    "echo.drivescan.scan": ({"paths": [PATHS[4]], "profile": "INTEL_FAST"}, 400),
    "echo.drivescan.cancel": ({"reason": f"stop {PATHS[3]}"}, 409),
}


def _seed(app) -> int:
    db = app.state.db
    scan_id = db.create_scan(list(PATHS), "INTEL_FAST")
    file_ids = {}
    for path in PATHS:
        file_id = file_ids[path] = db.upsert_file(
            FileRecord(
                path=path,
                filename="notes.txt",
                extension=".txt",
                size_bytes=10,
                drive="Q:",
                parent_dir=path.rsplit("notes", 1)[0],
                depth=3,
                content_sample=f"see {path}",
                scan_id=scan_id,
            )
        )
        db.upsert_score(
            IntelligenceScore(
                file_id=file_id,
                scan_id=scan_id,
                overall_score=20.0,
                quality_score=20.0,
                risk_score=90.0,
                primary_domain="PROG",
                scored_at="2026-01-01T00:00:00Z",
            )
        )
    _seed_inventories(db, scan_id, file_ids)
    db.complete_scan(scan_id, len(PATHS), 50, 1, 0, 0.1, status="completed")
    return scan_id


def _seed_inventories(db, scan_id: int, file_ids: dict[str, int]) -> None:
    """Plant a path in the free-text and path columns of every other inventory."""
    path = PATHS[0]
    prose = f"found under {path}"
    db.record_stage(scan_id, "crawl", "completed", prose)
    db.upsert_domain_stats(
        DomainStats(scan_id=scan_id, domain="PROG", domain_label=prose, top_topics=prose)
    )
    # Rows that name a protected path are withheld whole, so use only public ones here.
    public = [p for p in PATHS if "personal" not in p]
    members = [DuplicateMember(file_id=file_ids[p]) for p in public[:2]]
    db.insert_duplicate_cluster(
        DuplicateCluster(cluster_hash="abc", file_count=2, total_wasted_bytes=10, members=members),
        scan_id,
    )
    db.insert_recommendation(
        Recommendation(
            scan_id=scan_id,
            title=prose,
            description=prose,
            affected_files=json.dumps([file_ids[p] for p in public]),
            estimated_impact=prose,
            action_command=f"del {path}",
        )
    )
    db.store_library_batch(
        scan_id,
        {
            "functions": [
                {
                    "name": "planted",
                    "language": "python",
                    "signature": f"def planted(p='{PATHS[1]}')",
                    "docstring": prose,
                    "body": prose,
                    "body_hash": "h1",
                    "file_path": path,
                }
            ]
        },
    )
    db.store_database_discovery(
        scan_id,
        {
            "databases": [
                {
                    "engine": "sqlite",
                    "file_path": path,
                    "schema_error": prose,
                    "schema": [{"name": prose, "columns": [{"name": prose, "type": "TEXT"}]}],
                }
            ],
            "connections": [
                {
                    "engine": "sqlite",
                    "redacted_uri": f"sqlite:///{PATHS[3]}",
                    "database_name": prose,
                    "file_path": path,
                }
            ],
        },
    )
    with db._connect() as conn:
        conn.execute(
            "INSERT INTO project_proposals (scan_id, proposal_type, category, title, summary,"
            " rationale, source_files, capabilities, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (scan_id, "PROJECT", "TODO", prose, prose, prose, json.dumps(public),
             json.dumps([prose]), "2026-01-01T00:00:00Z"),
        )
        conn.commit()


# Capability -> response key that must be non-empty, so a clean result is never
# just an empty inventory.
POPULATED = {
    "echo.drivescan.stages": "stages",
    "echo.drivescan.files": "files",
    "echo.drivescan.domains": "domains",
    "echo.drivescan.duplicates": "clusters",
    "echo.drivescan.recommendations": "recommendations",
    "echo.drivescan.proposals": "proposals",
    "echo.drivescan.functions": "functions",
    "echo.drivescan.databases": "databases",
}


@pytest.fixture(scope="module")
def boundary(tmp_path_factory: pytest.TempPathFactory):
    app = create_app(tmp_path_factory.mktemp("capboundary") / "boundary.db")
    scan_id = _seed(app)
    with TestClient(app) as client:
        yield client, scan_id


def test_every_capability_has_a_boundary_case() -> None:
    assert set(CAPABILITIES) == set(CASES) | UNSERVED
    from dashboard import tier2
    for cap in CAPABILITIES.values():
        if cap.get("danger_tier") == 2:
            assert tier2.is_tier2(cap["method"], cap["path"])


@pytest.mark.parametrize("name", sorted(CASES))
def test_no_unredacted_path_crosses_capability(boundary, name: str) -> None:
    client, scan_id = boundary
    contract = CAPABILITIES[name]
    body, expected = CASES[name]
    url = contract["path"].replace("{scan_id}", str(scan_id))
    response = client.request(contract["method"], url, json=body)
    assert response.status_code == expected
    assert_public_payload(response.json())
    if name in POPULATED:
        assert response.json()[POPULATED[name]], f"{name} returned an empty inventory"
    if name == "echo.drivescan.databases":
        assert response.json()["connections"]


@pytest.mark.parametrize("name", sorted(UNSERVED))
def test_unserved_capability_is_really_unserved(boundary, name: str) -> None:
    client, scan_id = boundary
    contract = CAPABILITIES[name]
    response = client.request(contract["method"], contract["path"], json={"scan_id": scan_id})
    assert response.status_code in (404, 405)
    assert_public_payload(response.json())


def _schema_property_names(node) -> set[str]:
    names: set[str] = set()
    if isinstance(node, dict):
        names.update(node.get("properties", {}))
        for value in node.values():
            names |= _schema_property_names(value)
    elif isinstance(node, list):
        for value in node:
            names |= _schema_property_names(value)
    return names


@pytest.mark.parametrize("name", sorted(CAPABILITIES))
def test_output_schema_declares_no_raw_path_field(name: str) -> None:
    declared = _schema_property_names(CAPABILITIES[name]["output_schema"])
    assert not declared & {"path", "file_path", "parent_dir", "source_files", "content_sample"}


def _random_payload(rng: random.Random, depth: int = 0):
    """Nested JSON-like data with planted paths in values, keys and prose."""
    choice = rng.randrange(6 if depth < 3 else 3)
    path = rng.choice(PATHS)
    if choice == 0:
        return path
    if choice == 1:
        return f"{rng.choice(['failed: ', 'at ', '', '(', 'x='])}{path}"
    if choice == 2:
        return rng.choice([None, 7, True, "plain words"])
    if choice == 3:
        return [_random_payload(rng, depth + 1) for _ in range(rng.randrange(4))]
    key = rng.choice(["detail", "name", "path", "file_path", "current_file", path])
    return {key: _random_payload(rng, depth + 1), "other": _random_payload(rng, depth + 1)}


def test_final_projection_scrubs_random_payloads() -> None:
    rng = random.Random(19927)
    for _ in range(3000):
        payload = _random_payload(rng)
        projected = json.dumps(public_response(payload)).lower()
        assert MARKER not in projected, f"{payload!r} -> {projected}"

# Inspect the decoded response independently of the scanner's redactor. Do not
# include response text or the offending value in CI diagnostics.
_ABSOLUTE = re.compile(
    r"(?i)(?:[a-z]:(?:\\|/(?!/))|\\(?=[^\s\\]+\\)|(?:\\\\|(?<!:)//)[^\\/\s]+[\\/]|"
    r"(?<![\w/…\]])/(?!/)[^\s/]+(?:/[^\s/]*)+|(?:file|sqlite):/)"
)


def assert_public_payload(node, field=None):
    if isinstance(node, dict):
        for key, child in node.items():
            assert_public_payload(key)
            assert_public_payload(child, key)
    elif isinstance(node, list):
        for item in node:
            assert_public_payload(item)
    elif isinstance(node, str):
        if field in ("status_url", "stages_url") and re.fullmatch(r"/api/scans/[0-9]+/(status|stages)", node):
            return
        if MARKER in node.casefold() or _ABSOLUTE.search(unquote(node)):
            pytest.fail("unredacted path crossed capability boundary", pytrace=False)


@pytest.mark.parametrize("value", [
    "failure in /var/tmp/independent/sample.txt",
    r"R:\other folder\example.txt", r"\\test-host\share\file.txt",
    "file:///usr/local/synthetic/data.txt", "%2Fopt%2Fdemo%2Fdoc.txt",
])
def test_boundary_alarm_rejects_unrelated_paths(value):
    with pytest.raises(pytest.fail.Exception, match="unredacted path"):
        assert_public_payload({"result": [{"nested": value}]})
    with pytest.raises(pytest.fail.Exception, match="unredacted path"):
        assert_public_payload({"result": [{value: "innocent"}]})
