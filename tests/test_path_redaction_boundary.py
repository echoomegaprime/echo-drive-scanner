"""RED CI: no raw filesystem path may cross the HTTP boundary.

Boundaries defended by documentation erode; boundaries defended by CI don't.

Every scan-serialising route used to emit ``model_dump()`` straight out, so
``/health``, ``/api/scan/status``, ``/api/scans/latest`` and ``/api/timeline``
published the operator's real directory layout (the ``drives`` field) to any
unauthenticated local caller. Four routes had it; twelve did not. That asymmetry
is exactly what a per-route convention produces, and exactly what a property test
over *every* route prevents.

This test sweeps the live app's whole GET surface rather than asserting on the
four routes that happened to be broken -- a fixed list would pass forever while a
newly added route leaked.
"""

from __future__ import annotations

import json
import re

import pytest
from fastapi.testclient import TestClient

# Absolute paths in either slash direction, plus POSIX home dirs. The existing
# _UNQUOTED_WINDOWS_PATH in security.py only matches backslashes, but the real
# leak was "C:/Users/bobmc/..." with forward slashes -- so this pattern must be
# broader than the redactor's own, or it would rubber-stamp the bug it exists to
# catch.
RAW_PATH = re.compile(
    r"""(?ix)
    [A-Z]:[\\/]{1,2}(?:users|home)[\\/]{1,2}[^"'\s\\/]+   # C:\Users\me  /  C:/Users/me
    | /(?:home|Users)/[^"'\s/]+                            # /home/me    /  /Users/me
    """
)

# Endpoints that legitimately return no body / are not JSON surfaces.
SKIP_PATHS = {"/docs", "/redoc", "/openapi.json"}


def _all_get_paths(client: TestClient) -> list[str]:
    spec = client.get("/openapi.json").json()
    return sorted(
        p for p, ops in spec.get("paths", {}).items()
        if "get" in ops and "{" not in p and p not in SKIP_PATHS
    )


@pytest.fixture(scope="module")
def client(tmp_path_factory: pytest.TempPathFactory) -> TestClient:
    """Isolated app over a temp DB, seeded with a scan that has raw drive paths.

    Two things this must NOT do, both learned the hard way:

    * **Do not mutate os.environ.** An earlier version set
      DRIVESCAN_TRUSTED_CLIENTS globally to get past the boundary middleware.
      That leaked into the rest of the suite and broke
      test_sdk_contract_manifest_validates_live_read_responses — the file passed
      alone, the suite failed, and only running the suite *without* this file
      identified the culprit as mine. Passing an explicit db_path defaults
      enforce_access off, which is the convention the other tests already use.
    * **Do not open the real intelligence.db.** It is the operator's live
      credential/path map; a read-only test has no business touching it, and
      sharing it couples this module to whatever else ran first.

    The seeded scan matters: against an empty DB every redaction assertion would
    skip and the file would report green while proving nothing.
    """
    from dashboard.server import create_app
    from storage.db import IntelligenceDB

    db_path = tmp_path_factory.mktemp("redaction") / "boundary.db"
    db = IntelligenceDB(db_path)
    db.create_scan(
        drives=["C:/Users/bobmc/echo-drive-scanner/intelligence", "E:\\"],
        profile="INTELLIGENCE",
    )
    return TestClient(create_app(db_path))


def test_openapi_surface_is_discoverable(client: TestClient) -> None:
    """Guard the guard: if route discovery breaks, the sweep below silently
    passes over an empty list and proves nothing."""
    paths = _all_get_paths(client)
    assert len(paths) >= 10, f"route discovery returned only {len(paths)} paths"


def test_no_raw_path_crosses_any_get_route(client: TestClient) -> None:
    """No GET response body may contain a raw absolute user path."""
    offenders: list[tuple[str, str]] = []
    for path in _all_get_paths(client):
        resp = client.get(path)
        if resp.status_code >= 500:
            continue
        body = resp.text
        for hit in RAW_PATH.findall(body):
            offenders.append((path, hit[:80]))
    assert not offenders, "raw paths crossed the boundary:\n" + "\n".join(
        f"  {p} -> {h}" for p, h in offenders
    )


def test_scan_drives_are_redacted_not_removed(client: TestClient) -> None:
    """`drives` must survive as redacted DTOs, not vanish.

    Deleting the field would also make the sweep above pass, while destroying the
    UI's ability to show which volumes were scanned. Redaction, not amputation.
    """
    resp = client.get("/api/scan/status")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    # The fixture seeds a scan on purpose: a skip here would let the whole file
    # go green without ever exercising redaction.
    assert "drives" in data, data
    drives = data["drives"]
    assert isinstance(drives, list)
    for entry in drives:
        assert isinstance(entry, dict), f"drive entry not redacted: {entry!r}"
        assert "path_id" in entry and "display_path" in entry
        assert not RAW_PATH.search(json.dumps(entry))


def test_redaction_helper_handles_forward_slashes() -> None:
    """The observed leak used forward slashes; assert the helper covers them."""
    from dashboard.security import public_scan_record

    out = public_scan_record(
        {"id": 1, "drives": ["C:/Users/bobmc/echo-drive-scanner/intelligence"]}
    )
    assert not RAW_PATH.search(json.dumps(out)), out


@pytest.mark.parametrize("path", [
    "/srv/synthetic fixture/hidden.json",
    r"Q:\Synthetic Fixture\hidden.json",
    "Q:/Synthetic Fixture/hidden.json",
    r"\\fixture-server\share\hidden.json",
    "//fixture-server/share/hidden.json",
    "sqlite:////srv/fixture/hidden.json",
])
def test_response_scrubs_free_text_keys_and_nested_fields(path):
    from dashboard.server import _json

    response = _json({"items": [{"detail": f"unavailable {path}", path: "example",
                                 "file_path": "relative/fixture.txt"}]})
    record = json.loads(response.body)["items"][0]
    assert "hidden.json" not in response.body.decode()
    assert record["detail"].startswith("[path:")
    assert "file_path" not in record


def test_progress_boundary_masks_protected_current_file():
    import asyncio
    from unittest.mock import AsyncMock

    from dashboard.server import ConnectionManager

    manager = ConnectionManager()
    socket = AsyncMock()
    manager.active.append(socket)
    asyncio.run(manager.broadcast({"phase": "scan", "current_file": "/fixture/personal/family.txt"}))
    payload = socket.send_json.await_args.args[0]
    assert payload["phase"] == "scan"
    assert payload["current_file"] == "[protected]/[redacted]"


def test_redaction_helper_accepts_json_encoded_drives() -> None:
    """`drives` arrives as a JSON string from SQLite, not always a list."""
    from dashboard.security import public_scan_record

    out = public_scan_record(
        {"id": 1, "drives": json.dumps(["C:\\fixture\\secrets", "Q:\\fixture\\public"])}
    )
    assert len(out["drives"]) == 1
    assert out["drives"][0]["drive"] == "Q:"
    assert not RAW_PATH.search(json.dumps(out)), out
