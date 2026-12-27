"""Remaining-branch coverage for the scanner orchestrator.

This module deliberately targets scanner branches that
``tests/test_scanner_orchestration_coverage.py`` does *not* already exercise:

  * ``discover_files`` (non-streaming) single-file, depth, skip-dir, protected
    subtree, and stat-error branches.
  * ``discover_files_streaming`` extension/size/depth filters and stat errors.
  * ``build_file_records`` OSError tolerance for files that vanish mid-scan.
  * ``flush_batch`` change-detection skip path (unchanged files on re-scan).
  * ``IntelligenceScanOrchestrator.upload_to_cloud`` full localÃ¢â€ â€™Worker payload
    mapping plus batching, including the scan-missing, non-200, and network
    exception branches.
  * ``IntelligenceScanOrchestrator.get_scan_summary`` present/missing.
  * relationship / deduplication / recommendation call-site failures routing
    through the terminal ``fail_scan`` cleanup.

Every test uses an isolated temporary SQLite database. Only the outbound
network boundary and deliberate failures are mocked Ã¢â‚¬â€ the sampler, scorer,
mapper, deduplicator, recommender, classifier, and database run for real
wherever the branch under test allows it. No real network calls, no sleeps.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

import config
import scanner
from config import ScanConfig
from scanner import (
    IntelligenceScanOrchestrator,
    build_file_records,
    discover_files,
    discover_files_streaming,
)
from storage.db import IntelligenceDB


def run(coro):
    return asyncio.run(coro)


def stages_by_name(db: IntelligenceDB, scan_id: int) -> dict[str, dict]:
    return {row["stage"]: row for row in db.get_scan_stages(scan_id)}


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """Force every scan in this module offline and non-syncing by default.

    Individual upload tests re-enable the Worker endpoint explicitly; this keeps
    real-pipeline scans deterministic no matter how the host env is configured.
    """
    monkeypatch.setattr(scanner, "ENGINE_RUNTIME_URL", "", raising=False)
    monkeypatch.setattr(scanner, "WORKER_SYNC_ENABLED", False, raising=False)


@pytest.fixture
def db(tmp_path: Path) -> IntelligenceDB:
    return IntelligenceDB(tmp_path / "intel.db")


def make_project(tmp_path: Path) -> Path:
    """A small realistic project with duplicates so dedup/recs/domains populate."""
    src = tmp_path / "project"
    src.mkdir()
    (src / "service.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n\n"
        "@app.get('/health')\ndef health():\n    return {'status': 'ok'}\n",
        encoding="utf-8",
    )
    (src / "records.json").write_text('{"records": [{"id": 1}]}', encoding="utf-8")
    (src / "notes.md").write_text("# Notes\nTODO: finish this\n", encoding="utf-8")
    (src / "dup-a.txt").write_text("duplicate evidence body", encoding="utf-8")
    (src / "dup-b.txt").write_text("duplicate evidence body", encoding="utf-8")
    return src


# Ã¢â€â‚¬Ã¢â€â‚¬ discover_files (non-streaming) uncovered branches Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_discover_files_accepts_single_file_root(tmp_path: Path) -> None:
    f = tmp_path / "solo.py"
    f.write_text("x = 1\n", encoding="utf-8")
    # A file (not a directory) passed as a root is appended directly.
    assert discover_files([str(f)], ScanConfig()) == [f]


def test_discover_files_prunes_skip_dirs(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "node_modules").mkdir(parents=True)
    (root / "node_modules" / "dep.py").write_text("print('dep')\n", encoding="utf-8")
    (root / "keep.py").write_text("print('keep')\n", encoding="utf-8")

    names = {p.name for p in discover_files([str(root)], ScanConfig())}
    assert names == {"keep.py"}  # node_modules subtree pruned entirely


def test_discover_files_honours_max_depth(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "a" / "b").mkdir(parents=True)
    (root / "top.txt").write_text("top", encoding="utf-8")
    (root / "a" / "mid.txt").write_text("mid", encoding="utf-8")
    (root / "a" / "b" / "deep.txt").write_text("deep", encoding="utf-8")

    names = {p.name for p in discover_files([str(root)], ScanConfig(max_depth=1))}
    assert "top.txt" in names
    assert "mid.txt" in names
    assert "deep.txt" not in names  # depth 2 exceeds max_depth=1


def test_discover_files_prunes_protected_subtree(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "root"
    secret = root / "secret"
    secret.mkdir(parents=True)
    (secret / "leak.txt").write_text("classified", encoding="utf-8")
    (root / "public.txt").write_text("public", encoding="utf-8")

    # Register the subtree (not the root) as protected; is_protected_path reads
    # config.PROTECTED_PATHS at call time so this monkeypatch takes effect.
    monkeypatch.setattr(config, "PROTECTED_PATHS", [str(secret)])

    names = {p.name for p in discover_files([str(root)], ScanConfig())}
    assert names == {"public.txt"}  # protected subtree pruned, root still scanned


def test_discover_files_tolerates_stat_errors(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "ok.txt").write_text("fine", encoding="utf-8")
    (root / "boom.txt").write_text("boom", encoding="utf-8")

    real_stat = Path.stat

    def flaky_stat(self, *args, **kwargs):
        if self.name == "boom.txt":
            raise PermissionError("denied")
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", flaky_stat)
    names = {p.name for p in discover_files([str(root)], ScanConfig())}
    assert names == {"ok.txt"}  # unreadable file skipped, scan continues


# Ã¢â€â‚¬Ã¢â€â‚¬ discover_files_streaming uncovered filter branches Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_streaming_applies_all_filters(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.py").write_text("print(1)\n", encoding="utf-8")
    (root / "b.txt").write_text("hello there", encoding="utf-8")
    (root / "empty.txt").write_text("", encoding="utf-8")  # zero bytes -> skipped
    (root / "big.log").write_text("x" * 500, encoding="utf-8")

    default = {p.name for p in discover_files_streaming([str(root)], ScanConfig())}
    assert default == {"a.py", "b.txt", "big.log"}  # empty.txt excluded

    only_py = {
        p.name
        for p in discover_files_streaming([str(root)], ScanConfig(include_extensions={".py"}))
    }
    assert only_py == {"a.py"}

    no_txt = {
        p.name
        for p in discover_files_streaming([str(root)], ScanConfig(exclude_extensions={".txt"}))
    }
    assert "b.txt" not in no_txt and "a.py" in no_txt

    small = {p.name for p in discover_files_streaming([str(root)], ScanConfig(max_file_size=50))}
    assert "big.log" not in small and "a.py" in small


def test_streaming_honours_max_depth_and_skip_dirs(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "a" / "b").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / ".git" / "cfg").write_text("gitdata", encoding="utf-8")
    (root / "top.txt").write_text("top", encoding="utf-8")
    (root / "a" / "mid.txt").write_text("mid", encoding="utf-8")
    (root / "a" / "b" / "deep.txt").write_text("deep", encoding="utf-8")

    names = {p.name for p in discover_files_streaming([str(root)], ScanConfig(max_depth=1))}
    assert "top.txt" in names
    assert "mid.txt" in names
    assert "deep.txt" not in names  # beyond max_depth
    assert "cfg" not in names  # .git pruned (dot-prefixed + skip_dirs)


def test_streaming_tolerates_stat_errors(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "ok.txt").write_text("fine", encoding="utf-8")
    (root / "boom.txt").write_text("boom", encoding="utf-8")

    real_stat = Path.stat

    def flaky_stat(self, *args, **kwargs):
        if self.name == "boom.txt":
            raise OSError("io error")
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", flaky_stat)
    names = {p.name for p in discover_files_streaming([str(root)], ScanConfig())}
    assert names == {"ok.txt"}


# Ã¢â€â‚¬Ã¢â€â‚¬ build_file_records OSError tolerance Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_build_file_records_skips_vanished_files(tmp_path: Path) -> None:
    present = tmp_path / "present.py"
    present.write_text("data", encoding="utf-8")
    missing = tmp_path / "ghost.py"  # never created -> stat raises FileNotFoundError

    records = build_file_records([present, missing], scan_id=3)
    assert [r.path for r in records] == [str(present)]  # missing one dropped


# Ã¢â€â‚¬Ã¢â€â‚¬ flush_batch change-detection skip on re-scan Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_rescan_skips_unchanged_files(db: IntelligenceDB, tmp_path: Path) -> None:
    d = tmp_path / "rescan"
    d.mkdir()
    (d / "one.txt").write_text("stable content one", encoding="utf-8")
    (d / "two.txt").write_text("stable content two", encoding="utf-8")

    orch1 = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    first_id = run(orch1.run_scan([str(d)], profile="INTELLIGENCE"))
    first = db.get_scan(first_id)
    assert first is not None
    assert first.total_files == 2  # both files sampled + stored initially

    # Second scan over the identical, untouched tree: every file is unchanged,
    # so flush_batch skips them all and nothing is re-sampled/stored.
    orch2 = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    second_id = run(orch2.run_scan([str(d)], profile="INTELLIGENCE"))

    assert second_id != first_id
    second = db.get_scan(second_id)
    assert second is not None
    assert second.status == "completed_with_warnings"
    assert second.total_files == 0  # all unchanged -> zero fresh records
    # No new immutable observations were written under the second scan id.
    assert db.list_files(scan_id=second_id, limit=50) == []
    # The originals from the first scan are still present.
    assert len(db.list_files(scan_id=first_id, limit=50)) == 2


# Ã¢â€â‚¬Ã¢â€â‚¬ get_scan_summary orchestrator helper Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


def test_get_scan_summary_present_and_missing(db: IntelligenceDB, tmp_path: Path) -> None:
    d = make_project(tmp_path)
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    summary = orch.get_scan_summary(scan_id)
    assert isinstance(summary, dict)
    assert summary["scan_id"] == scan_id
    assert summary["total_files"] >= 5

    assert orch.get_scan_summary(999_999) is None  # unknown scan -> None


# Ã¢â€â‚¬Ã¢â€â‚¬ Pipeline-stage failures route through terminal cleanup Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


class RaisingMapper:
    def detect_all(self, files, classifications, scan_id):
        raise RuntimeError("mapper down")


class RaisingDeduplicator:
    def find_duplicates(self, files, scores, classifications):
        raise RuntimeError("dedup down")


class RaisingRecommender:
    def generate_all(self, files, scores, classifications, relationships, clusters, scan_id):
        raise RuntimeError("recommender down")


@pytest.mark.parametrize(
    ("attr", "double", "message"),
    [
        ("mapper", RaisingMapper, "mapper down"),
        ("deduplicator", RaisingDeduplicator, "dedup down"),
        ("recommender", RaisingRecommender, "recommender down"),
    ],
)
def test_pipeline_stage_failure_marks_failed(
    db: IntelligenceDB, tmp_path: Path, attr: str, double, message: str
) -> None:
    d = tmp_path / "stage"
    d.mkdir()
    (d / "a.txt").write_text("body content", encoding="utf-8")

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    setattr(orch, attr, double())

    with pytest.raises(RuntimeError, match=message):
        run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    only = db.list_scans(limit=1)[0]
    assert only.status == "failed"
    finalization = stages_by_name(db, only.id)["finalization"]
    assert finalization["status"] == "failed"
    assert message in (finalization["detail"] or "")


# Ã¢â€â‚¬Ã¢â€â‚¬ upload_to_cloud: full mapping, batching, and failure branches Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬


class _FakeResp:
    """Async-context-manager response double for aiohttp POSTs."""

    def __init__(self, status: int, payload: dict, raise_exc: BaseException | None = None) -> None:
        self.status = status
        self._payload = payload
        self._raise = raise_exc

    async def __aenter__(self):
        if self._raise is not None:
            raise self._raise
        return self

    async def __aexit__(self, *args):
        return False

    async def json(self):
        return self._payload

    async def text(self):
        return "detail-text"


class RecordingSession:
    """aiohttp.ClientSession stand-in that records POSTs and never hits network."""

    instances: list[RecordingSession] = []
    scan_status: int = 200
    files_status: int = 200
    raise_exc: BaseException | None = None

    @classmethod
    def reset(cls) -> None:
        cls.instances = []
        cls.scan_status = 200
        cls.files_status = 200
        cls.raise_exc = None

    def __init__(self, *args, **kwargs) -> None:
        self.posts: list[tuple[str, dict | None]] = []
        RecordingSession.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def post(self, url, json=None, headers=None, timeout=None):
        self.posts.append((url, json))
        if url.endswith("/ingest/scan"):
            return _FakeResp(
                RecordingSession.scan_status,
                {"scan_id": 777, "counts": {"files": 1}},
                raise_exc=RecordingSession.raise_exc,
            )
        return _FakeResp(RecordingSession.files_status, {}, raise_exc=RecordingSession.raise_exc)


def _populate(db: IntelligenceDB, tmp_path: Path, monkeypatch) -> int:
    """Run one real, offline scan so the DB holds files/scores/domains/dupes/recs."""
    monkeypatch.setattr(scanner, "ENGINE_RUNTIME_URL", "")
    monkeypatch.setattr(scanner, "WORKER_SYNC_ENABLED", False)  # don't auto-upload
    d = make_project(tmp_path)
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    return run(orch.run_scan([str(d)], profile="INTELLIGENCE"))


def _arm_upload(monkeypatch) -> None:
    monkeypatch.setattr(scanner, "DRIVE_INTELLIGENCE_URL", "http://worker.local")
    monkeypatch.setattr(scanner, "WORKER_PUSH_BATCH_SIZE", 1)  # force batch path
    monkeypatch.setenv("DRIVESCAN_ENGINE_API_KEY", "unit-test-key")
    monkeypatch.setattr(scanner.aiohttp, "ClientSession", RecordingSession)


def test_upload_to_cloud_maps_and_batches(db: IntelligenceDB, tmp_path: Path, monkeypatch) -> None:
    scan_id = _populate(db, tmp_path, monkeypatch)
    RecordingSession.reset()
    _arm_upload(monkeypatch)

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    assert run(orch.upload_to_cloud(scan_id)) is True

    session = RecordingSession.instances[-1]
    urls = [u for u, _ in session.posts]
    # First POST carries the scan metadata + first file batch.
    assert urls[0] == "http://worker.local/ingest/scan"
    # With batch size 1 and 5 files, remaining files stream via /ingest/files.
    assert "http://worker.local/ingest/files" in urls
    assert urls.count("http://worker.local/ingest/files") >= 1

    scan_body = session.posts[0][1]
    assert scan_body is not None
    assert scan_body["status"] == "complete"
    assert scan_body["profile"] == "INTELLIGENCE"
    assert isinstance(scan_body["paths"], list) and scan_body["paths"]
    assert len(scan_body["files"]) == 1  # BATCH == 1
    # Domains, duplicates, and recommendations are mapped onto the first payload.
    assert scan_body["domains"]  # domain stats present
    assert scan_body["duplicates"]  # the two identical .txt files clustered
    assert scan_body["recommendations"]  # recommender produced entries
    first_file = scan_body["files"][0]
    assert set(first_file) >= {"path", "filename", "extension", "size_bytes", "content_hash"}

    # A follow-up /ingest/files batch references the worker-assigned scan id.
    files_body = next(body for url, body in session.posts if url.endswith("/ingest/files"))
    assert files_body["scan_id"] == 777
    assert files_body["files"]


def test_upload_to_cloud_returns_false_for_missing_scan(db: IntelligenceDB, monkeypatch) -> None:
    RecordingSession.reset()
    _arm_upload(monkeypatch)
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    # No scan row 424242 exists -> guarded early return, no POST attempted.
    assert run(orch.upload_to_cloud(424242)) is False
    assert RecordingSession.instances == []


def test_upload_to_cloud_returns_false_on_bad_scan_status(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    scan_id = _populate(db, tmp_path, monkeypatch)
    RecordingSession.reset()
    RecordingSession.scan_status = 500  # server rejects the initial scan POST
    _arm_upload(monkeypatch)

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    assert run(orch.upload_to_cloud(scan_id)) is False

    session = RecordingSession.instances[-1]
    urls = [u for u, _ in session.posts]
    assert urls == ["http://worker.local/ingest/scan"]  # aborted before batching


def test_upload_to_cloud_tolerates_batch_failures(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    scan_id = _populate(db, tmp_path, monkeypatch)
    RecordingSession.reset()
    RecordingSession.files_status = 500  # batch pushes fail but are non-fatal
    _arm_upload(monkeypatch)

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    # Initial scan succeeded; failing batches only warn, overall push is True.
    assert run(orch.upload_to_cloud(scan_id)) is True
    urls = [u for u, _ in RecordingSession.instances[-1].posts]
    assert "http://worker.local/ingest/files" in urls


def test_upload_to_cloud_returns_false_on_network_exception(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    scan_id = _populate(db, tmp_path, monkeypatch)
    RecordingSession.reset()
    RecordingSession.raise_exc = RuntimeError("worker unreachable")
    _arm_upload(monkeypatch)

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    assert run(orch.upload_to_cloud(scan_id)) is False


def test_upload_to_cloud_skips_without_api_key(db: IntelligenceDB, monkeypatch) -> None:
    RecordingSession.reset()
    monkeypatch.setattr(scanner, "DRIVE_INTELLIGENCE_URL", "http://worker.local")
    monkeypatch.setattr(scanner.aiohttp, "ClientSession", RecordingSession)
    monkeypatch.delenv("DRIVESCAN_ENGINE_API_KEY", raising=False)
    monkeypatch.delenv("ECHO_API_KEY", raising=False)

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    assert run(orch.upload_to_cloud(1)) is False
    assert RecordingSession.instances == []  # never opened a session
