"""Coverage tests for scanner orchestration and its failure branches.

These tests drive the *real* ``IntelligenceScanOrchestrator.run_scan`` pipeline
against temporary directories and isolated SQLite databases. Only external
engines, disk state, network sync, and deliberate failures are mocked — the
sampler, scorer, relationship mapper, deduplicator, recommender, project
advisor, classifier, and database are exercised for real wherever possible.

No real network calls and no long sleeps are performed.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

import scanner
from config import ScanConfig
from scanner import (
    IntelligenceScanOrchestrator,
    build_file_records,
    discover_files,
    discover_files_streaming,
)
from storage.db import IntelligenceDB
from storage.models import FileSample, IntelligenceScore


def run(coro):
    return asyncio.run(coro)


def stages_by_name(db: IntelligenceDB, scan_id: int) -> dict[str, dict]:
    return {row["stage"]: row for row in db.get_scan_stages(scan_id)}


# ── Test doubles (mock only the categories the task allows) ───────────────────


class FakeSampler:
    """Deterministic in-memory sampler — replaces real file content sampling."""

    def __init__(self, content_sample: str | None = None, is_binary: bool = False,
                 sha: str = "sha-fake") -> None:
        self.content_sample = content_sample
        self.is_binary = is_binary
        self.sha = sha
        self.calls = 0

    async def sample_files_parallel(self, paths, max_workers: int = 32):
        self.calls += 1
        return [
            FileSample(
                path=str(p),
                filename=Path(p).name,
                extension=Path(p).suffix.lower(),
                size_bytes=1,
                mime_type="application/octet-stream" if self.is_binary else "text/plain",
                content_sample=self.content_sample,
                is_binary=self.is_binary,
                sha256=self.sha,
                xxhash="xx-fake",
            )
            for p in paths
        ]


class NullSampler:
    """Sampler that fails to produce any sample (returns falsy results)."""

    async def sample_files_parallel(self, paths, max_workers: int = 32):
        return [None for _ in paths]


class CancellingSampler:
    """Sampler that raises cancellation mid-phase."""

    async def sample_files_parallel(self, paths, max_workers: int = 32):
        raise asyncio.CancelledError()


class FakeScorer:
    def score_file(self, rec, classifications, scan_id):
        return IntelligenceScore(
            file_id=rec.id or 0,
            scan_id=scan_id,
            overall_score=1.0,
            primary_domain=rec.detected_domain or "UNKNOWN",
        )


class RaisingScorer:
    def score_file(self, rec, classifications, scan_id):
        raise ValueError("scoring blew up")


class EmptyMapper:
    def detect_all(self, files, classifications, scan_id):
        return []


class EmptyDeduplicator:
    def find_duplicates(self, files, scores, classifications):
        return []


class EmptyRecommender:
    def generate_all(self, files, scores, classifications, relationships, clusters, scan_id):
        return []


class FakeProjectAdvisor:
    """Advisor returning a single well-formed proposal dict."""

    def analyze(self, files, scores, classifications, scan_id, file_contents=None):
        return [
            {
                "scan_id": scan_id,
                "proposal_type": "PROJECT",
                "category": "DATA_PIPELINE",
                "domain": "DATA",
                "title": "Build X Pipeline",
                "summary": "summary",
                "rationale": ["reason"],
                "suggested_stack": ["Python 3.11"],
                "suggested_name": "echo-x-pipeline",
                "effort_estimate": "Small (1-2 days)",
                "priority_score": 50.0,
                "source_files": [],
                "file_count": 1,
                "total_bytes": 1,
                "created_at": "2026-01-01T00:00:00+00:00",
            }
        ]


class RaisingProjectAdvisor:
    def analyze(self, files, scores, classifications, scan_id, file_contents=None):
        raise RuntimeError("advisor exploded")


class _FakeResp:
    def __init__(self, status: int = 200) -> None:
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def text(self):
        return "ok"

    async def json(self):
        return {"scan_id": 99, "counts": {}}


class _FakePost:
    def __init__(self, status: int = 200, raise_exc: BaseException | None = None) -> None:
        self.status = status
        self.raise_exc = raise_exc

    async def __aenter__(self):
        if self.raise_exc is not None:
            raise self.raise_exc
        return _FakeResp(self.status)

    async def __aexit__(self, *args):
        return False


class FakeClientSession:
    """Drop-in for aiohttp.ClientSession that records POSTs and never touches the network."""

    posts: list[str] = []
    raise_on_post: BaseException | None = None

    def __init__(self, *args, **kwargs) -> None:
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def post(self, url, json=None, headers=None, timeout=None):
        FakeClientSession.posts.append(url)
        return _FakePost(status=200, raise_exc=FakeClientSession.raise_on_post)

    def get(self, url, headers=None, timeout=None):
        return _FakePost(status=200)

    async def close(self):
        return None


# ── Fixtures / helpers ────────────────────────────────────────────────────────


@pytest.fixture
def db(tmp_path: Path) -> IntelligenceDB:
    return IntelligenceDB(tmp_path / "intel.db")


def make_project(tmp_path: Path) -> Path:
    """A small realistic project directory scanned by the real pipeline."""
    src = tmp_path / "project"
    src.mkdir()
    (src / "service.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n\n"
        "@app.get('/health')\ndef health():\n    return {'status': 'ok'}\n",
        encoding="utf-8",
    )
    (src / "records.json").write_text('{"records": [{"id": 1}]}', encoding="utf-8")
    (src / "notes.md").write_text("# Notes\nTODO: write more\n", encoding="utf-8")
    (src / "dup-a.txt").write_text("duplicate evidence body", encoding="utf-8")
    (src / "dup-b.txt").write_text("duplicate evidence body", encoding="utf-8")
    return src


# ── Discovery helpers ─────────────────────────────────────────────────────────


def test_discover_files_applies_filters_and_skips_empty(tmp_path: Path) -> None:
    d = tmp_path / "root"
    d.mkdir()
    (d / "a.py").write_text("print(1)\n", encoding="utf-8")
    (d / "b.txt").write_text("hello", encoding="utf-8")
    (d / "empty.txt").write_text("", encoding="utf-8")  # zero bytes -> skipped
    (d / "big.log").write_text("x" * 500, encoding="utf-8")

    names = {p.name for p in discover_files([str(d)], ScanConfig())}
    assert names == {"a.py", "b.txt", "big.log"}  # empty.txt excluded

    only_py = {p.name for p in discover_files([str(d)], ScanConfig(include_extensions={".py"}))}
    assert only_py == {"a.py"}

    no_txt = {p.name for p in discover_files([str(d)], ScanConfig(exclude_extensions={".txt"}))}
    assert "b.txt" not in no_txt and "a.py" in no_txt

    small = {p.name for p in discover_files([str(d)], ScanConfig(max_file_size=50))}
    assert "big.log" not in small and "a.py" in small


def test_discover_files_skips_missing_and_protected_paths(tmp_path: Path) -> None:
    # Missing path -> warning, skipped, empty result.
    assert discover_files([str(tmp_path / "nope")], ScanConfig()) == []
    # Protected system path -> rejected by validate_scan_path, never walked.
    assert discover_files([r"C:\Windows"], ScanConfig()) == []


def test_discover_files_streaming_yields_single_file(tmp_path: Path) -> None:
    f = tmp_path / "solo.py"
    f.write_text("x = 1\n", encoding="utf-8")
    yielded = list(discover_files_streaming([str(f)], ScanConfig()))
    assert yielded == [f]


def test_build_file_records_populates_metadata(tmp_path: Path) -> None:
    f = tmp_path / "m.py"
    f.write_text("data", encoding="utf-8")
    records = build_file_records([f], scan_id=7)
    assert len(records) == 1
    rec = records[0]
    assert rec.path == str(f)
    assert rec.filename == "m.py"
    assert rec.extension == ".py"
    assert rec.size_bytes == 4
    assert rec.scan_id == 7


# ── run_scan input validation ─────────────────────────────────────────────────


def test_run_scan_rejects_unknown_profile(db: IntelligenceDB, tmp_path: Path) -> None:
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    with pytest.raises(ValueError, match="unknown scan profile"):
        run(orch.run_scan([str(tmp_path)], profile="NOPE"))


def test_run_scan_requires_paths(db: IntelligenceDB) -> None:
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    with pytest.raises(ValueError, match="at least one scan path"):
        run(orch.run_scan([], profile="INTELLIGENCE"))


def test_run_scan_rejects_protected_path(db: IntelligenceDB) -> None:
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    with pytest.raises(ValueError, match="scan path rejected"):
        run(orch.run_scan([r"C:\Windows"], profile="INTELLIGENCE"))


def test_run_scan_rejects_unknown_preallocated_scan_id(db: IntelligenceDB, tmp_path: Path) -> None:
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    with pytest.raises(ValueError, match="preallocated scan id does not exist"):
        run(orch.run_scan([str(tmp_path)], profile="INTELLIGENCE", scan_id=4242))


def test_run_scan_reuses_preallocated_scan_id(db: IntelligenceDB, tmp_path: Path) -> None:
    d = tmp_path / "p"
    d.mkdir()
    (d / "a.txt").write_text("hi", encoding="utf-8")
    preallocated = db.create_scan(drives=[str(d)], profile="INTELLIGENCE")

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    orch.sampler = FakeSampler(content_sample="hi")
    returned = run(orch.run_scan([str(d)], profile="INTELLIGENCE", scan_id=preallocated))

    assert returned == preallocated
    assert db.count_scans() == 1  # no new scan row created


# ── Disk preflight + empty discovery ──────────────────────────────────────────


def test_disk_preflight_failure_completes_with_warnings(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    d = make_project(tmp_path)
    monkeypatch.setattr(scanner, "check_disk_space", lambda p: (False, 1.5))
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    scan = db.get_scan(scan_id)
    assert scan is not None
    assert scan.status == "completed_with_warnings"
    assert scan.total_files == 0
    stages = stages_by_name(db, scan_id)
    assert stages["discovery"]["status"] == "passed"
    assert "no files discovered" in (stages["discovery"]["detail"] or "")
    # Preflight was started but never marked passed on the abort path.
    assert stages["preflight"]["status"] == "running"


def test_empty_directory_completes_cleanly(db: IntelligenceDB, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)

    scan_id = run(orch.run_scan([str(empty)], profile="INTELLIGENCE"))

    scan = db.get_scan(scan_id)
    assert scan is not None
    assert scan.status == "completed"
    assert scan.total_files == 0


# ── Full real pipeline (degraded, engine unconfigured) ────────────────────────


def test_full_real_scan_degrades_without_engine(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    d = make_project(tmp_path)
    monkeypatch.setattr(scanner, "ENGINE_RUNTIME_URL", "")  # engine not configured

    phases: list[str] = []
    orch = IntelligenceScanOrchestrator(ScanConfig(max_depth=8), db=db)
    orch.add_progress_callback(lambda p: phases.append(p.phase))

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    scan = db.get_scan(scan_id)
    assert scan is not None
    assert scan.status == "completed_with_warnings"
    assert scan.total_files >= 5
    assert scan.files_classified >= 5

    files = db.list_files(scan_id=scan_id, limit=100)
    classifications = [
        c
        for f in files
        if f.id is not None
        for c in db.get_classifications(f.id)
    ]
    assert classifications
    # Local deterministic fallback engine is used when no runtime is configured.
    assert {c.engine_id for c in classifications} == {"LOCAL_RULES_V1"}
    assert all(c.determinism_hash for c in classifications)

    stages = stages_by_name(db, scan_id)
    assert stages["classification"]["status"] == "degraded"
    assert stages["discovery"]["status"] == "passed"
    assert stages["deduplication"]["status"] == "passed"
    assert stages["recommendations"]["status"] == "passed"
    assert stages["project_advisor"]["status"] == "passed"
    assert stages["finalization"]["status"] == "degraded"
    assert "completed_with_warnings" in (stages["finalization"]["detail"] or "")

    # Deduplication really clustered the two identical .txt files.
    clusters = db.get_duplicate_clusters(scan_id=scan_id)
    assert clusters
    assert int(stages["deduplication"]["detail"].split()[0]) == len(clusters)

    # Scores were persisted for every stored file.
    for f in files:
        assert db.get_score(f.id, scan_id=scan_id) is not None

    # Progress traversed the expected phases.
    for expected in ("discovering", "sampling", "classifying", "scoring",
                     "mapping_relationships", "deduplicating", "recommending"):
        assert expected in phases
    assert phases[-1] == "completed_with_warnings"


def test_full_real_scan_passes_when_engine_configured(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    d = tmp_path / "docs"
    d.mkdir()
    (d / "one.txt").write_text("plain content one", encoding="utf-8")
    (d / "two.txt").write_text("plain content two", encoding="utf-8")
    # A configured engine URL flips the classification stage to "passed".
    monkeypatch.setattr(scanner, "ENGINE_RUNTIME_URL", "http://engine.local")
    monkeypatch.setattr(scanner, "WORKER_SYNC_ENABLED", False)

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    scan = db.get_scan(scan_id)
    assert scan is not None
    assert scan.status == "completed"
    stages = stages_by_name(db, scan_id)
    assert stages["classification"]["status"] == "passed"
    assert stages["finalization"]["status"] == "passed"
    assert stages["worker_sync"]["status"] == "skipped"


# ── Sampling / library / sensitive branches ───────────────────────────────────


def test_sample_failure_still_stores_record_without_hash(
    db: IntelligenceDB, tmp_path: Path
) -> None:
    d = tmp_path / "s"
    d.mkdir()
    (d / "x.txt").write_text("body", encoding="utf-8")

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    orch.sampler = NullSampler()  # no sample produced
    orch.mapper = EmptyMapper()
    orch.deduplicator = EmptyDeduplicator()
    orch.recommender = EmptyRecommender()

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    files = db.list_files(scan_id=scan_id, limit=10)
    assert len(files) == 1
    assert files[0].sha256 is None  # sampler produced nothing, no hash written


def test_sensitive_findings_are_recorded(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    d = tmp_path / "code"
    d.mkdir()
    (d / "leaky.py").write_text("API_KEY = 'sk-super-secret-token-value'\n", encoding="utf-8")

    def fake_extract(path, content):
        return {
            "functions": [],
            "secrets": [
                {
                    "file_path": str(path),
                    "secret_type": "api_key",
                    "line_number": 1,
                    "match_preview": "sk-***",
                }
            ],
        }

    monkeypatch.setattr(scanner, "extract_libraries", fake_extract)
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    assert db.get_scan(scan_id) is not None
    stats = db.get_library_stats()
    assert stats.get("sensitive_findings", 0) >= 1


def test_library_extraction_failure_marks_stage_degraded(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    d = tmp_path / "code"
    d.mkdir()
    (d / "mod.py").write_text("def f():\n    return 1\n", encoding="utf-8")

    def boom(path, content):
        raise RuntimeError("extractor down")

    monkeypatch.setattr(scanner, "extract_libraries", boom)
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    scan = db.get_scan(scan_id)
    assert scan is not None
    assert scan.status == "completed_with_warnings"
    stages = stages_by_name(db, scan_id)
    assert stages["library_extraction"]["status"] == "degraded"
    assert stages["library_extraction"]["warning_count"] >= 1


def test_hash_update_failure_is_tolerated(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    d = tmp_path / "code"
    d.mkdir()
    (d / "mod.py").write_text("def f():\n    return 1\n", encoding="utf-8")

    def raise_oserror(*args, **kwargs):
        raise OSError("disk hiccup")

    monkeypatch.setattr(db, "update_file_hash", raise_oserror)
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    scan = db.get_scan(scan_id)
    assert scan is not None
    assert scan.status in {"completed", "completed_with_warnings"}


# ── Batch flushing across the 2000-file boundary ──────────────────────────────


def test_batch_flush_crosses_boundary(db: IntelligenceDB, tmp_path: Path) -> None:
    d = tmp_path / "many"
    d.mkdir()
    total = 2001  # one past the in-loop BATCH_SIZE flush threshold (2000)
    for i in range(total):
        (d / f"f{i}.bin").write_bytes(b"x")

    processed: list[int] = []
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    orch.sampler = FakeSampler(content_sample=None, is_binary=True)  # skip classification
    orch.scorer = FakeScorer()
    orch.mapper = EmptyMapper()
    orch.deduplicator = EmptyDeduplicator()
    orch.recommender = EmptyRecommender()
    orch.add_progress_callback(lambda p: processed.append(p.processed_files))

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    scan = db.get_scan(scan_id)
    assert scan is not None
    assert scan.total_files == total
    assert db.count_files(scan_id=scan_id) == total
    # The mid-loop flush reported progress exactly at the batch boundary.
    assert 2000 in processed


# ── Cancellation branches ─────────────────────────────────────────────────────


def test_cancellation_before_phases(db: IntelligenceDB, tmp_path: Path, monkeypatch) -> None:
    d = make_project(tmp_path)

    def cancel(_path):
        raise asyncio.CancelledError()

    monkeypatch.setattr(scanner, "check_disk_space", cancel)
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)

    with pytest.raises(asyncio.CancelledError):
        run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    scan = db.latest_completed_scan()  # none should be completed
    assert scan is None
    # The single created scan is terminal-cancelled, not left running.
    only = db.list_scans(limit=1)[0]
    assert only.status == "cancelled"
    stages = stages_by_name(db, only.id)
    assert stages["finalization"]["status"] == "cancelled"


def test_cancellation_during_phase(db: IntelligenceDB, tmp_path: Path) -> None:
    d = tmp_path / "c"
    d.mkdir()
    (d / "a.txt").write_text("body", encoding="utf-8")

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    orch.sampler = CancellingSampler()

    with pytest.raises(asyncio.CancelledError):
        run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    only = db.list_scans(limit=1)[0]
    assert only.status == "cancelled"
    assert stages_by_name(db, only.id)["finalization"]["status"] == "cancelled"


# ── Unexpected exception finalization ─────────────────────────────────────────


def test_scan_exception_marks_failed_and_finalizes(db: IntelligenceDB, tmp_path: Path) -> None:
    d = tmp_path / "e"
    d.mkdir()
    (d / "a.txt").write_text("body", encoding="utf-8")

    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    orch.sampler = FakeSampler(content_sample="body")
    orch.scorer = RaisingScorer()  # blows up mid-pipeline

    with pytest.raises(ValueError, match="scoring blew up"):
        run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    only = db.list_scans(limit=1)[0]
    assert only.status == "failed"  # cleaned up to a terminal state
    stages = stages_by_name(db, only.id)
    assert stages["finalization"]["status"] == "failed"
    assert "scoring blew up" in (stages["finalization"]["detail"] or "")


# ── Progress callback isolation ───────────────────────────────────────────────


def test_progress_callback_failure_is_isolated(db: IntelligenceDB) -> None:
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    received: list[str] = []

    def bad(_progress):
        raise RuntimeError("callback boom")

    orch.add_progress_callback(bad)
    orch.add_progress_callback(lambda p: received.append(p.phase))

    # A raising callback must not break broadcasting to healthy callbacks.
    orch._update_progress(phase="classifying")

    assert orch.progress.phase == "classifying"
    assert received == ["classifying"]


# ── Project Advisor + Knowledge Forge branches ────────────────────────────────


def _prep_advisor_scan(db, tmp_path, monkeypatch, advisor_cls):
    d = tmp_path / "kf"
    d.mkdir()
    (d / "one.txt").write_text("plain content", encoding="utf-8")
    monkeypatch.setattr(scanner, "ProjectAdvisor", advisor_cls)
    return IntelligenceScanOrchestrator(ScanConfig(), db=db), d


def test_project_advisor_failure_marks_degraded(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    orch, d = _prep_advisor_scan(db, tmp_path, monkeypatch, RaisingProjectAdvisor)

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    scan = db.get_scan(scan_id)
    assert scan is not None
    assert scan.status == "completed_with_warnings"
    assert stages_by_name(db, scan_id)["project_advisor"]["status"] == "degraded"


def test_knowledge_forge_disabled_still_stores_proposals(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    orch, d = _prep_advisor_scan(db, tmp_path, monkeypatch, FakeProjectAdvisor)
    monkeypatch.setattr(scanner, "KNOWLEDGE_FORGE_URL", "")  # sync disabled
    monkeypatch.setattr(scanner, "ENGINE_API_KEY", "")

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    assert stages_by_name(db, scan_id)["project_advisor"]["status"] == "passed"
    assert db.get_proposals(scan_id=scan_id)  # proposals persisted to the read db


def test_knowledge_forge_success_posts_ingest(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    orch, d = _prep_advisor_scan(db, tmp_path, monkeypatch, FakeProjectAdvisor)
    monkeypatch.setattr(scanner, "KNOWLEDGE_FORGE_URL", "http://kf.local")
    monkeypatch.setattr(scanner, "ENGINE_API_KEY", "secret-key")
    FakeClientSession.posts = []
    FakeClientSession.raise_on_post = None
    monkeypatch.setattr(scanner.aiohttp, "ClientSession", FakeClientSession)

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    assert stages_by_name(db, scan_id)["project_advisor"]["status"] == "passed"
    assert any(url == "http://kf.local/ingest" for url in FakeClientSession.posts)
    assert db.get_proposals(scan_id=scan_id)


def test_knowledge_forge_failure_is_non_fatal(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    orch, d = _prep_advisor_scan(db, tmp_path, monkeypatch, FakeProjectAdvisor)
    monkeypatch.setattr(scanner, "KNOWLEDGE_FORGE_URL", "http://kf.local")
    monkeypatch.setattr(scanner, "ENGINE_API_KEY", "secret-key")
    FakeClientSession.posts = []
    FakeClientSession.raise_on_post = RuntimeError("kf unreachable")
    monkeypatch.setattr(scanner.aiohttp, "ClientSession", FakeClientSession)

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    # KF ingest was attempted but failed; the stage still passes (non-fatal).
    assert "http://kf.local/ingest" in FakeClientSession.posts
    assert stages_by_name(db, scan_id)["project_advisor"]["status"] == "passed"
    assert db.get_scan(scan_id).status in {"completed", "completed_with_warnings"}


# ── Worker sync branches (network mocked at the boundary) ─────────────────────


def _worker_orch(db, tmp_path):
    d = tmp_path / "w"
    d.mkdir()
    (d / "one.txt").write_text("plain content", encoding="utf-8")
    return IntelligenceScanOrchestrator(ScanConfig(), db=db), d


def test_worker_sync_disabled_records_skipped(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    orch, d = _worker_orch(db, tmp_path)
    monkeypatch.setattr(scanner, "WORKER_SYNC_ENABLED", False)

    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))
    assert stages_by_name(db, scan_id)["worker_sync"]["status"] == "skipped"


def test_worker_sync_success_records_no_degraded_stage(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    orch, d = _worker_orch(db, tmp_path)
    monkeypatch.setattr(scanner, "WORKER_SYNC_ENABLED", True)

    async def fake_upload(scan_id):
        return True

    monkeypatch.setattr(orch, "upload_to_cloud", fake_upload)
    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    # On success the worker_sync stage is intentionally not recorded.
    assert "worker_sync" not in stages_by_name(db, scan_id)


def test_worker_sync_failure_records_degraded_stage(
    db: IntelligenceDB, tmp_path: Path, monkeypatch
) -> None:
    orch, d = _worker_orch(db, tmp_path)
    monkeypatch.setattr(scanner, "WORKER_SYNC_ENABLED", True)

    async def fake_upload(scan_id):
        return False

    monkeypatch.setattr(orch, "upload_to_cloud", fake_upload)
    scan_id = run(orch.run_scan([str(d)], profile="INTELLIGENCE"))

    stage = stages_by_name(db, scan_id)["worker_sync"]
    assert stage["status"] == "degraded"
    assert stage["warning_count"] >= 1


# ── upload_to_cloud early-return guards (no network) ──────────────────────────


def test_upload_to_cloud_skips_without_worker_url(
    db: IntelligenceDB, monkeypatch
) -> None:
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    monkeypatch.setattr(scanner, "DRIVE_INTELLIGENCE_URL", "")
    assert run(orch.upload_to_cloud(1)) is False


def test_upload_to_cloud_skips_without_api_key(
    db: IntelligenceDB, monkeypatch
) -> None:
    orch = IntelligenceScanOrchestrator(ScanConfig(), db=db)
    monkeypatch.setattr(scanner, "DRIVE_INTELLIGENCE_URL", "http://worker.local")
    monkeypatch.delenv("DRIVESCAN_ENGINE_API_KEY", raising=False)
    monkeypatch.delenv("ECHO_API_KEY", raising=False)
    assert run(orch.upload_to_cloud(1)) is False
