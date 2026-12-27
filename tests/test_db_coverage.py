"""Exhaustive coverage of the SQLite intelligence database (storage.db).

These tests exercise persisted-row behaviour, historical immutability, filters,
pagination, idempotency, transaction rollback, missing-row handling, schema
migration, and explicit SQLite insert-id failures. Every test uses an isolated
temporary SQLite database (via pytest ``tmp_path``) so nothing is shared.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from storage.db import SCHEMA_VERSION, IntelligenceDB
from storage.models import (
    Classification,
    DomainStats,
    DuplicateCluster,
    DuplicateMember,
    FileRecord,
    IntelligenceScore,
    Recommendation,
    Relationship,
)

# ── Helpers ──────────────────────────────────────────────────────────────────


def make_db(tmp_path: Path, name: str = "intel.db") -> IntelligenceDB:
    return IntelligenceDB(tmp_path / name)


def make_file(path: str, scan_id: int, **overrides: object) -> FileRecord:
    p = Path(path)
    data: dict[str, object] = {
        "path": str(p),
        "filename": p.name,
        "extension": p.suffix,
        "size_bytes": 100,
        "drive": p.drive or "C:",
        "parent_dir": str(p.parent),
        "depth": len(p.parts),
        "modified_at": "2026-07-16T00:00:00Z",
        "content_sample": "hello world sample",
        "scan_id": scan_id,
    }
    data.update(overrides)
    return FileRecord(**data)


def seed_file(db: IntelligenceDB, path: str, scan_id: int, **overrides: object) -> int:
    return db.upsert_file(make_file(path, scan_id, **overrides))


def make_score(file_id: int, scan_id: int, **overrides: object) -> IntelligenceScore:
    data: dict[str, object] = {
        "file_id": file_id,
        "scan_id": scan_id,
        "overall_score": 50.0,
        "quality_score": 50.0,
        "importance_score": 50.0,
        "risk_score": 10.0,
        "sensitivity_score": 10.0,
        "primary_domain": "PROG",
        "primary_engine": "engine-1",
        "scored_at": "2026-07-16T00:00:00Z",
    }
    data.update(overrides)
    return IntelligenceScore(**data)


@contextmanager
def _null_id_connect():
    """A fake connection whose cursors report ``lastrowid is None``."""
    conn = MagicMock()
    cursor = MagicMock()
    cursor.lastrowid = None
    conn.execute.return_value = cursor
    conn.executemany.return_value = cursor
    yield conn


# ── Schema / migration idempotency ───────────────────────────────────────────


def test_schema_records_version_and_is_idempotent(tmp_path):
    db = make_db(tmp_path)
    # Re-initialising must not raise or corrupt anything.
    db.initialize()
    db.initialize()
    with db._connect() as conn:
        version = conn.execute(
            "SELECT value FROM schema_info WHERE key='version'"
        ).fetchone()["value"]
        tables = {
            r["name"]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    assert version == SCHEMA_VERSION
    assert {"scans", "files", "classifications", "scan_file_observations"} <= tables


def test_reopening_existing_db_preserves_rows(tmp_path):
    db = make_db(tmp_path, "persist.db")
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    # Fresh manager over the same file — schema creation must be non-destructive.
    reopened = IntelligenceDB(tmp_path / "persist.db")
    assert reopened.get_scan(scan_id) is not None
    assert reopened.count_scans() == 1


def test_legacy_duplicate_clusters_gets_scan_id_column_migrated(tmp_path):
    db_path = tmp_path / "legacy.db"
    # Build a pre-migration duplicate_clusters table lacking scan_id.
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """CREATE TABLE duplicate_clusters (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               cluster_hash TEXT NOT NULL,
               file_count INTEGER NOT NULL,
               total_wasted_bytes INTEGER,
               best_file_id INTEGER,
               strategy TEXT,
               created_at TEXT NOT NULL
           )"""
    )
    conn.commit()
    conn.close()

    columns_before = _dup_columns(db_path)
    assert "scan_id" not in columns_before

    IntelligenceDB(db_path)  # triggers migration in _ensure_schema

    assert "scan_id" in _dup_columns(db_path)
    # Idempotent: a second open must not attempt to re-add the column.
    IntelligenceDB(db_path)
    assert "scan_id" in _dup_columns(db_path)


def _dup_columns(db_path: Path) -> set[str]:
    conn = sqlite3.connect(str(db_path))
    try:
        return {row[1] for row in conn.execute("PRAGMA table_info(duplicate_clusters)")}
    finally:
        conn.close()


# ── Scan create / update / finalisation ──────────────────────────────────────


def test_create_scan_persists_running_row_with_serialised_drives(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\", "D:\\"], "INTELLIGENCE", config={"deep": True})
    scan = db.get_scan(scan_id)
    assert scan is not None
    assert scan.status == "running"
    assert scan.completed_at is None
    assert json.loads(scan.drives) == ["C:\\", "D:\\"]
    assert json.loads(scan.config) == {"deep": True}


def test_complete_scan_writes_terminal_metrics(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    db.complete_scan(scan_id, total_files=7, total_size=1234, classified=5, skipped=2, duration=1.5)
    scan = db.get_scan(scan_id)
    assert scan.status == "completed"
    assert scan.total_files == 7
    assert scan.total_size_bytes == 1234
    assert scan.files_classified == 5
    assert scan.files_skipped == 2
    assert scan.duration_seconds == 1.5
    assert scan.completed_at is not None


def test_complete_scan_accepts_degraded_and_warning_states(tmp_path):
    db = make_db(tmp_path)
    for status in ("completed_with_warnings", "degraded"):
        scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
        db.complete_scan(scan_id, 1, 1, 1, 0, 0.1, status=status)
        assert db.get_scan(scan_id).status == status


def test_complete_scan_rejects_untruthful_status(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    with pytest.raises(ValueError, match="invalid completion status"):
        db.complete_scan(scan_id, 1, 1, 1, 0, 0.1, status="completed_but_lying")
    # The scan must remain untouched (still running) after a rejected completion.
    assert db.get_scan(scan_id).status == "running"


def test_fail_scan_marks_failed_and_stamps_completion(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    db.fail_scan(scan_id)
    scan = db.get_scan(scan_id)
    assert scan.status == "failed"
    assert scan.completed_at is not None


def test_list_scans_and_count_and_latest_completed(tmp_path):
    db = make_db(tmp_path)
    first = db.create_scan(["C:\\"], "INTEL_FAST")
    second = db.create_scan(["C:\\"], "INTEL_FAST")
    third = db.create_scan(["C:\\"], "INTEL_FAST")
    db.complete_scan(first, 0, 0, 0, 0, 0.1)
    db.fail_scan(second)  # terminal but not a completion
    db.complete_scan(third, 0, 0, 0, 0, 0.1, status="degraded")

    assert db.count_scans() == 3
    listed = db.list_scans(limit=2)
    assert [s.id for s in listed] == [third, second]  # newest first, limit honoured
    # third is the newest terminal completion (degraded counts, failed does not).
    assert db.latest_completed_scan().id == third


def test_latest_completed_scan_none_when_only_running(tmp_path):
    db = make_db(tmp_path)
    db.create_scan(["C:\\"], "INTEL_FAST")
    assert db.latest_completed_scan() is None


def test_get_scan_returns_none_for_missing_row(tmp_path):
    db = make_db(tmp_path)
    assert db.get_scan(999999) is None


# ── Cancellation requests ────────────────────────────────────────────────────


def test_cancel_scan_only_affects_running_scans(tmp_path):
    db = make_db(tmp_path)
    running = db.create_scan(["C:\\"], "INTEL_FAST")
    db.cancel_scan(running)
    assert db.get_scan(running).status == "cancelled"

    finished = db.create_scan(["C:\\"], "INTEL_FAST")
    db.complete_scan(finished, 0, 0, 0, 0, 0.1)
    db.cancel_scan(finished)  # must be a no-op — the scan already completed
    assert db.get_scan(finished).status == "completed"


# ── Stage records ────────────────────────────────────────────────────────────


def test_record_stage_upserts_and_marks_terminal_completion(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    db.record_stage(scan_id, "discover", "running")
    running = db.get_scan_stages(scan_id)
    assert len(running) == 1
    assert running[0]["status"] == "running"
    assert running[0]["completed_at"] is None  # non-terminal

    db.record_stage(scan_id, "discover", "passed", detail="found 3", warning_count=1)
    stages = db.get_scan_stages(scan_id)
    assert len(stages) == 1  # upsert, not a second row
    assert stages[0]["status"] == "passed"
    assert stages[0]["detail"] == "found 3"
    assert stages[0]["warning_count"] == 1
    assert stages[0]["completed_at"] is not None  # terminal status stamps completion


def test_get_scan_stages_preserves_insertion_order(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    for stage in ("preflight", "discover", "classify", "score"):
        db.record_stage(scan_id, stage, "passed")
    assert [s["stage"] for s in db.get_scan_stages(scan_id)] == [
        "preflight",
        "discover",
        "classify",
        "score",
    ]


# ── File upsert + immutable observations ─────────────────────────────────────


def test_upsert_file_inserts_then_updates_same_row(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    path = str(tmp_path / "doc.txt")
    file_id = seed_file(db, path, scan_id, size_bytes=10)
    again = seed_file(db, path, scan_id, size_bytes=42)
    assert again == file_id  # UNIQUE(path) → same row updated, not duplicated
    stored = db.get_file(file_id)
    assert stored.size_bytes == 42
    assert db.count_files() == 1


def test_upsert_file_tracks_first_and_last_modified_scan(tmp_path):
    db = make_db(tmp_path)
    scan_one = db.create_scan(["C:\\"], "INTEL_FAST")
    scan_two = db.create_scan(["C:\\"], "INTEL_FAST")
    path = str(tmp_path / "versioned.txt")
    file_id = seed_file(db, path, scan_one, modified_at="2026-01-01T00:00:00Z")
    # Same path, later scan, changed mtime → last_modified_scan_id advances.
    seed_file(db, path, scan_two, modified_at="2026-02-02T00:00:00Z")
    stored = db.get_file(file_id)
    assert stored.first_seen_scan_id == scan_one
    assert stored.last_modified_scan_id == scan_two


def test_scan_file_observation_snapshot_is_immutable(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    file_id = seed_file(db, str(tmp_path / "snap.txt"), scan_id, size_bytes=11)
    with pytest.raises(sqlite3.IntegrityError):
        with db._connect() as conn:
            conn.execute(
                "UPDATE scan_file_observations SET size_bytes=999 WHERE scan_id=? AND file_id=?",
                (scan_id, file_id),
            )
    with pytest.raises(sqlite3.IntegrityError):
        with db._connect() as conn:
            conn.execute(
                "DELETE FROM scan_file_observations WHERE scan_id=? AND file_id=?",
                (scan_id, file_id),
            )


def test_per_scan_observation_history_survives_reupsert(tmp_path):
    db = make_db(tmp_path)
    scan_one = db.create_scan(["C:\\"], "INTEL_FAST")
    scan_two = db.create_scan(["C:\\"], "INTEL_FAST")
    path = str(tmp_path / "history.txt")
    file_id = seed_file(db, path, scan_one, size_bytes=10)
    seed_file(db, path, scan_two, size_bytes=90)
    # Scan-scoped reads come from the immutable observation snapshots.
    assert db.list_files(scan_id=scan_one)[0].size_bytes == 10
    assert db.list_files(scan_id=scan_two)[0].size_bytes == 90
    assert db.get_file(file_id).size_bytes == 90  # live table shows latest


def test_upsert_files_batch_inserts_and_updates(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    p1 = str(tmp_path / "a.txt")
    p2 = str(tmp_path / "b.txt")
    ids = db.upsert_files_batch([make_file(p1, scan_id, size_bytes=1), make_file(p2, scan_id)])
    assert len(ids) == 2
    # Re-batch p1 with new size → same id, updated row.
    ids2 = db.upsert_files_batch([make_file(p1, scan_id, size_bytes=500)])
    assert ids2[0] == ids[0]
    assert db.get_file(ids[0]).size_bytes == 500
    assert db.count_files() == 2


def test_get_file_lookups_and_missing_rows(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    path = str(tmp_path / "find.txt")
    file_id = seed_file(db, path, scan_id)
    assert db.get_file_by_path(path).id == file_id
    assert db.get_file_by_path(str(tmp_path / "absent.txt")) is None
    assert db.get_file(999999) is None


def test_count_files_scoped_and_global(tmp_path):
    db = make_db(tmp_path)
    scan_one = db.create_scan(["C:\\"], "INTEL_FAST")
    scan_two = db.create_scan(["C:\\"], "INTEL_FAST")
    seed_file(db, str(tmp_path / "one.txt"), scan_one)
    seed_file(db, str(tmp_path / "two.txt"), scan_two)
    assert db.count_files() == 2
    assert db.count_files(scan_id=scan_one) == 1
    assert db.count_files(scan_id=scan_two) == 1


def test_get_files_needing_classification_excludes_classified(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    unclassified = seed_file(db, str(tmp_path / "todo.py"), scan_id, size_bytes=200)
    classified = seed_file(db, str(tmp_path / "done.py"), scan_id, size_bytes=100)
    db.insert_classification(
        Classification(file_id=classified, scan_id=scan_id, domain="PROG", topic="x", score=1.0)
    )
    pending = db.get_files_needing_classification(scan_id)
    assert [f.id for f in pending] == [unclassified]


# ── list_files filters + pagination ──────────────────────────────────────────


def test_list_files_pagination_is_stable_and_ordered(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    ids = [seed_file(db, str(tmp_path / f"f{i}.txt"), scan_id) for i in range(3)]
    first_page = db.list_files(limit=2, offset=0)
    second_page = db.list_files(limit=2, offset=2)
    assert [f.id for f in first_page] == ids[:2]
    assert [f.id for f in second_page] == ids[2:]


def test_list_files_filters_by_drive_and_extension(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    seed_file(db, str(tmp_path / "keep.log"), scan_id, drive="C:", extension=".log")
    seed_file(db, str(tmp_path / "skip.txt"), scan_id, drive="C:", extension=".txt")
    seed_file(db, str(tmp_path / "other.log"), scan_id, drive="D:", extension=".log")

    logs = db.list_files(extension=".log")
    assert {f.extension for f in logs} == {".log"}
    assert len(logs) == 2
    c_drive = db.list_files(drive="C:")
    assert {f.drive for f in c_drive} == {"C:"}
    assert len(c_drive) == 2


def test_list_files_scan_scoped_filter_by_domain(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    prog = seed_file(db, str(tmp_path / "code.py"), scan_id)
    legal = seed_file(db, str(tmp_path / "brief.txt"), scan_id)
    db.upsert_score(make_score(prog, scan_id, primary_domain="PROG"))
    db.upsert_score(make_score(legal, scan_id, primary_domain="LEGAL"))
    only_prog = db.list_files(scan_id=scan_id, domain="PROG")
    assert [f.id for f in only_prog] == [prog]


# ── Classifications ──────────────────────────────────────────────────────────


def test_insert_classification_and_ordering_by_score(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    file_id = seed_file(db, str(tmp_path / "c.py"), scan_id)
    db.insert_classification(
        Classification(file_id=file_id, scan_id=scan_id, domain="PROG", topic="low", score=1.0)
    )
    db.insert_classification(
        Classification(file_id=file_id, scan_id=scan_id, domain="PROG", topic="high", score=9.0)
    )
    got = db.get_classifications(file_id)
    assert [c.topic for c in got] == ["high", "low"]  # ORDER BY score DESC


def test_insert_classifications_batch_and_domain_query(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    file_id = seed_file(db, str(tmp_path / "b.py"), scan_id)
    n = db.insert_classifications_batch(
        [
            Classification(file_id=file_id, scan_id=scan_id, domain="PROG", topic="a", score=2.0),
            Classification(file_id=file_id, scan_id=scan_id, domain="LEGAL", topic="b", score=3.0),
            Classification(file_id=file_id, scan_id=scan_id, domain="PROG", topic="c", score=5.0),
        ]
    )
    assert n == 3
    prog = db.get_classifications_by_domain(scan_id, "PROG")
    assert [c.topic for c in prog] == ["c", "a"]  # domain-filtered, score DESC
    assert db.get_classifications_by_domain(scan_id, "UNKNOWN") == []


# ── Score snapshots ──────────────────────────────────────────────────────────


def test_upsert_score_updates_live_but_observation_is_immutable(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    file_id = seed_file(db, str(tmp_path / "s.py"), scan_id)
    db.upsert_score(make_score(file_id, scan_id, overall_score=10.0))
    db.upsert_score(make_score(file_id, scan_id, overall_score=88.0))
    # Live score reflects the latest write.
    assert db.get_score(file_id).overall_score == 88.0
    # The immutable per-scan observation retains the original snapshot.
    assert db.get_score(file_id, scan_id=scan_id).overall_score == 10.0


def test_get_score_missing_returns_none(tmp_path):
    db = make_db(tmp_path)
    assert db.get_score(123) is None
    assert db.get_score(123, scan_id=1) is None


def test_get_top_scores_scoped_and_invalid_dimension_falls_back(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    low = seed_file(db, str(tmp_path / "low.py"), scan_id)
    high = seed_file(db, str(tmp_path / "high.py"), scan_id)
    db.upsert_score(make_score(low, scan_id, overall_score=5.0))
    db.upsert_score(make_score(high, scan_id, overall_score=95.0))

    top = db.get_top_scores(scan_id=scan_id)
    assert [r["file_id"] for r in top] == [high, low]
    assert top[0]["path"].endswith("high.py")  # joined file metadata present
    # An unknown dimension must silently fall back to overall_score, not error.
    fallback = db.get_top_scores(dimension="not_a_column", scan_id=scan_id)
    assert [r["file_id"] for r in fallback] == [high, low]


def test_get_high_risk_files_threshold_and_scope(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    risky = seed_file(db, str(tmp_path / "risky.py"), scan_id)
    safe = seed_file(db, str(tmp_path / "safe.py"), scan_id)
    db.upsert_score(make_score(risky, scan_id, risk_score=90.0))
    db.upsert_score(make_score(safe, scan_id, risk_score=5.0))

    scoped = db.get_high_risk_files(threshold=70.0, scan_id=scan_id)
    assert [r["file_id"] for r in scoped] == [risky]
    global_hits = db.get_high_risk_files(threshold=70.0)
    assert [r["path"] for r in global_hits] == [str(tmp_path / "risky.py")]


def test_get_score_distribution_buckets(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    for i, score in enumerate((10.0, 12.0, 80.0)):
        fid = seed_file(db, str(tmp_path / f"d{i}.py"), scan_id)
        db.upsert_score(make_score(fid, scan_id, overall_score=score))
    buckets = db.get_score_distribution(dimension="overall_score", buckets=10, scan_id=scan_id)
    total = sum(b["count"] for b in buckets)
    assert total == 3
    # Two files land in the 10-20 bucket, one in the 80-90 bucket.
    assert any(b["count"] == 2 for b in buckets)


# ── Relationships ────────────────────────────────────────────────────────────


def test_relationships_insert_batch_and_bidirectional_lookup(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    a = seed_file(db, str(tmp_path / "a.py"), scan_id)
    b = seed_file(db, str(tmp_path / "b.py"), scan_id)
    c = seed_file(db, str(tmp_path / "c.py"), scan_id)
    db.insert_relationship(
        Relationship(source_file_id=a, target_file_id=b, relationship_type="references",
                     confidence=0.4, scan_id=scan_id)
    )
    n = db.insert_relationships_batch(
        [
            Relationship(source_file_id=c, target_file_id=a, relationship_type="supersedes",
                         confidence=0.9, scan_id=scan_id),
        ]
    )
    assert n == 1
    rels = db.get_file_relationships(a)  # a appears as source and as target
    assert len(rels) == 2
    assert rels[0].confidence == 0.9  # ORDER BY confidence DESC
    assert {r.relationship_type for r in rels} == {"references", "supersedes"}


# ── Duplicate clusters + members ─────────────────────────────────────────────


def test_duplicate_cluster_insert_persists_members(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    keeper = seed_file(db, str(tmp_path / "keep.txt"), scan_id)
    dup = seed_file(db, str(tmp_path / "dup.txt"), scan_id)
    cluster = DuplicateCluster(
        cluster_hash="hash-1",
        file_count=2,
        total_wasted_bytes=100,
        best_file_id=keeper,
        members=[
            DuplicateMember(file_id=keeper, is_keeper=1),
            DuplicateMember(file_id=dup, is_keeper=0),
        ],
    )
    cluster_id = db.insert_duplicate_cluster(cluster, scan_id=scan_id)
    clusters = db.get_duplicate_clusters(scan_id=scan_id)
    assert len(clusters) == 1
    member_ids = {int(x) for x in clusters[0]["member_ids"].split(",")}
    assert member_ids == {keeper, dup}
    with db._connect() as conn:
        rows = conn.execute(
            "SELECT file_id, is_keeper FROM duplicate_members WHERE cluster_id=?", (cluster_id,)
        ).fetchall()
    assert {(r["file_id"], r["is_keeper"]) for r in rows} == {(keeper, 1), (dup, 0)}


def test_duplicate_clusters_respect_min_count(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    f = seed_file(db, str(tmp_path / "only.txt"), scan_id)
    db.insert_duplicate_cluster(
        DuplicateCluster(cluster_hash="h", file_count=2, total_wasted_bytes=1,
                         members=[DuplicateMember(file_id=f, is_keeper=1)]),
        scan_id=scan_id,
    )
    assert len(db.get_duplicate_clusters(min_count=2, scan_id=scan_id)) == 1
    assert db.get_duplicate_clusters(min_count=3, scan_id=scan_id) == []


def test_duplicate_clusters_scope_excludes_other_scans(tmp_path):
    db = make_db(tmp_path)
    scan_one = db.create_scan(["C:\\"], "INTEL_FAST")
    scan_two = db.create_scan(["C:\\"], "INTEL_FAST")
    f = seed_file(db, str(tmp_path / "x.txt"), scan_one)
    db.insert_duplicate_cluster(
        DuplicateCluster(cluster_hash="h", file_count=2, total_wasted_bytes=1,
                         members=[DuplicateMember(file_id=f, is_keeper=1)]),
        scan_id=scan_one,
    )
    assert len(db.get_duplicate_clusters(scan_id=scan_one)) == 1
    assert db.get_duplicate_clusters(scan_id=scan_two) == []


def test_duplicate_clusters_null_scan_matched_via_observations(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    f = seed_file(db, str(tmp_path / "legacy.txt"), scan_id)  # creates observation for scan_id
    # A legacy cluster with no scan ownership, but its member was observed in scan_id.
    db.insert_duplicate_cluster(
        DuplicateCluster(cluster_hash="h", file_count=2, total_wasted_bytes=1,
                         members=[DuplicateMember(file_id=f, is_keeper=1)]),
        scan_id=None,
    )
    matched = db.get_duplicate_clusters(scan_id=scan_id)
    assert len(matched) == 1


def test_insert_duplicate_cluster_rolls_back_on_member_conflict(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    f = seed_file(db, str(tmp_path / "r.txt"), scan_id)
    # Two members with the same file_id violate the (cluster_id, file_id) PK,
    # which must abort the whole insert — leaving no orphaned cluster row.
    bad = DuplicateCluster(
        cluster_hash="rollback",
        file_count=2,
        total_wasted_bytes=1,
        members=[
            DuplicateMember(file_id=f, is_keeper=1),
            DuplicateMember(file_id=f, is_keeper=0),
        ],
    )
    with pytest.raises(sqlite3.IntegrityError):
        db.insert_duplicate_cluster(bad, scan_id=scan_id)
    with db._connect() as conn:
        remaining = conn.execute("SELECT COUNT(*) AS c FROM duplicate_clusters").fetchone()["c"]
        members = conn.execute("SELECT COUNT(*) AS c FROM duplicate_members").fetchone()["c"]
    assert remaining == 0  # transaction rolled back
    assert members == 0


# ── Recommendations ──────────────────────────────────────────────────────────


def test_recommendation_insert_get_and_status_update(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    rec_id = db.insert_recommendation(
        Recommendation(scan_id=scan_id, category="archive", severity="high", title="Old files",
                       description="Archive stale data")
    )
    rec = db.get_recommendation(rec_id)
    assert rec.title == "Old files"
    assert rec.status == "pending"
    db.update_recommendation_status(rec_id, "dismissed")
    assert db.get_recommendation(rec_id).status == "dismissed"
    assert db.get_recommendation(999999) is None


def test_recommendations_batch_and_filters(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    n = db.insert_recommendations_batch(
        [
            Recommendation(scan_id=scan_id, category="delete", severity="critical", title="t1",
                           description="d1", status="pending"),
            Recommendation(scan_id=scan_id, category="archive", severity="low", title="t2",
                           description="d2", status="done"),
            Recommendation(scan_id=scan_id, category="delete", severity="low", title="t3",
                           description="d3", status="pending"),
        ]
    )
    assert n == 3
    assert len(db.get_recommendations(scan_id=scan_id)) == 3
    assert len(db.get_recommendations(category="delete")) == 2
    assert len(db.get_recommendations(severity="critical")) == 1
    assert len(db.get_recommendations(status="pending")) == 2
    assert len(db.get_recommendations(category="delete", severity="critical")) == 1
    assert len(db.get_recommendations(limit=1)) == 1  # limit honoured


# ── Project Advisor proposals ────────────────────────────────────────────────


def _insert_proposal(db: IntelligenceDB, scan_id: int, **overrides: object) -> None:
    row: dict[str, object] = {
        "scan_id": scan_id,
        "proposal_type": "PROJECT",
        "category": "PROMOTE_PARTIAL",
        "domain": "PROG",
        "title": "Finish it",
        "summary": "s",
        "rationale": json.dumps(["needs work"]),
        "suggested_stack": json.dumps(["Python"]),
        "suggested_name": "thing",
        "effort_estimate": "small",
        "priority_score": 50.0,
        "source_files": json.dumps([r"C:\proj\x.py"]),
        "existing_functions": json.dumps([]),
        "existing_classes": json.dumps([]),
        "capabilities": json.dumps([]),
        "duplicate_functions": json.dumps([]),
        "file_count": 1,
        "total_bytes": 10,
        "created_at": "2026-07-16T00:00:00Z",
    }
    row.update(overrides)
    cols = ",".join(row.keys())
    placeholders = ",".join("?" for _ in row)
    with db._connect() as conn:
        conn.execute(
            f"INSERT INTO project_proposals ({cols}) VALUES ({placeholders})",
            tuple(row.values()),
        )
        conn.commit()


def test_get_proposals_parses_json_and_derives_kind(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    _insert_proposal(db, scan_id, category="PROMOTE_PARTIAL", priority_score=80.0)
    _insert_proposal(db, scan_id, category="DATA_PIPELINE", proposal_type="PROGRAM",
                     priority_score=40.0)
    proposals = db.get_proposals(scan_id=scan_id)
    assert [p["priority_score"] for p in proposals] == [80.0, 40.0]  # priority DESC
    assert proposals[0]["kind"] == "completion"
    assert proposals[1]["kind"] == "new_build"
    assert proposals[0]["source_files"] == [r"C:\proj\x.py"]  # JSON parsed to list


def test_get_proposals_kind_filters(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    _insert_proposal(db, scan_id, category="PROMOTE_PARTIAL", proposal_type="PROJECT")
    _insert_proposal(db, scan_id, category="DATA_PIPELINE", proposal_type="PROGRAM")

    completion = db.get_proposals(kind="completion")
    assert all(p["kind"] == "completion" for p in completion)
    assert len(completion) == 1

    new_build = db.get_proposals(kind="new_build")
    assert all(p["kind"] == "new_build" for p in new_build)
    assert len(new_build) == 1

    assert len(db.get_proposals(kind="program")) == 1  # proposal_type filter
    assert len(db.get_proposals(kind="DATA_PIPELINE")) == 1  # raw category filter


def test_get_proposals_tolerates_malformed_json_field(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    _insert_proposal(db, scan_id, rationale="this is not json")
    proposal = db.get_proposals(scan_id=scan_id)[0]
    assert proposal["rationale"] == []  # malformed JSON degrades to empty list


def test_count_proposals_scoped_and_global(tmp_path):
    db = make_db(tmp_path)
    scan_one = db.create_scan(["C:\\"], "INTEL_FAST")
    scan_two = db.create_scan(["C:\\"], "INTEL_FAST")
    _insert_proposal(db, scan_one)
    _insert_proposal(db, scan_one)
    _insert_proposal(db, scan_two)
    assert db.count_proposals() == 3
    assert db.count_proposals(scan_id=scan_one) == 2


def test_proposal_reads_survive_missing_table(tmp_path):
    db = make_db(tmp_path)
    with db._connect() as conn:
        conn.execute("DROP TABLE project_proposals")
        conn.commit()
    # OperationalError must be swallowed into safe empties, not raised.
    assert db.get_proposals() == []
    assert db.count_proposals() == 0


# ── Domain stats + summary + search ──────────────────────────────────────────


def test_upsert_domain_stats_is_idempotent_on_conflict(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    db.upsert_domain_stats(DomainStats(scan_id=scan_id, domain="PROG", file_count=3))
    db.upsert_domain_stats(DomainStats(scan_id=scan_id, domain="PROG", file_count=9))
    stats = db.get_domain_stats(scan_id)
    assert len(stats) == 1  # UNIQUE(scan_id, domain) → updated in place
    assert stats[0].file_count == 9


def test_get_scan_summary_aggregates_evidence(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    fid = seed_file(db, str(tmp_path / "sum.py"), scan_id)
    db.insert_classification(
        Classification(file_id=fid, scan_id=scan_id, domain="PROG", topic="t", score=1.0)
    )
    db.upsert_score(make_score(fid, scan_id, quality_score=80.0, risk_score=90.0,
                               sensitivity_score=85.0))
    db.insert_recommendation(
        Recommendation(scan_id=scan_id, category="review", severity="low", title="r",
                       description="d")
    )
    db.upsert_domain_stats(DomainStats(scan_id=scan_id, domain="PROG", file_count=1))
    db.complete_scan(scan_id, 1, 100, 1, 0, 0.2)

    summary = db.get_scan_summary(scan_id)
    assert summary is not None
    assert summary.domain_distribution == {"PROG": 1}
    assert summary.recommendation_count == 1
    assert summary.high_risk_count == 1
    assert summary.sensitive_count == 1
    assert summary.avg_quality == 80.0


def test_get_scan_summary_none_for_missing_scan(tmp_path):
    db = make_db(tmp_path)
    assert db.get_scan_summary(424242) is None


def test_get_scan_summary_zero_score_rows_returns_zero_counts(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    db.complete_scan(scan_id, 0, 0, 0, 0, 0.1)

    summary = db.get_scan_summary(scan_id)

    assert summary is not None
    assert summary.high_risk_count == 0
    assert summary.sensitive_count == 0


def test_search_files_matches_name_path_and_content(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    fid = seed_file(db, str(tmp_path / "invoice_2026.pdf"), scan_id,
                    content_sample="quarterly revenue")
    db.upsert_score(make_score(fid, scan_id, overall_score=70.0))
    assert any(r["id"] == fid for r in db.search_files("invoice"))
    assert any(r["id"] == fid for r in db.search_files("revenue"))
    assert db.search_files("no-such-token-xyz") == []


# ── Change detection ─────────────────────────────────────────────────────────


def test_file_hash_roundtrip_and_unchanged_detection(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    path = str(tmp_path / "hashme.bin")
    assert db.file_unchanged(path, "2026-07-16T00:00:00Z", 500) is False  # no record yet
    db.update_file_hash(path, "sha", "xx", 500, "2026-07-16T00:00:00Z", scan_id)
    assert db.file_unchanged(path, "2026-07-16T00:00:00Z", 500) is True
    assert db.file_unchanged(path, "2026-07-17T00:00:00Z", 500) is False  # mtime changed
    assert db.file_unchanged(path, "2026-07-16T00:00:00Z", 999) is False  # size changed


def test_update_file_hash_is_idempotent_replace(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    path = str(tmp_path / "replace.bin")
    db.update_file_hash(path, "sha1", "xx1", 10, "2026-01-01T00:00:00Z", scan_id)
    db.update_file_hash(path, "sha2", "xx2", 20, "2026-02-01T00:00:00Z", scan_id)
    with db._connect() as conn:
        rows = conn.execute("SELECT sha256, size_bytes FROM file_hashes WHERE path=?", (path,))
        rows = rows.fetchall()
    assert len(rows) == 1  # INSERT OR REPLACE keeps a single row
    assert rows[0]["sha256"] == "sha2"
    assert rows[0]["size_bytes"] == 20


# ── Library store + stats ────────────────────────────────────────────────────


def test_store_library_batch_counts_and_dedupes_functions(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    func_a = {
        "name": "helper", "language": "python", "signature": "helper()",
        "body_hash": "shared-hash", "file_path": r"C:\a.py", "arg_count": 0,
    }
    func_b = {**func_a, "file_path": r"C:\b.py"}  # same body_hash, different file
    counts_a = db.store_library_batch(scan_id, {"functions": [func_a], "patterns": [
        {"pattern": "singleton", "language": "python", "file_path": r"C:\a.py"}
    ]})
    counts_b = db.store_library_batch(scan_id, {"functions": [func_b]})
    assert counts_a["functions"] == 1
    assert counts_a["patterns"] == 1
    assert counts_b["functions"] == 1

    stats = db.get_library_stats()
    assert stats["lib_functions"] == 2
    assert stats["lib_patterns"] == 1
    # The shared body_hash across two files is surfaced as a duplicate.
    assert any(d["name"] == "helper" and d["copies"] >= 2 for d in stats["top_duplicates"])


def test_store_library_batch_records_sensitive_findings(tmp_path):
    db = make_db(tmp_path)
    scan_id = db.create_scan(["C:\\"], "INTEL_FAST")
    counts = db.store_library_batch(
        scan_id,
        {"secrets": [{"file_path": r"C:\s.py", "secret_type": "aws_key",
                      "line_number": 3, "match_preview": "AKIA..."}]},
    )
    assert counts["secrets"] == 1
    assert db.get_library_stats()["sensitive_findings"] == 1


# ── Explicit SQLite insert-id failures (mocked) ──────────────────────────────


def test_create_scan_raises_when_sqlite_returns_no_id(tmp_path, monkeypatch):
    db = make_db(tmp_path)
    monkeypatch.setattr(db, "_connect", _null_id_connect)
    with pytest.raises(RuntimeError, match="scan id"):
        db.create_scan(["C:\\"], "INTEL_FAST")


def test_insert_classification_raises_when_sqlite_returns_no_id(tmp_path, monkeypatch):
    db = make_db(tmp_path)
    monkeypatch.setattr(db, "_connect", _null_id_connect)
    with pytest.raises(RuntimeError, match="id after insert"):
        db.insert_classification(Classification(file_id=1, scan_id=1, domain="PROG", topic="t"))


def test_insert_relationship_raises_when_sqlite_returns_no_id(tmp_path, monkeypatch):
    db = make_db(tmp_path)
    monkeypatch.setattr(db, "_connect", _null_id_connect)
    with pytest.raises(RuntimeError, match="id after insert"):
        db.insert_relationship(Relationship(source_file_id=1, target_file_id=2, scan_id=1))


def test_insert_recommendation_raises_when_sqlite_returns_no_id(tmp_path, monkeypatch):
    db = make_db(tmp_path)
    monkeypatch.setattr(db, "_connect", _null_id_connect)
    with pytest.raises(RuntimeError, match="id after insert"):
        db.insert_recommendation(
            Recommendation(scan_id=1, category="review", severity="low", title="t",
                           description="d")
        )


def test_insert_duplicate_cluster_raises_when_sqlite_returns_no_id(tmp_path, monkeypatch):
    db = make_db(tmp_path)
    monkeypatch.setattr(db, "_connect", _null_id_connect)
    with pytest.raises(RuntimeError, match="duplicate-cluster id"):
        db.insert_duplicate_cluster(
            DuplicateCluster(cluster_hash="h", file_count=1,
                             members=[DuplicateMember(file_id=1, is_keeper=1)]),
            scan_id=1,
        )
