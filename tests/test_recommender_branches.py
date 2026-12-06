"""Branch coverage for the recommendation engine's less-common paths.

Targets the encrypt skip-list, the update generator, the per-generator
exception guard, human-size overflow, and stats aggregation over real
recommendations.
"""

from __future__ import annotations

from typing import cast

from intelligence.recommender import RecommendationEngine, _human_size
from storage.models import (
    FileRecord,
    IntelligenceScore,
    Relationship,
    RelationshipType,
)


def _file(fid: int, **kwargs: object) -> FileRecord:
    defaults: dict[str, object] = {
        "path": f"O:/t/f{fid}.txt",
        "filename": f"f{fid}.txt",
        "extension": ".txt",
        "size_bytes": 1000,
    }
    defaults.update(kwargs)
    return FileRecord(id=fid, **defaults)


def _score(fid: int, **kwargs: object) -> IntelligenceScore:
    defaults: dict[str, object] = {
        "file_id": fid,
        "importance_score": 50.0,
        "sensitivity_score": 20.0,
        "staleness_score": 30.0,
        "risk_score": 20.0,
        "primary_domain": "PROG",
    }
    defaults.update(kwargs)
    return IntelligenceScore(**defaults)


def test_human_size_petabyte_overflow() -> None:
    assert _human_size(2 * 1024**5).endswith("PB")


def test_encrypt_skips_already_encrypted_extension() -> None:
    files = [_file(1, extension=".gpg"), _file(2, extension=".txt")]
    scores = {1: _score(1, sensitivity_score=90.0), 2: _score(2, sensitivity_score=90.0)}
    recs = RecommendationEngine().generate_all(files, scores, {}, [], [], scan_id=1)
    encrypt = [r for r in recs if r.category == "encrypt"]
    assert encrypt
    assert encrypt[0].affected_count == 1


def test_backup_excludes_files_with_duplicates() -> None:
    files = [_file(1), _file(2)]
    scores = {1: _score(1, importance_score=90.0), 2: _score(2, importance_score=90.0)}
    rels = [
        Relationship(
            source_file_id=2,
            target_file_id=99,
            relationship_type=RelationshipType.DUPLICATES.value,
        )
    ]
    recs = RecommendationEngine().generate_all(files, scores, {}, rels, [], scan_id=1)
    backup = [r for r in recs if r.category == "backup"]
    assert backup
    assert backup[0].affected_count == 1


def test_update_flags_stale_but_important_documents() -> None:
    files = [_file(1)]
    scores = {1: _score(1, staleness_score=60.0, importance_score=70.0)}
    recs = RecommendationEngine().generate_all(files, scores, {}, [], [], scan_id=1)
    update = [r for r in recs if r.category == "update"]
    assert update
    assert update[0].affected_count == 1


def test_generate_all_survives_generator_exception() -> None:
    # A non-model object makes the file-iterating generators raise; the engine
    # must catch, log, and continue rather than propagate.
    bad_files = cast("list[FileRecord]", [object()])
    recs = RecommendationEngine().generate_all(bad_files, {}, {}, [], [], scan_id=1)
    assert recs == []


def test_get_stats_aggregates_real_recommendations() -> None:
    files = [_file(1)]
    scores = {1: _score(1, risk_score=90.0)}
    engine = RecommendationEngine()
    engine.generate_all(files, scores, {}, [], [], scan_id=1)
    stats = engine.get_stats()
    assert stats["total_recommendations"] >= 1
    assert stats["total_affected_files"] >= 1
    assert "review" in stats["by_category"]
