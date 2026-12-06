"""Branch coverage for relationship_mapper supersedes + reference edges."""

from __future__ import annotations

from intelligence.relationship_mapper import RelationshipMapper
from storage.models import Classification, FileRecord, RelationshipType


def _file(fid: int | None, filename: str, modified: str | None = None, **kwargs: object) -> FileRecord:
    defaults: dict[str, object] = {
        "path": f"O:/t/{filename}",
        "filename": filename,
        "extension": ".pdf",
        "size_bytes": 1000,
        "parent_dir": "O:/t",
        "modified_at": modified,
    }
    defaults.update(kwargs)
    return FileRecord(id=fid, **defaults)


def test_supersedes_detected_for_same_domain_stem() -> None:
    files = [
        _file(1, "report_v1.pdf", "2025-01-01T00:00:00Z"),
        _file(2, "report_v2.pdf", "2026-01-01T00:00:00Z"),
    ]
    classifications = {
        1: [Classification(domain="FIN", topic="q1", score=80.0)],
        2: [Classification(domain="FIN", topic="q1", score=80.0)],
    }
    rels = RelationshipMapper().detect_all(files, classifications, scan_id=1)
    supersedes = [r for r in rels if r.relationship_type == RelationshipType.SUPERSEDES.value]
    assert supersedes
    assert supersedes[0].source_file_id == 2
    assert supersedes[0].target_file_id == 1
    assert supersedes[0].confidence == 0.65


def test_get_stats_includes_supersedes_count() -> None:
    files = [
        _file(1, "doc_v1.pdf", "2025-01-01T00:00:00Z"),
        _file(2, "doc_v2.pdf", "2026-01-01T00:00:00Z"),
    ]
    classifications = {
        1: [Classification(domain="LG", topic="t", score=50.0)],
        2: [Classification(domain="LG", topic="t", score=50.0)],
    }
    mapper = RelationshipMapper()
    mapper.detect_all(files, classifications, scan_id=1)
    stats = mapper.get_stats()
    assert stats["supersedes"] >= 1
    assert stats["total_relationships"] >= 1


def test_content_reference_skips_target_with_no_id() -> None:
    # The referenced file has id=None (maps to 0), so the reference edge is
    # skipped rather than emitting a relationship to file 0.
    files = [
        _file(1, "reader.txt", "2026-01-01T00:00:00Z", extension=".txt",
              content_sample="see manifest_data.txt for schema"),
        _file(None, "manifest_data.txt", extension=".txt"),
    ]
    rels = RelationshipMapper().detect_all(files, {}, scan_id=1)
    refs = [r for r in rels if r.relationship_type == RelationshipType.REFERENCES.value]
    assert refs == []
