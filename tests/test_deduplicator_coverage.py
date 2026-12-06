"""Full-coverage tests for intelligence.deduplicator.

Exercises exact, near, semantic, and non-duplicate detection paths; empty and
single-input guards; hash bucketing; similarity thresholds; text/code
normalization; every keeper scoring strategy (including ties, missing scores,
and the exception fallback cascade); cluster construction; wasted-byte math;
member reasons; statistics; and deterministic ordering.

All fixtures are in-memory Pydantic models plus temporary files — no network.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from intelligence import deduplicator as dd
from intelligence.deduplicator import (
    KEEPER_FUNCTIONS,
    Deduplicator,
    _select_keeper_domain_folder,
    _select_keeper_highest_quality,
    _select_keeper_largest,
    _select_keeper_most_accessed,
    _select_keeper_newest,
    _select_keeper_shallowest,
    extract_keywords,
    keyword_overlap,
    normalize_text,
    normalized_hash,
)
from storage.models import (
    Classification,
    FileRecord,
    IntelligenceScore,
    KeeperStrategy,
)

# ── Fixtures / builders ──────────────────────────────────────────────────────


def _file(
    fid: int,
    *,
    sha256: str = "",
    content: str = "",
    size: int = 1024,
    depth: int = 3,
    is_binary: int = 0,
    modified_at: str = "2026-02-27T00:00:00Z",
    accessed_at: str = "2026-02-27T00:00:00Z",
    path: str | None = None,
) -> FileRecord:
    return FileRecord(
        id=fid,
        path=path or f"O:\\test\\file_{fid}.txt",
        filename=f"file_{fid}.txt",
        size_bytes=size,
        depth=depth,
        is_binary=is_binary,
        modified_at=modified_at,
        accessed_at=accessed_at,
        sha256=sha256 or None,
        content_sample=content or None,
    )


def _score(fid: int, quality: float = 50.0, domain: str | None = None) -> IntelligenceScore:
    return IntelligenceScore(file_id=fid, quality_score=quality, primary_domain=domain)


def _clf(fid: int, domain: str, topic: str, score: float = 1.0) -> Classification:
    return Classification(file_id=fid, domain=domain, topic=topic, score=score)


def _members(*items: tuple[FileRecord, IntelligenceScore | None]):
    return list(items)


# ── Text / code normalization ────────────────────────────────────────────────


def test_normalize_text_strips_and_collapses():
    assert normalize_text("  Hello,  WORLD!  ") == "hello world"
    assert normalize_text("Tabs\tand\nnewlines") == "tabs and newlines"


def test_normalize_text_empty():
    assert normalize_text("") == ""
    assert normalize_text("   \n\t  ") == ""


def test_normalize_text_code_vs_prose_formatting():
    """Code reformatted with different whitespace/braces normalizes equally
    once punctuation is stripped and whitespace collapsed."""
    a = "def  f( x ):\n    return   x+1"
    b = "def f(x):\nreturn x + 1"
    # Both reduce to the same alnum-only token stream.
    assert normalize_text(a) == normalize_text(b)


def test_normalized_hash_matches_for_formatting_variants():
    assert normalized_hash("Hello, World!") == normalized_hash("  hello   world  ")


def test_normalized_hash_differs_for_content():
    assert normalized_hash("alpha beta") != normalized_hash("alpha gamma")


def test_normalized_hash_handles_surrogates_without_raising():
    """errors='replace' guards against un-encodable text."""
    weird = "valid \ud800 text"  # lone surrogate
    h = normalized_hash(weird)
    assert isinstance(h, str) and len(h) == 64


# ── Keyword extraction & overlap ─────────────────────────────────────────────


def test_extract_keywords_filters_short_and_non_alpha():
    kw = extract_keywords("The API v2 returns 200 ok for user")
    assert "the" in kw
    assert "api" in kw
    assert "returns" in kw
    assert "user" in kw
    # too short
    assert "ok" not in kw
    assert "v2" not in kw  # contains digit -> not isalpha
    assert "200" not in kw  # numeric


def test_extract_keywords_empty():
    assert extract_keywords("") == set()
    assert extract_keywords("a to of") == set()  # all < min_len


def test_extract_keywords_custom_min_len():
    assert extract_keywords("go run now", min_len=2) == {"go", "run", "now"}


def test_keyword_overlap_identical_partial_disjoint():
    assert keyword_overlap({"a", "b"}, {"a", "b"}) == 1.0
    assert keyword_overlap({"a", "b"}, {"c", "d"}) == 0.0
    assert keyword_overlap({"a", "b", "c"}, {"a", "b", "d"}) == pytest.approx(0.5)


def test_keyword_overlap_empty_operand():
    assert keyword_overlap(set(), {"a"}) == 0.0
    assert keyword_overlap({"a"}, set()) == 0.0
    assert keyword_overlap(set(), set()) == 0.0


# ── Keeper strategies (direct) ───────────────────────────────────────────────


def test_keeper_newest_picks_latest_mtime():
    m = _members(
        (_file(1, modified_at="2020-01-01T00:00:00Z"), None),
        (_file(2, modified_at="2026-06-01T00:00:00Z"), None),
    )
    assert _select_keeper_newest(m) == 2


def test_keeper_newest_handles_none_mtime():
    m = _members(
        (_file(1, modified_at="2025-01-01T00:00:00Z"), None),
        (_file(2), None),
    )
    m[1][0].modified_at = None  # exercise the `or ""` guard
    assert _select_keeper_newest(m) == 1


def test_keeper_largest_picks_biggest():
    m = _members((_file(1, size=10), None), (_file(2, size=999), None), (_file(3, size=5), None))
    assert _select_keeper_largest(m) == 2


def test_keeper_shallowest_picks_min_depth():
    m = _members((_file(1, depth=5), None), (_file(2, depth=1), None), (_file(3, depth=9), None))
    assert _select_keeper_shallowest(m) == 2


def test_keeper_most_accessed_picks_latest_atime():
    m = _members(
        (_file(1, accessed_at="2021-01-01T00:00:00Z"), None),
        (_file(2, accessed_at="2026-07-01T00:00:00Z"), None),
    )
    assert _select_keeper_most_accessed(m) == 2


def test_keeper_most_accessed_handles_none_atime():
    m = _members((_file(1, accessed_at="2025-01-01T00:00:00Z"), None), (_file(2), None))
    m[1][0].accessed_at = None
    assert _select_keeper_most_accessed(m) == 1


def test_keeper_highest_quality_picks_top_score():
    m = _members(
        (_file(1), _score(1, quality=20.0)),
        (_file(2), _score(2, quality=95.0)),
        (_file(3), _score(3, quality=60.0)),
    )
    assert _select_keeper_highest_quality(m) == 2


def test_keeper_highest_quality_falls_back_to_newest_when_no_scores():
    """With no IntelligenceScore present, quality strategy defers to newest."""
    m = _members(
        (_file(1, modified_at="2020-01-01T00:00:00Z"), None),
        (_file(2, modified_at="2026-06-01T00:00:00Z"), None),
    )
    assert _select_keeper_highest_quality(m) == 2  # newest


def test_keeper_domain_folder_matches_path():
    m = _members(
        (_file(1, path="O:\\misc\\a.txt"), _score(1, domain="LEGAL")),
        (_file(2, path="O:\\legal\\contracts\\b.txt"), _score(2, domain="LEGAL")),
    )
    assert _select_keeper_domain_folder(m) == 2


def test_keeper_domain_folder_fallback_to_quality_when_no_match():
    m = _members(
        (_file(1, path="O:\\misc\\a.txt"), _score(1, quality=10.0, domain="LEGAL")),
        (_file(2, path="O:\\misc\\b.txt"), _score(2, quality=88.0, domain="LEGAL")),
    )
    # No domain string appears in either path -> fall back to highest quality.
    assert _select_keeper_domain_folder(m) == 2


def test_keeper_domain_folder_skips_scoreless_members():
    m = _members(
        (_file(1, path="O:\\legal\\a.txt"), None),
        (_file(2, path="O:\\legal\\b.txt"), _score(2, quality=70.0, domain="LEGAL")),
    )
    assert _select_keeper_domain_folder(m) == 2


# ── Keeper ties & missing ids ────────────────────────────────────────────────


def test_keeper_tie_is_deterministic_first_wins():
    """max()/min() return the first maximal element, so ties resolve to the
    first member in list order — deterministic across runs."""
    same = "2026-02-27T00:00:00Z"
    m = _members((_file(1, modified_at=same), None), (_file(2, modified_at=same), None))
    assert _select_keeper_newest(m) == 1
    assert _select_keeper_largest(m) == 1  # equal sizes
    assert _select_keeper_shallowest(m) == 1  # equal depth


def test_keeper_returns_zero_for_missing_id():
    f = _file(1)
    f.id = None
    assert _select_keeper_newest([(f, None)]) == 0


# ── _select_keeper dispatch, fallback cascade, exceptions ────────────────────


def test_select_keeper_empty_members_returns_zero():
    d = Deduplicator()
    assert d._select_keeper([]) == 0


def test_select_keeper_uses_configured_strategy():
    d = Deduplicator(strategy=KeeperStrategy.KEEP_LARGEST.value)
    m = _members((_file(1, size=10), None), (_file(2, size=500), None))
    assert d._select_keeper(m) == 2


def test_select_keeper_unknown_strategy_falls_through_cascade():
    """An unrecognized strategy has no function; cascade -> highest_quality."""
    d = Deduplicator(strategy="not_a_real_strategy")
    m = _members((_file(1), _score(1, quality=5.0)), (_file(2), _score(2, quality=99.0)))
    assert d._select_keeper(m) == 2


def test_select_keeper_strategy_exception_triggers_fallback(monkeypatch):
    """If the chosen strategy raises, the cascade recovers."""
    strat = KeeperStrategy.KEEP_LARGEST.value

    def boom(_members):
        raise RuntimeError("strategy blew up")

    monkeypatch.setitem(KEEPER_FUNCTIONS, strat, boom)
    d = Deduplicator(strategy=strat)
    m = _members(
        (_file(1, modified_at="2020-01-01T00:00:00Z"), None),
        (_file(2, modified_at="2026-06-01T00:00:00Z"), None),
    )
    # Cascade: highest_quality (no scores -> newest) -> file 2.
    assert d._select_keeper(m) == 2


def test_select_keeper_all_fallbacks_fail_returns_first_member(monkeypatch):
    """Every strategy and fallback raising drops to members[0]."""
    def boom(_members):
        raise RuntimeError("nope")

    strat = KeeperStrategy.KEEP_NEWEST.value
    monkeypatch.setitem(KEEPER_FUNCTIONS, strat, boom)
    monkeypatch.setattr(dd, "_select_keeper_highest_quality", boom)
    monkeypatch.setattr(dd, "_select_keeper_newest", boom)
    monkeypatch.setattr(dd, "_select_keeper_shallowest", boom)
    d = Deduplicator(strategy=strat)
    m = _members((_file(7), None), (_file(8), None))
    assert d._select_keeper(m) == 7


# ── Exact duplicates ─────────────────────────────────────────────────────────


def test_exact_duplicates_cluster_and_members():
    files = [
        _file(1, sha256="aaa", size=100),
        _file(2, sha256="aaa", size=100),
        _file(3, sha256="bbb", size=50),
    ]
    d = Deduplicator(
        strategy=KeeperStrategy.KEEP_NEWEST.value,
        near_dup_enabled=False,
        semantic_dup_enabled=False,
    )
    clusters = d.find_duplicates(files)
    assert len(clusters) == 1
    c = clusters[0]
    assert c.cluster_hash == "aaa"
    assert c.file_count == 2
    assert c.total_wasted_bytes == 100  # one non-keeper of size 100
    # Exactly one keeper flagged, matching best_file_id.
    keepers = [m for m in c.members if m.is_keeper == 1]
    assert len(keepers) == 1
    assert keepers[0].file_id == c.best_file_id
    # Member reasons: paths and sizes carried through.
    assert {m.file_id for m in c.members} == {1, 2}
    assert all(m.size_bytes == 100 for m in c.members)
    assert all(m.file_path.endswith(".txt") for m in c.members)


def test_exact_ignores_files_without_sha():
    files = [_file(1, sha256=""), _file(2, sha256="")]
    d = Deduplicator(near_dup_enabled=False, semantic_dup_enabled=False)
    assert d.find_duplicates(files) == []


def test_exact_singleton_hash_bucket_skipped():
    files = [_file(1, sha256="uniq"), _file(2, sha256="other")]
    d = Deduplicator(near_dup_enabled=False, semantic_dup_enabled=False)
    assert d.find_duplicates(files) == []


def test_exact_wasted_bytes_excludes_keeper_only():
    files = [
        _file(1, sha256="x", size=300, modified_at="2026-06-01T00:00:00Z"),
        _file(2, sha256="x", size=300, modified_at="2020-01-01T00:00:00Z"),
        _file(3, sha256="x", size=300, modified_at="2019-01-01T00:00:00Z"),
    ]
    d = Deduplicator(
        strategy=KeeperStrategy.KEEP_NEWEST.value,
        near_dup_enabled=False,
        semantic_dup_enabled=False,
    )
    c = d.find_duplicates(files)[0]
    assert c.best_file_id == 1
    assert c.total_wasted_bytes == 600  # two non-keepers


# ── Near duplicates ──────────────────────────────────────────────────────────


def test_near_duplicates_same_normalized_text_distinct_sha():
    files = [
        _file(1, sha256="s1", content="Hello, World!"),
        _file(2, sha256="s2", content="  hello   world  "),
    ]
    d = Deduplicator(semantic_dup_enabled=False)
    clusters = d.find_duplicates(files)
    assert len(clusters) == 1
    assert clusters[0].cluster_hash.startswith("near:")
    assert d.stats["near_clusters"] == 1


def test_near_skips_binary_and_empty_content():
    files = [
        _file(1, sha256="s1", content="same text", is_binary=1),
        _file(2, sha256="s2", content="same text", is_binary=0),
        _file(3, sha256="s3", content=""),
    ]
    d = Deduplicator(semantic_dup_enabled=False)
    # Only file 2 is eligible -> singleton bucket -> no near cluster.
    assert d.find_duplicates(files) == []


def test_near_skipped_when_all_share_one_sha():
    """Identical normalized text but a single SHA is pure exact-dup territory;
    the near pass excludes it (len(shas) <= 1)."""
    files = [
        _file(1, sha256="same", content="hello world"),
        _file(2, sha256="same", content="Hello,   World"),
    ]
    d = Deduplicator()  # near + exact both on
    clusters = d.find_duplicates(files)
    # Caught by exact only; no near cluster added.
    assert d.stats["exact_clusters"] == 1
    assert d.stats["near_clusters"] == 0
    assert len(clusters) == 1


def test_near_disabled_flag():
    files = [
        _file(1, sha256="s1", content="hello world"),
        _file(2, sha256="s2", content="Hello, World!"),
    ]
    d = Deduplicator(near_dup_enabled=False, semantic_dup_enabled=False)
    assert d.find_duplicates(files) == []


def test_near_excludes_files_already_in_exact_cluster():
    files = [
        _file(1, sha256="dup", content="alpha beta"),
        _file(2, sha256="dup", content="alpha beta"),  # exact pair
        _file(3, sha256="n1", content="gamma delta"),
        _file(4, sha256="n2", content="Gamma,  Delta!"),  # near pair
    ]
    d = Deduplicator(semantic_dup_enabled=False)
    clusters = d.find_duplicates(files)
    assert d.stats["exact_clusters"] == 1
    assert d.stats["near_clusters"] == 1
    near = next(c for c in clusters if c.cluster_hash.startswith("near:"))
    assert {m.file_id for m in near.members} == {3, 4}


# ── Semantic duplicates ──────────────────────────────────────────────────────


def _semantic_files():
    body = "quantum entanglement research paper about superposition and qubits"
    return [
        _file(1, sha256="a1", content=body),
        _file(2, sha256="a2", content=body + " extra"),
    ]


def test_semantic_duplicates_matched_by_topic_and_overlap():
    files = _semantic_files()
    classifications = {
        1: [_clf(1, "SCIENCE", "physics", 0.9)],
        2: [_clf(2, "SCIENCE", "physics", 0.9)],
    }
    d = Deduplicator(near_dup_enabled=False)
    clusters = d.find_duplicates(files, classifications=classifications)
    assert len(clusters) == 1
    c = clusters[0]
    assert c.cluster_hash.startswith("sem:SCIENCE:physics:")
    assert c.file_count == 2
    assert d.stats["semantic_clusters"] == 1


def test_semantic_uses_highest_scoring_classification_as_primary():
    files = _semantic_files()
    classifications = {
        1: [_clf(1, "MISC", "other", 0.1), _clf(1, "SCIENCE", "physics", 0.9)],
        2: [_clf(2, "SCIENCE", "physics", 0.8), _clf(2, "MISC", "other", 0.2)],
    }
    d = Deduplicator(near_dup_enabled=False)
    clusters = d.find_duplicates(files, classifications=classifications)
    assert len(clusters) == 1
    assert clusters[0].cluster_hash.startswith("sem:SCIENCE:physics:")


def test_semantic_below_threshold_no_cluster():
    files = [
        _file(1, sha256="a1", content="alpha bravo charlie delta echo foxtrot"),
        _file(2, sha256="a2", content="zulu yankee xray whiskey victor uniform"),
    ]
    classifications = {
        1: [_clf(1, "DOM", "topic")],
        2: [_clf(2, "DOM", "topic")],
    }
    d = Deduplicator(near_dup_enabled=False, semantic_overlap_threshold=0.8)
    assert d.find_duplicates(files, classifications=classifications) == []


def test_semantic_files_without_classifications_are_skipped():
    files = _semantic_files()
    # No classifications passed for either file id.
    d = Deduplicator(near_dup_enabled=False)
    assert d.find_duplicates(files, classifications={99: [_clf(99, "X", "y")]}) == []


def test_semantic_disabled_when_no_classifications_arg():
    files = _semantic_files()
    d = Deduplicator(near_dup_enabled=False, semantic_dup_enabled=True)
    # classifications default {} -> semantic branch guarded off.
    assert d.find_duplicates(files) == []


def test_semantic_skips_members_with_empty_keywords():
    """A file whose content yields no keywords cannot anchor or join a
    subgroup (kw1/kw2 empty -> continue)."""
    files = [
        _file(1, sha256="a1", content="!!! 12 34 ??"),  # no alpha keywords
        _file(2, sha256="a2", content="!!! 56 78 ??"),
    ]
    classifications = {
        1: [_clf(1, "DOM", "topic")],
        2: [_clf(2, "DOM", "topic")],
    }
    d = Deduplicator(near_dup_enabled=False)
    assert d.find_duplicates(files, classifications=classifications) == []


def test_semantic_singleton_topic_group_skipped():
    files = [_file(1, sha256="a1", content="lonely physics content here")]
    classifications = {1: [_clf(1, "SCIENCE", "physics")]}
    d = Deduplicator(near_dup_enabled=False)
    assert d.find_duplicates(files, classifications=classifications) == []


# ── Stats, wasted bytes, get_stats ───────────────────────────────────────────


def test_stats_totals_across_all_clusters():
    files = [
        _file(1, sha256="dup", size=200),
        _file(2, sha256="dup", size=200),
        _file(3, sha256="n1", size=80, content="foo bar baz"),
        _file(4, sha256="n2", size=80, content="Foo,  Bar  Baz!"),
    ]
    d = Deduplicator(semantic_dup_enabled=False)
    d.find_duplicates(files)
    # 2 clusters, each with 1 redundant file.
    assert d.stats["total_duplicates"] == 2
    assert d.stats["total_wasted_bytes"] == 200 + 80
    stats = d.get_stats()
    assert stats["total_clusters"] == 2
    assert stats["exact_clusters"] == 1
    assert stats["near_clusters"] == 1
    assert stats["semantic_clusters"] == 0


def test_get_stats_initial_state():
    d = Deduplicator()
    stats = d.get_stats()
    assert stats["total_clusters"] == 0
    assert stats["total_duplicates"] == 0
    assert stats["total_wasted_bytes"] == 0


# ── Empty / single input guards ──────────────────────────────────────────────


def test_find_duplicates_empty_input():
    d = Deduplicator()
    assert d.find_duplicates([]) == []
    assert d.get_stats()["total_clusters"] == 0


def test_find_duplicates_single_file():
    d = Deduplicator()
    assert d.find_duplicates([_file(1, sha256="only", content="text")]) == []


# ── Deterministic ordering ───────────────────────────────────────────────────


def test_deterministic_ordering_repeat_runs():
    files = [
        _file(1, sha256="d", size=100),
        _file(2, sha256="d", size=100),
        _file(3, sha256="e", size=50, content="foo bar baz"),
        _file(4, sha256="f", size=50, content="Foo,  Bar  Baz!"),
    ]
    d1 = Deduplicator(semantic_dup_enabled=False)
    r1 = d1.find_duplicates(list(files))
    d2 = Deduplicator(semantic_dup_enabled=False)
    r2 = d2.find_duplicates(list(files))
    assert [c.cluster_hash for c in r1] == [c.cluster_hash for c in r2]
    assert [c.best_file_id for c in r1] == [c.best_file_id for c in r2]


def test_repeated_find_duplicates_resets_clusters():
    d = Deduplicator(near_dup_enabled=False, semantic_dup_enabled=False)
    files = [_file(1, sha256="z"), _file(2, sha256="z")]
    d.find_duplicates(files)
    d.find_duplicates(files)
    # Clusters replaced, not appended.
    assert len(d.clusters) == 1


# ── Temporary-file backed end-to-end (no network) ────────────────────────────


def test_end_to_end_with_temp_files(tmp_path: Path):
    """Materialize two byte-identical files and one distinct file on disk,
    then dedup FileRecords built from their real sizes/paths."""
    shared = "shared document body about invoices and payments\n" * 3
    p1 = tmp_path / "a.txt"
    p2 = tmp_path / "b.txt"
    p3 = tmp_path / "c.txt"
    p1.write_text(shared, encoding="utf-8")
    p2.write_text(shared, encoding="utf-8")
    p3.write_text("totally different content\n", encoding="utf-8")

    files = [
        _file(1, sha256="H", content=shared, size=p1.stat().st_size, path=str(p1)),
        _file(2, sha256="H", content=shared, size=p2.stat().st_size, path=str(p2)),
        _file(3, sha256="J", content="totally different content\n", size=p3.stat().st_size, path=str(p3)),
    ]
    d = Deduplicator(near_dup_enabled=False, semantic_dup_enabled=False)
    clusters = d.find_duplicates(files)
    assert len(clusters) == 1
    c = clusters[0]
    assert c.file_count == 2
    assert c.total_wasted_bytes == p1.stat().st_size
    assert {m.file_path for m in c.members} == {str(p1), str(p2)}
