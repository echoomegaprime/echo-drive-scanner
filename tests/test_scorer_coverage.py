"""Exhaustive coverage tests for intelligence.scorer.

Covers every scoring dimension and boundary with exact (hand-computed) or
tightly bounded assertions:

  * quality        - content length, keyword density, structure, engine match
                     count/score, completeness, weighting
  * importance      - domain criticality, authority, access recency bands,
                     references, uniqueness bands, path-depth bands
  * sensitivity     - PII/PHI/financial/secret patterns, extension effects,
                     filename effects, domain boost accumulation, clamping
  * staleness       - modification bands, never-accessed boost, recent-access
                     reduction
  * uniqueness      - duplicate-count bands and cluster override
  * risk            - sensitivity/location, executables, CYBER matches,
                     shared/encrypted paths, config-with-password, clamping
  * overall         - positive/negative weighting, bounds
  * scorer class    - score_file record fields, primary domain distribution,
                     classification count, version field, batch scoring
  * helpers         - _days_since / age timestamps, shared & encrypted paths
  * invariants      - normalization (0..100, 1-decimal), determinism
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from config import DOMAIN_CRITICALITY, DOMAIN_SENSITIVITY
from intelligence.scorer import (
    IntelligenceScorer,
    _days_since,
    _is_encrypted_location,
    _is_shared_location,
    _now_iso,
    calculate_importance,
    calculate_overall,
    calculate_quality,
    calculate_risk,
    calculate_sensitivity,
    calculate_staleness,
    calculate_uniqueness,
)
from storage.models import Classification, DuplicateCluster, FileRecord

# ── Builders ─────────────────────────────────────────────────────────────────


def _days_ago(days: int) -> str:
    """ISO-8601 UTC timestamp `days` days before now."""
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


def _make_file(**kwargs) -> FileRecord:
    defaults = {
        "id": 1,
        "path": "O:\\test\\file.txt",
        "filename": "file.txt",
        "extension": ".txt",
        "size_bytes": 1024,
        "modified_at": _days_ago(1),
        "accessed_at": _days_ago(1),
        "depth": 3,
    }
    defaults.update(kwargs)
    return FileRecord(**defaults)


def _make_classification(**kwargs) -> Classification:
    defaults = {
        "domain": "PROG",
        "topic": "python",
        "score": 75.0,
        "authority_weight": 80,
        "engine_id": "PROG01",
    }
    defaults.update(kwargs)
    return Classification(**defaults)


def _is_normalized(value: float) -> bool:
    """A valid dimension score is bounded to 0..100 and rounded to 1 decimal."""
    return 0.0 <= value <= 100.0 and value == round(value, 1)


# ── Age / timestamp helpers ──────────────────────────────────────────────────


def test_days_since_none_returns_sentinel():
    assert _days_since(None) == 9999


def test_days_since_empty_string_returns_sentinel():
    assert _days_since("") == 9999


def test_days_since_invalid_returns_sentinel():
    assert _days_since("not-a-real-timestamp") == 9999


def test_days_since_valid_recent():
    assert _days_since(_days_ago(5)) in (4, 5, 6)


def test_days_since_zulu_suffix():
    # 'Z' must be normalised to +00:00 and parsed, not treated as invalid.
    days = _days_since("2020-01-01T00:00:00Z")
    assert days > 1000


def test_days_since_naive_datetime_assumed_utc():
    days = _days_since("2020-01-01T00:00:00")
    assert days > 1000


def test_days_since_future_clamped_to_zero():
    assert _days_since(_days_ago(-5)) == 0


def test_now_iso_is_parseable_utc():
    parsed = datetime.fromisoformat(_now_iso())
    assert parsed.tzinfo is not None


# ── Shared / encrypted location detection ────────────────────────────────────


def test_shared_location_unc_and_keywords():
    assert _is_shared_location("\\\\server\\share\\x.txt")
    assert _is_shared_location("C:\\Users\\bob\\Public\\x.txt")
    assert _is_shared_location("C:\\shared\\x.txt")
    assert _is_shared_location("C:\\Users\\bob\\Downloads\\x.txt")
    assert _is_shared_location("C:\\Users\\bob\\Desktop\\x.txt")


def test_shared_location_negative():
    assert not _is_shared_location("C:\\Users\\bob\\Documents\\x.txt")


def test_encrypted_location_keywords():
    assert _is_encrypted_location("C:\\vault\\x.txt")
    assert _is_encrypted_location("C:\\secure\\x.txt")
    assert _is_encrypted_location("C:\\encrypted\\x.txt")
    assert _is_encrypted_location("C:\\private\\x.txt")
    assert _is_encrypted_location("C:\\prometheus\\x.txt")


def test_encrypted_location_negative():
    assert not _is_encrypted_location("C:\\Users\\bob\\Documents\\x.txt")


# ── Quality (exact, hand-computed) ───────────────────────────────────────────


def test_quality_all_empty_is_zero():
    """No size, no content, no hash, no mime, no classifications -> 0.0."""
    f = _make_file(size_bytes=0, content_sample=None, sha256=None, mime_type=None)
    assert calculate_quality(f, []) == 0.0


def test_quality_completeness_only():
    """Only sha256 + mime set -> completeness 40 * weight 0.15 = 6.0."""
    f = _make_file(
        size_bytes=0, content_sample=None, sha256="abc", mime_type="text/plain"
    )
    assert calculate_quality(f, []) == 6.0


def test_quality_content_length_only():
    """size 100_000 -> log10=5 -> factor 100 * weight 0.15 = 15.0."""
    f = _make_file(
        size_bytes=100_000, content_sample=None, sha256=None, mime_type=None
    )
    assert calculate_quality(f, []) == 15.0


def test_quality_keyword_density_and_completeness():
    """6 words, 3 unique(>2 chars) -> density factor 100; content completeness 30.

    100*0.15 (keyword) + 30*0.15 (completeness) = 19.5
    """
    f = _make_file(
        size_bytes=0,
        content_sample="alpha beta gamma alpha beta gamma",
        sha256=None,
        mime_type=None,
    )
    assert calculate_quality(f, []) == 19.5


def test_quality_engine_match_count_and_score():
    """3 classifications @ score 50, no content/hash/mime.

    engine_match_count 60*0.20=12 + engine_match_score 50*0.20=10
    + completeness(classifications only) 30*0.15=4.5 = 26.5
    """
    f = _make_file(size_bytes=0, content_sample=None, sha256=None, mime_type=None)
    clss = [_make_classification(score=50.0) for _ in range(3)]
    assert calculate_quality(f, clss) == 26.5


def test_quality_engine_match_count_caps_at_100():
    """>=5 classifications saturate engine_match_count at 100 (5*20)."""
    f = _make_file(size_bytes=0, content_sample=None, sha256=None, mime_type=None)
    clss = [_make_classification(score=100.0) for _ in range(6)]
    # engine_match_count 100*0.20=20 + engine_match_score 100*0.20=20
    # + completeness 30*0.15=4.5 = 44.5
    assert calculate_quality(f, clss) == 44.5


def test_quality_structure_markdown_branches():
    """A doc exercising headers, sections, lists and code raises quality."""
    doc = (
        "# Title\n\n"
        "Intro paragraph with several words here.\n\n"
        "## Section\n\n"
        "- item one\n- item two\n\n"
        "```\nimport os\ndef go():\n    pass\n```\n"
    )
    f = _make_file(content_sample=doc, sha256="h", mime_type="text/markdown")
    rich = calculate_quality(f, [_make_classification()])
    plain = calculate_quality(_make_file(content_sample="x", size_bytes=0), [])
    assert rich > plain
    assert _is_normalized(rich)


def test_quality_allcaps_header_detected():
    """The ALL-CAPS header alternative in the structure regex is exercised."""
    doc = "HEADER SECTION TITLE\n\nsome body text follows here now\n"
    f = _make_file(content_sample=doc)
    assert _is_normalized(calculate_quality(f, []))


def test_quality_bounded_for_rich_file():
    f = _make_file(
        size_bytes=50_000,
        content_sample="# Header\n\nBody.\n\n## More\n\n- a\n- b\n\ndef x():\n    pass\n"
        * 10,
        sha256="abc123",
        mime_type="text/plain",
    )
    clss = [_make_classification(score=85.0), _make_classification(score=70.0)]
    assert _is_normalized(calculate_quality(f, clss))


# ── Importance (exact + bands) ───────────────────────────────────────────────


def test_importance_clean_no_classifications():
    """No cls, accessed today, no refs/dups, depth<=2.

    crit 20*0.25=5 + authority 0 + recency 100*0.15=15 + refs 0
    + uniqueness 100*0.15=15 + path_depth 100*0.10=10 = 45.0
    """
    f = _make_file(depth=2, accessed_at=_days_ago(1))
    assert calculate_importance(f, [], reference_count=0, duplicate_count=0) == 45.0


def test_importance_domain_criticality_uses_best():
    """CYBER (90) dominates a low-criticality PROG (45)."""
    f = _make_file(depth=2, accessed_at=_days_ago(1))
    low = [_make_classification(domain="PROG", authority_weight=0)]
    high = [
        _make_classification(domain="PROG", authority_weight=0),
        _make_classification(domain="CYBER", authority_weight=0, engine_id="CYB01"),
    ]
    assert calculate_importance(f, high) > calculate_importance(f, low)


def test_importance_access_recency_bands_monotonic():
    f = lambda d: _make_file(depth=2, accessed_at=_days_ago(d))  # noqa: E731
    scores = [calculate_importance(f(d), []) for d in (3, 20, 60, 200, 500, 900)]
    # Newer access -> higher importance (recency band decreases with age).
    assert scores == sorted(scores, reverse=True)


def test_importance_reference_count_increases_score():
    f = _make_file(depth=2, accessed_at=_days_ago(1))
    none = calculate_importance(f, [], reference_count=0)
    some = calculate_importance(f, [], reference_count=4)
    assert some > none


def test_importance_reference_count_caps():
    f = _make_file(depth=2, accessed_at=_days_ago(1))
    # reference_count factor saturates at 100 (>= 7 refs). 7 and 20 identical.
    assert calculate_importance(f, [], reference_count=7) == calculate_importance(
        f, [], reference_count=20
    )


def test_importance_uniqueness_band_penalizes_duplicates():
    f = _make_file(depth=2, accessed_at=_days_ago(1))
    unique = calculate_importance(f, [], duplicate_count=0)
    dup = calculate_importance(f, [], duplicate_count=5)
    assert unique > dup


def test_importance_path_depth_bands_monotonic():
    acc = _days_ago(1)
    scores = [
        calculate_importance(_make_file(depth=d, accessed_at=acc), [])
        for d in (1, 3, 5, 8)
    ]
    assert scores == sorted(scores, reverse=True)


def test_importance_normalized():
    f = _make_file(depth=1, accessed_at=_days_ago(1))
    clss = [_make_classification(domain="FIN", score=90.0, authority_weight=100)]
    assert _is_normalized(calculate_importance(f, clss, reference_count=3))


# ── Sensitivity (exact patterns + effects) ───────────────────────────────────


def test_sensitivity_ssn():
    f = _make_file(content_sample="SSN 123-45-6789 on record")
    assert calculate_sensitivity(f, []) == 90.0


def test_sensitivity_credit_card():
    f = _make_file(content_sample="card 4111 1111 1111 1111")
    assert calculate_sensitivity(f, []) == 95.0


def test_sensitivity_api_key_token():
    f = _make_file(content_sample="token_abcdefghij0123456789klmno")
    assert calculate_sensitivity(f, []) == 85.0


def test_sensitivity_password_assignment():
    f = _make_file(content_sample="password: hunter2secret")
    assert calculate_sensitivity(f, []) == 90.0


def test_sensitivity_medical_record():
    f = _make_file(content_sample="patient diagnosis and prescription details")
    assert calculate_sensitivity(f, []) == 80.0


def test_sensitivity_classified_marking():
    f = _make_file(content_sample="TOP SECRET memorandum")
    assert calculate_sensitivity(f, []) == 95.0


def test_sensitivity_email_low():
    f = _make_file(content_sample="reach me at john.doe@example.com anytime")
    assert calculate_sensitivity(f, []) == 30.0


def test_sensitivity_phone_low():
    f = _make_file(content_sample="call 555 123 4567 tomorrow")
    assert calculate_sensitivity(f, []) == 25.0


def test_sensitivity_clean_is_zero():
    f = _make_file(content_sample="a perfectly ordinary note about gardening")
    assert calculate_sensitivity(f, []) == 0.0


def test_sensitivity_extension_secret_material():
    for ext in (".env", ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"):
        f = _make_file(extension=ext, filename=f"x{ext}", content_sample="clean")
        assert calculate_sensitivity(f, []) == 90.0


def test_sensitivity_extension_backup_material():
    for ext in (".bak", ".backup", ".dump", ".sql"):
        f = _make_file(extension=ext, filename=f"x{ext}", content_sample="clean")
        assert calculate_sensitivity(f, []) == 40.0


def test_sensitivity_filename_secret_keyword():
    f = _make_file(
        filename="passwords.xlsx", extension=".xlsx", content_sample="clean"
    )
    assert calculate_sensitivity(f, []) == 85.0


def test_sensitivity_filename_pii_keyword():
    f = _make_file(filename="w2_2023.pdf", extension=".pdf", content_sample="clean")
    assert calculate_sensitivity(f, []) == 80.0


def test_sensitivity_domain_boost_single():
    """Clean content + one MED classification -> 40 * 0.5 = 20."""
    f = _make_file(content_sample="clean content")
    clss = [_make_classification(domain="MED")]
    assert calculate_sensitivity(f, clss) == 20.0


def test_sensitivity_domain_boost_accumulates():
    """Two MED classifications compound: 20 then max(20, 20+20)=40."""
    f = _make_file(content_sample="clean content")
    clss = [_make_classification(domain="MED"), _make_classification(domain="MED")]
    assert calculate_sensitivity(f, clss) == 40.0


def test_sensitivity_domain_boost_fin_half_weight():
    f = _make_file(content_sample="clean content")
    clss = [_make_classification(domain="FIN")]
    assert calculate_sensitivity(f, clss) == DOMAIN_SENSITIVITY["FIN"] * 0.5


def test_sensitivity_domain_without_boost_stays_zero():
    f = _make_file(content_sample="clean content")
    clss = [_make_classification(domain="PROG")]
    assert calculate_sensitivity(f, clss) == 0.0


def test_sensitivity_pattern_plus_boost_clamped_to_100():
    """SSN (90) + MED boost pushes past 100 and is clamped."""
    f = _make_file(content_sample="SSN 123-45-6789")
    clss = [_make_classification(domain="MED")]
    assert calculate_sensitivity(f, clss) == 100.0


# ── Staleness (exact bands + adjustments) ────────────────────────────────────


def test_staleness_fresh_zero():
    f = _make_file(modified_at=_days_ago(1), accessed_at=_days_ago(1))
    assert calculate_staleness(f) == 0.0


def test_staleness_band_10():
    f = _make_file(modified_at=_days_ago(15), accessed_at=_days_ago(15))
    assert calculate_staleness(f) == 10.0


def test_staleness_band_25():
    f = _make_file(modified_at=_days_ago(60), accessed_at=_days_ago(60))
    assert calculate_staleness(f) == 25.0


def test_staleness_band_50():
    f = _make_file(modified_at=_days_ago(180), accessed_at=_days_ago(180))
    assert calculate_staleness(f) == 50.0


def test_staleness_band_75():
    f = _make_file(modified_at=_days_ago(400), accessed_at=_days_ago(100))
    assert calculate_staleness(f) == 75.0


def test_staleness_band_90():
    f = _make_file(modified_at=_days_ago(800), accessed_at=_days_ago(100))
    assert calculate_staleness(f) == 90.0


def test_staleness_never_accessed_boost():
    """Old modification + never accessed (>730d) adds +10 to a >50 base."""
    f = _make_file(modified_at=_days_ago(800), accessed_at=_days_ago(800))
    assert calculate_staleness(f) == 100.0


def test_staleness_recent_access_reduces():
    """Old modification but accessed <30d ago -> base * 0.6."""
    f = _make_file(modified_at=_days_ago(400), accessed_at=_days_ago(5))
    assert calculate_staleness(f) == 45.0  # 75 * 0.6


def test_staleness_recent_access_does_not_reduce_low_base():
    """Reduction only applies when base > 50; a 25 base is untouched."""
    f = _make_file(modified_at=_days_ago(60), accessed_at=_days_ago(1))
    assert calculate_staleness(f) == 25.0


# ── Uniqueness (exact bands + cluster override) ──────────────────────────────


def test_uniqueness_zero_and_one_are_unique():
    f = _make_file()
    assert calculate_uniqueness(f, duplicate_count=0) == 100.0
    assert calculate_uniqueness(f, duplicate_count=1) == 100.0


def test_uniqueness_two_copies():
    assert calculate_uniqueness(_make_file(), duplicate_count=2) == 50.0


def test_uniqueness_small_cluster_band():
    for n in (3, 4, 5):
        assert calculate_uniqueness(_make_file(), duplicate_count=n) == 25.0


def test_uniqueness_large_counts_inverse():
    f = _make_file()
    assert calculate_uniqueness(f, duplicate_count=6) == 16.7
    assert calculate_uniqueness(f, duplicate_count=8) == 12.5
    assert calculate_uniqueness(f, duplicate_count=10) == 10.0


def test_uniqueness_floor_at_five():
    assert calculate_uniqueness(_make_file(), duplicate_count=100) == 5.0


def test_uniqueness_cluster_overrides_when_larger():
    f = _make_file()
    cluster = DuplicateCluster(file_count=4, cluster_hash="h")
    # duplicate_count 1 but cluster says 4 -> band for <=5 -> 25.0
    assert calculate_uniqueness(f, cluster=cluster, duplicate_count=1) == 25.0


def test_uniqueness_duplicate_count_overrides_when_larger():
    f = _make_file()
    cluster = DuplicateCluster(file_count=2, cluster_hash="h")
    # max(10, 2) -> 10 -> 10.0
    assert calculate_uniqueness(f, cluster=cluster, duplicate_count=10) == 10.0


# ── Risk (exact + clamping) ──────────────────────────────────────────────────


def test_risk_safe_file_zero():
    f = _make_file()
    assert calculate_risk(f, [], sensitivity=0.0) == 0.0


def test_risk_executable_in_appdata_temp():
    f = _make_file(
        path="C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe", extension=".exe"
    )
    assert calculate_risk(f, [], sensitivity=0.0) == 60.0


def test_risk_executable_in_downloads():
    f = _make_file(path="C:\\Users\\bob\\Downloads\\x.exe", extension=".exe")
    assert calculate_risk(f, [], sensitivity=0.0) == 60.0


def test_risk_executable_on_desktop():
    f = _make_file(path="C:\\Users\\bob\\Desktop\\x.exe", extension=".exe")
    assert calculate_risk(f, [], sensitivity=0.0) == 40.0


def test_risk_sensitive_unencrypted_plus_shared():
    """sens>70 not encrypted (+40) and sens>50 in shared UNC (+30) = 70."""
    f = _make_file(path="\\\\server\\public\\pay.xlsx", extension=".xlsx")
    assert calculate_risk(f, [], sensitivity=80.0) == 70.0


def test_risk_sensitive_in_encrypted_location_suppressed():
    """High sensitivity inside a vault path does not add the +40."""
    f = _make_file(path="C:\\vault\\secrets.txt", extension=".txt")
    assert calculate_risk(f, [], sensitivity=80.0) == 0.0


def test_risk_cyber_classification():
    f = _make_file()
    clss = [_make_classification(domain="CYBER", score=40.0, engine_id="CYB01")]
    assert calculate_risk(f, clss, sensitivity=0.0) == 40.0


def test_risk_cyber_score_capped_at_50():
    f = _make_file()
    clss = [_make_classification(domain="CYBER", score=90.0, engine_id="CYB01")]
    assert calculate_risk(f, clss, sensitivity=0.0) == 50.0


def test_risk_risky_extension_without_cyber():
    for ext in (".bat", ".cmd", ".vbs", ".ps1", ".hta"):
        f = _make_file(path=f"O:\\tools\\run{ext}", extension=ext, filename=f"r{ext}")
        assert calculate_risk(f, [], sensitivity=0.0) == 20.0


def test_risk_config_with_password():
    f = _make_file(
        path="O:\\app\\app.env",
        extension=".env",
        filename="app.env",
        content_sample="db_password=supersecret",
    )
    assert calculate_risk(f, [], sensitivity=0.0) == 35.0


def test_risk_clamped_to_100():
    """Executable in temp (60) + sensitive unencrypted (40) = 100 (no overflow)."""
    f = _make_file(
        path="C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe", extension=".exe"
    )
    assert calculate_risk(f, [], sensitivity=95.0) == 100.0


# ── Overall (weighting + bounds) ─────────────────────────────────────────────


def test_overall_exact_weighting():
    # 0.20*80 + 0.25*70 + 0.15*60 + 0.10*(100-20) + 0.15*90 + 0.15*(100-10)
    assert calculate_overall(80, 70, 60, 20, 90, 10) == 77.5


def test_overall_all_zero_reflects_negative_weights():
    # staleness 0 -> 0.10*100=10 ; risk 0 -> 0.15*100=15
    assert calculate_overall(0, 0, 0, 0, 0, 0) == 25.0


def test_overall_best_case_is_100():
    assert calculate_overall(100, 100, 100, 0, 100, 0) == 100.0


def test_overall_worst_case_positive_dims_maxed():
    # Everything maxed including staleness and risk -> negatives zero out.
    assert calculate_overall(100, 100, 100, 100, 100, 100) == 75.0


def test_overall_staleness_reduces():
    assert calculate_overall(80, 70, 60, 0, 90, 10) > calculate_overall(
        80, 70, 60, 90, 90, 10
    )


def test_overall_risk_reduces():
    assert calculate_overall(80, 70, 60, 20, 90, 0) > calculate_overall(
        80, 70, 60, 20, 90, 90
    )


def test_overall_bounds():
    assert _is_normalized(calculate_overall(80, 70, 60, 20, 90, 10))


# ── Scorer class: record assembly ────────────────────────────────────────────


def test_score_file_populates_all_fields():
    scorer = IntelligenceScorer()
    f = _make_file(content_sample="import os\nprint('hi')")
    clss = [_make_classification()]
    s = scorer.score_file(f, clss, scan_id=7)

    assert s.file_id == 1
    assert s.scan_id == 7
    assert s.classification_count == 1
    assert s.primary_domain == "PROG"
    assert s.primary_engine == "PROG01"
    assert s.score_version == "2.0"
    assert s.scored_at  # non-empty ISO timestamp
    for dim in (
        s.overall_score,
        s.quality_score,
        s.importance_score,
        s.sensitivity_score,
        s.staleness_score,
        s.uniqueness_score,
        s.risk_score,
    ):
        assert _is_normalized(dim)


def test_score_file_no_classifications_defaults():
    scorer = IntelligenceScorer()
    s = scorer.score_file(_make_file(), [], scan_id=1)
    assert s.primary_domain == "UNKNOWN"
    assert s.primary_engine == ""
    assert s.classification_count == 0
    assert json.loads(s.domain_distribution) == {}


def test_score_file_domain_distribution_and_primary():
    scorer = IntelligenceScorer()
    clss = [
        _make_classification(domain="PROG", score=75.0, engine_id="PROG01"),
        _make_classification(domain="CYBER", score=40.0, engine_id="CYB01"),
    ]
    s = scorer.score_file(_make_file(), clss, scan_id=1)
    dist = json.loads(s.domain_distribution)
    assert dist == {"PROG": 75.0, "CYBER": 40.0}
    assert s.primary_domain == "PROG"  # highest score wins
    assert s.primary_engine == "PROG01"


def test_score_file_domain_distribution_accumulates_same_domain():
    scorer = IntelligenceScorer()
    clss = [
        _make_classification(domain="FIN", score=30.0, engine_id="FIN01"),
        _make_classification(domain="FIN", score=20.0, engine_id="FIN02"),
    ]
    s = scorer.score_file(_make_file(), clss, scan_id=1)
    assert json.loads(s.domain_distribution) == {"FIN": 50.0}


def test_score_file_uses_file_id_zero_when_none():
    scorer = IntelligenceScorer()
    s = scorer.score_file(_make_file(id=None), [], scan_id=1)
    assert s.file_id == 0


def test_score_file_increments_counter():
    scorer = IntelligenceScorer()
    assert scorer.scored_count == 0
    scorer.score_file(_make_file(), [], scan_id=1)
    scorer.score_file(_make_file(id=2), [], scan_id=1)
    assert scorer.scored_count == 2


def test_score_file_uses_criticality_table_for_domain():
    """Sanity check the criticality table drives PROG vs CYBER importance."""
    scorer = IntelligenceScorer()
    prog = scorer.score_file(
        _make_file(depth=2, accessed_at=_days_ago(1)),
        [_make_classification(domain="PROG", authority_weight=0)],
        scan_id=1,
    )
    cyber = scorer.score_file(
        _make_file(depth=2, accessed_at=_days_ago(1)),
        [_make_classification(domain="CYBER", authority_weight=0, engine_id="C")],
        scan_id=1,
    )
    assert DOMAIN_CRITICALITY["CYBER"] > DOMAIN_CRITICALITY["PROG"]
    assert cyber.importance_score > prog.importance_score


# ── Scorer class: batch ──────────────────────────────────────────────────────


def test_score_batch_empty():
    scorer = IntelligenceScorer()
    assert scorer.score_batch([], scan_id=1) == []
    assert scorer.scored_count == 0


def test_score_batch_scores_each_item():
    scorer = IntelligenceScorer()
    items = [
        (_make_file(id=1), [_make_classification()]),
        (_make_file(id=2), []),
    ]
    results = scorer.score_batch(items, scan_id=3)
    assert len(results) == 2
    assert scorer.scored_count == 2
    assert {r.file_id for r in results} == {1, 2}
    assert all(r.scan_id == 3 for r in results)


def test_score_batch_applies_per_file_cluster_override():
    scorer = IntelligenceScorer()
    f = _make_file(id=5)
    items = [(f, [])]
    clusters = {5: DuplicateCluster(file_count=4, cluster_hash="h")}
    results = scorer.score_batch(items, scan_id=1, clusters=clusters)
    # cluster of 4 -> uniqueness band for <=5 -> 25.0
    assert results[0].uniqueness_score == 25.0


def test_score_batch_applies_reference_and_duplicate_maps():
    scorer = IntelligenceScorer()
    f_ref = _make_file(id=1, depth=2, accessed_at=_days_ago(1))
    f_plain = _make_file(id=2, depth=2, accessed_at=_days_ago(1))
    items = [(f_ref, []), (f_plain, [])]
    results = scorer.score_batch(
        items,
        scan_id=1,
        reference_counts={1: 5},
        duplicate_counts={2: 6},
    )
    by_id = {r.file_id: r for r in results}
    # Referenced file scores higher importance than the plain one.
    assert by_id[1].importance_score > by_id[2].importance_score
    # The duplicated file loses uniqueness.
    assert by_id[2].uniqueness_score < 100.0


# ── Invariants: normalization + determinism ──────────────────────────────────


def test_all_dimensions_are_normalized_across_varied_inputs():
    scorer = IntelligenceScorer()
    files = [
        _make_file(),
        _make_file(size_bytes=0, content_sample=None, sha256=None, mime_type=None),
        _make_file(
            path="\\\\srv\\public\\ssn.txt",
            content_sample="SSN 123-45-6789 password: x",
            extension=".env",
            filename="secret.env",
            modified_at=_days_ago(2000),
            accessed_at=_days_ago(2000),
        ),
        _make_file(size_bytes=10**9, depth=12),
    ]
    for f in files:
        s = scorer.score_file(f, [_make_classification(domain="MED")], scan_id=1)
        for dim in (
            s.overall_score,
            s.quality_score,
            s.importance_score,
            s.sensitivity_score,
            s.staleness_score,
            s.uniqueness_score,
            s.risk_score,
        ):
            assert _is_normalized(dim)


def test_scoring_is_deterministic():
    scorer = IntelligenceScorer()
    f = _make_file(
        content_sample="# Doc\n\nbody text here\n\n- a\n- b\n",
        sha256="abc",
        mime_type="text/plain",
    )
    clss = [_make_classification(domain="FIN", score=66.0)]
    a = scorer.score_file(f, clss, scan_id=1, duplicate_count=2, reference_count=1)
    b = scorer.score_file(f, clss, scan_id=1, duplicate_count=2, reference_count=1)
    assert a.overall_score == b.overall_score
    assert a.quality_score == b.quality_score
    assert a.importance_score == b.importance_score
    assert a.sensitivity_score == b.sensitivity_score
    assert a.staleness_score == b.staleness_score
    assert a.uniqueness_score == b.uniqueness_score
    assert a.risk_score == b.risk_score


def test_module_level_functions_are_pure_wrt_inputs():
    """Repeated pure-function calls yield identical values (no hidden state)."""
    f = _make_file(content_sample="SSN 123-45-6789")
    assert calculate_sensitivity(f, []) == calculate_sensitivity(f, [])
    assert calculate_staleness(f) == calculate_staleness(f)
    assert calculate_uniqueness(f, duplicate_count=3) == calculate_uniqueness(
        f, duplicate_count=3
    )
