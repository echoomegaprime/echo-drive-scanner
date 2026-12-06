"""Exhaustive unit coverage for intelligence.classifier.

Covers the pure helpers (priority scoring, tier selection at every boundary,
query construction, engine-result → Classification mapping) and the full
``ClassificationPipeline`` surface: the disabled/local deterministic path,
every Tier1/Tier2/Tier3 success and failure branch, gather() exception
handling inside the tiers, batch tier-partitioning, the batch gather()
exception path, priority-sorted batching, semaphore concurrency bounds, and
statistics accounting.

Everything runs against in-memory fakes — there is no network. Real Pydantic
models (FileSample, FileRecord, Classification, ClassificationResult,
EngineResult, DomainResult, CrossDomainResult) are constructed and asserted;
nothing is mocked away that the code under test actually returns.
"""

from __future__ import annotations

import hashlib

import pytest

from config import (
    TIER1_CONCURRENCY,
    TIER3_CONCURRENCY,
    TIER3_SIZE_THRESHOLD,
)
from intelligence import classifier
from intelligence.classifier import (
    ClassificationPipeline,
    _build_query_from_sample,
    _engine_result_to_classification,
    compute_file_priority,
    determine_tier,
)
from storage.models import (
    Classification,
    ClassificationResult,
    ClassificationTier,
    ConfidenceLevel,
    CrossDomainResult,
    DomainResult,
    EngineResult,
    FileRecord,
    FileSample,
    QueryMode,
)
from tests.engine_fakes import run

# ── Builders ────────────────────────────────────────────────────────────────


def make_sample(
    *,
    path: str = "/data/file.txt",
    extension: str = ".txt",
    size_bytes: int = 100,
    mime_type: str = "text/plain",
    content_sample: str | None = None,
    keywords: list[str] | None = None,
    detected_domain: str = "UNKNOWN",
    domain_confidence: float = 0.0,
    is_binary: bool = False,
    filename: str | None = None,
) -> FileSample:
    return FileSample(
        path=path,
        filename=filename if filename is not None else path.rsplit("/", 1)[-1],
        extension=extension,
        size_bytes=size_bytes,
        mime_type=mime_type,
        content_sample=content_sample,
        keywords=keywords or [],
        detected_domain=detected_domain,
        domain_confidence=domain_confidence,
        is_binary=is_binary,
    )


def er(
    *,
    engine_id: str = "ENG",
    domain: str = "FIN",
    score: float = 0.5,
    domain_label: str = "Finance",
    topic: str = "topic",
    conclusion: str = "conclusion",
    confidence: str = ConfidenceLevel.DEFENSIBLE.value,
    authority_weight: int = 7,
    mode: str = "FAST",
    determinism_hash: str = "dh",
    response_ms: int = 5,
) -> EngineResult:
    return EngineResult(
        engine_id=engine_id,
        domain=domain,
        domain_label=domain_label,
        topic=topic,
        conclusion=conclusion,
        confidence=confidence,
        authority_weight=authority_weight,
        score=score,
        mode=mode,
        determinism_hash=determinism_hash,
        response_ms=response_ms,
    )


class FakeClient:
    """Minimal stand-in for EngineClient exposing only what the pipeline uses.

    ``domain_fn`` / ``cross_fn`` are plain callables that return a result model
    or an exception instance (which is then raised) so tests can drive both the
    happy path and the failure/gather-exception paths deterministically.
    """

    def __init__(self, *, enabled=True, domain_fn=None, cross_fn=None) -> None:
        self._enabled = enabled
        self.domain_fn = domain_fn
        self.cross_fn = cross_fn
        self.domain_calls: list[tuple[str, str, str]] = []
        self.cross_calls: list[tuple[str, int]] = []

    @property
    def enabled(self) -> bool:
        return self._enabled

    async def query_domain(self, domain, query, mode="FAST") -> DomainResult:
        self.domain_calls.append((domain, query, mode))
        out = self.domain_fn(domain, query, mode)
        if isinstance(out, BaseException):
            raise out
        return out

    async def cross_domain_query(self, query, limit=10) -> CrossDomainResult:
        self.cross_calls.append((query, limit))
        out = self.cross_fn(query, limit)
        if isinstance(out, BaseException):
            raise out
        return out


def make_pipeline(*, enabled=True, domain_fn=None, cross_fn=None):
    client = FakeClient(enabled=enabled, domain_fn=domain_fn, cross_fn=cross_fn)
    return ClassificationPipeline(client), client


# ── compute_file_priority ───────────────────────────────────────────────────


def test_priority_extension_score_only() -> None:
    s = make_sample(extension=".exe", size_bytes=10)
    # .exe is an EXECUTABLE_EXTENSION -> 100; no keyword, under size threshold.
    assert compute_file_priority(s) == 100


def test_priority_unknown_extension_is_zero() -> None:
    assert compute_file_priority(make_sample(extension=".zzz", size_bytes=1)) == 0


def test_priority_adds_single_path_keyword_and_breaks() -> None:
    # Path contains both "finance" (85, earlier in dict) and "legal" (80).
    # The loop breaks on the first match, so only 85 is added — not 165.
    s = make_sample(path="/finance/legal/report", extension=".zzz", size_bytes=1)
    assert compute_file_priority(s) == 85


def test_priority_size_bonus_added_over_threshold() -> None:
    s = make_sample(extension=".zzz", size_bytes=TIER3_SIZE_THRESHOLD + 1)
    assert compute_file_priority(s) == 20


def test_priority_combines_extension_keyword_and_size() -> None:
    s = make_sample(
        path="/secret/vault",  # "secret" -> 100
        extension=".pem",  # 95
        size_bytes=TIER3_SIZE_THRESHOLD + 1,  # +20
    )
    assert compute_file_priority(s) == 100 + 95 + 20


def test_priority_accepts_file_record() -> None:
    rec = FileRecord(path="/secret/a.env", filename="a.env", extension=".env", size_bytes=1)
    # .env -> 95, path contains "secret" -> 100.
    assert compute_file_priority(rec) == 195


# ── determine_tier: extension short-circuits ────────────────────────────────


def test_tier_binary_non_executable_is_tier1() -> None:
    assert determine_tier(make_sample(extension=".png")) == ClassificationTier.TIER1_FAST


def test_tier_executable_is_tier3_even_though_also_binary() -> None:
    # .exe is in BOTH binary and executable sets; the binary branch excludes
    # executables, so it falls through to the executable branch -> Tier3.
    assert determine_tier(make_sample(extension=".exe")) == ClassificationTier.TIER3_DEEP


def test_tier_pure_executable_is_tier3() -> None:
    assert determine_tier(make_sample(extension=".bat")) == ClassificationTier.TIER3_DEEP


@pytest.mark.parametrize("ext", [".env", ".pem", ".key", ".p12", ".pfx"])
def test_tier_secret_extensions_are_tier3(ext: str) -> None:
    assert determine_tier(make_sample(extension=ext)) == ClassificationTier.TIER3_DEEP


# ── determine_tier: known-domain branch ─────────────────────────────────────


def test_tier_known_domain_confidence_at_threshold_is_tier1() -> None:
    # confidence exactly == TIER2_CONFIDENCE_THRESHOLD (0.5) takes the >= branch.
    s = make_sample(extension=".md", detected_domain="FIN", domain_confidence=0.5)
    assert determine_tier(s) == ClassificationTier.TIER1_FAST


def test_tier_known_domain_large_financial_text_is_tier3() -> None:
    s = make_sample(
        extension=".md",
        detected_domain="FIN",
        domain_confidence=0.9,
        size_bytes=TIER3_SIZE_THRESHOLD + 1,
        is_binary=False,
        content_sample="Quarterly INVOICE and revenue ledger",
    )
    assert determine_tier(s) == ClassificationTier.TIER3_DEEP


def test_tier_known_domain_large_legal_text_is_tier3() -> None:
    s = make_sample(
        extension=".md",
        detected_domain="LG",
        domain_confidence=0.9,
        size_bytes=TIER3_SIZE_THRESHOLD + 1,
        content_sample="This agreement and warranty clause",
    )
    assert determine_tier(s) == ClassificationTier.TIER3_DEEP


def test_tier_known_domain_large_security_text_is_tier3() -> None:
    s = make_sample(
        extension=".md",
        detected_domain="CYBER",
        domain_confidence=0.9,
        size_bytes=TIER3_SIZE_THRESHOLD + 1,
        content_sample="buffer overflow exploit payload",
    )
    assert determine_tier(s) == ClassificationTier.TIER3_DEEP


def test_tier_known_domain_large_text_without_sensitive_keyword_is_tier1() -> None:
    s = make_sample(
        extension=".md",
        detected_domain="FIN",
        domain_confidence=0.9,
        size_bytes=TIER3_SIZE_THRESHOLD + 1,
        content_sample="just some ordinary prose with no trigger words",
    )
    assert determine_tier(s) == ClassificationTier.TIER1_FAST


def test_tier_known_domain_large_binary_stays_tier1() -> None:
    # is_binary short-circuits is_large_text even with a financial keyword.
    s = make_sample(
        extension=".md",
        detected_domain="FIN",
        domain_confidence=0.9,
        size_bytes=TIER3_SIZE_THRESHOLD + 1,
        is_binary=True,
        content_sample="invoice",
    )
    assert determine_tier(s) == ClassificationTier.TIER1_FAST


def test_tier_known_domain_none_content_is_tier1() -> None:
    # content_sample is None -> the `(x or "")` guard keeps keyword checks safe.
    s = make_sample(extension=".md", detected_domain="FIN", domain_confidence=0.9)
    assert determine_tier(s) == ClassificationTier.TIER1_FAST


# ── determine_tier: unknown / low-confidence branch ─────────────────────────


def test_tier_unknown_domain_small_is_tier2() -> None:
    assert determine_tier(make_sample(extension=".md")) == ClassificationTier.TIER2_EXPLORE


def test_tier_unknown_domain_large_text_is_tier3() -> None:
    s = make_sample(extension=".md", size_bytes=TIER3_SIZE_THRESHOLD + 1, is_binary=False)
    assert determine_tier(s) == ClassificationTier.TIER3_DEEP


def test_tier_unknown_domain_large_binary_is_tier2() -> None:
    s = make_sample(extension=".md", size_bytes=TIER3_SIZE_THRESHOLD + 1, is_binary=True)
    assert determine_tier(s) == ClassificationTier.TIER2_EXPLORE


def test_tier_known_domain_below_threshold_small_is_tier2() -> None:
    # Known domain but confidence < 0.5 -> falls into the unknown/low branch.
    s = make_sample(extension=".md", detected_domain="FIN", domain_confidence=0.49)
    assert determine_tier(s) == ClassificationTier.TIER2_EXPLORE


def test_tier_known_domain_below_threshold_large_is_tier3() -> None:
    s = make_sample(
        extension=".md",
        detected_domain="FIN",
        domain_confidence=0.4,
        size_bytes=TIER3_SIZE_THRESHOLD + 1,
    )
    assert determine_tier(s) == ClassificationTier.TIER3_DEEP


def test_tier_extension_is_case_insensitive() -> None:
    assert determine_tier(make_sample(extension=".EXE")) == ClassificationTier.TIER3_DEEP


def test_tier_ignores_optional_file_argument() -> None:
    s = make_sample(extension=".png")
    rec = FileRecord(path=s.path, filename=s.filename, extension=".png")
    assert determine_tier(s, rec) == ClassificationTier.TIER1_FAST


# ── _build_query_from_sample ────────────────────────────────────────────────


def test_query_uses_content_and_keywords() -> None:
    s = make_sample(content_sample="ledger balance", keywords=["alpha", "beta"])
    q = _build_query_from_sample(s)
    assert "ledger balance" in q
    assert "alpha beta" in q


def test_query_truncates_content_to_500_chars() -> None:
    s = make_sample(content_sample="x" * 600, keywords=["kw"])
    q = _build_query_from_sample(s)
    assert q.count("x") == 500  # only the first 500 chars of content are used


def test_query_keywords_capped_at_20() -> None:
    s = make_sample(content_sample=None, keywords=[f"k{i}" for i in range(30)])
    q = _build_query_from_sample(s)
    assert "k19" in q
    assert "k20" not in q


def test_query_fallback_when_no_content_or_keywords() -> None:
    s = make_sample(filename="report.doc", extension=".doc", content_sample=None, keywords=[])
    q = _build_query_from_sample(s)
    assert q == "report.doc .doc file analysis"


def test_query_truncated_to_1000_chars() -> None:
    s = make_sample(content_sample=None, keywords=["z" * 100 for _ in range(25)])
    q = _build_query_from_sample(s)
    assert len(q) == 1000


# ── _engine_result_to_classification ────────────────────────────────────────


def test_engine_result_maps_all_fields() -> None:
    result = er(engine_id="LM05", domain="TAX", score=0.83, mode="MEMO")
    cls = _engine_result_to_classification(result, file_id=11, scan_id=22)
    assert isinstance(cls, Classification)
    assert cls.file_id == 11
    assert cls.scan_id == 22
    assert cls.engine_id == "LM05"
    assert cls.domain == "TAX"
    assert cls.score == 0.83
    assert cls.mode == "MEMO"
    assert cls.determinism_hash == "dh"
    assert cls.classified_at  # non-empty ISO timestamp


# ── _local_classify: confidence levels + deterministic hash ─────────────────


def test_local_classify_defensible_at_high_confidence() -> None:
    pipe, _ = make_pipeline(enabled=False)
    s = make_sample(detected_domain="FIN", domain_confidence=0.8)
    res = pipe._local_classify(s, 1, 2, ClassificationTier.TIER1_FAST)
    cls = res.classifications[0]
    assert cls.confidence == ConfidenceLevel.DEFENSIBLE.value
    assert cls.engine_id == "LOCAL_RULES_V1"
    assert cls.authority_weight == 25
    assert cls.mode == QueryMode.FAST.value
    assert res.primary_domain == "FIN"
    assert res.primary_engine == "LOCAL_RULES_V1"
    assert res.domain_distribution == {"FIN": pytest.approx(0.8)}


def test_local_classify_aggressive_at_mid_confidence() -> None:
    pipe, _ = make_pipeline(enabled=False)
    s = make_sample(detected_domain="FIN", domain_confidence=0.5)
    res = pipe._local_classify(s, 1, 2, ClassificationTier.TIER1_FAST)
    assert res.classifications[0].confidence == ConfidenceLevel.AGGRESSIVE.value


def test_local_classify_unknown_below_mid_confidence() -> None:
    pipe, _ = make_pipeline(enabled=False)
    s = make_sample(detected_domain="FIN", domain_confidence=0.49)
    assert (
        pipe._local_classify(s, 1, 2, ClassificationTier.TIER1_FAST).classifications[0].confidence
        == ConfidenceLevel.UNKNOWN.value
    )


def test_local_classify_clamps_confidence_high_and_low() -> None:
    pipe, _ = make_pipeline(enabled=False)
    high = pipe._local_classify(
        make_sample(domain_confidence=5.0), 1, 2, ClassificationTier.TIER1_FAST
    )
    assert high.classifications[0].score == 1.0
    assert high.classifications[0].confidence == ConfidenceLevel.DEFENSIBLE.value

    low = pipe._local_classify(
        make_sample(domain_confidence=-3.0), 1, 2, ClassificationTier.TIER1_FAST
    )
    assert low.classifications[0].score == 0.0
    assert low.classifications[0].confidence == ConfidenceLevel.UNKNOWN.value


def test_local_classify_empty_domain_defaults_to_unknown() -> None:
    pipe, _ = make_pipeline(enabled=False)
    s = make_sample(detected_domain="")
    res = pipe._local_classify(s, 1, 2, ClassificationTier.TIER2_EXPLORE)
    assert res.primary_domain == "UNKNOWN"
    assert res.classifications[0].domain == "UNKNOWN"


def test_local_classify_topic_prefers_extension_then_mime() -> None:
    pipe, _ = make_pipeline(enabled=False)
    with_ext = pipe._local_classify(
        make_sample(extension=".py"), 1, 2, ClassificationTier.TIER1_FAST
    )
    assert with_ext.classifications[0].topic == ".py"
    no_ext = pipe._local_classify(
        make_sample(extension="", mime_type="application/x-thing"),
        1,
        2,
        ClassificationTier.TIER1_FAST,
    )
    assert no_ext.classifications[0].topic == "application/x-thing"


def test_local_classify_hash_is_deterministic_and_matches_evidence() -> None:
    pipe, _ = make_pipeline(enabled=False)
    s = make_sample(
        path="/x/y.txt",
        extension=".txt",
        mime_type="text/plain",
        detected_domain="FIN",
        domain_confidence=0.7,
        keywords=["gamma", "alpha", "beta"],
    )
    res_a = pipe._local_classify(s, 1, 2, ClassificationTier.TIER1_FAST)
    res_b = pipe._local_classify(s, 9, 9, ClassificationTier.TIER1_FAST)
    hash_a = res_a.classifications[0].determinism_hash

    score = max(0.0, min(1.0, 0.7))
    evidence = "|".join(
        ["/x/y.txt", ".txt", "text/plain", "FIN", f"{score:.6f}", "alpha,beta,gamma"]
    )
    expected = hashlib.sha256(evidence.encode("utf-8")).hexdigest()
    assert hash_a == expected
    # Same evidence -> identical hash regardless of file_id/scan_id.
    assert res_b.classifications[0].determinism_hash == expected


def test_local_classify_hash_changes_with_keywords() -> None:
    pipe, _ = make_pipeline(enabled=False)
    base = make_sample(keywords=["a"])
    other = make_sample(keywords=["b"])
    h1 = pipe._local_classify(base, 1, 1, ClassificationTier.TIER1_FAST).classifications[0]
    h2 = pipe._local_classify(other, 1, 1, ClassificationTier.TIER1_FAST).classifications[0]
    assert h1.determinism_hash != h2.determinism_hash


# ── classify_file: disabled + fallback ──────────────────────────────────────


def test_classify_file_disabled_uses_local_and_records_stats() -> None:
    pipe, client = make_pipeline(enabled=False)
    s = make_sample(extension=".md")  # unknown/small -> Tier2
    res = run(pipe.classify_file(s, file_id=3, scan_id=4))
    assert res.classifications[0].engine_id == "LOCAL_RULES_V1"
    assert res.tier == ClassificationTier.TIER2_EXPLORE
    assert pipe.stats["total_classified"] == 1
    assert pipe.stats["total_errors"] == 0
    assert res.total_ms >= 0
    assert pipe.stats["total_ms"] == res.total_ms
    assert client.domain_calls == []  # nothing queried while disabled


def test_classify_file_falls_back_to_local_after_engine_error() -> None:
    def boom(domain, query, mode):
        raise RuntimeError("engine exploded")

    pipe, _ = make_pipeline(domain_fn=boom)
    # Known-domain high-confidence small text -> Tier1 route, which raises.
    s = make_sample(extension=".md", detected_domain="FIN", domain_confidence=0.9)
    res = run(pipe.classify_file(s, 1, 1))
    assert res.classifications[0].engine_id == "LOCAL_RULES_V1"
    assert pipe.stats["total_errors"] == 1
    assert pipe.stats["total_classified"] == 1


# ── Tier 1 ──────────────────────────────────────────────────────────────────


def test_tier1_success_maps_top_three_and_picks_best() -> None:
    def domain_fn(domain, query, mode):
        return DomainResult(
            domain=domain,
            results=[
                er(engine_id="A", domain="FIN", score=0.3),
                er(engine_id="B", domain="TAX", score=0.9),
                er(engine_id="C", domain="FIN", score=0.2),
                er(engine_id="D", domain="FIN", score=0.99),  # 4th -> dropped by [:3]
            ],
        )

    pipe, client = make_pipeline(domain_fn=domain_fn)
    s = make_sample(extension=".md", detected_domain="FIN", domain_confidence=0.9)
    res = run(pipe._tier1_classify(s, "the-query", 5, 6))
    assert len(res.classifications) == 3  # only results[:3]
    assert res.tier == ClassificationTier.TIER1_FAST
    assert res.primary_domain == "TAX"  # best score among the first three
    assert res.primary_engine == "B"
    assert res.domain_distribution["FIN"] == pytest.approx(0.5)
    assert res.domain_distribution["TAX"] == pytest.approx(0.9)
    assert client.domain_calls[0] == ("FIN", "the-query", "FAST")
    assert pipe.stats["tier1_count"] == 1
    assert pipe.stats["total_api_calls"] == 1


def test_tier1_unknown_domain_queries_prog() -> None:
    def domain_fn(domain, query, mode):
        return DomainResult(domain=domain, results=[])

    pipe, client = make_pipeline(domain_fn=domain_fn)
    s = make_sample(detected_domain="UNKNOWN")
    res = run(pipe._tier1_classify(s, "q", 1, 1))
    assert client.domain_calls[0][0] == "PROG"  # UNKNOWN substituted with PROG
    # No results -> primary_domain stays the queried domain, engine empty.
    assert res.primary_domain == "PROG"
    assert res.primary_engine == ""
    assert res.classifications == []


def test_tier1_routes_via_classify_file_and_counts_stats() -> None:
    def domain_fn(domain, query, mode):
        return DomainResult(domain=domain, results=[er(engine_id="Z", domain="FIN", score=0.6)])

    pipe, _ = make_pipeline(domain_fn=domain_fn)
    s = make_sample(extension=".md", detected_domain="FIN", domain_confidence=0.9)
    res = run(pipe.classify_file(s, 1, 1))
    assert res.primary_engine == "Z"
    assert pipe.stats["tier1_count"] == 1
    assert pipe.stats["total_classified"] == 1


# ── Tier 2 ──────────────────────────────────────────────────────────────────


def _cross_four_domains():
    def cross_fn(query, limit):
        return CrossDomainResult(
            query=query,
            results=[
                er(engine_id="cA", domain="A", score=0.9),
                er(engine_id="cB", domain="B", score=0.8),
                er(engine_id="cC", domain="C", score=0.7),
                er(engine_id="cD", domain="D", score=0.1),
            ],
        )

    return cross_fn


def test_tier2_success_queries_top_three_domains() -> None:
    def domain_fn(domain, query, mode):
        return DomainResult(
            domain=domain,
            results=[
                er(engine_id=f"{domain}1", domain=domain, score=0.5),
                er(engine_id=f"{domain}2", domain=domain, score=0.4),
                er(engine_id=f"{domain}3", domain=domain, score=0.3),  # dropped by [:2]
            ],
        )

    pipe, client = make_pipeline(domain_fn=domain_fn, cross_fn=_cross_four_domains())
    s = make_sample(extension=".md")
    res = run(pipe._tier2_classify(s, "q", 1, 1))
    # 4 cross results + top-3 domains * 2 targeted each = 10.
    assert len(res.classifications) == 10
    assert client.cross_calls == [("q", 5)]
    assert {c[0] for c in client.domain_calls} == {"A", "B", "C"}  # not D
    assert all(c[2] == "DEFENSE" for c in client.domain_calls)
    assert res.tier == ClassificationTier.TIER2_EXPLORE
    assert res.primary_domain == "A"  # highest single score (0.9 from cross)
    assert res.primary_engine == "cA"
    assert pipe.stats["tier2_count"] == 1
    assert pipe.stats["total_api_calls"] == 1 + 3  # cross + 3 targeted


def test_tier2_gather_exception_is_skipped() -> None:
    def domain_fn(domain, query, mode):
        if domain == "B":
            return RuntimeError("domain B down")
        return DomainResult(
            domain=domain,
            results=[
                er(engine_id=f"{domain}1", domain=domain, score=0.5),
                er(engine_id=f"{domain}2", domain=domain, score=0.4),
            ],
        )

    pipe, _ = make_pipeline(domain_fn=domain_fn, cross_fn=_cross_four_domains())
    res = run(pipe._tier2_classify(make_sample(extension=".md"), "q", 1, 1))
    # 4 cross + (A:2 + C:2) with B raising and skipped = 8.
    assert len(res.classifications) == 8


def test_tier2_no_cross_results_yields_empty() -> None:
    def cross_fn(query, limit):
        return CrossDomainResult(query=query, results=[])

    def domain_fn(domain, query, mode):  # pragma: no cover - must never be called
        raise AssertionError("no domains should be queried")

    pipe, client = make_pipeline(domain_fn=domain_fn, cross_fn=cross_fn)
    res = run(pipe._tier2_classify(make_sample(extension=".md"), "q", 1, 1))
    assert res.classifications == []
    assert res.primary_domain == "UNKNOWN"
    assert res.primary_engine == ""
    assert client.domain_calls == []
    assert pipe.stats["total_api_calls"] == 1  # only the cross query


# ── Tier 3 ──────────────────────────────────────────────────────────────────


def test_tier3_success_uses_memo_mode_on_top_two() -> None:
    def domain_fn(domain, query, mode):
        return DomainResult(
            domain=domain,
            results=[
                er(engine_id=f"{domain}1", domain=domain, score=0.5, mode="FAST"),
                er(engine_id=f"{domain}2", domain=domain, score=0.4, mode="FAST"),
                er(engine_id=f"{domain}3", domain=domain, score=0.3, mode="FAST"),
                er(engine_id=f"{domain}4", domain=domain, score=0.2),  # dropped by [:3]
            ],
        )

    pipe, client = make_pipeline(domain_fn=domain_fn, cross_fn=_cross_four_domains())
    s = make_sample(extension=".md", size_bytes=TIER3_SIZE_THRESHOLD + 1)
    res = run(pipe._tier3_classify(s, "q", 1, 1))
    # 4 cross + top-2 domains * 3 = 10.
    assert len(res.classifications) == 10
    assert {c[0] for c in client.domain_calls} == {"A", "B"}  # only top 2
    assert all(c[2] == "MEMO" for c in client.domain_calls)
    # The MEMO-tier classifications have their mode rewritten to MEMO.
    memo_classes = [c for c in res.classifications if c.engine_id.startswith(("A", "B"))]
    assert memo_classes and all(c.mode == QueryMode.MEMO.value for c in memo_classes)
    # Cross-domain classifications keep their original FAST mode.
    cross_classes = [c for c in res.classifications if c.engine_id.startswith("c")]
    assert all(c.mode == "FAST" for c in cross_classes)
    assert res.tier == ClassificationTier.TIER3_DEEP
    assert pipe.stats["tier3_count"] == 1
    assert pipe.stats["total_api_calls"] == 1 + 2


def test_tier3_gather_exception_is_skipped() -> None:
    def domain_fn(domain, query, mode):
        if domain == "A":
            return ValueError("A blew up")
        return DomainResult(
            domain=domain,
            results=[er(engine_id=f"{domain}1", domain=domain, score=0.5)],
        )

    pipe, _ = make_pipeline(domain_fn=domain_fn, cross_fn=_cross_four_domains())
    res = run(pipe._tier3_classify(make_sample(extension=".md"), "q", 1, 1))
    # 4 cross + B:1 (A raised) = 5.
    assert len(res.classifications) == 5


def test_tier3_no_cross_results_yields_empty() -> None:
    def cross_fn(query, limit):
        return CrossDomainResult(query=query, results=[])

    pipe, client = make_pipeline(domain_fn=None, cross_fn=cross_fn)
    res = run(pipe._tier3_classify(make_sample(extension=".exe"), "q", 1, 1))
    assert res.classifications == []
    assert res.primary_domain == "UNKNOWN"
    assert client.cross_calls == [("q", 5)]


def test_tier3_routes_via_classify_file() -> None:
    def domain_fn(domain, query, mode):
        return DomainResult(domain=domain, results=[er(engine_id="M", domain=domain, score=0.9)])

    pipe, _ = make_pipeline(domain_fn=domain_fn, cross_fn=_cross_four_domains())
    # Executable extension routes straight to Tier3.
    res = run(pipe.classify_file(make_sample(extension=".exe"), 1, 1))
    assert res.tier == ClassificationTier.TIER3_DEEP
    assert pipe.stats["tier3_count"] == 1


# ── classify_batch: partitioning, gather-exception, ordering ────────────────


def _all_tier_client():
    def domain_fn(domain, query, mode):
        return DomainResult(domain=domain, results=[er(engine_id="D", domain=domain, score=0.5)])

    def cross_fn(query, limit):
        return CrossDomainResult(query=query, results=[er(engine_id="X", domain="A", score=0.5)])

    return make_pipeline(domain_fn=domain_fn, cross_fn=cross_fn)


def test_classify_batch_partitions_by_tier() -> None:
    pipe, _ = _all_tier_client()
    tier1 = make_sample(path="/t1.md", extension=".md", detected_domain="FIN", domain_confidence=0.9)
    tier2 = make_sample(path="/t2.md", extension=".md")
    tier3 = make_sample(path="/t3.exe", extension=".exe")
    samples = [(tier2, 2), (tier3, 3), (tier1, 1)]
    results = run(pipe.classify_batch(samples, scan_id=7))
    assert len(results) == 3
    # Tasks are built tier1 + tier2 + tier3, and gather preserves that order.
    assert [r.file_path for r in results] == ["/t1.md", "/t2.md", "/t3.exe"]
    assert pipe.stats["tier1_count"] == 1
    assert pipe.stats["tier2_count"] == 1
    assert pipe.stats["tier3_count"] == 1
    assert pipe.stats["total_classified"] == 3


def test_classify_batch_empty_input() -> None:
    pipe, _ = _all_tier_client()
    assert run(pipe.classify_batch([], scan_id=1)) == []


def test_classify_batch_gather_exception_counts_error(monkeypatch) -> None:
    pipe, _ = _all_tier_client()

    async def boom(sample, file_id, scan_id):
        raise RuntimeError("task blew up")

    # Replace classify_file so the batch task raises and hits the gather guard.
    monkeypatch.setattr(pipe, "classify_file", boom)
    results = run(pipe.classify_batch([(make_sample(extension=".md"), 1)], scan_id=1))
    assert results == []
    assert pipe.stats["total_errors"] == 1


# ── classify_batch_sorted ───────────────────────────────────────────────────


def test_classify_batch_sorted_orders_by_priority_desc(monkeypatch) -> None:
    pipe, _ = _all_tier_client()
    captured: dict[str, list] = {}

    async def fake_batch(samples, scan_id):
        captured["order"] = [s.path for s, _ in samples]
        captured["scan_id"] = scan_id
        return []

    monkeypatch.setattr(pipe, "classify_batch", fake_batch)

    low = make_sample(path="/low.zzz", extension=".zzz", size_bytes=1)  # priority 0
    high = make_sample(path="/secret.pem", extension=".pem", size_bytes=1)  # 95 + 100
    mid = make_sample(path="/mid.py", extension=".py", size_bytes=1)  # 60
    run(pipe.classify_batch_sorted([(low, 1), (mid, 2), (high, 3)], scan_id=99))
    assert captured["order"] == ["/secret.pem", "/mid.py", "/low.zzz"]
    assert captured["scan_id"] == 99


# ── Semaphore concurrency bounds ────────────────────────────────────────────


def test_classify_batch_tier3_respects_semaphore(monkeypatch) -> None:
    pipe, _ = _all_tier_client()
    state = {"cur": 0, "max": 0}

    async def instrumented(sample, file_id, scan_id):
        state["cur"] += 1
        state["max"] = max(state["max"], state["cur"])
        for _ in range(5):
            await classifier.asyncio.sleep(0)  # yield to let peers pile up
        state["cur"] -= 1
        return ClassificationResult(file_path=sample.path, tier=ClassificationTier.TIER3_DEEP)

    monkeypatch.setattr(pipe, "classify_file", instrumented)
    # More Tier3 items than TIER3_CONCURRENCY -> the semaphore must throttle them.
    samples = [(make_sample(path=f"/x{i}.exe", extension=".exe"), i) for i in range(TIER3_CONCURRENCY + 3)]
    results = run(pipe.classify_batch(samples, scan_id=1))
    assert len(results) == TIER3_CONCURRENCY + 3
    assert 0 < state["max"] <= TIER3_CONCURRENCY


def test_classify_batch_tier1_semaphore_upper_bound(monkeypatch) -> None:
    pipe, _ = _all_tier_client()
    state = {"cur": 0, "max": 0}

    async def instrumented(sample, file_id, scan_id):
        state["cur"] += 1
        state["max"] = max(state["max"], state["cur"])
        for _ in range(3):
            await classifier.asyncio.sleep(0)
        state["cur"] -= 1
        return ClassificationResult(file_path=sample.path, tier=ClassificationTier.TIER1_FAST)

    monkeypatch.setattr(pipe, "classify_file", instrumented)
    samples = [
        (make_sample(path=f"/t{i}.md", extension=".md", detected_domain="FIN", domain_confidence=0.9), i)
        for i in range(6)
    ]
    run(pipe.classify_batch(samples, scan_id=1))
    # Tier1 uses its own (larger) semaphore, so all 6 may run concurrently but
    # never more than the Tier1 ceiling.
    assert state["max"] <= TIER1_CONCURRENCY


# ── Statistics ──────────────────────────────────────────────────────────────


def test_get_stats_with_zero_classified_avoids_division_by_zero() -> None:
    pipe, _ = make_pipeline(enabled=False)
    stats = pipe.get_stats()
    assert stats["total_classified"] == 0
    assert stats["tier1_pct"] == 0.0
    assert stats["tier2_pct"] == 0.0
    assert stats["tier3_pct"] == 0.0
    assert stats["error_rate_pct"] == 0.0
    assert stats["avg_ms"] == 0.0


def test_get_stats_computes_percentages_and_averages() -> None:
    pipe, _ = make_pipeline(enabled=False)
    pipe.stats.update(
        {
            "tier1_count": 8,
            "tier2_count": 1,
            "tier3_count": 1,
            "total_classified": 10,
            "total_api_calls": 15,
            "total_errors": 2,
            "total_ms": 500,
        }
    )
    stats = pipe.get_stats()
    assert stats["tier1_pct"] == 80.0
    assert stats["tier2_pct"] == 10.0
    assert stats["tier3_pct"] == 10.0
    assert stats["total_api_calls"] == 15
    assert stats["error_rate_pct"] == 20.0
    assert stats["avg_ms"] == 50.0


def test_reset_stats_zeroes_all_counters() -> None:
    pipe, _ = make_pipeline(enabled=False)
    pipe.stats.update({k: 5 for k in pipe.stats})
    pipe.reset_stats()
    assert all(v == 0 for v in pipe.stats.values())
