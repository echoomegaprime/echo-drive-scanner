"""Exhaustive unit coverage for intelligence.engine_client.EngineClient.

These tests exercise context management, response caching (hit/expiry/cleanup),
token-bucket rate limiting, circuit-breaker transitions, the low-level HTTP
request path (success, 401/4xx failures, 429/5xx retries, timeouts, transport
errors), the high-level query parsers, tiered batch classification, health
checks, and metrics.

Everything runs against in-memory fakes from ``tests.engine_fakes`` — there is
no real network, and ``asyncio.sleep`` is patched to a no-op wherever the code
under test would otherwise back off or idle, so the suite never actually sleeps.
"""

from __future__ import annotations

import time

import aiohttp
import pytest

from config import MAX_REQUESTS_PER_MINUTE, MAX_RETRIES
from intelligence import engine_client
from intelligence.engine_client import CircuitState, EngineClient
from storage.models import (
    ClassificationTier,
    ConfidenceLevel,
    CrossDomainResult,
    DomainResult,
    EngineResult,
)
from tests.engine_fakes import (
    FakeResponse,
    FakeSession,
    RaisingContext,
    enabled_client,
    run,
    sample,
)


async def _noop_sleep(*_args, **_kwargs):
    """Drop-in replacement for asyncio.sleep that never actually waits."""
    return None


def _patch_sleep(monkeypatch) -> list[float]:
    """Replace asyncio.sleep with a recorder; return the list of durations."""
    recorded: list[float] = []

    async def _rec(duration=0, *_a, **_k):
        recorded.append(duration)
        return None

    monkeypatch.setattr(engine_client.asyncio, "sleep", _rec)
    return recorded


# ── Context management ──────────────────────────────────────────────────────


def test_context_manager_creates_and_closes_session(monkeypatch) -> None:
    _patch_sleep(monkeypatch)

    captured: dict[str, object] = {}

    async def scenario() -> None:
        async with EngineClient() as client:
            captured["session"] = client.session
            assert client.session is not None
            assert isinstance(client.session, aiohttp.ClientSession)
        # __aexit__ closed the real session.
        assert client.session.closed is True

    run(scenario())
    assert captured["session"] is not None


def test_aexit_closes_fake_session_and_is_safe_when_missing(monkeypatch) -> None:
    _patch_sleep(monkeypatch)

    client = EngineClient()
    fake = FakeSession()
    client.session = fake  # type: ignore[assignment]
    run(client.__aexit__())
    assert fake.closed is True

    # No session set -> __aexit__ is a clean no-op (no AttributeError).
    client.session = None
    run(client.__aexit__())


def test_default_client_is_disabled_and_enabled_property_reflects_config() -> None:
    client = EngineClient()  # No DRIVESCAN_ENGINE_URL in the test env.
    assert client.enabled is False
    assert client._enabled is False

    client._enabled = True
    assert client.enabled is True


# ── Cache: key / hit / expiry / cleanup ─────────────────────────────────────


def test_cache_key_is_stable_and_mode_sensitive() -> None:
    client = EngineClient()
    key_a = client._cache_key("LM05", "hello world", "FAST")
    key_b = client._cache_key("LM05", "hello world", "FAST")
    key_c = client._cache_key("LM05", "hello world", "DEFENSE")
    assert key_a == key_b
    assert key_a != key_c
    assert key_a.startswith("LM05:")
    assert key_a.endswith(":FAST")


def test_store_and_check_cache_hit_increments_counter() -> None:
    client = EngineClient()
    client._store_cache("k1", {"domain": "tax"})
    assert client._cache_hits == 0
    got = client._check_cache("k1")
    assert got == {"domain": "tax"}
    assert client._cache_hits == 1


def test_check_cache_miss_returns_none() -> None:
    client = EngineClient()
    assert client._check_cache("absent") is None


def test_check_cache_expired_entry_is_removed() -> None:
    client = EngineClient()
    client._cache["stale"] = (time.time() - 5.0, {"x": 1})
    assert client._check_cache("stale") is None
    assert "stale" not in client._cache
    assert client._cache_hits == 0


def test_cleanup_cache_removes_only_expired_entries() -> None:
    client = EngineClient()
    now = time.time()
    client._cache["fresh"] = (now + 1000.0, {"a": 1})
    client._cache["old1"] = (now - 1.0, {"b": 2})
    client._cache["old2"] = (now - 10.0, {"c": 3})
    client._cleanup_cache()
    assert set(client._cache) == {"fresh"}


def test_store_cache_triggers_periodic_cleanup_at_threshold() -> None:
    client = EngineClient()
    # Seed an already-expired entry that cleanup should reap.
    client._cache["expired"] = (time.time() - 100.0, {"gone": True})
    client._cache_accesses = 99  # Next store crosses the 100-access threshold.
    client._store_cache("live", {"ok": True})
    assert client._cache_accesses == 0  # Counter reset after cleanup.
    assert "expired" not in client._cache
    assert "live" in client._cache


# ── Rate limiting ───────────────────────────────────────────────────────────


def test_rate_limit_records_timestamp_and_drops_stale_ones(monkeypatch) -> None:
    slept = _patch_sleep(monkeypatch)
    client = EngineClient()
    # Two very old timestamps that must be evicted by the 60s cutoff.
    client._request_timestamps.append(time.time() - 500.0)
    client._request_timestamps.append(time.time() - 400.0)
    run(client._rate_limit())
    # Stale ones gone, exactly one fresh timestamp recorded, no sleep needed.
    assert len(client._request_timestamps) == 1
    assert slept == []


def test_rate_limit_sleeps_when_bucket_is_full(monkeypatch) -> None:
    slept = _patch_sleep(monkeypatch)
    client = EngineClient()
    now = time.time()
    for _ in range(MAX_REQUESTS_PER_MINUTE):
        client._request_timestamps.append(now)
    run(client._rate_limit())
    # Hitting the ceiling forces exactly one backoff before recording.
    assert len(slept) == 1
    assert slept[0] > 0


# ── Circuit breaker transitions ─────────────────────────────────────────────


def test_circuit_closed_allows_requests() -> None:
    client = EngineClient()
    assert client._circuit_state == CircuitState.CLOSED
    assert client._circuit_check() is True


def test_circuit_opens_after_threshold_failures_and_rejects() -> None:
    client = EngineClient()
    for _ in range(9):
        client._circuit_failure()
    assert client._circuit_state == CircuitState.CLOSED  # Still under threshold.
    client._circuit_failure()  # 10th consecutive failure.
    assert client._circuit_state == CircuitState.OPEN
    assert client._circuit_open_until > time.time()
    assert client._circuit_check() is False  # Rejects while open.


def test_circuit_open_transitions_to_half_open_after_timeout() -> None:
    client = EngineClient()
    client._circuit_state = CircuitState.OPEN
    client._circuit_open_until = time.time() - 1.0  # Cooldown already elapsed.
    assert client._circuit_check() is True
    assert client._circuit_state == CircuitState.HALF_OPEN


def test_circuit_half_open_closes_on_success() -> None:
    client = EngineClient()
    client._circuit_state = CircuitState.HALF_OPEN
    client._circuit_failures = 4
    client._circuit_success()
    assert client._circuit_state == CircuitState.CLOSED
    assert client._circuit_failures == 0


def test_circuit_half_open_reopens_on_failure() -> None:
    client = EngineClient()
    client._circuit_state = CircuitState.HALF_OPEN
    client._circuit_failure()
    assert client._circuit_state == CircuitState.OPEN
    assert client._circuit_open_until > time.time()


def test_circuit_success_resets_failure_counter_while_closed() -> None:
    client = EngineClient()
    client._circuit_failures = 3
    client._circuit_success()
    assert client._circuit_state == CircuitState.CLOSED
    assert client._circuit_failures == 0


# ── Low-level _request: guards ──────────────────────────────────────────────


def test_request_without_session_raises() -> None:
    client = EngineClient()
    assert client.session is None
    with pytest.raises(RuntimeError):
        run(client._request("GET", "/health"))


def test_request_disabled_returns_not_configured_and_logs_once() -> None:
    client = EngineClient()
    client.session = FakeSession()  # type: ignore[assignment]
    client._enabled = False
    first = run(client._request("GET", "/health"))
    assert first == {"success": False, "error": "engine_not_configured"}
    assert client._logged_disabled is True
    # Second call takes the already-logged branch and still short-circuits.
    second = run(client._request("POST", "/x", {"q": 1}))
    assert second == {"success": False, "error": "engine_not_configured"}


def test_request_rejected_when_circuit_open() -> None:
    client = enabled_client()
    client._circuit_state = CircuitState.OPEN
    client._circuit_open_until = time.time() + 60.0
    result = run(client._request("GET", "/health"))
    assert result == {"success": False, "error": "Circuit breaker open"}
    assert client._errors == 1


# ── Low-level _request: HTTP outcomes ───────────────────────────────────────


def test_request_success_get_records_latency_and_circuit_success() -> None:
    client = enabled_client([FakeResponse(200, {"success": True, "ok": 1})])
    result = run(client._request("GET", "/domains"))
    assert result == {"success": True, "ok": 1}
    assert client._total_requests == 1
    assert len(client._latencies) == 1
    assert client.session.get_calls  # GET branch was taken.


def test_request_success_post_sends_json_body() -> None:
    client = enabled_client([FakeResponse(200, {"success": True})])
    result = run(client._request("POST", "/search", {"query": "hi"}))
    assert result == {"success": True}
    url, body, headers = client.session.post_calls[0]
    assert body == {"query": "hi"}
    assert "X-Echo-API-Key" in headers


def test_request_401_returns_unauthorized_without_retry() -> None:
    client = enabled_client([FakeResponse(401, {})])
    result = run(client._request("GET", "/domains"))
    assert result == {"success": False, "error": "Unauthorized"}
    assert len(client.session.get_calls) == 1


def test_request_client_error_4xx_reports_status() -> None:
    client = enabled_client([FakeResponse(404, {}, reason="Not Found")])
    result = run(client._request("GET", "/domains"))
    assert result == {"success": False, "error": "HTTP 404"}
    assert client._errors == 1


def test_request_retries_on_500_then_succeeds(monkeypatch) -> None:
    slept = _patch_sleep(monkeypatch)
    client = enabled_client(
        [FakeResponse(500, {}, reason="Server Error"), FakeResponse(200, {"success": True})]
    )
    result = run(client._request("POST", "/search", {"q": 1}))
    assert result == {"success": True}
    assert len(client.session.post_calls) == 2  # Retried once.
    assert len(slept) == 1  # Backed off once.


def test_request_retries_on_429_then_succeeds(monkeypatch) -> None:
    slept = _patch_sleep(monkeypatch)
    client = enabled_client(
        [FakeResponse(429, {}, reason="Too Many"), FakeResponse(200, {"success": True})]
    )
    result = run(client._request("GET", "/domains"))
    assert result == {"success": True}
    assert len(client.session.get_calls) == 2
    assert len(slept) == 1


def test_request_exhausts_retries_on_persistent_500(monkeypatch) -> None:
    _patch_sleep(monkeypatch)
    client = enabled_client([FakeResponse(500, {}, reason="err") for _ in range(MAX_RETRIES)])
    result = run(client._request("POST", "/search", {"q": 1}))
    # The final 5xx attempt returns via the status-code path (HTTP 500), which
    # increments the error counter but does not reach the trailing
    # _circuit_failure() — that only fires for exhausted transport exceptions.
    assert result == {"success": False, "error": "HTTP 500"}
    assert len(client.session.post_calls) == MAX_RETRIES
    assert client._circuit_failures == 0
    assert client._errors == 1


def test_request_timeout_retries_then_returns_timeout_error(monkeypatch) -> None:
    slept = _patch_sleep(monkeypatch)
    client = enabled_client([TimeoutError() for _ in range(MAX_RETRIES)])
    result = run(client._request("GET", "/domains"))
    assert result == {"success": False, "error": "Request timeout"}
    assert len(slept) == MAX_RETRIES - 1  # One backoff between the two attempts.
    assert client._circuit_failures == 1


def test_request_client_transport_error_retries_then_fails(monkeypatch) -> None:
    _patch_sleep(monkeypatch)
    client = enabled_client(
        [aiohttp.ClientError("boom") for _ in range(MAX_RETRIES)]
    )
    result = run(client._request("POST", "/search", {"q": 1}))
    assert result["success"] is False
    assert result["error"] == "boom"
    assert client._errors == 1


def test_request_raising_context_is_used_for_exceptions() -> None:
    # Direct sanity check that the fake surfaces exceptions via the ctx manager.
    ctx = RaisingContext(TimeoutError())
    with pytest.raises(TimeoutError):
        run(ctx.__aenter__())


# ── query_engine: cache + parsing ───────────────────────────────────────────


def test_query_engine_success_parses_and_caches() -> None:
    payload = {
        "success": True,
        "domain": "tax",
        "domain_label": "Taxation",
        "topic": "deduction",
        "conclusion": "deductible",
        "confidence": ConfidenceLevel.DEFENSIBLE.value,
        "authority_weight": 5,
        "score": 0.87,
        "mode": "FAST",
        "determinism_hash": "abc",
        "response_ms": 12,
    }
    client = enabled_client([FakeResponse(200, payload)])
    result = run(client.query_engine("LM05", "is it deductible?", "FAST"))
    assert isinstance(result, EngineResult)
    assert result.engine_id == "LM05"
    assert result.domain == "tax"
    assert result.conclusion == "deductible"
    assert result.score == 0.87
    assert result.cached is False
    # A second call is served from cache with no extra POST.
    again = run(client.query_engine("LM05", "is it deductible?", "FAST"))
    assert again.cached is True
    assert len(client.session.post_calls) == 1
    assert client._cache_hits == 1


def test_query_engine_cache_hit_uses_alternate_keys() -> None:
    client = enabled_client()
    key = client._cache_key("TX01", "q", "FAST")
    client._cache[key] = (
        time.time() + 100.0,
        {"response": "fallback-answer", "latency_ms": 99},
    )
    result = run(client.query_engine("TX01", "q", "FAST"))
    assert result.cached is True
    assert result.conclusion == "fallback-answer"  # response -> conclusion
    assert result.response_ms == 99  # latency_ms -> response_ms
    assert not client.session.post_calls


def test_query_engine_failure_returns_empty_result() -> None:
    client = enabled_client([FakeResponse(200, {"success": False, "error": "nope"})])
    result = run(client.query_engine("LM05", "q", "FAST"))
    assert result.domain == ""
    assert result.conclusion == ""
    assert result.confidence == ConfidenceLevel.UNKNOWN.value
    assert result.cached is False


# ── query_domain / cross_domain_query / global_search / list_domains ────────


def test_query_domain_parses_engine_list_with_alternate_keys() -> None:
    payload = {
        "success": True,
        "results": [  # alternate to "engines"
            {
                "engine_id": "E1",
                "response": "answer",  # alternate to "conclusion"
                "confidence_score": 0.71,  # alternate to "score"
                "latency_ms": 8,  # alternate to "response_ms"
            }
        ],
        "total_engines": 1,
        "response_ms": 20,
    }
    client = enabled_client([FakeResponse(200, payload)])
    result = run(client.query_domain("tax", "q", "FAST"))
    assert isinstance(result, DomainResult)
    assert result.domain == "tax"
    assert len(result.results) == 1
    eng = result.results[0]
    assert eng.engine_id == "E1"
    assert eng.conclusion == "answer"
    assert eng.score == 0.71
    assert eng.domain == "tax"  # defaulted from the domain arg


def test_query_domain_failure_returns_empty() -> None:
    client = enabled_client([FakeResponse(200, {"success": False})])
    result = run(client.query_domain("tax", "q"))
    assert result.results == []
    assert result.total_engines == 0


def test_cross_domain_query_parses_matches_key() -> None:
    payload = {
        "success": True,
        "matches": [  # alternate to "results"
            {"engine_id": "X1", "domain": "legal", "score": 0.5},
            {"engine_id": "X2", "domain": "tax", "confidence_score": 0.9},
        ],
        "total_searched": 3,
        "response_ms": 11,
    }
    client = enabled_client([FakeResponse(200, payload)])
    result = run(client.cross_domain_query("q", limit=2))
    assert isinstance(result, CrossDomainResult)
    assert len(result.results) == 2
    assert result.results[1].score == 0.9  # confidence_score fallback
    assert result.domains_searched == 3


def test_cross_domain_query_failure_returns_empty() -> None:
    client = enabled_client([FakeResponse(200, {"success": False})])
    result = run(client.cross_domain_query("q"))
    assert result.results == []
    assert result.domains_searched == 0


def test_global_search_parses_results() -> None:
    payload = {
        "success": True,
        "results": [{"engine_id": "G1", "domain": "data", "score": 0.4}],
    }
    client = enabled_client([FakeResponse(200, payload)])
    results = run(client.global_search("q", limit=5))
    assert len(results) == 1
    assert results[0].engine_id == "G1"


def test_global_search_failure_returns_empty_list() -> None:
    client = enabled_client([FakeResponse(200, {"success": False})])
    assert run(client.global_search("q")) == []


def test_list_domains_success_and_failure() -> None:
    ok = enabled_client([FakeResponse(200, {"success": True, "domains": [{"name": "tax"}]})])
    assert run(ok.list_domains()) == [{"name": "tax"}]

    bad = enabled_client([FakeResponse(200, {"success": False})])
    assert run(bad.list_domains()) == []


# ── batch_classify: tiers, distribution, error path ─────────────────────────


def _domain_hit(score: float):
    async def _fake(domain: str, query: str, mode: str = "FAST") -> DomainResult:
        del query, mode
        return DomainResult(
            domain=domain,
            results=[
                EngineResult(
                    engine_id="ENG",
                    domain=domain,
                    domain_label=domain,
                    topic="t",
                    conclusion="c",
                    confidence=ConfidenceLevel.DEFENSIBLE.value,
                    score=score,
                    mode="FAST",
                )
            ],
            total_engines=1,
        )

    return _fake


def _cross_hit(score: float):
    async def _fake(query: str, limit: int = 10) -> CrossDomainResult:
        del query, limit
        return CrossDomainResult(
            query="q",
            results=[EngineResult(engine_id="XENG", domain="CROSS", score=score, mode="FAST")],
        )

    return _fake


def test_batch_domain_high_confidence_is_tier1(monkeypatch) -> None:
    client = EngineClient()
    monkeypatch.setattr(client, "query_domain", _domain_hit(0.9))
    results = run(client.batch_classify([sample("/a.py", domain="PYTHON", confidence=0.9)]))
    assert len(results) == 1
    res = results[0]
    assert res.tier == ClassificationTier.TIER1_FAST
    assert res.primary_domain == "PYTHON"
    assert res.primary_engine == "ENG"
    assert res.classifications[0].engine_id == "ENG"
    assert res.domain_distribution["PYTHON"] == pytest.approx(0.9)


def test_batch_domain_mid_confidence_is_tier2(monkeypatch) -> None:
    client = EngineClient()
    monkeypatch.setattr(client, "query_domain", _domain_hit(0.9))
    results = run(client.batch_classify([sample("/b.py", domain="PYTHON", confidence=0.6)]))
    assert results[0].tier == ClassificationTier.TIER2_EXPLORE


def test_batch_cross_domain_tiers_by_best_score(monkeypatch) -> None:
    for score, expected in (
        (0.9, ClassificationTier.TIER1_FAST),
        (0.65, ClassificationTier.TIER2_EXPLORE),
        (0.3, ClassificationTier.TIER3_DEEP),
    ):
        client = EngineClient()
        monkeypatch.setattr(client, "cross_domain_query", _cross_hit(score))
        results = run(client.batch_classify([sample("/c.txt", domain="UNKNOWN", confidence=0.0)]))
        assert results[0].tier == expected
        assert results[0].primary_domain == "CROSS"


def test_batch_low_confidence_domain_falls_back_to_cross(monkeypatch) -> None:
    client = EngineClient()
    monkeypatch.setattr(client, "cross_domain_query", _cross_hit(0.9))
    # Domain is known but confidence < 0.5 -> cross-domain branch is taken.
    results = run(client.batch_classify([sample("/d.py", domain="PYTHON", confidence=0.3)]))
    assert results[0].primary_engine == "XENG"
    assert results[0].tier == ClassificationTier.TIER1_FAST


def test_batch_cross_domain_empty_results_stays_tier3(monkeypatch) -> None:
    client = EngineClient()

    async def _empty(query: str, limit: int = 10) -> CrossDomainResult:
        del query, limit
        return CrossDomainResult(query="q", results=[])

    monkeypatch.setattr(client, "cross_domain_query", _empty)
    results = run(client.batch_classify([sample("/e.txt")]))
    assert results[0].tier == ClassificationTier.TIER3_DEEP
    assert results[0].primary_domain == "UNKNOWN"
    assert results[0].classifications == []


def test_batch_exception_yields_error_result(monkeypatch) -> None:
    client = EngineClient()

    async def _boom(domain: str, query: str, mode: str = "FAST") -> DomainResult:
        raise RuntimeError("engine exploded")

    monkeypatch.setattr(client, "query_domain", _boom)
    results = run(client.batch_classify([sample("/f.py", domain="PYTHON", confidence=0.9)]))
    assert results[0].primary_domain == "ERROR"
    assert results[0].tier == ClassificationTier.TIER3_DEEP
    assert results[0].classifications == []


def test_batch_preserves_order_across_samples(monkeypatch) -> None:
    client = EngineClient()
    monkeypatch.setattr(client, "query_domain", _domain_hit(0.9))
    samples = [
        sample("/one.py", domain="PYTHON", confidence=0.9),
        sample("/two.py", domain="PYTHON", confidence=0.9),
        sample("/three.py", domain="PYTHON", confidence=0.9),
    ]
    results = run(client.batch_classify(samples, concurrency=1))
    assert [r.file_path for r in results] == ["/one.py", "/two.py", "/three.py"]


# ── health_check ────────────────────────────────────────────────────────────


def test_health_check_true_when_healthy() -> None:
    client = enabled_client([FakeResponse(200, {"success": True, "status": "healthy"})])
    assert run(client.health_check()) is True


def test_health_check_false_when_status_not_healthy() -> None:
    client = enabled_client([FakeResponse(200, {"success": True, "status": "degraded"})])
    assert run(client.health_check()) is False


def test_health_check_false_on_request_failure() -> None:
    client = enabled_client([FakeResponse(500, {}, reason="err") for _ in range(MAX_RETRIES)])
    # Patch sleep via the module so retries don't wait.
    original = engine_client.asyncio.sleep
    engine_client.asyncio.sleep = _noop_sleep  # type: ignore[assignment]
    try:
        assert run(client.health_check()) is False
    finally:
        engine_client.asyncio.sleep = original  # type: ignore[assignment]


def test_health_check_false_when_disabled() -> None:
    client = EngineClient()
    client.session = FakeSession()  # type: ignore[assignment]
    client._enabled = False
    assert run(client.health_check()) is False


# ── metrics ─────────────────────────────────────────────────────────────────


def test_get_metrics_with_zero_requests() -> None:
    client = EngineClient()
    metrics = client.get_metrics()
    assert metrics["total_requests"] == 0
    assert metrics["cache_hit_rate"] == 0.0
    assert metrics["error_rate"] == 0.0
    assert metrics["latency_p50_ms"] == 0.0
    assert metrics["latency_p95_ms"] == 0.0
    assert metrics["latency_p99_ms"] == 0.0
    assert metrics["circuit_state"] == CircuitState.CLOSED.value
    assert metrics["cached_entries"] == 0


def test_get_metrics_computes_rates_and_percentiles() -> None:
    client = EngineClient()
    client._total_requests = 10
    client._cache_hits = 3
    client._errors = 2
    client._latencies = [float(i) for i in range(100)]
    client._cache["k"] = (time.time() + 100.0, {})
    metrics = client.get_metrics()
    assert metrics["total_requests"] == 10
    assert metrics["cache_hits"] == 3
    assert metrics["cache_hit_rate"] == pytest.approx(0.3)
    assert metrics["errors"] == 2
    assert metrics["error_rate"] == pytest.approx(0.2)
    assert metrics["latency_p50_ms"] == 50.0
    assert metrics["latency_p95_ms"] == 95.0
    assert metrics["latency_p99_ms"] == 99.0
    assert metrics["cached_entries"] == 1


def test_record_latency_trims_to_last_1000() -> None:
    client = EngineClient()
    for i in range(1001):
        client._record_latency(float(i))
    assert len(client._latencies) == 1000
    assert client._latencies[0] == 1.0  # Oldest (0.0) was dropped.
    assert client._latencies[-1] == 1000.0


def test_metrics_reflect_circuit_state() -> None:
    client = EngineClient()
    client._circuit_state = CircuitState.OPEN
    client._circuit_failures = 7
    metrics = client.get_metrics()
    assert metrics["circuit_state"] == "open"
    assert metrics["circuit_failures"] == 7
