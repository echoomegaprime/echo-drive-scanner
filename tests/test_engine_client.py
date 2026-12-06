"""Unit tests for the Echo Engine Runtime HTTP client.

Covers caching, rate limiting, circuit breaking, retry/backoff, result
parsing for every query surface, batch classification tiering, health
checks, and metrics aggregation. Network is faked via ``tests.engine_fakes``.
"""

from __future__ import annotations

import time

import aiohttp
import pytest

from config import MAX_REQUESTS_PER_MINUTE
from intelligence.engine_client import CircuitState, EngineClient
from storage.models import ClassificationTier, ConfidenceLevel
from tests.engine_fakes import FakeResponse, enabled_client, run, sample


def _patch_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Replace the module's asyncio.sleep with an instant recorder."""
    recorded: list[float] = []

    async def _fast(seconds: float) -> None:
        recorded.append(seconds)

    monkeypatch.setattr("intelligence.engine_client.asyncio.sleep", _fast)
    return recorded


# ── Caching ──────────────────────────────────────────────────────────────────


def test_cache_key_is_deterministic_and_mode_sensitive() -> None:
    client = EngineClient()
    first = client._cache_key("LM05", "hello", "FAST")
    same = client._cache_key("LM05", "hello", "FAST")
    other_mode = client._cache_key("LM05", "hello", "MEMO")
    assert first == same
    assert first != other_mode
    assert first.startswith("LM05:")
    assert first.endswith(":FAST")


def test_check_cache_hit_miss_and_expiry() -> None:
    client = EngineClient()
    assert client._check_cache("missing") is None
    client._cache["live"] = (time.time() + 100, {"value": 1})
    assert client._check_cache("live") == {"value": 1}
    assert client._cache_hits == 1
    client._cache["stale"] = (time.time() - 1, {"value": 2})
    assert client._check_cache("stale") is None
    assert "stale" not in client._cache


def test_store_cache_triggers_cleanup_at_threshold() -> None:
    client = EngineClient()
    client._cache["expired"] = (time.time() - 1, {})
    client._cache_accesses = 99
    client._store_cache("fresh", {"ok": True})
    assert client._cache_accesses == 0
    assert "expired" not in client._cache
    assert "fresh" in client._cache


def test_cleanup_cache_removes_only_expired() -> None:
    client = EngineClient()
    now = time.time()
    client._cache = {"keep": (now + 100, {}), "drop": (now - 5, {})}
    client._cleanup_cache()
    assert "keep" in client._cache
    assert "drop" not in client._cache


# ── Circuit breaker ──────────────────────────────────────────────────────────


def test_circuit_check_closed_proceeds() -> None:
    assert EngineClient()._circuit_check() is True


def test_circuit_check_open_within_timeout_rejects() -> None:
    client = EngineClient()
    client._circuit_state = CircuitState.OPEN
    client._circuit_open_until = time.time() + 60
    assert client._circuit_check() is False


def test_circuit_check_open_after_timeout_goes_half_open() -> None:
    client = EngineClient()
    client._circuit_state = CircuitState.OPEN
    client._circuit_open_until = time.time() - 1
    assert client._circuit_check() is True
    assert client._circuit_state == CircuitState.HALF_OPEN


def test_circuit_success_from_half_open_closes() -> None:
    client = EngineClient()
    client._circuit_state = CircuitState.HALF_OPEN
    client._circuit_failures = 4
    client._circuit_success()
    assert client._circuit_state == CircuitState.CLOSED
    assert client._circuit_failures == 0


def test_circuit_success_resets_failures_when_closed() -> None:
    client = EngineClient()
    client._circuit_failures = 3
    client._circuit_success()
    assert client._circuit_failures == 0


def test_circuit_failure_opens_after_ten_failures() -> None:
    client = EngineClient()
    for _ in range(10):
        client._circuit_failure()
    assert client._circuit_state == CircuitState.OPEN
    assert client._circuit_open_until > time.time()


def test_circuit_failure_from_half_open_reopens() -> None:
    client = EngineClient()
    client._circuit_state = CircuitState.HALF_OPEN
    client._circuit_failure()
    assert client._circuit_state == CircuitState.OPEN


# ── Latency + metrics ────────────────────────────────────────────────────────


def test_record_latency_truncates_to_last_thousand() -> None:
    client = EngineClient()
    for value in range(1100):
        client._record_latency(float(value))
    assert len(client._latencies) == 1000
    assert client._latencies[0] == 100.0


def test_get_metrics_without_traffic() -> None:
    metrics = EngineClient().get_metrics()
    assert metrics["total_requests"] == 0
    assert metrics["cache_hit_rate"] == 0.0
    assert metrics["error_rate"] == 0.0
    assert metrics["latency_p50_ms"] == 0.0
    assert metrics["circuit_state"] == "closed"


def test_get_metrics_computes_rates_and_percentiles() -> None:
    client = EngineClient()
    client._total_requests = 10
    client._cache_hits = 5
    client._errors = 2
    client._latencies = [float(v) for v in range(100)]
    metrics = client.get_metrics()
    assert metrics["cache_hit_rate"] == 0.5
    assert metrics["error_rate"] == 0.2
    assert metrics["latency_p50_ms"] == 50.0
    assert metrics["latency_p95_ms"] == 95.0
    assert metrics["latency_p99_ms"] == 99.0
    assert metrics["cached_entries"] == 0


def test_enabled_property_reflects_internal_flag() -> None:
    client = EngineClient()
    assert client.enabled is client._enabled


# ── Rate limiting ────────────────────────────────────────────────────────────


def test_rate_limit_prunes_expired_timestamps() -> None:
    client = EngineClient()
    now = time.time()
    client._request_timestamps.extend([now - 120, now - 90, now - 61])
    run(client._rate_limit())
    assert len(client._request_timestamps) == 1


def test_rate_limit_sleeps_when_at_capacity(monkeypatch: pytest.MonkeyPatch) -> None:
    client = EngineClient()
    slept = _patch_sleep(monkeypatch)
    now = time.time()
    for _ in range(MAX_REQUESTS_PER_MINUTE):
        client._request_timestamps.append(now)
    run(client._rate_limit())
    assert slept
    assert slept[0] > 0


# ── Request engine ───────────────────────────────────────────────────────────


def test_request_without_session_raises() -> None:
    client = EngineClient()
    client._enabled = True
    client.session = None
    with pytest.raises(RuntimeError):
        run(client._request("GET", "/health"))


def test_request_disabled_returns_not_configured() -> None:
    client = enabled_client([])
    client._enabled = False
    data = run(client._request("GET", "/health"))
    assert data == {"success": False, "error": "engine_not_configured"}
    assert client._logged_disabled is True


def test_request_rejected_when_circuit_open() -> None:
    client = enabled_client([])
    client._circuit_state = CircuitState.OPEN
    client._circuit_open_until = time.time() + 60
    data = run(client._request("GET", "/health"))
    assert data["error"] == "Circuit breaker open"
    assert client._errors == 1


def test_request_success_closes_circuit() -> None:
    client = enabled_client([FakeResponse(200, {"success": True, "status": "healthy"})])
    data = run(client._request("GET", "/health"))
    assert data["success"] is True
    assert client._circuit_state == CircuitState.CLOSED


def test_request_401_returns_unauthorized_without_retry() -> None:
    client = enabled_client([FakeResponse(401, {})])
    data = run(client._request("GET", "/health"))
    assert data == {"success": False, "error": "Unauthorized"}


def test_request_retries_on_429_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    slept = _patch_sleep(monkeypatch)
    client = enabled_client(
        [FakeResponse(429, {}, reason="Too Many"), FakeResponse(200, {"success": True})]
    )
    data = run(client._request("POST", "/x", {"q": 1}))
    assert data["success"] is True
    assert len(client.session.post_calls) == 2
    assert slept  # a backoff sleep happened between attempts


def test_request_500_retries_then_returns_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # A retried 5xx that never recovers surfaces the HTTP status (the final
    # attempt takes the client-error return path rather than a raised error).
    _patch_sleep(monkeypatch)
    client = enabled_client([FakeResponse(500, {}), FakeResponse(500, {})])
    data = run(client._request("GET", "/x"))
    assert data == {"success": False, "error": "HTTP 500"}
    assert client._errors == 1
    assert client._circuit_failures == 0


def test_request_timeout_exhausts_and_records_circuit_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_sleep(monkeypatch)
    client = enabled_client([TimeoutError(), TimeoutError()])
    data = run(client._request("GET", "/x"))
    assert data == {"success": False, "error": "Request timeout"}
    assert client._errors == 1
    assert client._circuit_failures == 1


def test_request_client_error_exhausts_with_last_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_sleep(monkeypatch)
    client = enabled_client([aiohttp.ClientError("boom"), aiohttp.ClientError("boom2")])
    data = run(client._request("GET", "/x"))
    assert data["success"] is False
    assert data["error"] == "boom2"


def test_request_4xx_returns_http_status() -> None:
    client = enabled_client([FakeResponse(404, {}, reason="Not Found")])
    data = run(client._request("GET", "/x"))
    assert data == {"success": False, "error": "HTTP 404"}
    assert client._errors == 1


# ── query_engine ─────────────────────────────────────────────────────────────


def test_query_engine_returns_cached_result_without_network() -> None:
    client = enabled_client([])
    key = client._cache_key("LM05", "q", "FAST")
    client._cache[key] = (
        time.time() + 100,
        {
            "domain": "law",
            "topic": "t",
            "conclusion": "c",
            "confidence": "DEFENSIBLE",
            "score": 0.9,
            "response_ms": 12,
        },
    )
    result = run(client.query_engine("LM05", "q", "FAST"))
    assert result.cached is True
    assert result.domain == "law"
    assert result.score == 0.9
    assert result.response_ms == 12
    assert client.session.post_calls == []


def test_query_engine_success_parses_and_caches() -> None:
    client = enabled_client(
        [
            FakeResponse(
                200,
                {
                    "success": True,
                    "domain": "law",
                    "topic": "t",
                    "response": "resp",
                    "score": 0.7,
                    "confidence": "AGGRESSIVE",
                    "latency_ms": 5,
                },
            )
        ]
    )
    result = run(client.query_engine("LM05", "hello"))
    assert result.cached is False
    assert result.conclusion == "resp"
    assert result.response_ms == 5
    assert client._cache_key("LM05", "hello", "FAST") in client._cache


def test_query_engine_failure_returns_empty_result() -> None:
    client = enabled_client([FakeResponse(401, {})])
    result = run(client.query_engine("LM05", "hello"))
    assert result.engine_id == "LM05"
    assert result.domain == ""
    assert result.confidence == ConfidenceLevel.UNKNOWN.value


# ── query_domain ─────────────────────────────────────────────────────────────


def test_query_domain_parses_engine_list_with_fallbacks() -> None:
    client = enabled_client(
        [
            FakeResponse(
                200,
                {
                    "success": True,
                    "engines": [
                        {"engine_id": "TX01", "topic": "tax", "score": 0.8, "response": "x"},
                        {"engine_id": "TX02", "conclusion": "y", "confidence_score": 0.6},
                    ],
                    "total_engines": 2,
                },
            )
        ]
    )
    result = run(client.query_domain("tax", "q"))
    assert result.total_engines == 2
    assert result.results[0].conclusion == "x"
    assert result.results[1].score == 0.6


def test_query_domain_failure_returns_empty() -> None:
    client = enabled_client([FakeResponse(401, {})])
    result = run(client.query_domain("tax", "q"))
    assert result.results == []
    assert result.total_engines == 0


# ── cross_domain_query ───────────────────────────────────────────────────────


def test_cross_domain_parses_matches_key() -> None:
    client = enabled_client(
        [
            FakeResponse(
                200,
                {
                    "success": True,
                    "matches": [{"engine_id": "E1", "score": 0.5}],
                    "total_searched": 7,
                },
            )
        ]
    )
    result = run(client.cross_domain_query("q", limit=5))
    assert result.domains_searched == 7
    assert result.results[0].engine_id == "E1"


def test_cross_domain_failure_returns_empty() -> None:
    client = enabled_client([FakeResponse(401, {})])
    result = run(client.cross_domain_query("q"))
    assert result.results == []
    assert result.domains_searched == 0


# ── global_search + list_domains ─────────────────────────────────────────────


def test_global_search_parses_results() -> None:
    client = enabled_client(
        [FakeResponse(200, {"success": True, "results": [{"engine_id": "G1", "score": 0.9}]})]
    )
    results = run(client.global_search("q"))
    assert len(results) == 1
    assert results[0].engine_id == "G1"


def test_global_search_failure_returns_empty() -> None:
    client = enabled_client([FakeResponse(401, {})])
    assert run(client.global_search("q")) == []


def test_list_domains_success_uses_get() -> None:
    client = enabled_client([FakeResponse(200, {"success": True, "domains": [{"id": "tax"}]})])
    domains = run(client.list_domains())
    assert domains == [{"id": "tax"}]
    assert client.session.get_calls


def test_list_domains_failure_returns_empty() -> None:
    client = enabled_client([FakeResponse(401, {})])
    assert run(client.list_domains()) == []


# ── health_check ─────────────────────────────────────────────────────────────


def test_health_check_healthy() -> None:
    client = enabled_client([FakeResponse(200, {"success": True, "status": "healthy"})])
    assert run(client.health_check()) is True


def test_health_check_reports_unhealthy_status() -> None:
    client = enabled_client([FakeResponse(200, {"success": True, "status": "degraded"})])
    assert run(client.health_check()) is False


def test_health_check_failure_returns_false() -> None:
    client = enabled_client([FakeResponse(401, {})])
    assert run(client.health_check()) is False


# ── batch_classify ───────────────────────────────────────────────────────────


def test_batch_classify_cross_domain_path_infers_tier1() -> None:
    client = enabled_client(
        [
            FakeResponse(
                200,
                {
                    "success": True,
                    "results": [
                        {"engine_id": "E1", "domain": "law", "score": 0.85, "topic": "t"},
                        {"engine_id": "E2", "domain": "law", "score": 0.4},
                    ],
                },
            )
        ]
    )
    results = run(client.batch_classify([sample("O:/a.py")], concurrency=2))
    assert len(results) == 1
    result = results[0]
    assert result.primary_domain == "law"
    assert result.primary_engine == "E1"
    assert result.tier == ClassificationTier.TIER1_FAST
    assert result.domain_distribution["law"] == pytest.approx(0.85 + 0.4)


def test_batch_classify_known_domain_low_confidence_uses_tier2() -> None:
    client = enabled_client(
        [
            FakeResponse(
                200,
                {
                    "success": True,
                    "engines": [{"engine_id": "L1", "domain": "LAW", "score": 0.5}],
                },
            )
        ]
    )
    s = sample("O:/law.py", domain="LAW", confidence=0.6)
    results = run(client.batch_classify([s]))
    assert results[0].tier == ClassificationTier.TIER2_EXPLORE
    assert results[0].primary_domain == "LAW"


def test_batch_classify_records_error_result_on_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = enabled_client([])

    async def _boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("classification failure")

    monkeypatch.setattr(client, "cross_domain_query", _boom)
    results = run(client.batch_classify([sample("O:/x.py")]))
    assert len(results) == 1
    assert results[0].primary_domain == "ERROR"
    assert results[0].classifications == []
