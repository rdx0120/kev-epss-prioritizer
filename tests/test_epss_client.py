"""Unit tests for EpssClient's network-failure handling.

The bug this guards against: a transient EPSS outage / rate-limit / DNS
hiccup used to raise an uncaught exception straight out of scores(),
crashing the whole prioritization run. Worse, a naive fix could have cached
those CVEs as permanently "unscored" (a false negative baked into the cache).
These tests confirm the current behavior: a failed batch is skipped for this
run only, nothing false gets cached, and later a successful fetch or a
pre-seeded cache entry is used normally.
"""
from __future__ import annotations

import requests

from prioritizer.enrich import Cache
from prioritizer.enrich.epss import EpssClient


class _FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} error")

    def json(self):
        return self._payload


def test_network_failure_does_not_crash_and_is_not_cached(tmp_path, monkeypatch):
    cache = Cache(tmp_path)
    client = EpssClient(cache, offline=False, ttl=3600)

    def boom(*args, **kwargs):
        raise requests.exceptions.ConnectionError("simulated network failure")

    monkeypatch.setattr(requests, "get", boom)

    # Should not raise — degrades gracefully instead of crashing the run.
    scores = client.scores(["CVE-2021-44228"])
    assert scores == {}

    # Critically: nothing should be cached as a false "unscored" result.
    assert cache.load("epss_CVE-2021-44228", None) is None


def test_confirmed_unscored_cve_is_cached_as_null(tmp_path, monkeypatch):
    cache = Cache(tmp_path)
    client = EpssClient(cache, offline=False, ttl=3600)

    # API responds successfully but has no row for this CVE at all —
    # a real, stable "unscored" result.
    monkeypatch.setattr(
        requests, "get", lambda *a, **k: _FakeResponse(200, {"data": []})
    )

    scores = client.scores(["CVE-0000-0001"])
    assert scores == {}

    cached = cache.load("epss_CVE-0000-0001", None)
    assert cached == {"_null": True}


def test_partial_batch_failure_keeps_successful_scores(tmp_path, monkeypatch):
    """One batch succeeds, a later one fails — successful results still land,
    failed ones are simply absent (not crashed, not falsely cached)."""
    cache = Cache(tmp_path)
    client = EpssClient(cache, offline=False, ttl=3600)

    calls = {"n": 0}

    def flaky_get(url, params=None, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return _FakeResponse(200, {"data": [
                {"cve": "CVE-AAAA-0001", "epss": "0.5", "percentile": "0.9", "date": "2026-01-01"}
            ]})
        raise requests.exceptions.Timeout("simulated timeout on second batch")

    monkeypatch.setattr(requests, "get", flaky_get)

    # Force two batches by monkeypatching BATCH_SIZE small for this test.
    import prioritizer.enrich.epss as epss_mod
    monkeypatch.setattr(epss_mod, "BATCH_SIZE", 1)

    scores = client.scores(["CVE-AAAA-0001", "CVE-BBBB-0002"])
    assert "CVE-AAAA-0001" in scores
    assert scores["CVE-AAAA-0001"].epss == 0.5
    assert "CVE-BBBB-0002" not in scores
    # The failed one must not be cached as a false negative.
    assert cache.load("epss_CVE-BBBB-0002", None) is None
    # The successful one should be cached for next time.
    assert cache.load("epss_CVE-AAAA-0001", None) is not None
