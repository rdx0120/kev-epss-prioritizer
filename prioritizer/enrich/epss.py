"""FIRST.org EPSS client.

EPSS gives the probability a CVE will be exploited in the next 30 days. We use
it as the second-tier signal (after KEV): a high EPSS on an internet-exposed
asset earns urgency even when the CVE isn't yet KEV-listed.

API: https://api.first.org/data/v1/epss?cve=CVE-A,CVE-B
  - comma-separated batch, request string must stay <= ~2000 chars
  - public, no auth, 1000 req/min
  - response: {"data": [{"cve","epss","percentile","date"}, ...]}
  - epss/percentile come back as strings; we cast to float

Caveat we document loudly: EPSS lags very-fresh exploitation, which is exactly
why KEV is a *separate* first-tier signal and not folded into EPSS.
"""

from __future__ import annotations

from typing import Iterable, Optional

from ..models import EpssScore
from . import Cache
from .kev import OfflineDataMissing

EPSS_API = "https://api.first.org/data/v1/epss"
# Keep well under the 2000-char query cap: a CVE id is ~14 chars + comma.
BATCH_SIZE = 100
DEFAULT_TTL = 24 * 3600  # EPSS refreshes daily


class EpssClient:
    def __init__(self, cache: Cache, *, offline: bool = False, ttl: float | None = DEFAULT_TTL):
        self.cache = cache
        self.offline = offline
        self.ttl = ttl

    def scores(self, cves: Iterable[str]) -> dict[str, EpssScore]:
        """Return {CVE: EpssScore} for every resolvable CVE.

        Uses the per-CVE cache first; only the cache-miss set hits the API,
        and only in batches. CVEs the model has never scored simply won't
        appear in the result (callers treat missing EPSS as 'unknown').
        """
        wanted = sorted({c.upper() for c in cves if c})
        out: dict[str, EpssScore] = {}
        misses: list[str] = []

        for cve in wanted:
            cached = self.cache.load(f"epss_{cve}", None if self.offline else self.ttl)
            if cached is not None:
                if cached.get("_null"):
                    continue  # known-unscored, cached to avoid re-querying
                out[cve] = EpssScore(**cached)
            else:
                misses.append(cve)

        if misses:
            if self.offline:
                raise OfflineDataMissing(
                    f"{len(misses)} CVEs missing from EPSS cache and --offline set."
                )
            fetched, attempted = self._fetch(misses)
            for cve in misses:
                score = fetched.get(cve)
                if score is not None:
                    self.cache.store(f"epss_{cve}", vars(score))
                    out[cve] = score
                elif cve in attempted:
                    # The API responded successfully and simply has no score
                    # for this CVE — a real, stable "unscored" result, safe
                    # to cache so we don't re-query it every run.
                    self.cache.store(f"epss_{cve}", {"_null": True})
                # else: this CVE's batch request itself failed (network error,
                # rate limit, outage). Do NOT cache a null — that would wrongly
                # mark it permanently unscored because of a transient failure.
                # Just leave it out of this run's results; the next run (or a
                # cache-clearing rerun) will retry it.
        return out

    def _fetch(self, cves: list[str]) -> tuple[dict[str, EpssScore], set[str]]:
        """Fetch scores for the given CVEs.

        Returns (scores, attempted) where `attempted` is the set of CVEs whose
        batch request actually succeeded — used to distinguish "confirmed no
        score" from "we never got an answer" so a network hiccup can't get
        cached as a false negative.
        """
        import requests

        result: dict[str, EpssScore] = {}
        attempted: set[str] = set()
        for i in range(0, len(cves), BATCH_SIZE):
            batch = cves[i : i + BATCH_SIZE]
            try:
                resp = requests.get(
                    EPSS_API,
                    params={"cve": ",".join(batch)},
                    timeout=30,
                    headers={"User-Agent": "kev-epss-prioritizer"},
                )
                resp.raise_for_status()
                data = resp.json().get("data", [])
            except (requests.exceptions.RequestException, ValueError) as e:
                import sys
                print(
                    f"[epss] warning: could not fetch scores for {len(batch)} "
                    f"CVE(s) ({e}). Treating as unscored for this run only — "
                    f"they will be retried next time (not cached as null).",
                    file=sys.stderr,
                )
                continue  # this batch's CVEs are NOT added to `attempted`

            attempted.update(c.upper() for c in batch)
            for row in data:
                cve = (row.get("cve") or "").upper()
                try:
                    result[cve] = EpssScore(
                        cve=cve,
                        epss=float(row["epss"]),
                        percentile=float(row["percentile"]),
                        date=row.get("date", ""),
                    )
                except (KeyError, ValueError, TypeError):
                    continue
        return result, attempted

    def load_scores_from_file(self, path: str) -> None:
        """Seed the cache from an EPSS API JSON dump (used for tests/offline)."""
        import json
        from pathlib import Path

        blob = json.loads(Path(path).read_text(encoding="utf-8"))
        for row in blob.get("data", []):
            cve = (row.get("cve") or "").upper()
            if not cve:
                continue
            score = EpssScore(
                cve=cve,
                epss=float(row["epss"]),
                percentile=float(row["percentile"]),
                date=row.get("date", ""),
            )
            self.cache.store(f"epss_{cve}", vars(score))
