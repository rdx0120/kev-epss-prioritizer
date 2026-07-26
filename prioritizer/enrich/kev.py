"""CISA Known Exploited Vulnerabilities (KEV) client.

Fetches the authoritative JSON feed, caches it (updates ~daily on weekdays),
and exposes a CVE -> KevEntry lookup. KEV is the single highest-signal input
here: an entry means confirmed exploitation in the wild, which under CISA
BOD 26-04 drives risk-based, exposure-first prioritization rather than a flat
CVSS deadline.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ..models import KevEntry
from . import Cache

KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# GitHub mirror (cisagov/kev-data) — handy fallback, same content.
KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

DEFAULT_TTL = 24 * 3600  # KEV publishes at most a few times per weekday


class KevCatalog:
    def __init__(self, entries: dict[str, KevEntry]):
        self._by_cve = entries

    def __len__(self) -> int:
        return len(self._by_cve)

    def get(self, cve: str) -> Optional[KevEntry]:
        return self._by_cve.get(cve.upper())

    def __contains__(self, cve: str) -> bool:
        return cve.upper() in self._by_cve

    # -- construction ------------------------------------------------------
    @classmethod
    def from_feed_json(cls, blob: dict) -> "KevCatalog":
        entries: dict[str, KevEntry] = {}
        for v in blob.get("vulnerabilities", []):
            cve = (v.get("cveID") or "").upper()
            if not cve:
                continue
            ransomware = str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known"
            entries[cve] = KevEntry(
                cve=cve,
                date_added=v.get("dateAdded", ""),
                vendor=v.get("vendorProject", ""),
                product=v.get("product", ""),
                name=v.get("vulnerabilityName", ""),
                due_date=v.get("dueDate") or None,
                known_ransomware=ransomware,
            )
        return cls(entries)

    @classmethod
    def load(
        cls,
        cache: Cache,
        *,
        offline: bool = False,
        ttl: float | None = DEFAULT_TTL,
    ) -> "KevCatalog":
        cached = cache.load("kev", None if offline else ttl)
        if cached is not None:
            return cls.from_feed_json(cached)
        if offline:
            raise OfflineDataMissing(
                "KEV catalog is not cached and --offline was set. "
                "Run once online, or place a feed JSON via load_from_file()."
            )
        blob = _fetch_feed()
        cache.store("kev", blob)
        return cls.from_feed_json(blob)

    @classmethod
    def load_from_file(cls, path: str | Path) -> "KevCatalog":
        import json

        return cls.from_feed_json(json.loads(Path(path).read_text(encoding="utf-8")))


class OfflineDataMissing(RuntimeError):
    pass


def _fetch_feed() -> dict:
    import requests  # local import so parsing/offline paths don't need it

    last_err: Exception | None = None
    for url in (KEV_FEED_URL, KEV_MIRROR_URL):
        try:
            resp = requests.get(url, timeout=30, headers={"User-Agent": "kev-epss-prioritizer"})
            resp.raise_for_status()
            return resp.json()
        except Exception as e:  # noqa: BLE001 - fall through to mirror
            last_err = e
    raise RuntimeError(f"Failed to fetch KEV feed from all sources: {last_err}")
