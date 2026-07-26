"""Threat-intel enrichment: CISA KEV membership + FIRST EPSS scores.

Both clients cache to disk with a TTL so repeated runs (and CI) don't hammer
the public feeds, and both support an offline mode that fails loudly rather
than silently returning empty enrichment — silence-as-success is exactly the
failure mode the program plan's decision log warns against.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Optional

DEFAULT_CACHE_DIR = Path.home() / ".cache" / "kev-epss-prioritizer"


class Cache:
    """Tiny JSON file cache with per-entry TTL."""

    def __init__(self, cache_dir: str | Path = DEFAULT_CACHE_DIR):
        self.dir = Path(cache_dir)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        return self.dir / f"{key}.json"

    def load(self, key: str, max_age_seconds: Optional[float]) -> Optional[Any]:
        p = self._path(key)
        if not p.exists():
            return None
        try:
            blob = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None
        if max_age_seconds is not None:
            age = time.time() - blob.get("_cached_at", 0)
            if age > max_age_seconds:
                return None
        return blob.get("data")

    def store(self, key: str, data: Any) -> None:
        payload = {"_cached_at": time.time(), "data": data}
        self._path(key).write_text(json.dumps(payload), encoding="utf-8")

    def age(self, key: str) -> Optional[float]:
        p = self._path(key)
        if not p.exists():
            return None
        try:
            blob = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None
        return time.time() - blob.get("_cached_at", 0)
