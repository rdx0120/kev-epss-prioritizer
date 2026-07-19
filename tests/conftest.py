"""Shared test fixtures.

The whole suite runs offline: we seed a temp cache directory from the synthetic
KEV/EPSS fixtures so no test ever touches api.first.org or cisa.gov. This mirrors
how the tool runs in CI (`--offline`).
"""

import json
from pathlib import Path

import pytest

from prioritizer.enrich import Cache
from prioritizer.enrich.epss import EpssClient

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def seeded_cache_dir(tmp_path) -> Path:
    """A cache dir pre-loaded with the synthetic KEV catalog and EPSS scores."""
    cache = Cache(tmp_path)
    cache.store("kev", json.loads((FIXTURES / "kev_sample.json").read_text()))
    EpssClient(cache).load_scores_from_file(str(FIXTURES / "epss_sample.json"))
    return tmp_path
