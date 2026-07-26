#!/usr/bin/env python3
"""Live smoke test for the KEV and EPSS enrichment feeds.

Unlike the pytest suite (which runs fully offline against synthetic fixtures),
this script deliberately hits the *real* network. It validates that the live
CISA KEV feed and FIRST EPSS API still match the shapes the parser expects, by
driving the actual client code paths (KevCatalog.load / EpssClient.scores) --
not a reimplementation of them.

Run this once before demoing or publishing, and any time you suspect an
upstream schema change:

    python scripts/live_smoke_test.py

Exit code 0 = both feeds parsed cleanly. Non-zero = something drifted; read the
message. Needs network access to cisa.gov (or the GitHub mirror) and
api.first.org.
"""
from __future__ import annotations

import os
import sys
import tempfile

# Make the package importable when this script is run directly (python
# scripts/live_smoke_test.py) without `pip install`-ing the project first:
# add the repo root (this file's parent's parent) to the import path.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# A few well-known CVEs with stable KEV/EPSS presence, used as spot-checks.
KEV_EXPECTED = "CVE-2021-44228"        # Log4Shell — long-standing KEV entry
EPSS_PROBE = ["CVE-2021-44228", "CVE-2022-22965", "CVE-2019-0708"]


def check_kev(cache) -> bool:
    from prioritizer.enrich.kev import KevCatalog

    print("[KEV]  fetching live catalog (CISA feed, GitHub mirror fallback)...")
    try:
        cat = KevCatalog.load(cache, offline=False, ttl=0)  # ttl=0 forces fresh
    except Exception as e:  # noqa: BLE001
        print(f"[KEV]  FAIL — could not load/parse feed: {type(e).__name__}: {e}")
        return False

    n = len(cat)
    if n < 500:
        print(f"[KEV]  FAIL — only {n} entries parsed; feed looks wrong/truncated.")
        return False

    probe = cat.get(KEV_EXPECTED)
    if probe is None:
        print(f"[KEV]  FAIL — {KEV_EXPECTED} missing; parser may not be reading cveID.")
        return False

    print(f"[KEV]  OK — {n} entries parsed. "
          f"{KEV_EXPECTED}: ransomware={probe.known_ransomware}, due={probe.due_date}")
    return True


def check_epss(cache) -> bool:
    from prioritizer.enrich.epss import EpssClient

    print("[EPSS] fetching live scores for probe CVEs...")
    try:
        client = EpssClient(cache, offline=False, ttl=0)
        scores = client.scores(EPSS_PROBE)
    except Exception as e:  # noqa: BLE001
        print(f"[EPSS] FAIL — request/parse error: {type(e).__name__}: {e}")
        print("[EPSS]        (the float() cast on 'epss'/'percentile' is the usual "
              "drift point if the API changed types.)")
        return False

    got = {c: s for c, s in scores.items() if s is not None}
    if not got:
        print("[EPSS] FAIL — no scores returned; check the 'data' array shape.")
        return False

    for cve in EPSS_PROBE:
        s = scores.get(cve)
        if s is not None:
            print(f"[EPSS] OK — {cve}: epss={s.epss:.4f} percentile={s.percentile:.4f}")
        else:
            print(f"[EPSS] note — {cve} unscored by EPSS (treated as low-likelihood).")
    return True


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        from prioritizer.enrich import Cache
        cache = Cache(tmp)
        kev_ok = check_kev(cache)
        epss_ok = check_epss(cache)

    print()
    if kev_ok and epss_ok:
        print("SMOKE TEST PASSED — both live feeds parse against the current schema.")
        return 0
    print("SMOKE TEST FAILED — see messages above.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
