"""End-to-end pipeline: parse -> enrich -> contextualize -> decide.

Kept separate from the CLI so it can be driven programmatically (e.g. from a
scheduled job that opens a ticket per P1) and unit-tested without argv.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Optional

from .assets import AssetInventory
from .decision import Policy, decide, sort_key
from .enrich import Cache
from .enrich.epss import EpssClient
from .enrich.kev import KevCatalog
from .models import Finding, PrioritizedItem
from .parsers import parse


def explode_to_items(findings: list[Finding], inventory: AssetInventory) -> list[PrioritizedItem]:
    """One PrioritizedItem per (finding, CVE). Findings with no CVE become a
    single item with cve=None so they still get triaged on CVSS/severity."""
    items: list[PrioritizedItem] = []
    for f in findings:
        ctx = inventory.context_for(f)
        if f.cves:
            for cve in f.cves:
                items.append(PrioritizedItem(finding=f, asset=ctx, cve=cve))
        else:
            items.append(PrioritizedItem(finding=f, asset=ctx, cve=None))
    return items


def run(
    input_path: str | Path,
    *,
    fmt: Optional[str] = None,
    assets_path: Optional[str | Path] = None,
    policy: Optional[Policy] = None,
    cache_dir: Optional[str | Path] = None,
    offline: bool = False,
    no_cache: bool = False,
    as_of: Optional[date] = None,
) -> list[PrioritizedItem]:
    policy = policy or Policy()
    inventory = AssetInventory.load(assets_path)
    findings = parse(input_path, fmt)
    items = explode_to_items(findings, inventory)

    # Enrich unique CVEs only, then fan the results back out to every item.
    unique_cves = sorted({it.cve for it in items if it.cve})

    cache = Cache(cache_dir) if cache_dir else Cache()
    # no_cache => force a fresh pull by using a zero TTL (still writes cache).
    ttl = 0 if no_cache else None

    kev = KevCatalog.load(cache, offline=offline, ttl=(ttl if ttl is not None else 24 * 3600))
    epss_client = EpssClient(cache, offline=offline, ttl=(ttl if ttl is not None else 24 * 3600))
    epss_scores = epss_client.scores(unique_cves)

    for it in items:
        if it.cve:
            it.kev = kev.get(it.cve)
            it.epss = epss_scores.get(it.cve)
        it.decision = decide(it, policy, as_of=as_of)

    items.sort(key=sort_key)
    return items


def summarize(items: list[PrioritizedItem]) -> dict:
    total = len(items)
    by_priority = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    kev_count = ransomware_count = 0
    for it in items:
        if it.decision:
            by_priority[it.decision.priority] = by_priority.get(it.decision.priority, 0) + 1
        if it.kev:
            kev_count += 1
            if it.kev.known_ransomware:
                ransomware_count += 1
    actionable = by_priority.get("P1", 0) + by_priority.get("P2", 0)
    return {
        "total_items": total,
        "unique_cves": len({it.cve for it in items if it.cve}),
        "unique_hosts": len({it.finding.host for it in items}),
        "by_priority": by_priority,
        "kev_items": kev_count,
        "ransomware_items": ransomware_count,
        "actionable_now": actionable,  # P1 + P2
        "actionable_pct": round(100 * actionable / total, 1) if total else 0.0,
    }
