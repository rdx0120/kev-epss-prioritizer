"""Core data models shared across the pipeline.

The pipeline stages are: parse -> enrich -> contextualize -> decide -> report.
Each stage produces or extends these dataclasses. Keeping them plain (no
behaviour beyond light normalization) makes them trivial to serialize to
JSON/CSV and easy to construct in tests without touching the network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from datetime import date
from typing import Any, Optional

# A CVE id like CVE-2021-44228. Case-insensitive on input, upper-cased on store.
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def normalize_cves(raw: str | None) -> list[str]:
    """Pull every CVE id out of a free-text cell.

    Scanner exports are inconsistent: OpenVAS packs multiple CVEs into one
    CSV cell (comma- or newline-separated), and uses literal 'NOCVE' when a
    finding has none. Nessus uses its own separators. Rather than guess the
    delimiter, we just regex out anything shaped like a CVE and de-dupe while
    preserving order.
    """
    if not raw:
        return []
    seen: dict[str, None] = {}
    for m in CVE_RE.findall(raw):
        seen[m.upper()] = None
    return list(seen.keys())


@dataclass
class Finding:
    """One result row from a scanner: a (host, port, plugin) tuple that may
    reference zero or more CVEs."""

    host: str
    nvt_name: str
    source: str  # 'openvas' | 'nessus'
    hostname: Optional[str] = None
    port: Optional[str] = None
    protocol: Optional[str] = None
    cvss_base: Optional[float] = None
    severity: Optional[str] = None
    nvt_oid: Optional[str] = None
    cves: list[str] = field(default_factory=list)
    solution: Optional[str] = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def asset_key(self) -> str:
        """What we match asset-context rules against."""
        return self.hostname or self.host


@dataclass
class EpssScore:
    cve: str
    epss: float          # probability of exploitation in next 30 days [0,1]
    percentile: float    # rank among all scored CVEs [0,1]
    date: str            # model date the score is from


@dataclass
class KevEntry:
    cve: str
    date_added: str
    vendor: str = ""
    product: str = ""
    name: str = ""
    due_date: Optional[str] = None
    known_ransomware: bool = False


@dataclass
class AssetContext:
    """Business context for a host, loaded from assets.yml. Everything defaults
    to the safest *low* assumption so an unlisted host is never silently
    treated as internet-exposed / PHI-bearing."""

    label: Optional[str] = None
    internet_exposed: bool = False
    phi: bool = False
    pci: bool = False
    crown_jewel: bool = False
    isolated: bool = False   # segmented / air-gapped -> reduces exposure
    tags: list[str] = field(default_factory=list)
    matched_rule: Optional[str] = None  # which assets.yml entry matched

    @property
    def high_value(self) -> bool:
        return self.internet_exposed or self.phi or self.pci or self.crown_jewel


@dataclass
class Decision:
    priority: str            # P1 | P2 | P3 | P4
    action: str              # SSVC-style outcome: Act | Attend | Track* | Track
    sla_days: int
    due_date: date
    rationale: list[str]
    signals: dict[str, Any] = field(default_factory=dict)


@dataclass
class PrioritizedItem:
    """The unit of output: one CVE on one host, with all enrichment and the
    resulting remediation decision. Findings with no CVE become items with
    cve=None, prioritized on CVSS/severity alone."""

    finding: Finding
    asset: AssetContext
    cve: Optional[str] = None
    kev: Optional[KevEntry] = None
    epss: Optional[EpssScore] = None
    decision: Optional[Decision] = None

    def to_row(self) -> dict[str, Any]:
        """Flatten to a JSON/CSV-friendly dict."""
        d = self.decision
        return {
            "priority": d.priority if d else None,
            "action": d.action if d else None,
            "due_date": d.due_date.isoformat() if d else None,
            "sla_days": d.sla_days if d else None,
            "cve": self.cve or "",
            "in_kev": self.kev is not None,
            "known_ransomware": bool(self.kev and self.kev.known_ransomware),
            "kev_due_date": self.kev.due_date if self.kev else "",
            "epss": round(self.epss.epss, 6) if self.epss else "",
            "epss_percentile": round(self.epss.percentile, 6) if self.epss else "",
            "cvss_base": self.finding.cvss_base if self.finding.cvss_base is not None else "",
            "severity": self.finding.severity or "",
            "host": self.finding.host,
            "hostname": self.finding.hostname or "",
            "port": self.finding.port or "",
            "asset_label": self.asset.label or "",
            "internet_exposed": self.asset.internet_exposed,
            "phi": self.asset.phi,
            "pci": self.asset.pci,
            "nvt_name": self.finding.nvt_name,
            "nvt_oid": self.finding.nvt_oid or "",
            "solution": (self.finding.solution or "").replace("\n", " ").strip()[:400],
            "rationale": " ".join(d.rationale) if d else "",
        }
