"""The prioritization decision engine.

This is the part that turns "3,000 scanner criticals" into a short, defensible
work queue. The logic follows the tiering in the program plan (§4.2) and layers
an SSVC-inspired decision on the long tail so that low-EPSS, non-KEV findings
are still triaged by *exposure and impact* rather than by raw CVSS alone.

Ordering of tests matters — the first tier that matches wins:

  Tier 1  ACT     — CVE in CISA KEV (confirmed exploited).
                    Ransomware-associated KEV entries get the tightest SLA.
  Tier 2  ATTEND  — EPSS >= high threshold (likely to be exploited soon).
                    Internet-exposed hosts get the shorter SLA.
  Tier 3  SSVC    — everything else, triaged on (exposure x impact x
                    likelihood) into Attend / Track* / Track, with the SLA
                    floored by CVSS severity.

Every decision carries a plain-language `rationale` so a reviewer (or an
auditor) can see *why* an item landed where it did. Nothing here is a black box.

NOTE on SSVC: this is an SSVC-*inspired* tree, not a verbatim reproduction of
CISA's published decision trees. It uses the same spirit (Exploitation,
Exposure, Impact -> Act/Attend/Track) adapted to the signals a scanner export
actually gives us. That distinction is stated in docs/decision-logic.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Optional

from .models import Decision, PrioritizedItem


@dataclass
class Policy:
    """Tunable thresholds and remediation SLAs (in days). Defaults are a
    sensible small-clinic starting point, not gospel — they're meant to be
    overridden per environment."""

    epss_high: float = 0.50    # "likely" — Tier 2 gate
    epss_med: float = 0.10     # "possible" — nudges the SSVC tail

    sla_kev_ransomware: int = 2
    sla_kev: int = 7
    sla_attend_exposed: int = 7
    sla_attend: int = 14
    # Tier-3 floors by CVSS severity band.
    sla_critical: int = 30
    sla_high: int = 60
    sla_medium: int = 90
    sla_low: int = 180
    sla_none: int = 180

    # If a KEV entry carries a CISA due date, honor it when it's *sooner*
    # than our policy SLA.
    honor_kev_due_date: bool = True


def _severity_band(cvss: Optional[float], severity: Optional[str]) -> str:
    if cvss is not None:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        if cvss > 0.0:
            return "low"
        return "none"
    # Fall back to a text label if no numeric score.
    s = (severity or "").strip().lower()
    if s in ("critical", "high", "medium", "low", "none"):
        return s
    if s in ("info", "informational", "log"):
        return "none"
    return "none"


def _floor_sla_for_band(band: str, policy: Policy) -> int:
    return {
        "critical": policy.sla_critical,
        "high": policy.sla_high,
        "medium": policy.sla_medium,
        "low": policy.sla_low,
        "none": policy.sla_none,
    }[band]


def _exposure(item: PrioritizedItem) -> str:
    a = item.asset
    if a.internet_exposed:
        return "open"
    if a.isolated:
        return "small"
    return "controlled"


def _impact(item: PrioritizedItem) -> str:
    a = item.asset
    if a.crown_jewel:
        return "very high"
    if a.phi or a.pci:
        return "high"
    return "medium"


def _parse_due(due: Optional[str]) -> Optional[date]:
    if not due:
        return None
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(due, fmt).date()
        except ValueError:
            continue
    return None


def decide(item: PrioritizedItem, policy: Policy, as_of: Optional[date] = None) -> Decision:
    as_of = as_of or date.today()
    reasons: list[str] = []
    signals: dict = {}

    kev = item.kev
    epss = item.epss
    cvss = item.finding.cvss_base
    band = _severity_band(cvss, item.finding.severity)
    exposure = _exposure(item)
    impact = _impact(item)

    signals.update(
        {
            "in_kev": kev is not None,
            "epss": round(epss.epss, 6) if epss else None,
            "epss_percentile": round(epss.percentile, 6) if epss else None,
            "cvss_base": cvss,
            "severity_band": band,
            "exposure": exposure,
            "impact": impact,
        }
    )

    # ---- Tier 1: KEV -> Act ------------------------------------------------
    if kev is not None:
        reasons.append("Listed in CISA KEV — confirmed exploited in the wild.")
        if kev.known_ransomware:
            reasons.append("Linked to known ransomware campaigns.")
            sla = policy.sla_kev_ransomware
        else:
            sla = policy.sla_kev
        if item.asset.high_value:
            reasons.append(
                f"On a high-value asset ({item.asset.label or 'exposure/PHI/PCI'})."
            )
        due = as_of + timedelta(days=sla)
        # Respect a CISA due date only when it is sooner AND still in the future.
        # Many KEV entries are years old and already past their original due
        # date; adopting that literally would yield a negative SLA. A past-due
        # KEV is instead flagged as overdue and kept on the policy SLA from now.
        if policy.honor_kev_due_date:
            kev_due = _parse_due(kev.due_date)
            if kev_due is not None:
                if as_of <= kev_due < due:
                    reasons.append(f"CISA remediation due date {kev_due.isoformat()} applied.")
                    due = kev_due
                    sla = (due - as_of).days
                elif kev_due < as_of:
                    reasons.append(
                        f"Past its original CISA due date ({kev_due.isoformat()}) — overdue."
                    )
        return Decision("P1", "Act", sla, due, reasons, signals)

    # ---- Tier 2: high EPSS -> Attend --------------------------------------
    if epss is not None and epss.epss >= policy.epss_high:
        pct = f"{epss.percentile * 100:.1f}th percentile"
        reasons.append(
            f"EPSS {epss.epss:.2f} (>= {policy.epss_high:.2f}, {pct}) — likely "
            "to be exploited within 30 days."
        )
        if exposure == "open":
            reasons.append("Host is internet-exposed.")
            sla = policy.sla_attend_exposed
        else:
            sla = policy.sla_attend
        # Never let the Tier-2 SLA be *looser* than the CVSS floor would demand.
        sla = min(sla, _floor_sla_for_band(band, policy))
        return Decision("P2", "Attend", sla, as_of + timedelta(days=sla), reasons, signals)

    # ---- Tier 3: SSVC-inspired triage of the tail -------------------------
    likelihood = "possible" if (epss and epss.epss >= policy.epss_med) else "unlikely"
    signals["likelihood"] = likelihood
    if epss:
        reasons.append(
            f"Not in KEV; EPSS {epss.epss:.3f} below the {policy.epss_high:.2f} "
            "action threshold."
        )
    else:
        reasons.append("Not in KEV; no EPSS score available (treated as low likelihood).")

    action, priority = _ssvc_tail(exposure, impact, likelihood)
    reasons.append(
        f"SSVC triage: exposure={exposure}, impact={impact}, "
        f"likelihood={likelihood} -> {action}."
    )

    floor = _floor_sla_for_band(band, policy)
    # Attend on the tail tightens the timeline; Track uses the CVSS floor;
    # Track* sits between.
    if action == "Attend":
        sla = min(policy.sla_attend, floor)
    elif action == "Track*":
        sla = min(int(floor * 0.75) or 1, floor)
    else:  # Track
        sla = floor
    reasons.append(f"SLA floored by {band or 'unrated'} severity.")

    return Decision(priority, action, sla, as_of + timedelta(days=sla), reasons, signals)


def _ssvc_tail(exposure: str, impact: str, likelihood: str) -> tuple[str, str]:
    """Map (exposure, impact, likelihood) to an SSVC-style outcome + priority.

    Outcomes (low tail only — Act is reserved for KEV in Tier 1):
      Attend  (P2) — deal with it in the near term
      Track*  (P3) — track, but re-evaluate sooner than routine
      Track   (P4) — routine patch cycle
    """
    high_impact = impact in ("high", "very high")

    if exposure == "open":
        if high_impact:
            return ("Attend", "P2")
        return ("Track*", "P3") if likelihood == "possible" else ("Track*", "P3")
    if exposure == "controlled":
        if high_impact and likelihood == "possible":
            return ("Track*", "P3")
        if high_impact:
            return ("Track*", "P3")
        return ("Track", "P4")
    # exposure == "small" (isolated/segmented)
    if high_impact and likelihood == "possible":
        return ("Track*", "P3")
    return ("Track", "P4")


# Sort key so the report can order the whole queue consistently:
# priority first (P1 highest), then sooner due date, then higher EPSS, then CVSS.
_PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}


def sort_key(item: PrioritizedItem):
    d = item.decision
    return (
        _PRIORITY_ORDER.get(d.priority, 9) if d else 9,
        d.due_date if d else date.max,
        -(item.epss.epss if item.epss else 0.0),
        -(item.finding.cvss_base or 0.0),
    )
