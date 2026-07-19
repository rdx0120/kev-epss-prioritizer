from datetime import date

from prioritizer.decision import Policy, decide
from prioritizer.models import (
    AssetContext,
    EpssScore,
    Finding,
    KevEntry,
    PrioritizedItem,
)

AS_OF = date(2026, 7, 18)


def _item(*, cvss=None, severity=None, kev=None, epss=None, asset=None):
    return PrioritizedItem(
        finding=Finding(host="10.0.0.1", nvt_name="x", source="openvas",
                        cvss_base=cvss, severity=severity, cves=["CVE-0000-0001"]),
        asset=asset or AssetContext(),
        cve="CVE-0000-0001",
        kev=kev,
        epss=epss,
    )


def test_kev_is_p1_act():
    it = _item(cvss=9.8, kev=KevEntry(cve="CVE-0000-0001", date_added="2024-01-01"))
    d = decide(it, Policy(), as_of=AS_OF)
    assert d.priority == "P1"
    assert d.action == "Act"
    assert d.sla_days == 7


def test_kev_ransomware_tightest_sla():
    it = _item(cvss=9.8, kev=KevEntry(cve="CVE-0000-0001", date_added="2024-01-01",
                                     known_ransomware=True))
    d = decide(it, Policy(), as_of=AS_OF)
    assert d.priority == "P1"
    assert d.sla_days == 2
    assert any("ransomware" in r.lower() for r in d.rationale)


def test_kev_due_date_honored_when_sooner():
    it = _item(cvss=9.8, kev=KevEntry(cve="CVE-0000-0001", date_added="2026-07-18",
                                     due_date="2026-07-20"))
    d = decide(it, Policy(), as_of=AS_OF)
    # CISA due date (2 days out) is sooner than the 7-day policy SLA.
    assert d.due_date == date(2026, 7, 20)
    assert d.sla_days == 2


def test_high_epss_exposed_is_p2_attend_short_sla():
    exposed = AssetContext(internet_exposed=True)
    it = _item(cvss=9.8, epss=EpssScore("CVE-0000-0001", 0.70, 0.99, "2026-07-18"), asset=exposed)
    d = decide(it, Policy(), as_of=AS_OF)
    assert d.priority == "P2"
    assert d.action == "Attend"
    assert d.sla_days == 7


def test_high_epss_not_exposed_still_attend_longer_sla():
    it = _item(cvss=7.5, epss=EpssScore("CVE-0000-0001", 0.60, 0.98, "2026-07-18"))
    d = decide(it, Policy(), as_of=AS_OF)
    assert d.priority == "P2"
    # min(sla_attend=14, high floor=60) == 14
    assert d.sla_days == 14


def test_low_epss_low_value_is_track_by_cvss_floor():
    it = _item(cvss=5.3, epss=EpssScore("CVE-0000-0001", 0.01, 0.40, "2026-07-18"))
    d = decide(it, Policy(), as_of=AS_OF)
    assert d.priority in ("P3", "P4")
    assert d.action in ("Track", "Track*")


def test_no_cve_finding_triaged_on_severity():
    it = PrioritizedItem(
        finding=Finding(host="10.0.0.1", nvt_name="Weak TLS", source="openvas",
                        cvss_base=7.4, cves=[]),
        asset=AssetContext(internet_exposed=True),
        cve=None,
    )
    d = decide(it, Policy(), as_of=AS_OF)
    assert d.priority in ("P2", "P3", "P4")  # no KEV/EPSS, so never P1
    assert any("no EPSS" in r for r in d.rationale)


def test_exposed_high_impact_tail_escalates_to_attend():
    # Not in KEV, EPSS below threshold, but internet-exposed AND PHI -> Attend.
    asset = AssetContext(internet_exposed=True, phi=True)
    it = _item(cvss=6.0, epss=EpssScore("CVE-0000-0001", 0.15, 0.70, "2026-07-18"), asset=asset)
    d = decide(it, Policy(), as_of=AS_OF)
    assert d.action == "Attend"
    assert d.priority == "P2"


def test_isolated_low_impact_is_lowest_priority():
    asset = AssetContext(isolated=True)
    it = _item(cvss=5.3, epss=EpssScore("CVE-0000-0001", 0.02, 0.40, "2026-07-18"), asset=asset)
    d = decide(it, Policy(), as_of=AS_OF)
    assert d.priority == "P4"
    assert d.action == "Track"
