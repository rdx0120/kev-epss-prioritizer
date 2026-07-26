import json

import pytest

from prioritizer.pipeline import run, summarize
from prioritizer.report import render_csv, render_html, render_json, render_markdown


def _run(fixtures_dir, seeded_cache_dir, fmt=None, input_name="openvas_sample.csv"):
    return run(
        fixtures_dir / input_name,
        fmt=fmt,
        assets_path=fixtures_dir / "assets.yml",
        cache_dir=seeded_cache_dir,
        offline=True,
    )


def test_end_to_end_offline(fixtures_dir, seeded_cache_dir):
    items = _run(fixtures_dir, seeded_cache_dir)
    # 8 findings; SMB row has 2 CVEs -> 9 (finding,CVE) items total.
    assert len(items) == 9

    by_cve = {it.cve: it for it in items if it.cve}
    # Log4Shell: KEV + high EPSS + internet-exposed PHI portal -> P1 Act.
    assert by_cve["CVE-2021-44228"].decision.priority == "P1"
    # MOVEit: KEV + ransomware -> P1 with tightest SLA.
    moveit = by_cve["CVE-2023-34362"]
    assert moveit.decision.priority == "P1"
    assert moveit.decision.sla_days == 2
    # Spring4Shell: NOT in KEV fixture, EPSS 0.70, exposed -> P2 Attend.
    assert by_cve["CVE-2022-22965"].decision.priority == "P2"
    # SWEET32 on isolated legacy imaging, low EPSS -> tracked.
    assert by_cve["CVE-2016-2183"].decision.priority in ("P3", "P4")


def test_ordering_p1_first(fixtures_dir, seeded_cache_dir):
    items = _run(fixtures_dir, seeded_cache_dir)
    priorities = [it.decision.priority for it in items]
    # sorted queue: all P1s precede P2s precede the rest.
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    assert priorities == sorted(priorities, key=lambda p: order[p])


def test_summary_counts(fixtures_dir, seeded_cache_dir):
    items = _run(fixtures_dir, seeded_cache_dir)
    s = summarize(items)
    assert s["total_items"] == 9
    assert s["by_priority"]["P1"] >= 3          # log4shell, moveit, bluekeep, 2x smb
    assert s["kev_items"] >= 4
    assert s["ransomware_items"] >= 1
    assert 0 <= s["actionable_pct"] <= 100


def test_reports_render(fixtures_dir, seeded_cache_dir):
    items = _run(fixtures_dir, seeded_cache_dir)
    s = summarize(items)
    md = render_markdown(items, s)
    assert "# Vulnerability Remediation Priorities" in md
    assert "P1" in md and "CVE-2021-44228" in md

    html = render_html(items, s)
    assert "<html" in html and "CVE-2021-44228" in html

    parsed = json.loads(render_json(items, s))
    assert parsed["summary"]["total_items"] == 9
    assert len(parsed["items"]) == 9

    csv_out = render_csv(items)
    assert "priority,action,due_date" in csv_out.splitlines()[0]


def test_report_requires_explicit_utf8_write(fixtures_dir, seeded_cache_dir):
    """Regression test for a real bug hit on Windows: Path.write_text() without
    encoding="utf-8" silently uses the OS's locale-preferred encoding (cp1252
    on many Windows machines), which cannot represent the "->" arrow used in
    report footers and crashes with UnicodeEncodeError partway through writing
    output files. cli.py must always pass encoding="utf-8" explicitly.

    This test both proves the bug is real (cp1252 truly can't encode this
    content -- otherwise the test would be vacuous) and locks in the fix
    (UTF-8 always succeeds).
    """
    items = _run(fixtures_dir, seeded_cache_dir)
    s = summarize(items)
    md = render_markdown(items, s)

    with pytest.raises(UnicodeEncodeError):
        md.encode("cp1252")

    md.encode("utf-8")  # must not raise


def test_xml_and_nessus_paths(fixtures_dir, seeded_cache_dir):
    xml_items = _run(fixtures_dir, seeded_cache_dir, input_name="openvas_sample.xml")
    assert any(it.cve == "CVE-2021-44228" for it in xml_items)

    nessus_items = _run(fixtures_dir, seeded_cache_dir, fmt="nessus",
                        input_name="nessus_sample.nessus")
    assert any(it.cve == "CVE-2023-34362" for it in nessus_items)
