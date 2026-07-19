"""Output renderers: Markdown, HTML, JSON, CSV.

The Markdown/HTML reports lead with the summary (what a manager reads) and then
break out P1/P2 as actionable tables with the reasoning attached. P3/P4 are
collapsed/summarized so the queue that gets printed is the queue that matters.
JSON/CSV are for piping into a ticketing system or a spreadsheet.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import date

from .models import PrioritizedItem

_PRIORITY_LABEL = {
    "P1": "P1 — Act now",
    "P2": "P2 — Attend (near term)",
    "P3": "P3 — Track & re-evaluate",
    "P4": "P4 — Routine patch cycle",
}


def _fmt_epss(it: PrioritizedItem) -> str:
    if not it.epss:
        return "—"
    return f"{it.epss.epss:.2f} ({it.epss.percentile * 100:.0f}%)"


def _fmt_cvss(it: PrioritizedItem) -> str:
    v = it.finding.cvss_base
    return f"{v:.1f}" if v is not None else "—"


def _asset_tags(it: PrioritizedItem) -> str:
    a = it.asset
    flags = []
    if a.internet_exposed:
        flags.append("internet")
    if a.phi:
        flags.append("PHI")
    if a.pci:
        flags.append("PCI")
    if a.crown_jewel:
        flags.append("crown-jewel")
    if a.isolated:
        flags.append("isolated")
    return ", ".join(flags) if flags else "—"


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------
def render_markdown(items: list[PrioritizedItem], summary: dict, *, as_of: date | None = None) -> str:
    as_of = as_of or date.today()
    lines: list[str] = []
    lines.append("# Vulnerability Remediation Priorities")
    lines.append("")
    lines.append(f"*Generated {as_of.isoformat()} · KEV + EPSS risk-based prioritization*")
    lines.append("")

    bp = summary["by_priority"]
    lines.append("## Summary")
    lines.append("")
    lines.append(
        f"- **{summary['total_items']}** findings across "
        f"**{summary['unique_hosts']}** hosts "
        f"(**{summary['unique_cves']}** unique CVEs)"
    )
    lines.append(
        f"- **{summary['actionable_now']}** need action now "
        f"(P1 + P2 = **{summary['actionable_pct']}%** of the queue)"
    )
    lines.append(
        f"- **{summary['kev_items']}** are in CISA KEV "
        f"({summary['ransomware_items']} ransomware-linked)"
    )
    lines.append("")
    lines.append("| Priority | Count |")
    lines.append("|---|---|")
    for p in ("P1", "P2", "P3", "P4"):
        lines.append(f"| {_PRIORITY_LABEL[p]} | {bp.get(p, 0)} |")
    lines.append("")

    for p in ("P1", "P2"):
        group = [it for it in items if it.decision and it.decision.priority == p]
        if not group:
            continue
        lines.append(f"## {_PRIORITY_LABEL[p]}  ({len(group)})")
        lines.append("")
        lines.append(
            "| Due | CVE | KEV | EPSS (pct) | CVSS | Host | Asset | Why |"
        )
        lines.append("|---|---|---|---|---|---|---|---|")
        for it in group:
            d = it.decision
            kev_mark = "🔴 ransomware" if (it.kev and it.kev.known_ransomware) else ("✅" if it.kev else "—")
            why = "; ".join(d.rationale)
            lines.append(
                f"| {d.due_date.isoformat()} | {it.cve or '—'} | {kev_mark} | "
                f"{_fmt_epss(it)} | {_fmt_cvss(it)} | "
                f"{it.finding.hostname or it.finding.host} | {_asset_tags(it)} | {why} |"
            )
        lines.append("")

    # Tail: summarize rather than dump.
    tail = [it for it in items if it.decision and it.decision.priority in ("P3", "P4")]
    if tail:
        lines.append(f"## P3 / P4 — tracked ({len(tail)})")
        lines.append("")
        lines.append(
            "These are not exploited (not in KEV) and below the EPSS action "
            "threshold. They follow the routine patch cycle, SLA-floored by "
            "CVSS severity. Full detail is in the JSON/CSV export."
        )
        lines.append("")
        # A compact by-host rollup.
        by_host: dict[str, int] = {}
        for it in tail:
            by_host[it.finding.hostname or it.finding.host] = (
                by_host.get(it.finding.hostname or it.finding.host, 0) + 1
            )
        lines.append("| Host | Tracked findings |")
        lines.append("|---|---|")
        for host, n in sorted(by_host.items(), key=lambda kv: -kv[1]):
            lines.append(f"| {host} | {n} |")
        lines.append("")

    lines.append("---")
    lines.append(
        "*Prioritization: KEV (confirmed exploited) → Act; EPSS ≥ threshold → "
        "Attend; remainder triaged by exposure × impact (SSVC-inspired), "
        "SLA-floored by CVSS. See docs/decision-logic.md.*"
    )
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# HTML  (standalone, no external assets)
# --------------------------------------------------------------------------
def render_html(items: list[PrioritizedItem], summary: dict, *, as_of: date | None = None) -> str:
    as_of = as_of or date.today()
    bp = summary["by_priority"]

    def esc(s: str) -> str:
        return (
            str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    rows_html = []
    for p in ("P1", "P2"):
        group = [it for it in items if it.decision and it.decision.priority == p]
        if not group:
            continue
        rows_html.append(f'<h2 class="{p.lower()}">{esc(_PRIORITY_LABEL[p])} ({len(group)})</h2>')
        rows_html.append('<table><thead><tr>'
                         '<th>Due</th><th>CVE</th><th>KEV</th><th>EPSS</th><th>CVSS</th>'
                         '<th>Host</th><th>Asset</th><th>Why</th></tr></thead><tbody>')
        for it in group:
            d = it.decision
            kev_mark = ("ransomware" if (it.kev and it.kev.known_ransomware)
                        else ("KEV" if it.kev else "—"))
            rows_html.append(
                "<tr>"
                f"<td>{esc(d.due_date.isoformat())}</td>"
                f"<td>{esc(it.cve or '—')}</td>"
                f"<td>{esc(kev_mark)}</td>"
                f"<td>{esc(_fmt_epss(it))}</td>"
                f"<td>{esc(_fmt_cvss(it))}</td>"
                f"<td>{esc(it.finding.hostname or it.finding.host)}</td>"
                f"<td>{esc(_asset_tags(it))}</td>"
                f"<td class='why'>{esc('; '.join(d.rationale))}</td>"
                "</tr>"
            )
        rows_html.append("</tbody></table>")

    cards = "".join(
        f'<div class="card {p.lower()}"><div class="n">{bp.get(p,0)}</div>'
        f'<div class="l">{esc(_PRIORITY_LABEL[p])}</div></div>'
        for p in ("P1", "P2", "P3", "P4")
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vulnerability Remediation Priorities</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font: 15px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
         margin: 0; padding: 2rem; max-width: 1200px; margin-inline: auto;
         color: #16181d; background: #fafafa; }}
  h1 {{ margin: 0 0 .25rem; }}
  .sub {{ color: #666; margin-bottom: 1.5rem; }}
  .cards {{ display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 2rem; }}
  .card {{ flex: 1 1 160px; border: 1px solid #e2e2e2; border-radius: 12px;
          padding: 1rem 1.25rem; background: #fff; }}
  .card .n {{ font-size: 2rem; font-weight: 700; }}
  .card .l {{ color: #555; font-size: .85rem; }}
  .card.p1 {{ border-left: 5px solid #c0392b; }}
  .card.p2 {{ border-left: 5px solid #e67e22; }}
  .card.p3 {{ border-left: 5px solid #f1c40f; }}
  .card.p4 {{ border-left: 5px solid #95a5a6; }}
  h2 {{ margin-top: 2rem; padding-bottom: .3rem; border-bottom: 2px solid #eee; }}
  h2.p1 {{ color: #c0392b; }} h2.p2 {{ color: #d35400; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff;
          border-radius: 10px; overflow: hidden; box-shadow: 0 1px 2px rgba(0,0,0,.05); }}
  th, td {{ text-align: left; padding: .5rem .6rem; border-bottom: 1px solid #eee;
           vertical-align: top; font-size: .86rem; }}
  th {{ background: #f4f4f6; font-weight: 600; }}
  td.why {{ color: #555; max-width: 380px; }}
  code {{ background: #f0f0f3; padding: 0 .3em; border-radius: 4px; }}
  footer {{ margin-top: 2.5rem; color: #888; font-size: .8rem; }}
</style></head><body>
<h1>Vulnerability Remediation Priorities</h1>
<div class="sub">Generated {as_of.isoformat()} · KEV + EPSS risk-based prioritization ·
  {summary['total_items']} findings / {summary['unique_hosts']} hosts /
  {summary['unique_cves']} CVEs ·
  <strong>{summary['actionable_now']} actionable now ({summary['actionable_pct']}%)</strong></div>
<div class="cards">{cards}</div>
{''.join(rows_html)}
<footer>KEV (confirmed exploited) → Act · EPSS ≥ threshold → Attend ·
remainder triaged by exposure × impact (SSVC-inspired), SLA-floored by CVSS.</footer>
</body></html>
"""


# --------------------------------------------------------------------------
# JSON / CSV
# --------------------------------------------------------------------------
def render_json(items: list[PrioritizedItem], summary: dict) -> str:
    return json.dumps(
        {"summary": summary, "items": [it.to_row() for it in items]},
        indent=2,
        default=str,
    )


def render_csv(items: list[PrioritizedItem]) -> str:
    if not items:
        return ""
    buf = io.StringIO()
    fieldnames = list(items[0].to_row().keys())
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for it in items:
        writer.writerow(it.to_row())
    return buf.getvalue()
