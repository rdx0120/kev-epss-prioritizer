"""Command-line interface.

Example:
    prioritize scan.csv --assets assets.yml --out report.md --html report.html
    prioritize scan.csv --offline --json out.json      # CI / air-gapped
    prioritize scan.nessus --format nessus --dry-run    # preview, write nothing
"""

from __future__ import annotations

import argparse
import sys
from datetime import date, datetime
from pathlib import Path

from . import __version__
from .decision import Policy
from .enrich.kev import OfflineDataMissing
from .pipeline import run, summarize
from .report import render_csv, render_html, render_json, render_markdown


def _parse_date(s: str) -> date:
    return datetime.strptime(s, "%Y-%m-%d").date()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="prioritize",
        description="Turn a raw vulnerability scan into a KEV/EPSS-prioritized, "
        "SLA-dated remediation queue.",
    )
    p.add_argument("input", help="Scanner export (OpenVAS CSV/XML or Nessus .nessus).")
    p.add_argument(
        "--format",
        choices=["openvas-csv", "openvas-xml", "nessus", "auto"],
        default="auto",
        help="Input format (default: auto-detect).",
    )
    p.add_argument("--assets", help="Asset-context file (assets.yml / .json).")
    p.add_argument("--out", help="Write Markdown report to this path.")
    p.add_argument("--html", help="Write standalone HTML report to this path.")
    p.add_argument("--json", dest="json_out", help="Write JSON output to this path.")
    p.add_argument("--csv", dest="csv_out", help="Write CSV output to this path.")

    p.add_argument("--offline", action="store_true",
                   help="Use only cached KEV/EPSS data; never hit the network.")
    p.add_argument("--no-cache", action="store_true",
                   help="Force fresh KEV/EPSS pulls, ignoring any cached copy.")
    p.add_argument("--cache-dir", help="Override the cache directory.")
    p.add_argument("--as-of", type=_parse_date, metavar="YYYY-MM-DD",
                   help="Compute SLA due dates relative to this date (default: today).")
    p.add_argument("--epss-high", type=float, default=Policy.epss_high,
                   help=f"EPSS action threshold (default {Policy.epss_high}).")
    p.add_argument(
        "--dry-run", action="store_true",
        help="Run the full pipeline and print the summary, but write no output files.",
    )
    p.add_argument("--quiet", action="store_true", help="Suppress the stdout summary.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _print_summary(summary: dict, out=sys.stderr) -> None:
    bp = summary["by_priority"]
    print(
        f"\n{summary['total_items']} findings · {summary['unique_hosts']} hosts · "
        f"{summary['unique_cves']} CVEs",
        file=out,
    )
    print(
        f"  P1 Act: {bp.get('P1',0):>4}   P2 Attend: {bp.get('P2',0):>4}   "
        f"P3 Track*: {bp.get('P3',0):>4}   P4 Track: {bp.get('P4',0):>4}",
        file=out,
    )
    print(
        f"  KEV: {summary['kev_items']} ({summary['ransomware_items']} ransomware) · "
        f"actionable now (P1+P2): {summary['actionable_now']} "
        f"({summary['actionable_pct']}% of queue)\n",
        file=out,
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not Path(args.input).exists():
        print(f"error: input file not found: {args.input}", file=sys.stderr)
        return 2

    policy = Policy(epss_high=args.epss_high)
    fmt = None if args.format == "auto" else args.format

    try:
        items = run(
            args.input,
            fmt=fmt,
            assets_path=args.assets,
            policy=policy,
            cache_dir=args.cache_dir,
            offline=args.offline,
            no_cache=args.no_cache,
            as_of=args.as_of,
        )
    except OfflineDataMissing as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    summary = summarize(items)
    if not args.quiet:
        _print_summary(summary)

    if args.dry_run:
        print("[dry-run] no files written.", file=sys.stderr)
        return 0

    wrote_any = False
    if args.out:
        # encoding="utf-8" is required explicitly: Path.write_text() otherwise
        # defaults to locale.getpreferredencoding() (e.g. cp1252 on Windows),
        # which cannot represent the "->" arrow and other characters used in
        # the rendered reports and would crash with UnicodeEncodeError.
        Path(args.out).write_text(render_markdown(items, summary, as_of=args.as_of), encoding="utf-8")
        print(f"wrote {args.out}", file=sys.stderr)
        wrote_any = True
    if args.html:
        Path(args.html).write_text(render_html(items, summary, as_of=args.as_of), encoding="utf-8")
        print(f"wrote {args.html}", file=sys.stderr)
        wrote_any = True
    if args.json_out:
        Path(args.json_out).write_text(render_json(items, summary), encoding="utf-8")
        print(f"wrote {args.json_out}", file=sys.stderr)
        wrote_any = True
    if args.csv_out:
        Path(args.csv_out).write_text(render_csv(items), encoding="utf-8")
        print(f"wrote {args.csv_out}", file=sys.stderr)
        wrote_any = True

    if not wrote_any:
        # No output path given: print Markdown to stdout so the tool is still useful.
        print(render_markdown(items, summary, as_of=args.as_of))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
