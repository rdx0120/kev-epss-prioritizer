"""Scanner-report parsers.

Primary target is OpenVAS/Greenbone (CSV + GMP XML) because the whole point of
this project is that anyone can reproduce it with a free, open-source scanner
(see §4.7 of the program plan). A Nessus `.nessus` XML parser is included as a
secondary path for shops that run Nessus in production, but it is deliberately
not the default and the shipped sample data is OpenVAS-based.
"""

from __future__ import annotations

from pathlib import Path

from ..models import Finding
from .openvas import parse_openvas_csv, parse_openvas_xml
from .nessus import parse_nessus_xml

__all__ = ["parse", "detect_format", "parse_openvas_csv", "parse_openvas_xml", "parse_nessus_xml"]


def detect_format(path: str | Path) -> str:
    """Best-effort format sniff from extension + a peek at the header.

    Returns one of: 'openvas-csv', 'openvas-xml', 'nessus'.
    """
    p = Path(path)
    suffix = p.suffix.lower()
    if suffix == ".nessus":
        return "nessus"
    head = ""
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(4096)
    except OSError:
        pass
    if suffix == ".csv":
        return "openvas-csv"
    if "<NessusClientData" in head:
        return "nessus"
    if "<report" in head.lower() or "<get_reports_response" in head.lower():
        return "openvas-xml"
    if "NVT Name" in head or head.startswith("IP,"):
        return "openvas-csv"
    raise ValueError(
        f"Could not auto-detect scanner format for {p}. "
        "Pass --format {openvas-csv,openvas-xml,nessus} explicitly."
    )


def parse(path: str | Path, fmt: str | None = None) -> list[Finding]:
    """Parse a scanner export into normalized Findings."""
    fmt = fmt or detect_format(path)
    if fmt in ("openvas-csv", "openvas", "csv"):
        return parse_openvas_csv(path)
    if fmt in ("openvas-xml", "xml"):
        return parse_openvas_xml(path)
    if fmt in ("nessus",):
        return parse_nessus_xml(path)
    raise ValueError(f"Unknown format: {fmt!r}")
