"""OpenVAS / Greenbone Community Edition report parsers.

CSV columns (Greenbone GVM, stable across recent releases incl. 23.x):
    IP, Hostname, Port, Port Protocol, CVSS, Severity, Solution Type, NVT Name,
    Summary, Specific Result, NVT OID, CVEs, Task ID, Task Name, Timestamp,
    Result ID, Impact, Solution, Affected Software/OS, Vulnerability Insight,
    Vulnerability Detection Method, Product Detection Result, BIDs, CERTs,
    Other References

We only depend on a stable subset (IP, Hostname, Port, CVSS, Severity,
NVT Name, NVT OID, CVEs, Solution) and read by header name, so column
re-ordering or added columns won't break parsing.
"""

from __future__ import annotations

import csv
from pathlib import Path
from xml.etree import ElementTree as ET

from ..models import Finding, normalize_cves


def _to_float(val: str | None) -> float | None:
    if val is None:
        return None
    val = val.strip()
    if not val:
        return None
    try:
        return float(val)
    except ValueError:
        return None


def parse_openvas_csv(path: str | Path) -> list[Finding]:
    findings: list[Finding] = []
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        # Normalize header lookup so minor casing/whitespace differences are ok.
        for row in reader:
            r = { (k or "").strip(): (v or "") for k, v in row.items() }
            nvt = r.get("NVT Name") or r.get("Name") or ""
            if not nvt and not any(r.values()):
                continue  # skip blank lines
            findings.append(
                Finding(
                    host=r.get("IP", "").strip(),
                    hostname=(r.get("Hostname", "").strip() or None),
                    port=(r.get("Port", "").strip() or None),
                    protocol=(r.get("Port Protocol", "").strip() or None),
                    cvss_base=_to_float(r.get("CVSS")),
                    severity=(r.get("Severity", "").strip() or None),
                    nvt_name=nvt.strip(),
                    nvt_oid=(r.get("NVT OID", "").strip() or None),
                    cves=normalize_cves(r.get("CVEs")),
                    solution=(r.get("Solution", "").strip() or None),
                    source="openvas",
                    raw=r,
                )
            )
    return findings


def _text(el, tag) -> str | None:
    child = el.find(tag)
    if child is not None and child.text:
        return child.text.strip()
    return None


def parse_openvas_xml(path: str | Path) -> list[Finding]:
    """Parse a GMP report XML (`<report><results><result>...`).

    Handles both a bare `<report>` root and a `<get_reports_response>` wrapper.
    """
    tree = ET.parse(path)
    root = tree.getroot()
    results = root.findall(".//results/result")
    if not results:
        results = root.findall(".//result")

    findings: list[Finding] = []
    for res in results:
        host = _text(res, "host") or ""
        # <host> may carry a nested <hostname>
        host_el = res.find("host")
        hostname = None
        if host_el is not None:
            hn = host_el.find("hostname")
            if hn is not None and hn.text:
                hostname = hn.text.strip()

        port = _text(res, "port")
        nvt = res.find("nvt")
        nvt_name = nvt_oid = cvss = solution = None
        cves: list[str] = []
        if nvt is not None:
            nvt_oid = nvt.get("oid")
            nvt_name = _text(nvt, "name")
            cvss = _text(nvt, "cvss_base")
            solution = _text(nvt, "solution")
            # CVE refs live under nvt/refs/ref[@type='cve']
            for ref in nvt.findall("refs/ref"):
                if (ref.get("type") or "").lower() == "cve":
                    cves.extend(normalize_cves(ref.get("id")))
            # older exports use a flat <cve> element
            if not cves:
                cves = normalize_cves(_text(nvt, "cve"))

        severity = _text(res, "severity")
        threat = _text(res, "threat")

        proto = None
        if port and "/" in port:
            _, _, proto = port.partition("/")

        findings.append(
            Finding(
                host=host,
                hostname=hostname,
                port=port,
                protocol=proto or None,
                cvss_base=_to_float(cvss or severity),
                severity=(threat or None),
                nvt_name=(nvt_name or "").strip(),
                nvt_oid=nvt_oid,
                cves=cves,
                solution=solution,
                source="openvas",
                raw={"result_id": res.get("id", "")},
            )
        )
    return findings
