"""Nessus `.nessus` (v2) XML parser.

Secondary input path only. Nessus is the scanner running in production at the
day job, so being able to ingest its native export is operationally useful, but
the published demo data is OpenVAS-based on purpose (§4.7): the tool must be
reproducible without a Tenable license.

Structure:
    <NessusClientData_v2>
      <Report>
        <ReportHost name="10.0.0.5">
          <HostProperties>...<tag name="host-fqdn">host.example</tag></HostProperties>
          <ReportItem port="443" protocol="tcp" severity="4"
                      pluginID="..." pluginName="...">
            <cvss3_base_score>9.8</cvss3_base_score>
            <cvss_base_score>10.0</cvss_base_score>
            <cve>CVE-2021-44228</cve>   (repeated per CVE)
            <solution>...</solution>
          </ReportItem>
"""

from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree as ET

from ..models import Finding, normalize_cves

_SEVERITY_LABELS = {"0": "Info", "1": "Low", "2": "Medium", "3": "High", "4": "Critical"}


def _to_float(val: str | None) -> float | None:
    if not val:
        return None
    try:
        return float(val.strip())
    except ValueError:
        return None


def parse_nessus_xml(path: str | Path) -> list[Finding]:
    tree = ET.parse(path)
    root = tree.getroot()
    findings: list[Finding] = []

    for host in root.findall(".//ReportHost"):
        ip = host.get("name", "")
        fqdn = None
        for tag in host.findall("HostProperties/tag"):
            if tag.get("name") in ("host-fqdn", "hostname") and tag.text:
                fqdn = tag.text.strip()
                break

        for item in host.findall("ReportItem"):
            cves: list[str] = []
            for cve_el in item.findall("cve"):
                cves.extend(normalize_cves(cve_el.text))

            cvss = (
                _to_float(item.findtext("cvss3_base_score"))
                or _to_float(item.findtext("cvss_base_score"))
            )
            sev = item.get("severity", "")
            findings.append(
                Finding(
                    host=ip,
                    hostname=fqdn,
                    port=(item.get("port") or None),
                    protocol=(item.get("protocol") or None),
                    cvss_base=cvss,
                    severity=_SEVERITY_LABELS.get(sev, sev or None),
                    nvt_name=item.get("pluginName", "").strip(),
                    nvt_oid=item.get("pluginID"),
                    cves=cves,
                    solution=(item.findtext("solution") or None),
                    source="nessus",
                    raw={"plugin_family": item.get("pluginFamily", "")},
                )
            )
    return findings
