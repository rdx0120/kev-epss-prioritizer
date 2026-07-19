from prioritizer.models import normalize_cves
from prioritizer.parsers import detect_format, parse
from prioritizer.parsers.openvas import parse_openvas_csv, parse_openvas_xml
from prioritizer.parsers.nessus import parse_nessus_xml


def test_normalize_cves_multiple_and_dedupe():
    assert normalize_cves("CVE-2017-0143, CVE-2017-0144") == ["CVE-2017-0143", "CVE-2017-0144"]
    assert normalize_cves("cve-2021-44228\ncve-2021-44228") == ["CVE-2021-44228"]
    assert normalize_cves("NOCVE") == []
    assert normalize_cves("") == []
    assert normalize_cves(None) == []


def test_detect_format(fixtures_dir):
    assert detect_format(fixtures_dir / "openvas_sample.csv") == "openvas-csv"
    assert detect_format(fixtures_dir / "openvas_sample.xml") == "openvas-xml"
    assert detect_format(fixtures_dir / "nessus_sample.nessus") == "nessus"


def test_parse_openvas_csv(fixtures_dir):
    findings = parse_openvas_csv(fixtures_dir / "openvas_sample.csv")
    assert len(findings) == 8
    log4shell = next(f for f in findings if "Log4Shell" in f.nvt_name)
    assert log4shell.host == "203.0.113.10"
    assert log4shell.cves == ["CVE-2021-44228"]
    assert log4shell.cvss_base == 10.0
    # multi-CVE cell explodes correctly
    smb = next(f for f in findings if "SMBv1" in f.nvt_name)
    assert smb.cves == ["CVE-2017-0143", "CVE-2017-0144"]
    # no-CVE finding retained
    tls = next(f for f in findings if "TLSv1.0" in f.nvt_name)
    assert tls.cves == []


def test_parse_openvas_xml(fixtures_dir):
    findings = parse_openvas_xml(fixtures_dir / "openvas_sample.xml")
    assert len(findings) == 3
    f0 = findings[0]
    assert f0.host == "203.0.113.10"
    assert f0.hostname == "portal.example-clinic.test"
    assert f0.cves == ["CVE-2021-44228"]
    assert f0.cvss_base == 10.0


def test_parse_nessus(fixtures_dir):
    findings = parse_nessus_xml(fixtures_dir / "nessus_sample.nessus")
    hosts = {f.host for f in findings}
    assert "10.10.0.12" in hosts and "203.0.113.10" in hosts
    ehr = next(f for f in findings if f.host == "10.10.0.12")
    assert ehr.hostname == "ehr-app-01.clinic.local"
    assert ehr.cves == ["CVE-2023-34362"]
    assert ehr.cvss_base == 9.8  # prefers cvss3 over cvss2
    assert ehr.source == "nessus"


def test_parse_dispatch(fixtures_dir):
    assert len(parse(fixtures_dir / "openvas_sample.csv")) == 8
    assert len(parse(fixtures_dir / "nessus_sample.nessus", "nessus")) == 3
