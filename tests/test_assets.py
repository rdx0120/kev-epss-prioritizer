from prioritizer.assets import AssetInventory
from prioritizer.models import Finding


def _f(host, hostname=None):
    return Finding(host=host, hostname=hostname, nvt_name="x", source="openvas")


def test_exact_ip_match(fixtures_dir):
    inv = AssetInventory.load(fixtures_dir / "assets.yml")
    ctx = inv.context_for(_f("203.0.113.10", "portal.example-clinic.test"))
    assert ctx.internet_exposed is True
    assert ctx.phi is True
    assert ctx.high_value is True


def test_cidr_match_pci(fixtures_dir):
    inv = AssetInventory.load(fixtures_dir / "assets.yml")
    ctx = inv.context_for(_f("10.20.0.5", "pos-05.pay.local"))
    assert ctx.pci is True
    assert ctx.isolated is True
    assert ctx.internet_exposed is False


def test_hostname_glob_beats_cidr_only_when_ip_absent(fixtures_dir):
    inv = AssetInventory.load(fixtures_dir / "assets.yml")
    # ehr host is inside 10.10.0.0/24 (phi) AND matches ehr-* glob (crown_jewel).
    # Exact-IP/CIDR takes precedence, so CIDR rule wins here (phi, not crown_jewel).
    ctx = inv.context_for(_f("10.10.0.12", "ehr-app-01.clinic.local"))
    assert ctx.phi is True
    # matched via CIDR rule, so crown_jewel stays False
    assert ctx.crown_jewel is False
    assert ctx.matched_rule == "10.10.0.0/24"


def test_hostname_glob_when_no_ip_rule():
    inv = AssetInventory(
        defaults={},
        rules=[{"match": "ehr-*.clinic.local", "phi": True, "crown_jewel": True, "label": "EHR"}],
    )
    ctx = inv.context_for(_f("172.16.0.9", "ehr-app-01.clinic.local"))
    assert ctx.crown_jewel is True
    assert ctx.label == "EHR"


def test_unlisted_host_gets_safe_defaults():
    inv = AssetInventory({}, [])
    ctx = inv.context_for(_f("192.0.2.99"))
    assert ctx.internet_exposed is False
    assert ctx.phi is False
    assert ctx.high_value is False
