"""Asset-context loading and matching.

Prioritization without business context is just re-sorting CVSS. The whole
analyst->engineer move is weighting a finding by *where* it lives: is the host
internet-exposed, does it hold PHI, is it in PCI scope? This module loads that
context from a small YAML (or JSON) file and matches each finding's host to a
rule by exact IP, hostname (glob), or CIDR block.

Example assets.yml:

    defaults:
      internet_exposed: false
      phi: false
      pci: false
    assets:
      - match: "203.0.113.10"          # exact IP
        label: "Patient portal (edge)"
        internet_exposed: true
        phi: true
      - match: "10.20.0.0/24"          # CIDR — the PCI POS VLAN
        label: "Payment terminals"
        pci: true
        isolated: true
      - match: "ehr-*.clinic.local"    # hostname glob
        label: "EHR application servers"
        phi: true
        crown_jewel: true
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
from pathlib import Path
from typing import Any, Optional

from .models import AssetContext, Finding

_BOOL_FIELDS = ("internet_exposed", "phi", "pci", "crown_jewel", "isolated")


def _load_raw(path: str | Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    p = Path(path)
    if p.suffix.lower() in (".yml", ".yaml"):
        try:
            import yaml  # optional dependency
        except ImportError as e:  # pragma: no cover
            raise RuntimeError(
                "Reading YAML asset files needs PyYAML (`pip install pyyaml`), "
                "or provide the asset file as .json instead."
            ) from e
        return yaml.safe_load(text) or {}
    return json.loads(text)


class AssetInventory:
    def __init__(self, defaults: dict[str, Any], rules: list[dict[str, Any]]):
        self.defaults = defaults
        self.rules = rules
        # Pre-parse CIDR rules for speed/clarity.
        self._networks: list[tuple[ipaddress._BaseNetwork, dict]] = []
        self._exact_ip: dict[str, dict] = {}
        self._globs: list[tuple[str, dict]] = []
        for rule in rules:
            match = str(rule.get("match", "")).strip()
            if not match:
                continue
            if "/" in match:
                try:
                    self._networks.append((ipaddress.ip_network(match, strict=False), rule))
                    continue
                except ValueError:
                    pass
            try:
                ipaddress.ip_address(match)
                self._exact_ip[match] = rule
                continue
            except ValueError:
                pass
            self._globs.append((match.lower(), rule))

    @classmethod
    def load(cls, path: str | Path | None) -> "AssetInventory":
        if path is None:
            return cls({}, [])
        raw = _load_raw(path)
        return cls(raw.get("defaults", {}) or {}, raw.get("assets", []) or [])

    def _build(self, rule: dict[str, Any] | None) -> AssetContext:
        merged = dict(self.defaults)
        if rule:
            merged.update({k: v for k, v in rule.items() if k != "match"})
        ctx = AssetContext(
            label=merged.get("label"),
            tags=list(merged.get("tags", []) or []),
            matched_rule=(rule or {}).get("match"),
        )
        for f in _BOOL_FIELDS:
            setattr(ctx, f, bool(merged.get(f, False)))
        return ctx

    def context_for(self, finding: Finding) -> AssetContext:
        """Resolve context for a finding. Precedence: exact IP > CIDR > hostname
        glob > defaults. First matching rule wins within a tier."""
        ip = finding.host.strip()
        if ip in self._exact_ip:
            return self._build(self._exact_ip[ip])

        try:
            addr = ipaddress.ip_address(ip)
            for net, rule in self._networks:
                if addr in net:
                    return self._build(rule)
        except ValueError:
            pass

        for candidate in (finding.hostname, finding.host):
            if not candidate:
                continue
            cand = candidate.strip().lower()
            for pattern, rule in self._globs:
                if fnmatch.fnmatch(cand, pattern):
                    return self._build(rule)

        return self._build(None)
