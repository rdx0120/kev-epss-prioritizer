"""KEV/EPSS vulnerability prioritizer.

Ingests a vulnerability scan (OpenVAS/Greenbone primary, Nessus secondary),
enriches each CVE with CISA KEV membership and FIRST EPSS scores, weights by
per-asset business context, and emits an SLA-dated remediation queue.
"""

__version__ = "0.1.0"
