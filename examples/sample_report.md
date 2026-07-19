# Vulnerability Remediation Priorities

*Generated 2026-07-18 · KEV + EPSS risk-based prioritization*

## Summary

- **9** findings across **5** hosts (**8** unique CVEs)
- **7** need action now (P1 + P2 = **77.8%** of the queue)
- **5** are in CISA KEV (4 ransomware-linked)

| Priority | Count |
|---|---|
| P1 — Act now | 5 |
| P2 — Attend (near term) | 2 |
| P3 — Track & re-evaluate | 0 |
| P4 — Routine patch cycle | 2 |

## P1 — Act now  (5)

| Due | CVE | KEV | EPSS (pct) | CVSS | Host | Asset | Why |
|---|---|---|---|---|---|---|---|
| 2026-07-20 | CVE-2021-44228 | 🔴 ransomware | 0.94 (100%) | 10.0 | portal.example-clinic.test | internet, PHI | Listed in CISA KEV — confirmed exploited in the wild.; Linked to known ransomware campaigns.; On a high-value asset (Patient portal (perimeter)).; Past its original CISA due date (2021-12-24) — overdue. |
| 2026-07-20 | CVE-2023-34362 | 🔴 ransomware | 0.92 (100%) | 9.8 | ehr-app-01.clinic.local | PHI | Listed in CISA KEV — confirmed exploited in the wild.; Linked to known ransomware campaigns.; On a high-value asset (Clinical app subnet).; Past its original CISA due date (2023-06-23) — overdue. |
| 2026-07-20 | CVE-2017-0143 | 🔴 ransomware | 0.68 (99%) | 8.1 | ws-050.clinic.local | PHI | Listed in CISA KEV — confirmed exploited in the wild.; Linked to known ransomware campaigns.; On a high-value asset (Clinical app subnet).; Past its original CISA due date (2022-03-24) — overdue. |
| 2026-07-20 | CVE-2017-0144 | 🔴 ransomware | 0.68 (99%) | 8.1 | ws-050.clinic.local | PHI | Listed in CISA KEV — confirmed exploited in the wild.; Linked to known ransomware campaigns.; On a high-value asset (Clinical app subnet).; Past its original CISA due date (2022-03-24) — overdue. |
| 2026-07-25 | CVE-2019-0708 | ✅ | 0.87 (100%) | 9.8 | ws-050.clinic.local | PHI | Listed in CISA KEV — confirmed exploited in the wild.; On a high-value asset (Clinical app subnet).; Past its original CISA due date (2022-03-24) — overdue. |

## P2 — Attend (near term)  (2)

| Due | CVE | KEV | EPSS (pct) | CVSS | Host | Asset | Why |
|---|---|---|---|---|---|---|---|
| 2026-07-25 | CVE-2022-22965 | — | 0.70 (99%) | 9.8 | portal.example-clinic.test | internet, PHI | EPSS 0.70 (>= 0.50, 99.0th percentile) — likely to be exploited within 30 days.; Host is internet-exposed. |
| 2026-08-01 | — | — | — | 7.4 | portal.example-clinic.test | internet, PHI | Not in KEV; no EPSS score available (treated as low likelihood).; SSVC triage: exposure=open, impact=high, likelihood=unlikely -> Attend.; SLA floored by high severity. |

## P3 / P4 — tracked (2)

These are not exploited (not in KEV) and below the EPSS action threshold. They follow the routine patch cycle, SLA-floored by CVSS severity. Full detail is in the JSON/CSV export.

| Host | Tracked findings |
|---|---|
| pos-05.pay.local | 1 |
| imaging-03.clinic.local | 1 |

---
*Prioritization: KEV (confirmed exploited) → Act; EPSS ≥ threshold → Attend; remainder triaged by exposure × impact (SSVC-inspired), SLA-floored by CVSS. See docs/decision-logic.md.*
