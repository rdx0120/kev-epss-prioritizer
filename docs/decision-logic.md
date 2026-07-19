# Decision logic

How a scanner finding becomes a prioritized, SLA-dated action. The engine lives
in [`prioritizer/decision.py`](../prioritizer/decision.py); this document
explains the *why*.

## Signals

For each `(host, CVE)` pair the engine considers:

| Signal | Source | Meaning |
|---|---|---|
| **In KEV** | CISA KEV feed | Confirmed exploited in the wild. Highest signal. |
| **Ransomware** | KEV `knownRansomwareCampaignUse` | KEV entry tied to ransomware campaigns. |
| **KEV due date** | KEV `dueDate` | CISA's remediation deadline (used only if still future). |
| **EPSS** | FIRST EPSS API | Probability of exploitation in the next 30 days. |
| **CVSS base** | Scanner | Intrinsic technical severity (the SLA floor). |
| **Exposure** | `assets.yml` | `open` (internet), `controlled`, or `small` (isolated). |
| **Impact** | `assets.yml` | `very high` (crown jewel), `high` (PHI/PCI), or `medium`. |

## The tiers (first match wins)

```
                    ┌─────────────────────────────────────────────┐
  In CISA KEV? ─yes─▶  TIER 1 · ACT (P1)                           │
       │              SLA: ransomware 2d · else 7d                 │
       no             (honor CISA due date only if sooner & future;│
       │               past-due → keep policy SLA, flag "overdue") │
       ▼              └─────────────────────────────────────────────┘
  EPSS ≥ 0.50? ─yes─▶  TIER 2 · ATTEND (P2)
       │              SLA: internet-exposed 7d · else 14d
       no             (never looser than the CVSS-severity floor)
       │
       ▼
  TIER 3 · SSVC-inspired triage of the tail
  (exposure × impact × likelihood) → Attend / Track* / Track
  SLA floored by CVSS severity band
```

### Why KEV is first and standalone

KEV is CISA's authoritative list of vulnerabilities with **confirmed real-world
exploitation**. EPSS is a *prediction*; it lags fresh exploitation by design.
Blending them into a single score would let a middling EPSS dilute a KEV hit, so
KEV is evaluated first and never averaged away. This mirrors CISA **BOD 26-04**,
which makes KEV-on-exposed-assets the top remediation priority.

### Why EPSS 0.50 for Tier 2

0.50 means the model estimates a coin-flip-or-better chance of exploitation
activity within 30 days — a defensible line between "act on it" and "track it."
It is configurable (`--epss-high`). Internet exposure tightens the SLA because
an exposed, likely-to-be-exploited service is the classic breach entry point.

### The SSVC-inspired tail (Tier 3)

Everything that isn't KEV-listed or high-EPSS still gets triaged on **exposure
and impact** rather than dumped by CVSS number. Outcomes follow the spirit of
[CISA's SSVC](https://www.cisa.gov/ssvc):

| Exposure | Impact | Likelihood | Outcome | Priority |
|---|---|---|---|---|
| open | high/very-high | any | **Attend** | P2 |
| open | medium | any | Track* | P3 |
| controlled | high/very-high | any | Track* | P3 |
| controlled | medium | any | Track | P4 |
| small (isolated) | high + possible | possible | Track* | P3 |
| small (isolated) | otherwise | — | Track | P4 |

`likelihood = possible` when EPSS ≥ 0.10, else `unlikely`.

**This is SSVC-*inspired*, not a verbatim reproduction.** Real SSVC includes an
"Automatable" decision point that needs the CVSS vector string. OpenVAS CSV
exports carry only the base score, not the vector, so rather than fabricate that
input the tail leans on exposure and impact — the two signals the scan + asset
context reliably provide. Parsing the vector from XML to compute a true
"Automatable" value is on the roadmap.

## SLA floors by CVSS severity (Tier 3)

| Band | CVSS | Default SLA |
|---|---|---|
| Critical | ≥ 9.0 | 30 days |
| High | 7.0–8.9 | 60 days |
| Medium | 4.0–6.9 | 90 days |
| Low | > 0 | 180 days |

`Track*` tightens the floor to ~75%; `Attend` on the tail uses the shorter of
the attend SLA and the floor. All values live in the `Policy` dataclass and are
meant to be tuned per environment.

## Worked examples (from the sample scan)

| Finding | KEV | EPSS | Asset | → Decision |
|---|---|---|---|---|
| Log4Shell on patient portal | ✅ ransomware | 0.94 | internet + PHI | **P1 Act**, 2d, overdue |
| MOVEit on EHR server | ✅ ransomware | 0.92 | PHI | **P1 Act**, 2d, overdue |
| BlueKeep on workstation | ✅ | 0.87 | clinical VLAN | **P1 Act**, 7d, overdue |
| Spring4Shell on portal | — | 0.70 | internet + PHI | **P2 Attend**, 7d |
| Deprecated TLS 1.0 on portal | — | (no CVE) | internet + PHI | **P2 Attend**, high floor |
| SWEET32 on isolated imaging | — | 0.01 | isolated legacy | **P4 Track** |

The two payment/imaging findings on isolated, segmented VLANs drop to the bottom
despite non-trivial CVSS — exactly the outcome network segmentation is supposed
to buy you.
