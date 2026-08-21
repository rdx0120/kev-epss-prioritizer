# KEV/EPSS Vulnerability Prioritizer

Turn a raw vulnerability scan into a short, defensible, SLA-dated remediation
queue by enriching each CVE with **CISA KEV** (confirmed exploited) and **FIRST
EPSS** (probability of near-term exploitation), then weighting by **per-asset
business context** (internet-exposed? holds PHI? in PCI scope?).

The point isn't to call two APIs. It's the decision logic that collapses
"3,000 scanner criticals" into the handful an understaffed team should actually
do this week — and shows its reasoning for every item.

## Why this exists

A vulnerability scanner will happily report thousands of "critical" findings.
Raw CVSS can't tell you which of them are being exploited right now, or which
sit on the one host that would end your week. For a one-person security program
(the day-job context this was built for: a small multi-site healthcare org),
triage *is* the job. This tool encodes the KEV-first, EPSS-second,
context-weighted prioritization that CISA's own **BOD 26-04** now formalizes —
remediate confirmed-exploited vulnerabilities on exposed, high-impact assets
first, and defer the theoretical tail.

## Threat model

*What this defends against, and its scope.*

- **In scope:** helping a defender spend limited remediation hours on the
findings with real exploitation risk and real business impact.
- **Trust:** input scan files and the `assets.yml` context file are trusted
operator input. KEV/EPSS feeds are trusted read-only threat intel, cached
locally.
- **Out of scope:** this does not scan, patch, or touch production. It reads a
report and produces a report. It is decision support, not an actuator — by
design, so it can never take a wrong automated action.
- **Failure stance:** if enrichment data is unavailable in `--offline` mode, the
tool **fails loudly** rather than silently emitting un-enriched output.
Silence is not success.

## Architecture

```
scan export ──▶ parse ──▶ enrich ──▶ contextualize ──▶ decide ──▶ report
(OpenVAS CSV/XML,   │        │             │              │          │
 Nessus .nessus)    │        │             │              │          ├─ Markdown
                    │        │             │              │          ├─ HTML
              normalized  KEV feed     assets.yml     Tier 1/2/3     ├─ JSON
              Findings    + EPSS API   (IP/CIDR/glob   + SSVC tail    └─ CSV
                          (cached)      matching)      + SLA dates
```

Each stage is an independent module (`parsers/`, `enrich/`, `assets.py`,
`decision.py`, `report.py`) wired together in `pipeline.py`, so the decision
engine can be tested in isolation and the tool driven programmatically.

## Demo

```
$ prioritize scan.csv --assets assets.yml --out report.md --html report.html

9 findings · 5 hosts · 8 CVEs
  P1 Act:    5   P2 Attend:    2   P3 Track*:    0   P4 Track:    2
  KEV: 5 (4 ransomware) · actionable now (P1+P2): 7 (77.8% of queue)
```

See [`examples/sample_report.md`](examples/sample_report.md) and
[`examples/sample_report.html`](examples/sample_report.html) for full rendered
output from the synthetic sample scan.

> The bundled sample is deliberately dense with famous exploited CVEs
> (Log4Shell, MOVEit, BlueKeep, EternalBlue) so it exercises every code path —
> hence the unrealistically high "77.8% actionable." On a real scan the ratio
> inverts: the tool's value is turning a few thousand findings into a
> single-digit **P1** list.

## Quick start

```
pip install -r requirements.txt

# First run fetches + caches the KEV feed and EPSS scores:
prioritize scan.csv --assets assets.yml --out report.md

# Air-gapped / CI: reuse the cache, never touch the network:
prioritize scan.csv --assets assets.yml --offline --json out.json
```

Supported inputs: OpenVAS/Greenbone CSV (primary), OpenVAS GMP XML, and Nessus
`.nessus` XML (secondary). Format is auto-detected; override with `--format`.

## Security decisions & trade-offs

*The most important section.*

- **OpenVAS/Greenbone is the primary input, not Nessus** — even though Nessus is
the scanner in production at the day job. The published tool must be
reproducible by anyone without a Tenable license, so the demo data and default
path are open-source-scanner-based. The Nessus parser exists as a secondary
path because ingesting the real production export is operationally useful; it
is simply not what the project is *built on*.
- **KEV and EPSS are separate signals, not blended.** EPSS lags very-fresh
exploitation; KEV is the authoritative "exploited in the wild" flag. Folding
them into one score would let a moderate EPSS mask a KEV hit. KEV wins first,
always.
- **Business context beats CVSS.** A CVSS 9.8 on an isolated, patch-less imaging
appliance is a lower priority than a CVSS 7.4 on the internet-facing patient
portal. Prioritization without asset context is just re-sorting CVSS.
- **Past-due KEV dates are handled honestly.** Many KEV entries are years past
their original CISA due date. Rather than emit a negative SLA, the tool keeps
the item on the policy SLA from *today* and flags it **overdue**.
- **Read-only by design.** No auto-patching, no ticket creation, no endpoint
actions. The output is a decision artifact a human acts on. This is a
deliberate safety boundary, not a missing feature.
- **Accepted trade-off:** the "Automatable" SSVC dimension is only weakly
inferable from a scanner export (no CVSS vector in OpenVAS CSV), so the tail
triage leans on exposure and impact instead. Documented in
[`docs/decision-logic.md`](docs/decision-logic.md).

## Testing

```
pip install -r requirements-dev.txt
pytest
```

The full suite runs **offline** against synthetic KEV/EPSS fixtures — no test
touches `api.first.org` or `cisa.gov`. Coverage spans parsing (all three
formats, multi-CVE cells, no-CVE findings), asset matching (exact IP, CIDR,
hostname glob, precedence), the decision engine (every tier and SSVC branch,
plus the past-due-KEV edge case), and an end-to-end pipeline run with report
rendering.

To validate the **live** feeds against the current upstream schema (the one
thing the offline suite deliberately can't check), run the smoke test — it
drives the real KEV/EPSS client code over the network and reports a clear
pass/fail:

```
python scripts/live_smoke_test.py
```

## Known limitations

- EPSS coverage is not universal; CVEs the model has never scored are treated as
low-likelihood (and cached as such to avoid re-querying).
- SSVC "Automatable" is approximated from exposure rather than parsed from a
CVSS vector (see trade-offs above).
- The tool prioritizes; it does not verify a fix landed. Close-the-loop
validation belongs to the scanner's next run.
- Default SLAs are a small-clinic starting point, not a mandate — tune `Policy`
to your environment.

## Roadmap

- Optional CVSS-vector parsing (from Nessus/OpenVAS XML) to compute a real
SSVC "Automatable" value.
- KEV feed diffing to alert on newly-added CVEs that match existing findings.
- Ticketing hooks (open a P1 issue per Act item) behind a human-approval gate.
- SARIF output for CI ingestion.

---

**Used by:** This repository serves as the reference clean-pass consumer for
[`secure-pipeline`](https://github.com/rdx0120/secure-pipeline), a reusable
CI/CD security pipeline. It is the healthy repository the pipeline runs against
to demonstrate a clean pass, contrasted with a deliberately reduced-coverage
repository (`YARAdec`) that trips the pipeline's coverage gate.

**Data sources:** [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [FIRST EPSS](https://www.first.org/epss/). All sample data in this repo is
synthetic; no real host, network, or organizational data is included.
