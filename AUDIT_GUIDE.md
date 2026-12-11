# Auditing Tainlock in one hour

The reading order for a first-time reviewer — a security engineer, an
acquirer's counsel, or a contributor deciding whether the project's claims
survive contact. Every artifact below already exists; this guide only orders
them so diligence takes an hour, not a week of discovering which document
answers what. It adds no claims of its own.

One framing note before the clock starts: Tainlock's posture is that **honest
limits outrank bold claims**. You will find "known gap", "detection, not
prevention", and "assumption, could be false" throughout. That is the design
working, not the design failing — weigh what is claimed, not what a README
would usually imply.

## The hour

**1. [`REGISTER.md`](REGISTER.md) — 10 min.** The DEFENDED / MITIGATED /
KNOWN-GAP register: what Tainlock stops, what it only degrades, what it
explicitly does not stop, each row naming its control and its test. Its gap
list cannot silently go stale — `RegisterFreshnessTests` fails CI if a
`knownGap` corpus case or a not-fully-defended egress case is missing from it.

**2. [`ASSUMPTIONS.md`](ASSUMPTIONS.md) — 10 min.** The assumptions ledger:
everything that must be true *outside* the library for a guarantee to hold,
each phrased so it could be false, with the failure direction and the
compensating control — or the honest "none". Read before the threat model:
a guarantee is only as good as the assumptions under it.

**3. [`THREAT_MODEL.md`](THREAT_MODEL.md) — 10 min.** Per-layer guarantees
and their limits. Cross-check any row against the register and the ledger;
the three are kept consistent by the same-commit rules in
[`CONTRIBUTING.md`](CONTRIBUTING.md#same-commit-rules).

**4. [`SPEC.md`](SPEC.md) — 10 min.** The model itself: trust levels,
capabilities, dispositions, strictest-wins, fail-closed, and the versioned
`PolicyDocument` wire format. This is what an independent implementation
would conform to — judge whether the *model* is sound separately from
whether this *implementation* is.

**5. [`SCORECARD.md`](SCORECARD.md) + [`BENCHMARK.md`](BENCHMARK.md) — 5 min.**
The measured posture: generated artifacts, produced by replaying the
adversarial corpus through the real engine, with known gaps printed before
any score. Mappings to external taxonomies (OWASP, ATLAS, NIST) are
mappings, never external-benchmark scores — [`BENCHMARK.md`](BENCHMARK.md)
explains why a library cannot honestly be scored by agent benchmarks.

**6. [`BREAKING.md`](BREAKING.md) + the harness — 10 min.** The standing
invitation to falsify the four break claims:

```bash
swift run TainlockBreakMe        # oracles judge what the app DID, not what the gate said
swift run TainlockDemo           # the headline attack, ground truth read from a socket
```

Both harnesses run their own `selftest` against a deliberately defeated gate —
an oracle nobody has watched fire is a claim, not a check.

**7. Reproduce one published number — 5 min.**

```bash
Scripts/reproduce-benchmark.sh   # replays the corpus, regenerates SCORECARD.md +
                                 # BENCHMARK.md, renders twice and byte-compares
```

If the committed artifacts and your regeneration disagree, that is a CI-caught
defect — report it.

## If you have a second hour

- [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md) — the zero-third-party runtime TCB as a
  machine-enforced property, signed releases, SBOM; then verify a release end
  to end with [`VERIFYING.md`](VERIFYING.md).
- [`COMPLIANCE.md`](COMPLIANCE.md) — control mappings (OWASP LLM Top 10,
  Agentic 2026, NIST AI RMF / SP 800-53, SAIF, EU AI Act) with an explicit
  honest-gaps section.
- [`PLATFORM_ASSUMPTIONS.md`](PLATFORM_ASSUMPTIONS.md) — every Apple platform
  behavior the code leans on, classified DOCUMENTED / FORUM-SOURCED /
  INFERRED with degradation-if-wrong.
- [`AUDIT_HISTORY.md`](AUDIT_HISTORY.md) — every defect the project's own
  review passes found, with its fixing commit, the test that pins it and its
  status today. The passes were AI-assisted self-reviews directed by the
  maintainer, not an independent audit, and the file says so first.
- [`SECURITY.md`](SECURITY.md) — the disclosure→corpus workflow: a reported
  bypass lands as a *failing* corpus case first, and the fix is what flips it.
- Governance and IP: [`GOVERNANCE.md`](GOVERNANCE.md) (single-maintainer
  reality, licensing rationale), [`RELEASING.md`](RELEASING.md),
  [`TRADEMARK.md`](TRADEMARK.md), [`CONTRIBUTING.md`](CONTRIBUTING.md) (DCO).

## What this guide cannot show you

Hosting-platform settings (branch protection), the maintainer's key hygiene,
and anything on-device-only are not verifiable from a checkout;
[`GOVERNANCE.md`](GOVERNANCE.md) and [`ASSUMPTIONS.md`](ASSUMPTIONS.md) state
those as required configuration and standing assumptions respectively, which
is the honest ceiling of what a repository can prove about itself.
