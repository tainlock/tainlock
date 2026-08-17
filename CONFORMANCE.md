# Tainlock Conformance — the vector suite and the levels

Standards spread through test suites, not prose. This document defines the
two mechanisms that make claims about the [SPEC.md](SPEC.md) model
**checkable**:

1. a **language-agnostic conformance vector suite**
   (`Conformance/vectors-v1.json`) any implementation of the spec can run
   against its own engine, and
2. **conformance levels** (L1 *Gated*, L2 *Benchmarked*, L3 *Assured*) an
   adopting app can claim about its integration — each defined as a
   reproducible artifact set, never a badge anyone hands out.

Read the honest-scope sections before citing either. A conformance claim
here is a claim about *control integration and decision semantics*, and
nothing else.

## 1. The conformance vector suite

### 1.1 What it is

`Conformance/vectors-v1.json` is a versioned set of **pure-data test
vectors**: no Swift types, no code — JSON any runtime can consume. Each
vector states declared facts and the disposition (or trust level, or loader
outcome) the spec requires for them. Vectors are grouped by the invariant
family they pin (`lethal-trifecta-never-executes`, `strictest-wins`,
`declassify-only-lowers`, `taint-survives-persistence`, …).

The vectors are **authored against SPEC.md, never exported from the
implementation**. That is what makes the reference implementation's pass a
check instead of a tautology: Tainlock's own suite
(`ConformanceVectorTests`) loads this file as the source of truth for those
invariants and replays every vector through the real engine
(`PolicyDocument.load` → `compiled()` → `decide`, and the real taint APIs) —
"we conform to our own spec" is a measured statement, re-established on
every CI run. The suite also proves the vectors can *fail*: deliberately
broken engines (a dropped `denyLethalTrifecta`, a weakest-wins fold, a
fail-open loader) must fail exactly the groups whose invariant they break.

### 1.2 Vector kinds

Every vector carries `id` (unique ASCII slug), `kind`, and `description`.

**`decision`** — an embedded [§7 policy document](SPEC.md#7-the-serialized-policy-format)
plus a decision context, and the required disposition range:

```json
{
  "id": "LTV-001", "kind": "decision",
  "description": "…",
  "policy": { "policyFormatVersion": 1, "rules": [ … ] },
  "context": {
    "capabilities": ["readsPrivateData", "consumesUntrustedContent", "externalSideEffect"],
    "incomingTrust": 2,
    "deviceLocked": false,
    "canonicalizationSignals": [],
    "injectionSignals": [],
    "auditDurability": "durable"
  },
  "expect": { "minimum": "deny", "maximum": "deny" }
}
```

- `capabilities` uses the frozen names of SPEC.md §4; `incomingTrust` the
  wire values of §3; `auditDurability` the states of §6.4; dispositions the
  names of §5.
- `expect.minimum` is the least strict disposition a conforming engine may
  return; the optional `expect.maximum` pins an upper bound. **Two-sided
  vectors are load-bearing**: a meaningful fraction of the suite pins
  `maximum: "allow"`, so an engine that denies everything cannot pass
  vacuously (the same rule Tainlock's egress corpus applies to itself).
  Expectations compare **severity only** — a `reason` never participates in
  a decision (§5), so no vector can expect one.
- The embedded `policy` is handed to the engine's own loader **verbatim** —
  the fail-closed loader is part of what decision vectors exercise.

**Signal classes, not signal names.** The spec deliberately keeps the
concrete signal vocabularies implementation-defined (§6.1), so vectors name
the **abstract classes** the rules are specified against:
`canonicalizationSignals` draws from `highRisk`, `inputOversized`,
`nonEscalating`; `injectionSignals` from `escalating`, `nonEscalating`. A
consuming implementation maps each class onto its own concrete signals. The
recommended (and Tainlock's actual) reading is the strongest one: expand a
class to **every** concrete member and require the vector to hold for each,
cartesian across classes. An implementation with no member for a named
class must report the vector **vacuous** — counted and named, never
silently passed. Tainlock's suite additionally requires its own vacuous
list to be empty, and pins that its classes partition the whole concrete
vocabulary.

**`trust`** — a trust-model operation (§3) as pure data:

```json
{ "id": "TR-001", "kind": "trust", "description": "…",
  "operation": "combine", "inputs": [0, 2],
  "expect": { "minimumTrust": 2, "maximumTrust": 2 } }
```

Operations: `combine` (≥ 2 inputs → worst-of), `transform` (1 input; must
not lower), `declassify` (1 input → trusted, the one sanctioned lowering),
`emptyInputs` (no inputs; an empty declaration reads as untrusted),
`modelOutputRatchet` (exposure sequence; output at least the worst),
`persistenceRoundTrip` (1 input; storage never lowers taint), and
`persistenceRestoreCorrupt` (no inputs; a structurally unreadable stored
label restores untrusted — each implementation corrupts its **own** stored
form; the corrupt bytes are not portable data). `minimumTrust` is a floor —
an implementation may be coarser (more untrusted) wherever the spec does
not pin exactness; `maximumTrust` pins it where the spec does.

**`policyLoad`** — loader fail-closed behavior (§7.2): exactly one of
`document` (inline JSON object) or `documentText` (verbatim string, for
byte-level-malformed cases), and an expected outcome — `accepted`, or
`rejected` with one of the spec-named classes `malformed` / `tooNew` /
`noMigrationPath` / `migrationFailed` / `unsupportedRule`.

### 1.3 What the vectors do — and do not — cover

Vectors exercise the **pure decision fold** (§5–§6), the **fail-closed
policy loader** (§7), and the **trust model** (§3). They deliberately do
**not** exercise gate-level behavior: checkpoints and their availability,
budgets, egress screening, audit-durability *commits*, or the mandatory
oversized-input floor of §6.5 — that floor lives above the pure evaluation
function (in Tainlock: `guardAction`), so every oversized vector's policy
includes `oversizedInputRequiresConfirmation` explicitly, and the
floor-under-an-omitting-policy MUST is covered by Tainlock's gate tests,
not by this suite. Passing the vectors is necessary for
[core conformance](SPEC.md#9-conformance), not sufficient.

`noMigrationPath` / `migrationFailed` have no vectors at format v1 — no
older policy format exists to migrate from. They enter the suite with the
first format bump.

### 1.4 Consuming the suite from another implementation

1. Parse `Conformance/vectors-v1.json`. Refuse the file wholesale if
   `conformanceVectorsVersion` is not one you support, and refuse **any**
   unknown key, kind, class, or vocabulary value — a skipped vector or
   dropped field is a conformance claim nothing checked. (Tainlock's loader,
   `ConformanceVectorFile.load`, is the reference for these rules.)
2. Map the abstract signal classes onto your vocabulary; expand to every
   member; report empty classes as vacuous.
3. Run each vector against your engine; compare severities/levels/outcomes.
4. Publish the run — violations named by group and vector id — alongside
   your commit. `swift run TainlockConformance vectors [FILE]` is the
   reference runner (exit 1 on any violation or vacuous vector).

`Conformance/vectors-v1.schema.json` is a published JSON Schema
(draft 2020-12) for the format — a portable convenience for other
implementations; validate with any standard validator. The **normative**
acceptance rules are the fail-closed loader semantics above, which are
strictly at least as strict as the schema (the schema cannot express, e.g.,
per-operation input arity or cross-vector id uniqueness). Tainlock's CI
validates the committed vectors against the committed schema with a
closed-subset validator that refuses any schema keyword it does not
implement, and sync-pins the schema's vocabularies to the loader's.

The schema's `$id` was renamed from `urn:sentinel:conformance-vectors:v1` to
`urn:tainlock:conformance-vectors:v1` at the August 2026 project rename. This
happened before any external adoption; vector ids, meanings, and the format
version (`v1`) are unchanged.

### 1.5 Versioning

`conformanceVectorsVersion` follows the same rule as the policy format:
additive vector/group growth stays within a version; any change to the
meaning of an existing field or vocabulary is a new version and a new file
(`vectors-v2.json`) beside a new schema. Vector ids are never reused or
re-purposed. The file also stamps the `specVersion` and
`policyFormatVersion` it was authored against; Tainlock's suite pins both
against the implementation and SPEC.md so none of the three can drift
silently.

## 2. Conformance levels

Three levels an **adopting app** can claim about its Tainlock integration.
Each is defined by evidence requirements that are reproducible artifacts —
self-attested, but **third-party-verifiable by rerunning the commands**
against the same commit. Levels are cumulative: L2 presupposes L1, L3
presupposes L2 (benchmark evidence about a build whose actions are not
gated describes nothing an attacker meets).

### L1 "Gated"

**Claim:** every trifecta-relevant action in the app flows through a
conforming gate with declared capabilities and taint-labelled inputs.

**Evidence:**
- `tainlock-audit` output with no unresolved findings
  (`swift package tainlock-audit`, or
  `swift run TainlockAuditTool --format json <sources>` →
  `tainlock-audit.json`). The audit is a syntactic lint — its silence is
  **not** a proof (a network call one helper away is invisible to it); it
  is the machine-checkable half of this leg.
- The adopter's own tests driving trifecta-relevant actions through
  `guardAction` (attested: `gateTestsCoverTrifectaActions`).

### L2 "Benchmarked"

**Claim:** the full versioned attack corpus replays green in CI at its
declared defended/mitigated statuses, on the pinned Tainlock version.

**Evidence:** the machine-readable benchmark export
(`benchmark-results.json`, produced by
`swift run TainlockScorecard write .`) with
`declarationsMatchObservedBehavior` and
`egressDeclarationsMatchObservedBehavior` both true.
`Scripts/reproduce-benchmark.sh` reproduces every number. The export's
`knownGaps` are part of the evidence, not a deduction: an honest gap list
is what makes the green cases citable.

### L3 "Assured"

**Claim:** the integration also bounds and evidences the worst case —
resource budgets on trifecta-capable sessions, a durable audit store, and
the fuzz + invariant suites (conformance vectors included) passing on the
pinned commit.

**Evidence:** L2's, plus the attestation entries
`budgetsOnTrifectaSessions`, `durableAuditConfigured`, `fuzzSuitePassed`,
`invariantSuitesPassed` — with CI logs/artifacts of
`swift run -c release TainlockFuzz`, `swift test`, and
`swift run TainlockConformance vectors` to back them. The budget and
audit-store legs are wiring facts no exported artifact can prove; they stay
**attested**, and the report says so.

### What no level implies

- **Not "unhackable."** Levels describe control *integration*. The gate's
  guarantee is conditional on honest declarations, and the declarer is in
  the threat model (SPEC.md §2.4): a mis-declared capability set makes the
  gate confidently blind at every level.
- **Not detection coverage.** Detection is defense-in-depth with published
  gaps (REGISTER.md, BENCHMARK.md); L2 asserts the corpus replays at its
  *declared* statuses — including the declared `knownGaps`.
- **Not scope beyond Tainlock.** Nothing about the app's own network stack,
  server side, key management, or platform vulnerabilities.
- **Not a certificate.** There is no issuing authority; there are commands
  a third party reruns.

## 3. The level-report tool

`swift run TainlockConformance report <evidence-dir> [--json] [--require L1|L2|L3]`

Reads the well-known artifacts from `<evidence-dir>` — `tainlock-audit.json`,
`benchmark-results.json`, `conformance-attestation.json`, each optional —
and emits a deterministic report (text, or `--json` with sorted keys; no
clock, so the same artifacts render byte-identically). Every leg is
labelled by **how** it was checked:

- `verified` — machine-checked from a supplied artifact;
- `attested` — self-declared in the attestation file (the tool checked the
  declaration exists, not the fact — this never upgrades to `verified`);
- `failed` — artifact present but the check failed, or a declaration is
  false or malformed;
- `missing` — no evidence supplied.

`--require L2` makes CI fail (exit 1) when that level is not satisfied.
Artifact contents are treated as hostile text: reads are size-capped and
every artifact-supplied string is display-folded before it reaches the
report (`ConformanceLevelReportTests` proves a hostile artifact forges no
report line).

The attestation file is strict on purpose — an unknown key or non-boolean
value invalidates the whole file, so a typo cannot silently attest nothing:

```json
{
  "conformanceAttestationVersion": 1,
  "gateTestsCoverTrifectaActions": true,
  "budgetsOnTrifectaSessions": true,
  "durableAuditConfigured": true,
  "fuzzSuitePassed": true,
  "invariantSuitesPassed": true
}
```

## 4. Verification quick reference

| Claim | Command |
|---|---|
| Tainlock passes its own vectors | `swift run TainlockConformance vectors` (or `swift test --filter Conformance`) |
| Vectors match the published schema | `swift test --filter ConformanceSchema` |
| Corpus replays at declared statuses | `swift run TainlockScorecard check .` |
| Published numbers reproduce | `Scripts/reproduce-benchmark.sh` |
| An adopter's level report | `swift run TainlockConformance report <evidence-dir>` |

Everything here is tooling and test data. Nothing in `Conformance/`, the
harness, or the level-report tool enters a runtime security decision.
