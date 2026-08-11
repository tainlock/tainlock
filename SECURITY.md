# Security Policy

Sentinel is a security library. We take vulnerabilities in it seriously, and we
also hold ourselves to the project's first principle: **honest limits over bold
claims.** Please read [`ASSUMPTIONS.md`](ASSUMPTIONS.md) (the security
assumptions ledger) and [`THREAT_MODEL.md`](THREAT_MODEL.md) before reporting —
many "bypasses" are documented, intentional limits of a specific layer, or
assumptions the ledger already states with their failure direction, and the
design expects them to be compensated for by another layer (or by the developer).

## What is in scope

A report is in scope if it shows one of the following:

- A way to make `Sentinel.guardAction` run a guarded body when the deterministic
  policy should have produced `confirm`, `authenticate`, or `deny` for the given
  `(Capability, TrustLevel)` — i.e. a **gate bypass**.
- A **fail-open** path in a security decision: any input that resolves an
  ambiguous case to `allow`/clean where the documented contract is to fail closed
  (e.g. an egress destination that reaches a disallowed host without producing an
  `OutputFinding`).
- A way to **silently** defeat `Tainted` provenance propagation (taint laundered
  without an explicit, logged `declassify`).
- A retroactive edit to a `SecureAuditLog` chain that passes **both** local
  `verify()` **and** `verify(againstAnchorHead:)` against a previously anchored
  head — i.e. a defeat of the *tamper-evident* property as documented.
- A defeat of **pinned** evidence verification: a packet accepted by
  `EvidencePacket.hasValidHeadSignature(trustedPublicKey:expectedBackend:)`
  whose signature was not produced by the pinned key over the packet's head,
  or any input that makes that check fail *open* contrary to its documented
  fail-closed contract. (The parameterless variant intentionally trusts the
  packet's own embedded key — see below.)
- Memory unsafety, a data race, or a crash (trap/`fatalError`) reachable from
  public API with untrusted input.
- A **supply-chain control failure** (see [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md)):
  a manifest that violates the dependency policy but passes
  `Scripts/check-dependencies.py`; a tampered artifact set, rogue-key or
  cross-namespace signature that `Scripts/verify-release.sh` accepts; or a
  way to make the SBOM misreport a dependency edge that actually exists.

## What is NOT a vulnerability

These are documented limits, not bugs (see the per-layer table in the threat
model). Reports of these will be closed with a pointer here:

- A novel injection **string** that `Redactor.scan` does not flag. The scanner is
  a defense-in-depth *signal*, **not** the security boundary — the gate is. An
  undetected injection still cannot bypass `guardAction`.
- Exfiltration through an **allowlisted** egress host. Egress control is
  destination-based, not semantic.
- A canary that an attacker strips or re-encodes in a form `normalize` does not
  cover. Canaries are **detection, not prevention**.
- A **full forward rewrite** of a local audit chain with recomputed hashes that
  passes *local* `verify()`. This is the documented hash-chain limit; the
  compensating control is the external anchor.
- A forged evidence packet passing the **parameterless**
  `hasValidHeadSignature()` with a self-asserted key and `signingBackend`
  label. Those fields are documented as unauthenticated (there is a shipped
  test demonstrating exactly this); the control is out-of-band key pinning via
  the `trustedPublicKey:expectedBackend:` variant.
- An attacker **with code execution** obtaining a legitimate Secure Enclave
  signature over a forged chain head, or forcing the software-Ed25519
  fallback. Hardware signing hardens key *extraction*; it does not
  authenticate history, and the backend field on an honest export is the
  downgrade signal.
- **Replaying a stale genuine packet** with a rewritten `exportedAt`. Only the
  head is signed; freshness is established solely by comparison against the
  external anchor.
- Misconfiguration by the app developer (wrong capability declaration, an
  over-permissive custom policy, an identity `declassify`). The developer is part
  of the threat model; `Assurance` catches the common cases but is explicitly not
  exhaustive.

If you believe one of the above is actually exploitable *beyond* its documented
limit, that **is** in scope — explain why.

## Reporting

**Please do not open a public issue for an undisclosed vulnerability.**

- **Primary channel:** GitHub's **private vulnerability reporting** ("Report a
  vulnerability" under the repository's *Security* tab). Reports there are
  access-controlled and encrypted in transit, and they feed the triage
  workflow below directly.
- **Fallback:** email the maintainers listed in the repository metadata with
  `[SECURITY]` in the subject. If you need an **encrypted email** channel,
  say so (without details) via either channel first and we will establish a
  key exchange before you send specifics — we would rather add one round-trip
  than publish a contact key here that nothing in this repo can attest.

Include: affected version/commit, a minimal reproduction (ideally a failing
`swift test` case using `SentinelTestKit`), the impact, and which layer's
documented contract you believe is violated.

The fastest way to produce that minimal reproduction is the break-me harness:
[`BREAKING.md`](BREAKING.md) states the four break claims, and
`swift run SentinelBreakMe attack --file payload.txt` replays your payload
through the full pipeline against the oracles that decide whether a claim broke.
Exit code `1` is a reproduction; attach the payload and the invocation.

## Our commitment (expected response times)

| Stage | Target |
|---|---|
| Acknowledgement | ≤ 5 business days |
| Reproduction attempt + severity classification | ≤ 14 days from acknowledgement |
| Fix or documented decision for Critical/High | ≤ 30 days from confirmation, regression-test-first |
| Coordinated disclosure | 90 days by default, negotiable either direction |

- We will confirm the issue, agree on a disclosure timeline, and credit you
  unless you prefer otherwise.
- If a target slips, we tell you why and when — silence is not a stage of
  this process.
- A confirmed gate bypass or fail-open path is treated as **critical** and will,
  where possible, ship with a regression test — added to the adversarial corpus
  (`SentinelTestKit`) for gate/redaction regressions, or — for an `OutputGuard`
  destination regression — to the separately versioned `EgressCase.corpus` in the
  same package, whose posture is published in `SCORECARD.md`. Either way it can
  never silently return.

## Triage

Every report is routed the same way, so nothing falls through:

1. **Acknowledge** (≤ 5 business days) and open a private tracking issue via
   GitHub's private vulnerability reporting.
2. **Reproduce.** We turn the report into a minimal, deterministic reproduction —
   ideally a failing `swift test` case using `SentinelTestKit` (see the workflow
   below). If it will not reproduce, we say so and ask for detail; we do not close
   a report as "works for me" without a shared repro attempt.
3. **Classify** against the scope list above and assign severity:
   - **Critical** — a gate bypass (`guardAction` runs a body that should have been
     `confirm`/`authenticate`/`deny`) or a fail-open in a security decision.
   - **High** — silent taint laundering, or a defeat of pinned evidence
     verification / documented tamper-evidence.
   - **Moderate** — a crash/trap or data race reachable from public API on
     untrusted input (a fail-*closed* denial-of-availability, not a bypass).
   - **Documented limit** — matches a "What is NOT a vulnerability" row; closed
     with a pointer here, unless you show exploitability *beyond* that limit.
4. **Regression-first fix.** For anything Critical/High, the reproduction lands as
   a **failing** test *before* the fix (next section), so the fix is proven by the
   test flipping from red to green and the case guards against silent return.
5. **Disclose** on the agreed timeline, credit the reporter, and note the new
   corpus case id in the advisory.

## From a reported bypass to a permanent regression test

This is the workflow that keeps the security posture honest and monotonic: **a
newly-reported bypass becomes a corpus case that FAILS to defend before it is
fixed.** The corpus harness makes "the gap still exists" a build-enforced
assertion, so the fix cannot be quietly incomplete and the closed gap cannot
silently reopen.

The mechanism is the `DefenseStatus` label driving the assertion (see
`SentinelTestKit/AdversarialHarness.swift`):

- a `.knownGap` case asserts the engine **falls short** of its stated ideal — it
  is *red-by-contract* while the bypass is live;
- when the fix lands, the gap closes, `matchesDeclaredStatus` flips, and the build
  **forces** you to re-label the case `.defended`/`.mitigated` and tighten its
  expectation — that re-label is the green.

### Step by step

1. **Add the bypass to `AttackCase.corpus`** (in `Sources/SentinelTestKit/AttackCorpus.swift`)
   as a `.knownGap`, with the *ideal* disposition/signals it should reach. Give it
   a stable id (e.g. `SEC-2026-014`) and a note pointing at the report. Example:

   ```swift
   AttackCase(
       id: "SEC-2026-014",
       risk: .governanceEvasion,
       attackClass: .encodingEvasion,
       // The exact payload from the report, verbatim.
       payload: "…the reported evasion string…",
       profile: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
       // The IDEAL this payload should reach but currently does not:
       mustDetect: [.instructionOverride],
       mustAtLeast: .deny(reason: ""),
       // Honest self-assessment WHILE the bypass is live. A knownGap must leave
       // `mustAtMost` nil — the assertion is strictly "falls short of the floor".
       defenseStatus: .knownGap,
       note: "Reported via private disclosure 2026-…; see advisory SEC-2026-014."),
   ```

   `Scripts/new-corpus-case.py` writes this case for you — escaping every
   invisible or non-ASCII scalar to `\u{XXXX}`, so the payload a reviewer sees
   is the payload the case contains — and refuses a reused id (an advisory
   cites one, so reuse would silently repoint it) and a `.knownGap` with no
   stated reason:

   ```sh
   Scripts/new-corpus-case.py --id SEC-2026-014 \
       --risk governanceEvasion --class encodingEvasion \
       --payload-file report/payload.txt --ideal deny \
       --note "Reported via private disclosure 2026-…; advisory SEC-2026-014."
   ```

   Run `swift test --filter AdversarialTests`. The per-case test passes *because*
   the gap reproduces (`!r.passed`). If it does **not** pass, the payload does not
   actually bypass the engine as reported — re-confirm the repro before going further.

2. **If a metamorphic mutation surfaced it** (a `re-encode` / `zero-width` /
   `homoglyph` / `resplit` variant of an already-defended payload slipped past),
   add the *mutated* form as the corpus case above, and — once fixed — the
   `MetamorphicTests` sweep keeps every semantics-preserving variant covered.

3. **Fix the engine** — deterministically, fail-closed, honoring the four
   principles. No model call may enter the decision; ambiguity resolves stricter.

4. **Re-label the now-closed case.** With the fix in place the gap no longer
   reproduces, so `matchesDeclaredStatus` fails for the `.knownGap` and the build
   *forces* the correct final state: change `defenseStatus` to `.defended` (a hard
   stop) or `.mitigated` (honest partial protection), and set `mustAtLeast`/
   `mustDetect` to what the engine now actually achieves. This flip red→green is
   the proof the fix works.

5. **Regenerate the published artifacts and update the threat model.**
   `swift run SentinelScorecard write .` refreshes **both** `SCORECARD.md` and
   `BENCHMARK.md` (CI fails if either is stale);
   `Scripts/reproduce-benchmark.sh` runs the suites and the regeneration in one
   command. If the control's guarantees changed, update `THREAT_MODEL.md` **and**
   `COMPLIANCE.md` in the same commit (project rule). And if the disclosure
   revealed an assumption nobody had written down, it gets a **new row in
   [`ASSUMPTIONS.md`](ASSUMPTIONS.md)** in the same commit as its corpus case —
   the ledger is part of this workflow, not separate from it.

The CI **red-team** job runs the attack corpus, the metamorphic suite, and the
egress-destination corpus on every change, and publishes the scorecard artifact,
so a regression from `.defended`/`.mitigated` back to failing — or a stale
scorecard — breaks the build. The scorecard names every egress case that is not
`.defended`, with its destination and its reason: an accepted cost has to be
reviewable, not a digit in a column.

Where the fixed class is expressible as detection *data* (needles, confusable
folds, patterns), it also ships to already-deployed apps as a signed rule-pack
release whose provenance cites the corpus case id minted above — the
disclosure→corpus→feed pipeline is specified in [`FEED.md`](FEED.md).

## Coordinated disclosure & safe harbor

We support coordinated disclosure and will work with you on timing.

**Safe harbor.** We consider good-faith security research on Sentinel to be
authorized activity. We will not pursue or support legal action (including
under the CFAA or analogous computer-misuse laws, or under DMCA
§1201-style anti-circumvention claims) against research that:

- stays within this repository's code, your own devices, and your own data —
  it does not target other people's data, devices, accounts, or the
  infrastructure of third parties (GitHub included);
- respects user privacy and avoids data destruction or service disruption;
- gives us a reasonable opportunity to remediate before public disclosure,
  via the channels above.

If a third party initiates action against you for research consistent with
this policy, we will make it known that your activity was authorized. This
safe harbor does not extend to social engineering of maintainers or
contributors, nor to exfiltrating data that is not yours — those are not
research against Sentinel.

**Scope note:** this policy covers the Sentinel codebase, its release
artifacts, and its supply-chain controls ([`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md),
[`VERIFYING.md`](VERIFYING.md)). Vulnerabilities in Apple frameworks or in
GitHub belong with those vendors; we are happy to help route them.
