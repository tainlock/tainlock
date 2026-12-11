# Contributing to Tainlock

Thank you for considering a contribution. Tainlock is a **security** library whose
value is its conservatism, so contributions are held to an unusually strict bar.
Please read this whole file and [`ARCHITECTURE.md`](ARCHITECTURE.md) before opening a PR.

## The four non-negotiable principles

Every change is judged against these. A change that violates one will be rejected
regardless of how useful it seems.

1. **Deterministic security path.** No LLM/model inference may ever enter a
   security decision. Policy evaluation, redaction, output guarding, taint
   propagation, and gating are plain Swift. If a feature seems to need a model
   call to decide, it does not — open an issue to discuss instead.
2. **Honest limits over bold claims.** Every control documents what it does *not*
   guarantee. Never upgrade "tamper-evident" to "tamper-proof," "detection" to
   "prevention," or "defense-in-depth" to "bulletproof."
3. **Fail closed.** Any ambiguity in a security decision resolves to the stricter
   disposition. The strictest matching rule wins.
4. **The developer is part of the threat model.** The gate trusts the
   capabilities and trust levels the developer declares; wrong declarations make
   it confidently blind. Treat misconfiguration as a first-class failure mode.

The full text of each principle, with the reasoning behind it, is in
[ARCHITECTURE.md](ARCHITECTURE.md#the-four-non-negotiable-principles).

## Build & test

Toolchains, platforms and what each CI lane compiles are in
[ARCHITECTURE.md](ARCHITECTURE.md#toolchain--platform). For coverage work on
security-critical paths, add `--enable-code-coverage` to `swift test`.

```bash
swift build
swift test
# The iOS Simulator slice. `swift build` compiles for the macOS HOST only, so
# an API the iOS SDK lacks (`Process`, P56b) passes both lines above and
# fails CI's `platform-slices` and `build-test-xcode27` jobs. Run it under
# BOTH toolchains (DEVELOPER_DIR per command); "verified" includes this row.
xcodebuild -scheme Tainlock-Package -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath /tmp/dd-ios build
# The enforced performance budget (CI runs this as the performance-budget job).
# Debug-build timings are meaningless; enforcement requires -c release:
TAINLOCK_BENCHMARK_ENFORCE=1 swift test -c release --filter PerformanceBudgetTests
```

Performance is a guarded property: the hot path (canonicalize → scan/redact →
policy → egress → gate) has CI-enforced per-stage budgets. A change that slows
a stage past its budget fails CI; a fast path is acceptable ONLY when skipping
is exact by construction — a property of the CONTENT (pure-ASCII identity) or
of code-owned configuration (tier-skip under a kinds filter). A skip keyed on
a developer-declared trust label is NOT acceptable: the label is the one input
Principle 4 says can be wrong, and a mislabel must never silently disable
scanning (the trusted-verbatim `Redactor` fast path was removed for exactly
this; FastPathTests pins the regression test that must never be removed).
Every remaining skip needs an adversarial test proving neither hostile content
nor a hostile/mistaken label can reach it (see FastPathTests). Never trade
correctness for speed.

## When adding or changing a control — required checklist

A PR that touches a security control **must** include all of the following, or it
will not be merged:

- [ ] No model call entered the security decision path (principle 1).
- [ ] A `///` docstring states what it guarantees AND what it does not (principle 2).
      If you change behavior, update the matching row in
      [`THREAT_MODEL.md`](THREAT_MODEL.md).
- [ ] Ambiguity resolves to the stricter outcome (principle 3).
- [ ] At least one **adversarial** test proves it fires under attack (not just a happy-path test).
      The test *fails before your change and passes after*. For evasion fixes,
      add the bypass to `AttackCase.corpus` (or a dedicated evasion suite) so
      it can never silently regress.
- [ ] Public API surface stayed minimal; new public symbols are intentional and documented.
      Justify each new `public` symbol in the PR description. "For
      convenience" is not a justification: smaller surface is more auditable.
- [ ] No force-unwraps (`!`) in non-test code.
      Nor `try!`, `as!`, or an unguarded array subscript; use proper error
      handling.
- [ ] Verified means all three rows on BOTH toolchains (26.x and 27.2): the
      warnings-as-errors build, the full suite, AND the iOS Simulator build
      (see Build & test). A macOS-only report is not "verified" — P56 shipped
      `Process` into an executable target because its table had no iOS row.
- [ ] If a claim and the code disagree, the code was made safer OR the claim was made humbler — and the maintainer was told which.
- [ ] **Does this land on a stage that carries an enforced budget** (the table
      in `PerformanceBudgetTests.swift`), and if so, what does that budget read
      NOW? Re-run `TAINLOCK_BENCHMARK_ENFORCE=1 swift test -c release --filter
      PerformanceBudgetTests`, record the new baseline in the stage's
      docstring, and re-measure on CI — the runner is 2.3–4.1× slower than a
      laptop and is the only machine the budgets are calibrated against.
      A **growth-ratio** test does not discharge this: linearity answers "is
      the cost linear in the attacker's input", never "did the constant factor
      eat the remaining margin". F-18 shipped a correct linearity test, moved
      the injection scan 3.6%, and left a budget that had no margin to give —
      discovered by a red build two commits later instead of by the commit that
      caused it (F-29).
- [ ] No new warnings under strict concurrency. Do not silence concurrency
      warnings with `@unchecked Sendable` / `nonisolated(unsafe)` unless
      genuinely justified and commented.

## Same-commit rules

These documents describe the same guarantees from different sides, so a
change that touches one must update the others **in the same commit**. The
reasoning behind each rule is in [ARCHITECTURE.md](ARCHITECTURE.md).

1. A change to a control's guarantees, limits or bypasses updates
   [`THREAT_MODEL.md`](THREAT_MODEL.md) **and** [`COMPLIANCE.md`](COMPLIANCE.md).
2. A change to the nesting or concurrency semantics is a change to a security
   guarantee: it updates both of the above.
3. New platform-touching code updates
   [`PLATFORM_ASSUMPTIONS.md`](PLATFORM_ASSUMPTIONS.md) and adds a
   generic-failure test.
4. A new SDK-shape claim lands with its `sdk-check` block, carrying the SDK
   version it was verified under.
5. A new dependency changes the manifest, the dependency guard's
   classification and [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md) together; a change
   to the dependency policy or the release process updates SUPPLY_CHAIN.md.
6. A change to the stable API or a frozen wire value updates
   [`API_STABILITY.md`](API_STABILITY.md) and `PublicAPIStabilityTests`.
7. A change to the model's semantics or the policy format updates
   [`SPEC.md`](SPEC.md).
8. A new `#if os(...)` or SDK-gated site is added to the COVERAGE table in
   `Scripts/check-conditional-coverage.py`.
9. A disclosure that reveals an assumption nobody had written down gets a new
   row in [`ASSUMPTIONS.md`](ASSUMPTIONS.md), in the same commit as its corpus
   case.

## Things we will specifically NOT accept

- Do not add a second LLM as an output/input classifier "to improve detection."
- Do not turn a tamper-*evident* mechanism into a claimed tamper-*proof* one.
- Do not broaden the public API for convenience; smaller surface = more
  auditable and more acquirable.
- Do not guess at iOS 26 SDK APIs you cannot verify compile — say so instead.
- Do not silence concurrency warnings with `@unchecked`/`nonisolated(unsafe)`
  unless genuinely justified and commented.

## Testing philosophy

`AppIntentsTesting` proves an intent does the right thing on good input.
`TainlockTestKit` proves it does **not** do the wrong thing on adversarial input.
The adversarial corpus is the most important test asset in the project — grow it,
keep it discriminating (cases must be able to *fail*), and give each case a
Tainlock agentic-risk category (`AgenticRisk`); the external OWASP/ATLAS/NIST
mapping is derived from it automatically — see [`BENCHMARK.md`](BENCHMARK.md).

Ongoing assurance is CI-enforced by a dedicated **red-team** job:

- **Corpus regression** — `AdversarialTests` replays the whole versioned corpus;
  a case slipping from `.defended`/`.mitigated` to failing breaks the build.
- **Metamorphic checks** — `MetamorphicTests` proves that semantics-preserving
  mutations of a payload (re-encode, add zero-width, swap a homoglyph, resplit
  tokens) never weaken a verdict. A mutation that slips past is a caught
  regression: add the mutated form as a corpus case.
- **Coverage scorecard** — `swift run TainlockScorecard write .` regenerates the
  committed [`SCORECARD.md`](SCORECARD.md) (per agentic risk category + attack class:
  defended/mitigated/knownGap) **and** the measured external-taxonomy view in
  [`BENCHMARK.md`](BENCHMARK.md). CI fails if either is stale, so the honest
  posture can never silently drift; their git history is the trend line.

When your change fixes a reported bypass, follow the **disclosure→corpus
workflow** in [`SECURITY.md`](SECURITY.md): the bypass lands as a *failing*
`.knownGap` case first, and the fix is what flips it green.

### Adding a corpus case

Use `Scripts/new-corpus-case.py` to write it rather than pasting a payload by
hand: it escapes every invisible or non-ASCII scalar to `\u{XXXX}` so a
reviewer sees exactly what the attack contains, and it refuses a reused id and
a `.knownGap` with no stated reason. Before committing, run
`Scripts/reproduce-benchmark.sh` — it replays the corpus, metamorphic, and
egress suites and regenerates every published artifact; CI fails on a stale
[`SCORECARD.md`](SCORECARD.md) or [`BENCHMARK.md`](BENCHMARK.md).

## Commit & PR style

- Small, focused, reviewable commits with imperative messages
  (`Harden egress URL parsing against userinfo@host`).
- One logical change per PR. Security fixes and refactors do not share a PR.
- Reference the issue/threat-model row your change affects.

## Reporting vulnerabilities

Do **not** use public issues or PRs to disclose an undisclosed vulnerability.
See [`SECURITY.md`](SECURITY.md).

## Provenance: Developer Certificate of Origin (DCO)

Every commit must carry a `Signed-off-by:` trailer certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org) — your
statement that you have the right to submit the change under the project's
license. Git adds it for you:

```bash
git commit -s          # adds "Signed-off-by: Your Name <you@example.com>"
```

CI enforces this on every pull-request commit (the `dco` job — an inline
`git log` trailer check, no third-party service). The sign-off must use a real
name and a reachable email; the email should match the commit author.

Why DCO and not a CLA: the DCO keeps IP provenance clean and transferable
without assignment paperwork. Honest note on history: every commit **before**
DCO enforcement was written by a single author (one author email across the
entire history — provable with `git log --format='%ae' | sort -u`), so
pre-DCO provenance is attributable even without trailers.

## License

By contributing, you agree your contributions are licensed under the project's
**Apache-2.0** license ([`LICENSE`](LICENSE); rationale in
[`GOVERNANCE.md`](GOVERNANCE.md)). Every tracked code file carries an
`SPDX-License-Identifier: Apache-2.0` header —
`Scripts/check-license-headers.py --fix` adds it to new files, and CI rejects
a file without one.
