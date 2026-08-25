# Contributing to Tainlock

Thank you for considering a contribution. Tainlock is a **security** library whose
value is its conservatism, so contributions are held to an unusually strict bar.
Please read this whole file and [`CLAUDE.md`](CLAUDE.md) before opening a PR.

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

## Development setup

```bash
swift build          # builds all seven library products (Tainlock, TainlockDetect, TainlockTestKit, TainlockFM, TainlockExport, TainlockConsole, TainlockMacros)
swift test           # runs the full Swift Testing suite
swift test --enable-code-coverage   # for coverage work on security-critical paths
```

Toolchain: **Swift 6.2+, Xcode 26**. Targets: iOS 17+ / macOS 14+ / visionOS 1+ /
watchOS 10+. Foundation Models and App Intents code paths gate to iOS 26+ behind
`#if canImport(...)`, so the core engine still builds on platforms and CI runners
that lack those SDKs.

## When you add or change a control — required checklist

A PR that touches a security control **must** include all of the following, or it
will not be merged:

- [ ] No model call entered the security-decision path (principle 1).
- [ ] A `///` docstring stating what the control guarantees **and** what it does
      not (principle 2). If you change behavior, update the matching row in
      [`THREAT_MODEL.md`](THREAT_MODEL.md).
- [ ] Ambiguity resolves to the **stricter** outcome (principle 3).
- [ ] At least one **adversarial** test that *fails before your change and passes
      after* — proving the control actually fires under attack, not just on the
      happy path. For evasion fixes, add the bypass to
      `AttackCase.corpus` (or a dedicated evasion suite) so it can never silently
      regress.
- [ ] No force-unwrap (`!`), `try!`, `as!`, or unguarded array subscript in
      non-test code. Use proper error handling.
- [ ] Public API surface stayed minimal. New `public` symbols are intentional,
      documented, and justified in the PR description. "For convenience" is not a
      justification — smaller surface is more auditable.
- [ ] `swift build` and `swift test` are green, with no new warnings under strict
      concurrency. Do not silence concurrency warnings with
      `@unchecked Sendable` / `nonisolated(unsafe)` unless genuinely justified and
      commented.

## Things we will specifically NOT accept

- A second LLM as an input/output classifier "to improve detection."
- Turning a tamper-*evident* mechanism into a claimed tamper-*proof* one.
- Broadening the public API for convenience.
- Guessed iOS 26 SDK APIs that cannot be shown to compile. If you can't verify it
  compiles, say so in the PR.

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
