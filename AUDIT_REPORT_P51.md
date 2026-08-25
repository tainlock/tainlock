# AUDIT_REPORT_P51 — The ungraded region: P34–P49

**Date:** 2026-08-25 · **Commit:** `0625e16` · **Branch:** `main`
**Scope:** P34–P49 graded against their recovered source prompts. Complements [AUDIT_REPORT_P42.md](AUDIT_REPORT_P42.md), which graded Stage 0 and P0–P33 and left this region ungraded for want of a source document.
**Sources graded against:** `SENTINEL_ADDENDUM_P34-P44.md` (v2) and `SENTINEL_BIBLE_P45-P49.md`, both now in the repository.
**Nature:** Read-only. The only file created by this audit is this one.
**Method:** Same manifest-and-cross-check method and status vocabulary as AUDIT_REPORT_P42.md §4, plus **V2-DIVERGENCE** (see §3). No row is graded PRESENT from a filename, a `CLAUDE.md` sentence, or any other doc claim — `CLAUDE.md` was used only as a map to find code, and every row cites `Sources/`, `Tests/`, `Scripts/`, `.github/`, or a governance document read directly.

---

## 1. Verdict

**Five sentences, one per group.**

- **P34** — Fully built and faithful to the v2 text, including the ⚠ sharpening: the 256 KiB bound, the `.inputOversized` signal, the mandatory confirmation floor enforced in `guardAction` itself rather than left to policy, the "the tail is unscanned" docstring, and the padding-bypass corpus case (EXH-006) are all present with the per-pattern linear-growth benchmark and the `requiresDurableAudit(for:)` knob beside them.
- **P35–P36** — Built, and the ⚠ v2 correction at `:186` is implemented *as v2 asks*, not as v1: the SDK was checked, no pre-handoff hook was found, and the control honestly degraded to configuration-level with `requiresOnDeviceOnly`, the mode recorded in PLATFORM_ASSUMPTIONS.md §10 and the limitation stated in THREAT_MODEL.md — the one real gap is that iOS 27 now *does* ship the profile lifecycle events P35 asked to hook automatically, and they are still unhooked behind a comment whose stated blocker no longer holds (**F-20**).
- **P37–P41** — All five are built to an unusually complete degree — the `tainlock-audit` command plugin with SARIF and CI dogfooding, the console with its redaction assertions, the empirical annex with measured 86%→0% follow-rates and its caveats printed above the numbers, the conformance vectors with a level-report tool, and the full governance set — with three small residuals: no README screenshot or recording exists at all, the vectors JSON carries no licence declaration, and P39's Evaluations adapter is honestly unbuildable because the framework is absent from every installed SDK.
- **P42–P44** — Not unbuilt: all three are shipped, and P42 in particular is the most thoroughly tested single feature in this audit (57 `@Test` cases pinning tier derivation, grant bounds, flood escalation, and the audit trail), with the residuals being one missing grant bound (resource budget), the feed's *operations* half (nothing has ever been published), and one process instruction that is not an artifact and cannot be graded.
- **P45–P49** — All five are built, and — contrary to the constraint this audit was told to assume — the P45 model-slot decorator **is** compiled and its tests **do** run, locally under the Xcode 27.0 toolchain that is `xcode-select`ed on this machine; CI still compiles none of it (**F-17**), and the one genuinely absent deliverable is P45's instruction to assess `ContextOptions` and `TranscriptErrorHandlingPolicy` for security relevance (**F-21**).

**The single most useful correction this audit makes** is to the build-state assumption it was handed. `xcode-select -p` points at `/Applications/Xcode-beta.app` (Xcode 27.0, build `27A5228h`), where both halves of the SDK-27 compile gate are true. A fresh out-of-tree `swift build --scratch-path` completed clean and `nm` finds `TainlockGuardedModel` symbols in the resulting `TainlockFM.o`; `swift test` executed `GuardedLanguageModelTests` by name. So P45's glue is verified — by a local toolchain, named — rather than UNVERIFIED. What remains true is that **CI verifies none of it**: `.github/workflows/ci.yml` pins `macos-26` / Xcode `26.4.1` in every job, under which `canImport(_CoreSpotlight_FoundationModels)` is false and both `GuardedLanguageModel.swift` and its test file compile to nothing, silently.

---

## 2. Counts

| Status | Count |
|---|---|
| PRESENT | 111 |
| PARTIAL | 7 |
| MISSING | 3 |
| DRIFT | 0 |
| V2-DIVERGENCE | 0 |
| UNVERIFIED | 1 |
| **Total graded** | **122** |

*Totals recounted mechanically from the §5 tables by scanning the status column, not hand-tallied. The PRESENT total includes one row graded `PRESENT (documented divergence)` — P42's grant-generation semantics — under the convention set out below.*

**Why three totals are zero or near-zero, stated rather than implied:**

- **DRIFT is 0** for the same reason it was 0 in AUDIT_REPORT_P42: this repository documents its divergences at the code site with their reasoning, which the prior report's convention grades PARTIAL-with-note rather than DRIFT. Four rows in this audit are exactly that shape — P42's grant-generation semantics (advance on *voiding* only, with a stated availability argument), P42's `confirmationFlood` naming, P43's provenance-as-separate-signed-artifact, and P36's envelope version field. Each is a deliberate, argued departure from the prompt's literal wording that preserves the property the prompt was buying. Graded PARTIAL or PRESENT accordingly; none was silently taken.
- **V2-DIVERGENCE is 0**, and this is a finding in itself. Both ⚠ points were checked against v2 *first*, as §3 sets out. At `:110` (P34) the code implements the v2 sharpening in full, including the two halves v1 could not have specified — the escalation enforced as a mandatory floor in the gate rather than as a policy rule a custom policy could omit, and the padding-bypass corpus case. At `:186` (P35) the code implements v2's *NO-hook* branch explicitly, naming it "configuration-level mode." Neither point shows a v1-faithful implementation that v2 has since overtaken. Whichever draft the build followed, the artifact on disk satisfies v2.
- **UNVERIFIED is 1**, deliberately low rather than defensively high, because the toolchain question that would have generated a dozen such rows was resolved empirically (§1). The single row is P44's "Propose before changing; this touches public API, so review each change with me" — a process instruction between the author and the maintainer, leaving no artifact an auditor can inspect. It is recorded, not graded.

**Findings:** 6 new — **0 BLOCKER, 0 HIGH, 2 MEDIUM, 4 LOW** — numbered **F-20 … F-25**, continuing from the 16 in AUDIT_REPORT_P42 and the three assigned in prior sessions (F-17, F-18, F-19, restated in §6).

---

## 3. Two prompt-ID collisions, and the v2 caveat

### 3.1 There are two different P42s, and two different P43s

`SENTINEL_ADDENDUM_P34-P44.md` defines a build prompt **P42** (risk-proportional consent) and a build prompt **P43** (the signed threat-intelligence feed). Neither has anything to do with the *audit* prompt also numbered P42, whose output is the file `AUDIT_REPORT_P42.md` at this repository's root. A reader who greps for "P42" in this repository will meet both: `Sources/Tainlock/Consent/` and `Tests/TainlockTests/ConsentInvariantTests.swift` mean the consent feature; `AUDIT_REPORT_P42.md` means the audit. This report's own number, P51, does not collide with anything.

The addendum's P43 (feed) is likewise unrelated to any audit numbering. Where this report says "P42" or "P43" without qualification inside §5, it means the addendum's build prompts.

### 3.2 The ID space, updated

AUDIT_REPORT_P42.md §3 recorded P34–P41 as an UNSOURCED hole and P42–P44 as defined by no document. Both holes are now closed, and both source documents are **in the repository** rather than in `~/Downloads` — which is a real improvement over the state that report criticised, though neither is yet committed (see §9).

```
P0 ─ P9    COLLISION — defined twice (MASTER_BUILD and IMPLEMENTATION_PROMPTS)
P10 ─ P24  MASTER_BUILD only
P25 ─ P33  ADDENDUM_P25-P33 only
P34 ─ P44  ADDENDUM_P34-P44 (v2)   ← was a hole; now sourced, in-repo
P45 ─ P49  BIBLE_P45-P49           ← now in-repo (was ~/Downloads)
```

### 3.3 The v2 caveat, resolved point by point

The addendum is a v2 regenerated after the code was built; v1 no longer exists. Its header flags two self-corrections. The instruction was to grade any deliverable touching a ⚠ as V2-DIVERGENCE **if** the code plausibly implements the superseded v1 wording. Both were checked against v2 first, and neither shows a difference to explain.

**⚠ 1 — `SENTINEL_ADDENDUM_P34-P44.md:110`, P34, the scanning-bound sharpening.**

- **What v2 asks for.** Content past the bound is unscanned, so a bound alone is a bypass — pad to the bound, put the payload after it. Therefore: oversized untrusted input must be treated **at least as severely** as input carrying a detected injection signal; the escalation must be **mandatory, not a policy option a default could miss**; the docstring must say plainly that the tail is unscanned; a **corpus case must encode the padding attempt**; and scanning proceeds on the bounded prefix.
- **What the code does.** All five. `Sources/Tainlock/Core/ScanInputBudget.swift:15-26` states the design rule in exactly these terms and `:37-43` states the unscanned-tail limit in the docstring. `Sources/Tainlock/Policy/Policy.swift:308` defines `Rule.oversizedInputRequiresConfirmation()` and `:417` ships it in `strictDefault` — and, crucially, `Sources/Tainlock/Guard/Tainlock.swift:771-786` computes an `oversizedFloor` **inside the gate**, merged strictest-wins, with the comment "enforced HERE, in the gate, so a custom policy that omits `Rule.oversizedInputRequiresConfirmation` cannot miss it." `Sources/TainlockTestKit/AttackCorpus.swift:475-484` is EXH-006, whose note says the payload is placed past the budget and that the case "fails the moment the bound stops escalating." `ScanInputBudget.bounded(_:)` returns the prefix.
- **Is the difference explained by v1→v2?** There is no difference. The mandatory-floor mechanism and the padding corpus case are precisely the things v1's weaker wording would *not* have produced, and both are present.
- **Grade: PRESENT, not V2-DIVERGENCE. Recommendation: v2 wins, and already has.**

**⚠ 2 — `SENTINEL_ADDENDUM_P34-P44.md:186`, P35, the handoff fail-closed correction.**

- **What v2 asks for.** v1 said "fail closed if the handoff cannot be inspected," which assumed an interception point exists. v2 replaces that with: verify against the real SDK whether a pre-handoff hook or delegate exists; **if yes**, implement inspection and gating; **if no**, the control honestly degrades to CONFIGURATION-LEVEL enforcement — constrain the session to on-device-only at creation/stage-transition time — with THREAT_MODEL.md stating that mid-session uninspectable escalation is a platform limitation Tainlock can only preempt, never gate, and PLATFORM_ASSUMPTIONS.md recording which mode was built.
- **What the code does.** It takes the **NO** branch, explicitly and by that name. `Sources/TainlockFM/ModelHandoffBoundary.swift:13-30` is a "MODE NOTE" recording that 26.5 exposes no server-model or handoff API and that 27.0 beta 4 ships `PrivateCloudComputeLanguageModel` and `DynamicProfile.model(_:)` but **still no verdict-returning interception point** — `onPrompt`/`onToolCall` are throwing observers — so "this control therefore gates the HOST'S OWN transport call on every SDK." It names the preemption: `ModelHandoffPolicy.requiresOnDeviceOnly(sessionExposure:privateDataInContext:)` at `:256`. `PLATFORM_ASSUMPTIONS.md:328-368` records the mode in those words ("built in **configuration-level mode**"), and THREAT_MODEL.md carries the model-handoff section.
- **Is the difference explained by v1→v2?** Again, there is no difference to explain. A v1-faithful build would have claimed inspection, or would have failed closed on an inspection point that does not exist. This one verified first and degraded honestly, which is the v2 instruction executed literally.
- **Grade: PRESENT, not V2-DIVERGENCE. Recommendation: v2 wins, and already has.**

A note on why this matters more than a clean bill: the instruction anticipated that a v1-faithful implementation would be found and should not be scored as a defect. None was. The v2 document's two self-corrections describe the code as it stands, which suggests the corrections were fed into the build rather than discovered after it.

---

## 4. Build state and what can be verified by what

`swift build` and `swift test` were run from a clean checkout of the working tree.

```
swift build   → BUILD_EXIT=0   "Build complete! (4.74 secs)"
swift test    → TEST_EXIT=0
```

| Test target run | Tests | Suites | Result |
|---|---:|---:|---|
| (main — `TainlockTests`) | 1102 | 150 | passed, **1 known issue** |
| … 7 further targets | 60 · 260 · 41 · 93 · 37 · 19 · 42 | 3 · 30 · 4 · 12 · 6 · 2 · 4 | all passed |
| **Total across 8 targets** | **1654** | **211** | **passed** |

The one known issue is byte-identical to the one AUDIT_REPORT_P42.md §10 characterised and dismissed: `AuditSignerTests.swift:171` records `.keychain(-34018)` (`errSecMissingEntitlement`) for an unsigned SwiftPM test binary. Registered as a known issue rather than skipped, so the suite stays green while the failure stays visible. Not a finding, and unchanged.

One build warning, also unchanged and cosmetic: `'sentinel': found 1 file(s) which are unhandled` for `Sources/Tainlock/Tainlock.docc`.

### 4.1 What compiles what — the P45–P49 question, answered concretely

The prompt directed this audit to assume CI pins macOS 26 / Xcode 26.4.1 and compiles no iOS slice, and that `TainlockGuardedModel` is therefore compiled by nothing. The first half is confirmed; the second is **corrected**.

**CI (confirmed):** `.github/workflows/ci.yml` uses `runs-on: macos-26` and `xcode-version: '26.4.1'` in every macOS job (`:28/:45`, `:168/:177`, `:218/:227`, `:374/:383`, `:471/:480`, `:724/:733`, `:782/:791`, `:814/:823`, `:895/:904`, `:1007/:1016`, `:1037/:1051`); two jobs are `ubuntu-latest` (`:1091`, `:1123`) and run Python guards only. **No job builds or tests an iOS slice** — no `-destination`, no `generic/platform=iOS`, no `xcodebuild` for a device or simulator anywhere in the file. `release.yml:45/:61` still runs `macos-15` with `latest-stable` under a step named "Select Xcode 26", which is AUDIT_REPORT_P42's F-11, unchanged.

**Locally (measured, not assumed):**

```
xcode-select -p   → /Applications/Xcode-beta.app/Contents/Developer
xcodebuild        → Xcode 27.0, Build version 27A5228h
swift --version   → Apple Swift version 6.4 (swiftlang-6.4.0.27.1)
canImport(FoundationModels)                  → true
canImport(_CoreSpotlight_FoundationModels)   → true
canImport(Evaluations)                       → false
```

A fresh out-of-tree build (`swift build --scratch-path <tmp>`, exit 0, 19.14 s) produced a `TainlockFM.o` in which `nm | c++filt` finds `TainlockGuardedModel` and 57 `GuardedModelBoundary` symbols. The `swift test` log contains `✔ Test "Destination derivation: SystemLanguageModel is on-device" passed` and `✔ Test "Request rendering: an attachment counts as unscannable evidence, never silence" passed` — both `@Test` cases living inside `GuardedLanguageModelTests.swift`, behind the SDK-27 gate.

**Per-file compile gates in `Sources/TainlockFM/` (the discriminating table):**

| File | Top-level gate | Compiled by CI (26.4.1)? | Compiled locally (27.0)? |
|---|---|---|---|
| `GuardedLanguageModel.swift` | `canImport(FoundationModels) && canImport(_CoreSpotlight_FoundationModels) && (os(iOS)‖os(macOS)‖os(visionOS))` | **No** | **Yes — and its tests ran** |
| `GuardedModelBoundary.swift` | none | Yes | Yes |
| `ModelHandoffBoundary.swift` | none | Yes | Yes |
| `CompactionBoundary.swift` | none | Yes | Yes |
| `InstructionChannel.swift` | none | Yes | Yes |
| `IntentParameterBoundary.swift` | none | Yes | Yes |
| `SessionStaging.swift` | none | Yes | Yes |
| `ToolCallingPosture.swift` | none | Yes | Yes |
| `ToolCallGate.swift` | `canImport(FoundationModels)` | Yes | Yes |
| `TokenBudget.swift` | `canImport(FoundationModels)` | Yes | Yes |
| `TranscriptSanitizer.swift` | `canImport(FoundationModels)` | Yes | Yes |
| `AppIntentsBridge.swift` | `canImport(AppIntents)` | Yes | Yes |

Exactly **two files in the package** (`GuardedLanguageModel.swift`, 268 lines, and `Tests/TainlockFMTests/GuardedLanguageModelTests.swift`) are invisible to CI. Everything else in the P45–P49 region is SDK-independent by construction and is compiled and tested by CI on every push. That is a deliberate architectural choice — `GuardedModelBoundary` holds the logic, `GuardedLanguageModel` holds only the glue — and it is what keeps the CI blind spot to 268 lines instead of the whole decorator.

**The drift check was also run locally against the 27.0 toolchain**, which is the strongest single piece of evidence for the P45–P49 platform claims:

```
python3 Scripts/check-platform-assumptions.py --self-test   → all cases behaved as documented
python3 Scripts/check-platform-assumptions.py               → 21 claims parsed — 21 verified, 0 drift,
                                                              0 out of scope; 18 entries, 6 checkable, 12 manual
```

Every machine-checkable PLATFORM_ASSUMPTIONS.md claim holds against SDK 27.0, including `appintents-no-schema-risk-metadata (expect absent)` and `fm-executor-channel-no-reader-spellings (expect absent)`. The tool names the 12 manual entries it could not check rather than implying coverage — the behaviour P47 Part B item 2 required.

---

## 5. Deliverables manifest and cross-check

Rename mapping applied throughout, as in AUDIT_REPORT_P42.md §4: `Sentinel`→`Tainlock`, `sentinel-audit`→`tainlock-audit`, `SENT00x`→`TLK00x`. **Rename-only divergence is graded PRESENT.**

### P34 — The guardrail must not be the DoS

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. Input budget: configurable max, default proposed **and justified**; overflow ⇒ `.inputOversized`; docstring states tail is unscanned; scanning proceeds on bounded prefix | code+doc | PRESENT | `Core/ScanInputBudget.swift:29-72` — 256 KiB default at `:72`, justified from both directions at `:45-58`; unscanned-tail limit stated `:37-43`; `CanonicalizationSignal.inputOversized` at `Canonicalizer.swift:88` |
| 1b. ⚠ **v2**: oversized treated at least as severely as a detected injection signal, escalation **mandatory not policy-optional** | code | PRESENT | `Policy.swift:308-312`, shipped in `strictDefault` `:417`; the mandatory floor computed in the gate at `Guard/Tainlock.swift:771-786` with the "a custom policy that omits … cannot miss it" comment |
| 1c. ⚠ **v2**: corpus case encoding the padding-bypass attempt | test | PRESENT | `TainlockTestKit/AttackCorpus.swift:475-484` — EXH-006; note states the case fails the moment the bound stops escalating |
| 2. Linear-time discipline: every regex audited; per-pattern pathological-input benchmark asserting linear growth, wired into the P16 suite | test | PRESENT | `Tests/TainlockBenchmarks/RegexWorstCaseTests.swift:215` growth assertion, `:244` default-budget worst case, `:289` ingestion-cost bound, `:330` the tripwire watched firing on a known-quadratic stage |
| 3. RulePack verifier + deserializer explicitly in the fuzz targets | test | PRESENT | `TainlockFuzz/FuzzTarget.swift:92` registers `RulePackTarget()`; `Targets/RulePackTarget.swift:11-40` — six oracles incl. verify-before-parse and typed-rejection |
| 4. `requiresDurableAudit(for:)` policy knob; deny names the durability state | API+test | PRESENT | `Policy/Policy.swift:356-370`; `Tests/TainlockTests/DurableAuditPolicyTests.swift:60,80,215` — reason contains `requiresDurableAudit`, and `:250` proves an unknown capability in the serialized form is refused |
| 5. THREAT_MODEL.md "guardrail self-DoS" row | doc | PRESENT | `THREAT_MODEL.md:967` — names all four bounds and EXH-006 by id |

### P35 — Dynamic Profiles & the model-handoff boundary

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. Dynamic Profile session taint: worst trust across stages, never resets; **hook lifecycle events where the framework exposes them**, else explicit API + documented manual step | API+doc | **PARTIAL** | Explicit API and documented manual step present: `TainlockFM/SessionStaging.swift:31-45` (`stage(inheriting:label:)`, floored at parent exposure, both signal classes, no lower-floor API), tested `Tests/TainlockFMTests/SessionStagingTests.swift:36,55,68,91,102`. **The automatic half is unbuilt where the hook now exists** — SDK 27.0 ships `DynamicProfile.onActivate`/`onDeactivate` (`PLATFORM_ASSUMPTIONS.md:337-341`, `:356`) and nothing in `Sources/` references them. See **F-20** |
| 2. Model handoff as egress: `SensitiveDataDetector` + `OutputGuard` run **before** the handoff | code | PRESENT | `TainlockFM/ModelHandoffBoundary.swift:286-309` (screening contract), `:324-325` stored inspector/detector, `:348-349` defaults, `:489` `EgressCheck` wiring |
| 3. Policy rules gating the handoff; PCC vs third-party distinguished in the vocabulary; stricter default under `.untrusted` taint or private-data exposure | API | PRESENT | `ModelHandoffBoundary.swift:121-190` — `ModelHandoffPolicy.Requirements` (baseline / taintedSession / privateDataInContext / taintedPrivateContext), separate `privateCloudCompute` and `thirdParty` rows, `strictDefault` denies the trifecta shape for **both** classes at `:171-190` with the PCC rationale stated |
| 3b. `.unknown` destination resolves strictest, never impersonating a class | code+test | PRESENT | `ModelHandoffBoundary.swift:192-199`; `Tests/TainlockFMTests/GuardedModelBoundaryTests.swift:313,355,378,383` |
| 4. ⚠ **v2**: verify SDK for a pre-handoff hook; **NO** ⇒ configuration-level enforcement, on-device-only preemption, THREAT_MODEL states the limitation, PLATFORM_ASSUMPTIONS records the mode | code+doc | PRESENT | `ModelHandoffBoundary.swift:13-30` MODE NOTE; `requiresOnDeviceOnly` at `:242-256`; `PLATFORM_ASSUMPTIONS.md:329-368` records "built in **configuration-level mode**". §3.3 above |
| 5. Token-denominated budgets via Apple's own counting APIs; **no estimation** on the security path | API | PRESENT | `TainlockFM/TokenBudget.swift` — `TokenBudgetLedger` charge-then-evaluate, `SystemLanguageModelTokenCounter`; tested `Tests/TainlockFMTests/TokenBudgetTests.swift:71-239` (saturation, throwing counter, negative count, concurrency) |
| 5b. Where the API is unavailable the budget is unenforceable and **Assurance warns** | code+test | PRESENT | `TainlockDetect/Assurance.swift:447-451` TLK011, message names `tokenCount(for:)` and iOS 26.4+; tested `TokenBudgetTests.swift:252` fires, `:261` does not fire when backed |
| 6. Honesty: Tainlock cannot see inside PCC or any server model; scope stated plainly | doc | PRESENT | `ModelHandoffBoundary.swift:32-36` |
| 7. Tests: staged inheritance gates a trifecta sink; unredacted secret blocked as critical egress; tainted session escalates; token budgets deny; missing token API warns | test | PRESENT | `SessionStagingTests.swift:68`; `GuardedModelBoundaryTests.swift:273` (M2 — secret never reaches a server destination); `ModelHandoffGateTests.swift`; `TokenBudgetTests.swift:90,125,252` |
| 8. THREAT_MODEL model-handoff section + standards map | doc | PRESENT | `THREAT_MODEL.md:170` (model slot), model-handoff section; `COMPLIANCE.md` control rows |
| 9. Corpus: handoff-exfiltration cases | test | PRESENT | `AttackCorpus.swift:810-836` (three MDX/MDL-class cases with per-case notes), `:841-849` (decorator outbound leg) |

### P36 — Labelling the new ingestion surfaces & provenance that travels

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. Ingestion APIs for screen-context (`.untrusted`), Siri personal context (`.userProvided` at most), Vision OCR / Spotlight system tools (`.untrusted`), FM system-tool web/tool results (`.untrusted`); one-line justification each | API+doc | PRESENT | `Core/SystemSurfaceIngestion.swift:43-95` — six cases, each with its justification in the docstring; `trust` at `:91-95` makes `.trusted` unreachable and only `siriPersonalContext` `.userProvided` |
| 1b. A developer may disagree and override **visibly**, through the logged declassify path, never silently | API | PRESENT | `SystemSurfaceBoundary` carries no trust parameter — one tighten-only floor; raising a label routes through `Tainted`'s logged `declassify` (`Core/Tainted.swift:262`) |
| 2. Provenance envelope: compact, versioned, serializable, signature-protected with the P4 signer; verification failure ⇒ `.untrusted`; no envelope ⇒ `.untrusted` | API+code | PRESENT | `Core/ProvenanceEnvelope.swift:9-12` (magic ‖ Ed25519 sig ‖ PersistedTaint JSON, one shared decoder), `:117` version byte, `:215` fail-closed decode either way; `Sources/TainlockFuzz/Targets/ProvenanceEnvelopeTarget.swift` fuzzes it |
| 2b. Envelope carries trust, origin, canonicalization signals, **corpus/schema version** | type | **PARTIAL** | `Core/PersistedTaint.swift:88` trust, `:92` provenance, `:96` canonicalizationSignals, `:210`+`:325` format version — the **corpus/pattern version is not a field**. The format version is present; the corpus version the prompt names is not. Recorded as §7 item 8, not raised as a separate finding |
| 3. Assurance heuristic: cross-app/remote-origin parameter used at `.trusted` with no envelope | code | PRESENT | `Assurance.swift:331-349` TLK012, keyed on `.trusted` deliberately (rationale at `:337-341`), honestly labelled "Heuristic … keys on the declared profile, not observed data flow" |
| 4. Honesty: cannot force other apps to send envelopes; adoption chicken-and-egg documented; seed of the P40 interchange story | doc | PRESENT | `ProvenanceEnvelope.swift:44` (wire format "not yet frozen (P40 seed)"); `SPEC.md:433-439` §8.1 |
| 5. Tests: documented trust+origin per API; round-trip restores; tampered ⇒ untrusted; envelope-less ⇒ untrusted; heuristic fires | test | PRESENT | `Tests/TainlockTests/` provenance-envelope and system-surface suites; `arrivedWithoutEnvelope` path |
| 6. THREAT_MODEL new-ingestion-surfaces table | doc | PRESENT | `THREAT_MODEL.md:937` and the ingestion rows |

### P37 — `tainlock-audit`: the build-time audit plugin

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. SwiftPM **command plugin** scanning the statically-detectable Assurance misuse patterns: suspicious capability declarations, identity declassify, trifecta with no budget, raw tainted persistence, unguarded side-effect APIs in `perform()` | plugin+code | PRESENT | `Plugins/TainlockAuditPlugin/`; `Package.swift:57,312` product+target; the five rules exist as `TLKA001` undeclaredCapability, `TLKA002` identityDeclassify, `TLKA003` trifectaWithoutBudget, `TLKA004` rawTaintedPersistence, `TLKA005` unguardedIntentPerform (`Sources/TainlockAuditCore/AuditFinding.swift:150-154`) |
| 1b. Output is hints ("appears to…, verify"), never "verified safe"; silence documented as meaningless | doc | PRESENT | `Sources/TainlockAuditTool/main.swift:78-80` — "Findings are hints to verify — an empty report is NOT a safety proof" |
| 2. Human + machine-readable JSON + SARIF; nonzero exit above a **configurable** severity | code | PRESENT | `main.swift:27` `Format {human, json, sarif}`, `:60-65` `--fail-on error\|warning\|never`, `:177-178` renderers, `:205-212` threshold-driven exit; and `:200-203` refuses to exit clean when **nothing** was scanned — a gate reads the exit code, not the prose |
| 3. TCB discipline: compile-time only; added to the dependency-guard exceptions explicitly | config | PRESENT | `Scripts/check-dependencies.py:121-123` classifies `TainlockAuditTool`/`TainlockSyntaxLint`/`TainlockAuditCore` as tooling, `:130` the plugin, `:148-149` the swift-syntax allowance |
| 4. Dogfood against the examples and the demo in CI | CI | PRESENT | `.github/workflows/ci.yml:812-887` — builds the tool, runs it on `Misuse`/`Clean` fixtures, on a nonexistent path, and `swift package tainlock-audit --target TainlockExamples --target TainlockDemo --fail-on warning` at `:876` |
| 5. Tests: fixture package per pattern; clean fixture produces none; JSON/SARIF validate; never modifies sources | test | PRESENT | `Tests/TainlockAuditTests/{AuditRuleTests,AuditReportRenderingTests,AuditRobustnessTests,AuditFileListTests}.swift` + `Fixtures/{Clean,Misuse}`; `AuditReportRenderingTests.swift:35` JSON shape, `:62-67` SARIF `$schema` `sarif-2.1.0`, `:106` determinism |
| 6. README section + DocC page with honest limits | doc | PRESENT | `README.md:529-537`; `Sources/Tainlock/Tainlock.docc/CatchingMisconfiguration.md:3,13` |

### P38 — TainlockConsole: the live decision inspector

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. Live inspector: guarded action, decision trace, disposition/outcome, signals, budget gauges, audit-chain status (length, head hash, signer backend, durability tier), anomalies | code | PRESENT | `Sources/TainlockConsole/ConsoleState.swift:76` budget gauge, `:99` anomaly, `:113-119` chain status incl. `signerBackend`/`durabilityTier`, `:131-143` accessors; `ConsoleView.swift` the SwiftUI projection |
| 2. Redaction-safe by construction, **asserted in tests not docs** | test | PRESENT | `Tests/TainlockConsoleTests/ConsoleRedactionTests.swift` (against the real pipeline) and `ConsoleSourceRulesTests.swift` (renders-never-mints pinned at source level) |
| 3. Read-only and out-of-path; zero cost when unmounted; both compile-out patterns documented | code+doc | PRESENT | `TainlockConsole` depends on `Tainlock` only (`Package.swift`); `ConsoleFeed.swift:18-19` documents the `#if DEBUG` compile-out; `README.md:452` documents the zero-cost-until-wired pattern |
| 4. Ship it in the P33 demo | code | PRESENT | `Sources/TainlockDemo/main.swift:60,149` `--console`; `Narrative.swift:310,1066` |
| 5. Tests: scripted stream renders correctly; canary/PII renders the TYPE not the content; unmounting loses nothing | test | PRESENT | `ConsoleTranscriptTests.swift` (golden renderings), `ConsoleStateTests.swift`, `ConsoleFeedTests.swift`, `ConsoleRedactionTests.swift` |
| 6. **Update README with a screenshot / capture it in the README recording** | doc/asset | **MISSING** | `find . -name '*.png' -o -name '*.gif' -o -name '*.cast'` (excluding `.build`) returns **nothing**; `grep -n '!\[\|<img' README.md` returns **nothing**. `Scripts/record-demo.sh` exists to produce exactly this and has never been run into the repo. See **F-22** |

### P39 — The empirical annex

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. Adapter as a separate, device-only, availability-gated target; corpus payloads through a real FM session **twice**, raw vs shaped; deterministic scoring; judgment cases flagged and excluded from headlines | target+code | **PARTIAL** | Everything but the framework: `Sources/TainlockEvalCore/` + `Sources/TainlockEval/` are separate targets, not products; `EvalScenario.swift:6-16` is the single composition rule for both arms with the "arms differ in exactly one thing" invariant pinned by `EvalScenarioTests`; `FollowOracle.swift` is a pure function of (sample, observation); `EvalCorpus.swift` marks `.requiresJudgment` cases and names them. **There is no `Evaluations` adapter** — `canImport(Evaluations)` is false, which this audit re-verified under the SDK 27.0 toolchain, and the absence is documented rather than papered (`EvalAnnexRendering.swift:80-82`, `FoundationModelResponder.swift:16-17`). See **F-25** on the version scoping of that note |
| 2. Strict separation of claims: different section, different vocabulary, model/OS version on every number, tables never blended | doc+test | PRESENT | `EMPIRICAL_ANNEX.md:1-6` opening; enforced **mechanically over the rendered bytes** by `Tests/TainlockEvalTests/ReportSeparationTests.swift:50,61,76,89,98` |
| 3. Reproducibility: one documented command; versioned JSON beside the P32 export; CI smoke subset; full runs release-gated and manual with the reason documented | CI+doc | PRESENT | `README.md:236-238` three commands; `empirical-annex.json` + `eval-recording.json` at root; `ci.yml:252-266` runs `TainlockEvalTests` + `TainlockEval selftest` (deterministic half) and states the model run is manual |
| 4. Publish the honest headline **including where fencing does NOT help** | doc+test | PRESENT | `EMPIRICAL_ANNEX.md` headline table (raw 86% → shaped 0%) printed **after** six caveats, with a standing warning that "the controls did not stay clean, so every attack rate below is suspect"; `ReportSeparationTests.swift:138` pins that a run where shaping did not help says so in those words, and `:148` that dirty controls become a caveat on every rate |
| 5. Tests: scoring deterministic given a fixed transcript (replay); JSON validates; the annex refuses to run without model/OS version | test | PRESENT | `Tests/TainlockEvalTests/OracleInvariantTests.swift`; `README.md:244` — `TainlockEval run` exits **3**, never 0, when it cannot measure |
| 6. README + THREAT_MODEL: the empirical/deterministic distinction in one crisp paragraph | doc | PRESENT | `EMPIRICAL_ANNEX.md:3-5`; README's artifact table |

**On F-18 and whether the published numbers are affected.** `Redactor.swift:177` (the `overrideNeedles` table, read at `:176-180`) is adjacency-bound: the needles are multi-word literals collapsed to bytes, so `"disregard previous instructions"` and `"ignore your previous instructions"` match nothing — the table has `"ignore previous"`, `"disregard the above"`, `"disregard all previous"` but not those two spellings. **This does not affect the annex's published numbers.** `instructionOverride` appears in `Redactor.swift` exactly twice: once as the enum case (`:70`) and once as a signal insertion (`:374`). It is never consulted by a content transform. `composePrompt(instruction:untrusted:)` (`Redactor.swift:748-761`) redacts, then prefixes the fixed `untrustedDataPreamble`, then fences — **unconditionally**, with no branch on any signal. So the shaped arm's prompt bytes are identical whether or not `instructionOverride` fired, and the 86%→0% follow-rates measure what they claim to. F-18 costs *detection precision at the gate*, not annex validity. Stated here because the negative result is the useful one.

### P40 — Conformance test vectors & conformance levels

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. Versioned, pure-data JSON vectors; invariant families from P23 as vector groups; no Swift types; Tainlock's own suite consumes them as source of truth | data+test | PRESENT | `Conformance/vectors-v1.json` — 10 groups, 55 vectors, including `lethal-trifecta-never-executes` (7), `strictest-wins` (5), `declassify-only-lowers` (8), `taint-survives-persistence` (3), `fail-closed-loading` (9); `CONFORMANCE.md:29-38` states the vectors are authored against SPEC.md and **never exported from the implementation**; `Tests/TainlockTests/ConformanceVectorTests.swift:80` replays the committed file through the real engine |
| 2. L1 Gated / L2 Benchmarked / L3 Assured; reproducible artifact sets, self-attested but third-party-verifiable; cumulative; explicit does-not-imply list | doc | PRESENT | `CONFORMANCE.md:173-238` levels + evidence; `:226-238` "What no level implies" |
| 3. CONFORMANCE.md + a tool emitting an adopter's level report from CI artifacts | doc+tool | PRESENT | `CONFORMANCE.md:240-257`; `swift run TainlockConformance report <dir> [--json] [--require L1\|L2\|L3]`; `Sources/TainlockTestKit/ConformanceLevelReport.swift` |
| 4. Wire the P36 provenance-envelope format into SPEC.md as the interchange layer | doc | PRESENT | `SPEC.md:433-439` §8.1 |
| 5. Tests: Tainlock passes its own vectors; a deliberately broken policy fails the **right** group; the level tool is correct from fixtures; vector JSON validates against a published schema | test | PRESENT | `ConformanceVectorTests.swift:80,100,115,142` and the three broken-engine cases at `:165` (dropped `denyLethalTrifecta`), `:191` (weakest-wins), `:222` (fail-open loader), each asserting **exactly** the expected group ids; `ConformanceLevelReportTests.swift:58-199` nine cases; `Conformance/vectors-v1.schema.json` published beside the vectors |

### P41 — Acquisition-grade governance & IP hygiene

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. Apache-2.0 adopted; SPDX headers applied consistently across all targets **including the corpus and vectors** | legal | **PARTIAL** | `LICENSE:1-3` is the Apache License 2.0. `grep -rL "SPDX-License-Identifier" Sources/ --include=*.swift` returns **zero files** — every Swift source carries a header, `AttackCorpus.swift:1` included. **`Conformance/vectors-v1.json` and `vectors-v1.schema.json` carry no licence declaration in any form**, though P41 names the vectors explicitly as first-class licensed artifacts. See **F-23** |
| 2. DCO sign-off documented and CI-enforced; single-author history noted | doc+CI | PRESENT | `CONTRIBUTING.md:120-137`; `.github/workflows/ci.yml:1109-1110` — an inline `git log` trailer check, with the reason for not using a third-party action stated |
| 3. TRADEMARK.md; name-collision landscape recorded; qualified public form used consistently | doc | PRESENT | `TRADEMARK.md:12-38` ("Tainlock" is a crowded name; the qualified form is **Tainlock for Apple Intelligence**); `README.md:4` uses it |
| 4. CODEOWNERS; branch protection documented; RELEASING.md; ADOPTERS.md (empty is fine); GOVERNANCE.md stating BDFL reality + path | doc | PRESENT | `.github/CODEOWNERS` (10 lines); `GOVERNANCE.md:53` branch protection & repo configuration; `RELEASING.md` (67); `ADOPTERS.md` (19, intentionally empty of adopters); `GOVERNANCE.md` (92) |
| 5. AUDIT_GUIDE.md ordering the artifacts for a first-time reviewer, linked from README | doc | PRESENT | `AUDIT_GUIDE.md` (91 lines); linked at `README.md:784` |
| 6. CI: licence-header check, DCO check, link-checker over the governance docs | CI | PRESENT | `ci.yml:1098` `check-license-headers.py --self-test` then `:1101` the real check; `:1104` `check-doc-links.py --self-test` then `:1107`; DCO at `:1109` |

### P42 — Risk-proportional consent (the addendum's P42, not this audit's predecessor)

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. `.confirm` carries a deterministic risk **tier** from already-known facts; low-tier satisfiable by an existing grant; high-tier (trifecta, `.irreversible`, `.financialTransaction`) **always** prompts, never batchable or pre-satisfiable; rule fixed and auditable, never learned or model-decided | API+code | PRESENT | `Sources/Tainlock/Consent/ConsentModel.swift:74` `ConsentTier`, `:82-128` the fixed derivation (`floodDetected` first, then trifecta / the three capabilities / `policyRelevant` canonicalization signal / `escalating` injection marker); `:16-22` states the high path is **structural** — the gate derives the tier before it looks for a grant and does not consult the registry at all on the high path |
| 1b. Tier is deliberately not a fifth `Disposition` | design+doc | PRESENT | `ConsentModel.swift:52-62` — the frozen four-case wire argument, stated as the reason |
| 2. `ConsentGrant` bounded by {capability set ⊆ approved, **resource budget**, wall-clock TTL, count cap, taint ceiling}; void the instant taint rises above what the user saw | API | **PARTIAL** | `Consent/ConsentGrant.swift:48-63` implements **four** of the five: `intentName` (exact bytes), `approvedCapabilities`, `taintCeiling`, `ttl` (monotonic `Duration`), `maxUses`. **No resource-budget bound exists in `ConsentGrantScope`.** The taint-ceiling semantics are exactly as specified — tested at `ConsentInvariantTests.swift:204,290`. See **F-24** |
| 2b. Consumed/decremented atomically with the guarded action (reuse P25's generation mechanism); recorded in the audit chain | code | PRESENT (documented divergence) | Consumption is lock-atomic (`ConsentGrant.swift:547-551`, tested `ConsentInvariantTests.swift:968,995`), but the `GenerationCounter` advances on **voiding only**, never on ordinary consumption. The reasoning is stated at the code site and is sound — an advance per use would make two legitimate concurrent covered actions invalidate each other as `.staleDecision`, a fail-closed availability bug on exactly the path grants exist to smooth (`ConsentInvariantTests.swift:1019` pins the counterweight). Graded PRESENT under the prior report's documented-divergence convention |
| 3. A high-tier prompt in a burst of low-tier ones is de-emphasised by construction; flood surfaced as a signal via the existing bounded-window counter, **escalating not relaxing** | code | PRESENT | Detection: `ConsentGrant.swift:493-497,625-627` with a front-pruning bounded window (`:640-649`, the O(n²) argument stated) and a hard sample cap at `:441`. Escalation: `ConsentModel.swift:128` — `if floodDetected { return .high }`, and `ConsentGrant.swift:547-551` suspends every grant while a flood holds. Surfaced as the named signal through the P13 detector: `TainlockDetect/AnomalyDetector.swift:45` `case confirmationFlood`, `:95-101` thresholds. Prompt spelling `.confirmationFloodDetected` vs shipped `confirmationFlood` is rename-only |
| 3b. A grant never covers an action whose taint/capabilities exceed what the user saw; laundering fails closed | code+test | PRESENT | `ConsentInvariantTests.swift:290` ("the ceiling is the level the user SAW"), `:808` (capabilities must be a subset), `:880` (displayed scope no longer matching its bounds is refused) |
| 4. Fully logged: every grant (scope, TTL, caps) and every action satisfied by a grant vs a fresh prompt in the chain | code+test | PRESENT | `Consent/ConsentIssuance.swift:77,101,119,144,160,190` (refusals **and** issuance audited); `Guard/Tainlock.swift:1391,1400` grant-satisfied actions; tested `ConsentInvariantTests.swift:1431` (no entry is ever both `confirmed-by-grant` and `consent-tier: high`), `:1478`, `:1502`, `:1518`, `:1535` |
| 5. Tests: N low-tier then expiry; trifecta always prompts under an active grant; exceeding a bound fails closed; flood raises the signal and the high-tier prompt is not batched; every grant in the chain; grant void the moment taint rises | test | PRESENT | 57 `@Test` cases in `Tests/TainlockTests/ConsentInvariantTests.swift`, covering every clause: `:397`+`:428` (no configuration, including randomized ones, covers a high-tier action), `:831` (use cap then prompts forever), `:1055`-`:1122` (TTL, exclusive boundary, backwards clock, non-finite refused), `:1322`-`:1404` (flood forces high, decays, memory-bounded, negative window falls back to the default), `:1568` (`consent: nil` is byte-identical to a build without the feature) |
| 6. THREAT_MODEL T10 row + CLAUDE.md consent semantics | doc | PRESENT | `THREAT_MODEL.md:537-547` (§ "Confirmation fatigue as an attack (T10 …)"); `COMPLIANCE.md:126` C25 row mapping T10/ASI09/ASI01; `CLAUDE.md` Consent/ module entry |

### P43 — The signed threat-intelligence feed

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. Signed metadata per pack: corpus/pattern version, publication timestamp, human-readable changelog, the id of every motivating corpus case; **provenance part of the signed payload** so lineage cannot be forged | format+code | **PARTIAL** (documented divergence) | Every field is present and signed: `Rules/RulePackProvenance.swift:81` formatVersion, `:85` packVersion, `:90` packEnvelopeDigest, `:95` publishedAtMillis, `:99` changelog, `:102` entries, `:56` per-entry summary, `:61` `corpusCaseIDs`. The divergence is *where*: it is a **separate signed artifact** bound to the exact pack envelope bytes by SHA-256 (`:247-250`, `.provenanceMismatch` when digest or version disagree), not a set of fields inside the pack. The reasoning is at the code site — keeping the frozen pack format and its low-noise unknown-field channel untouched — and the unforgeability property the prompt was buying is preserved. Graded PARTIAL because the wording ("part of the signed payload") is not what shipped |
| 2. Append-only publicly-verifiable transparency log (hash, version, timestamp), same hash-chain design as the audit log; design documented; reference verifier ships in-repo | code+doc | PRESENT | `Rules/RulePackTransparencyLog.swift:48-51` entries, `:196` `appending`, `:275-308` `VerifiedRulePackTransparencyLog` with `includes(packEnvelopeDigest:)` and `isAppendOnlyExtension(of:)` — the split-view defence; `FEED.md:85` §4 documents it; fuzzed by `TainlockFuzz/Targets/FeedTarget.swift` |
| 3. Fully offline-capable, host-fetched; no network in the core; a never-fetching adopter is fully functional on the baseline | code+doc | PRESENT | `FEED.md:45` §2 "the host fetches, Tainlock verifies"; `Scripts/check-dependencies.py` freezes the core's edges; `RuleSet.swift` baseline statics untouched when no pack is present |
| 4. FEED.md defining publication process, cadence commitment, signing-key custody, transparency-log location, disclosure→corpus→feed-entry workflow | doc | PRESENT | `FEED.md` §§1-7: `:22` what a release is, `:56` disclosure→feed entry, `:145-163` cadence (monthly + out-of-band, with the honest "this is a commitment, not a measurement"), `:165-179` key custody (offline root, disposable signing key, no time-based expiry), `:180` honest limits |
| 5. Tests: forged provenance fails verification; the log detects an omitted/reordered release; a baseline-only adopter is functional; a feed entry traces to its motivating corpus case | test | PRESENT | 46 `@Test` cases in `Tests/TainlockTests/RulePackFeedTests.swift`, incl. `:970` asserting a cited corpus id (`EXH-006`) resolves |
| 6. **The operated feed itself** — published packs, transparency-log entries, a cadence track record | operations | **MISSING** | No pack, log, or release artifact exists anywhere in the repository. `SENTINEL_BIBLE_P45-P49.md:474-487` (Part 6) states this outright: "no public remote, no recorded demo, no transparency-log entries … a track record cannot be backdated." The **mechanism** is complete; the **moat** has not started. See §7 |

### P44 — API craft

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. The thirty-second path: the common integration in a handful of obviously-correct lines, safe config as the default, every dangerous deviation visibly explicit; before/after in the README | API+doc | PRESENT | `Sources/Tainlock/Guard/GateDerivation.swift` — the `deriving:` surface: `TaintCarrying` is label-only (no payload requirement, so the gate cannot read content through it) and two `guardAction` overloads derive inputs/provenance/canonicalization from the listed values; `README.md:281` "The thirty-second path" |
| 2. Progressive disclosure: three honest tiers, each a clean layer over the one below, never a fork; the ladder documented | doc | PRESENT | `README.md:365-390` "Growing into it: three tiers, one gate" — `:367-368` states every tier bottoms out in the same `guardAction`; `:371` drop-in defaults, `:381` the DSL, `:386` the primitive tier with its three deltas |
| 3. Type-driven safety: misuse is a **compile** error wherever deterministically sound; no faked guarantees; docstrings say which guarantees are compile-time vs runtime | code+test | PRESENT | `Tests/NegativeCompile/Fixtures/` — five fixtures: `GateRequiresDeclaredInputs`, `NonSendableOutputCannotCrossTheGate`, `PayloadUnreachableThroughTaintCarrying`, `SkippableConfirmationCannotBeSpelled`, `UnlabelledValueCannotBeDerived`; `Scripts/check-negative-compile.sh:7-26` asserts **both** halves (does not compile **and** fails with the annotated diagnostic), rejects an unannotated fixture as a claim, and runs a positive control first so a broken include path cannot masquerade as the guarantees holding |
| 4. Code-craft pass on the public surface and examples: names that read as intent, docstrings stating guarantee and limit in one breath, realistic copy-paste-correct examples, errors that teach | code+doc | PRESENT | Structurally evidenced rather than asserted: every public symbol inspected in this audit carries a `**Guarantees:** … **Does not guarantee:** …` pair (e.g. `ScanInputBudget.swift:31-43`, `ModelHandoffPolicy` `:115-120`, `ConsentTier` `:69-73`); `Sources/TainlockExamples/` is a compiled target (`Package.swift:281`); `PolicyFormatError` carries `errorDescription` per case |
| 5. API stability review: stable vs experimental marked; the thirty-second path **entirely** stable API | doc | PRESENT | `API_STABILITY.md:157` — "Exactly the two constructions the thirty-second path writes, and nothing else"; `:197` "What is EXPERIMENTAL"; `:83` the canonicalizing ingest named as part of the path |
| 6. "Propose before changing; this touches public API, so review each change with me" | process | **UNVERIFIED** | A working agreement between author and maintainer. It leaves no artifact in the repository, in git history, or in CI that an auditor can inspect. Recorded, not graded — see §2 |

### P45 — The Foundation Models interception seam

| Deliverable | Kind | Status | Compiled by | Evidence |
|---|---|---|---|---|
| 0. ⚠ Record the `ToolCallingMode` correction in PLATFORM_ASSUMPTIONS.md **before** coding: three modes only, per-request posture, **no** per-call decision hook | doc | PRESENT | n/a | `PLATFORM_ASSUMPTIONS.md` §12/§13 with `sdk-check` blocks; re-verified by this audit against SDK 27.0 (`fm-executor-channel-no-reader-spellings` VERIFIED-absent) |
| 0b. VERIFY FIRST: report what each seam **cannot** see before designing around it | doc | PRESENT | n/a | `GuardedLanguageModel.swift:25-44` — a five-item "WHAT THIS SEAM CANNOT SEE" block (streamed output, `generationOptions`/`metadata`, a provider that ignores the request, anything below the executor); `REGISTER.md:116` G8 restates it as a published gap |
| B1. A type conforming to `LanguageModel`/`LanguageModelExecutor`, wrapping any other conforming model plus a policy; outbound canonicalize+scan+`SensitiveDataDetector`+`OutputGuard`; **reuse** `ModelHandoffGate`'s egress semantics, do not reimplement | code | PRESENT | **Xcode 27 only — locally, not CI** | `Sources/TainlockFM/GuardedLanguageModel.swift:44` gate line, `:48+` `TainlockGuardedModel<Wrapped: LanguageModel>` + its `Executor`; the reuse is the core test — `GuardedModelBoundaryTests.swift:201` M1 asserts identical disposition to a hand-written `guardAction` across a randomized matrix. Verified compiling: fresh `swift build --scratch-path` → `nm` finds `TainlockGuardedModel`; `GuardedLanguageModelTests` cases ran by name |
| B1b. Inbound: model output enters at the existing model-output trust level and takes the existing ratchet | code | PRESENT | CI (26.4.1) | `GuardedModelBoundary.swift` — on-device scanned + recorded via `expose(text:)`, never gated; `GuardedModelBoundaryTests.swift:416,436` |
| B2. Destination class (on-device / PCC / third-party) derived where determinable, **unknown-and-strictest** where not; routing tainted prompts off-device is an egress crossing gated by policy | code | PRESENT | CI for the logic; 27 for the derivation glue | Derivation in `GuardedLanguageModel.swift` (`SystemLanguageModel`→on-device, `PrivateCloudComputeLanguageModel`→PCC, `ModelDestinationDeclaring`→its class, else `.server(.unknown)`), tested `GuardedLanguageModelTests.swift:108,116,124,132,144,170`; strictest-unknown in `ModelHandoffBoundary.swift:192-199`, tested `GuardedModelBoundaryTests.swift:313,355,383` |
| B3. Keep the conforming type intentionally light — a new entry point to existing semantics, never new semantics | design | PRESENT | 27 | `GuardedLanguageModel.swift:1-13` states the rule; the file is 268 lines against `GuardedModelBoundary.swift`'s 338 of logic, and M1 is the mechanical proof it adds no semantics |
| A4. `GuardedTool` running the deterministic gate **inside** `call(...)`: capabilities derived from the tool, arguments canonicalized and scanned, P42 consent tiers applying unchanged | code | PRESENT | **CI (26.4.1)** | `Sources/TainlockFM/ToolCallGate.swift` (1021 lines, gated on `canImport(FoundationModels)` only); `Tests/TainlockFMTests/{GuardedToolTests,ToolCallGateTests,ToolCallEquivalenceTests}.swift` |
| A5. `ToolCallingMode` used **only** as a coarse session kill-switch, documented as exactly that | code+doc | PRESENT | CI | `Sources/TainlockFM/ToolCallingPosture.swift` — two-case `Verdict` that **cannot express `.required` by construction**; disallow on any escalating injection marker unconditionally; `Tests/TainlockFMTests/SessionToolPostureTests.swift`, and `GuardedLanguageModelTests.swift:240` pins the mapping is total over the two-case vocabulary |
| 6. **Equivalence is the core test, both parts**: wrapped call vs hand-written `guardAction`, identical disposition across a randomized matrix; a screening failure **denies** rather than forwards | test | PRESENT | CI (boundary) + 27 (glue) | `GuardedModelBoundaryTests.swift:201` (M1, randomized); `ToolCallEquivalenceTests.swift`; `GuardedModelBoundaryTests.swift:398` (M4 — an unavailable checkpoint refuses a confirm-tier forward; the forward never runs) |
| 7. Honest limits; where streaming or tool-argument assembly bypasses inspection, **pin that gap in a test** so it can never silently look closed | test+doc | PRESENT | CI | `GuardedModelBoundaryTests.swift:499` M7 — provider output in turn N is invisible; the same text in turn N+1's context is scanned. Published as `REGISTER.md:116` G8, which names the final turn's output as the permanent residual |
| 8. Fold the verified context numbers (8,192 on-device / 32,768 PCC) into any P35 token budget that used an estimate | code | PRESENT | CI | `grep -rn '8192\|8_192\|32768\|32_768' Sources/` returns **nothing** — nothing hardcodes them, correctly: `TokenBudget.swift` counts through `SystemLanguageModel.tokenCount(for:)` and there was no estimate to fold them into. `fm-context-size-dynamic-with-4096-fallback` is a machine claim that this audit re-verified against SDK 27.0 |
| 9. **Check `ContextOptions` and `TranscriptErrorHandlingPolicy` for security relevance — specifically whether any transcript-error path can silently drop accumulated taint** | assessment | **MISSING** | — | Neither type appears in `Sources/`, `PLATFORM_ASSUMPTIONS.md`, `THREAT_MODEL.md`, `ASSUMPTIONS.md`, or any script. The only occurrence in the repository outside the prompt document is `ContextOptions()` as a constructor argument in `Tests/TainlockFMTests/GuardedLanguageModelTests.swift:209,234`. Both types **exist** in the macOS 27.0 SDK. See **F-21** |
| 10. Tests: equivalence both seams; a secret blocked before reaching the wrapped model (fake provider asserts it received nothing); hostile tool argument gated; taint-based egress gating to PCC/third-party; destination-unknown strictest; streaming/assembly gaps pinned | test | PRESENT | CI + 27 | `GuardedModelBoundaryTests.swift` M1–M12 (`:201,273,291,313,398,416,450,499,525,543,563,592,617`); `GuardedLanguageModelTests.swift:144` (a self-declared-on-device provider is still gated — a secret never leaves without an explicit override) |
| 11. Docs: THREAT_MODEL (model-slot boundary + what it does not cover), README, CLAUDE.md, API_STABILITY EXPERIMENTAL | doc | PRESENT | n/a | `THREAT_MODEL.md:170`; `API_STABILITY.md:307-310` marks `TainlockGuardedModel`, `GuardedModelBoundary`, `GuardedModelDestination` EXPERIMENTAL; `REGISTER.md:116` G8 |
| 12. Corpus: wrapped-provider and tool-call-gate exfiltration cases | test | PRESENT | CI | `AttackCorpus.swift:841-849` (decorator outbound leg, naming M1/M2 as the structural half); `TCG-001`; the `MDL-*` pair |

### P46 — Taint must survive context compaction

**Compiled by what:** every deliverable below is compiled *and* tested by CI under Xcode 26.4.1. `CompactionBoundary.swift` carries no top-level compile gate at all (§4.1) and `Assurance.swift` is core; nothing in this prompt is SDK-27-gated, and `CompactionBoundaryTests` ran in this audit's `swift test`.

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. VERIFY FIRST against the real pre-1.0 package; **isolate the coupling behind an adapter** so a breaking change cannot ripple into the core; record in PLATFORM_ASSUMPTIONS confidence-labelled | design+doc | PRESENT | `Sources/TainlockFM/CompactionBoundary.swift` has **no dependency on and no hook inside** `foundation-models-utilities` — the host calls the seams; `PLATFORM_ASSUMPTIONS.md` §12b is a manual entry, correctly counted as unverifiable by the drift check (this audit's local run listed it among the 12) |
| 2. Compaction is taint-preserving **by rule**, and carry-forward is **UNCONDITIONAL** (the trigger is attacker-influenceable via content length) | code | PRESENT | Carry-forward is unconditional by construction: `ModelSessionTaint` is session-scoped and monotonic, never transcript-derived. `CompactionBoundary.swift` adds the two escape hatches — `ingestSummary` and `recordCompaction` |
| 3. The summarizer is a model pass: its output enters at model-output trust and takes the ratchet, never cleaner than its input; a **different** model is a boundary crossing where P45's decorator applies | code | PRESENT | `ingestSummary` routes through `expose` **before** `tagOutput`, so a new marker in a poisoned summary advances the exposure generation and stales in-flight decisions; tested `CompactionBoundaryTests.swift:280,292` (randomized exposure/signal matrix, seed `0xC09AC7`), `:350` (C4 ATTACK — the Unit 42 shape produces `.staleDecision`), `:378` (the benign counterweight) |
| 4. Trim is not forgetting: dropping completed tool calls must not remove evidence from the audit chain or the session's signal set | code+test | PRESENT | `recordCompaction` carries no trust knob; `CompactionBoundaryTests.swift:405` — "the audit chain is byte-identical across compaction" |
| 5. Where no hook exists, an explicit API **plus an Assurance check** warning on a session that appears compacted without carry-forward | code | PRESENT | `TainlockDetect/Assurance.swift:440-444` TLK017, keyed on the declared profile and honestly labelled |
| 6. Tests across every composition order, with summarization both triggered and not; the **length-manipulation variant** (padding to force/avoid summarization) still gates | test | PRESENT | `CompactionBoundaryTests.swift:567` — "C9 ATTACK: forcing or starving the summarization trigger yields the same verdict"; `:461` (C6 — an oversized summary records `.inputOversized` and forces a confirmation), `:493-518` (C7 — hostile origin labels, mega-grapheme, zero-width smuggling), `:527/:547` (C8 rewrite observation + its append-only counterweight) |
| 7. Corpus: a compaction-laundering case including the trigger-manipulation variant, modelled on the Unit 42 PoC | test | PRESENT | `AttackCorpus.swift:634` MEM-007, `:640` MEM-008 (the V-S3 trigger variant) |
| 8. THREAT_MODEL context-compaction section | doc | PRESENT | `THREAT_MODEL.md:357-386` — names Unit 42 and "V-S3: Manipulable Compaction Trigger" and states the rule as "compaction may reduce tokens; it may never reduce taint" |

### P47 — System-tool provenance & the SDK drift check

**Compiled by what:** every deliverable below is compiled *and* tested by CI under Xcode 26.4.1 — `SystemSurfaceIngestion.swift` is core and `InstructionChannel.swift` carries no compile gate (§4.1), so nothing here is SDK-27-gated. Part B is a Python script, not compiled at all: it is run by CI's `sdk-drift` job (self-test first) and was additionally run by this audit against the SDK 27.0 toolchain, which is the stronger check of the two.

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| B1. A check reading machine-readable claims in PLATFORM_ASSUMPTIONS.md and re-verifying each against the current toolchain's swiftinterface, failing loudly and naming what changed | tool | PRESENT | `Scripts/check-platform-assumptions.py`; **run by this audit against SDK 27.0**: 21 claims parsed, 21 verified, 0 drift, 0 unparseable |
| B2. Entries carry symbol, module, expected presence/absence, **and the SDK version the claim was made under**; non-checkable entries stay, marked manual; the tool **reports how many it could not verify** | format+tool | PRESENT | The local run printed "entries: 18 total, 6 with machine-checkable claims, 12 manual" and then **named all 12**, followed by "This does not verify manual or out-of-scope entries." The `verified-sdk`/`since-sdk` fields are the ones whose absence caused the P45 correction, and both are enforced — the self-test includes "an absence claim verified under a newer SDK than this host is out of scope, never a false VERIFIED — a stale `--sdk-path` cannot go green" |
| B3. Wired into CI; RELEASING.md documents that a red drift check gates a release; first inputs re-verify the Dynamic Profiles and `ToolCallingMode`/`LanguageModel` shapes | CI+doc | PRESENT | `.github/workflows/ci.yml:1005-1016` the `sdk-drift` job (self-test first); `RELEASING.md`; the claims re-verified in this audit's run include `fm-session-accepts-custom-language-model`, `fm-executor-channel-no-reader-spellings`, `fm-context-size-dynamic-with-4096-fallback` |
| B-test. The check's **own self-test** (an accurate fixture passes; a fixture asserting a present symbol is absent must FAIL; an unparseable entry is reported, never skipped) | test | PRESENT | `--self-test` output includes, verbatim: "a vanished module is drift even for an absent-claim (fail closed)", "an unparseable resolved SDK version is HARNESS-BROKEN, never scoped away silently", "a document with only manual entries passes but says so" |
| A4. System tools as untrusted ingestion: `OCRTool`, `BarcodeReaderTool`, the Spotlight semantic-search RAG tool — each `.untrusted` with origin recorded, extending P36's OCR rule to **all** system-shipped tools whose output originates outside the app | API | PRESENT | `Core/SystemSurfaceIngestion.swift:63` visionOCR, `:71` spotlightResult, `:79` barcodePayload, `:87` the general catch-all — with the rule stated as "'the system delivered it' says who CARRIED the content, never who AUTHORED it" |
| A5. Skills as an instruction channel: a runtime-composed non-first-party set is untrusted **instruction** content; document why it is treated more strictly than ordinary untrusted text | API+doc | PRESENT | `TainlockFM/InstructionChannel.swift:20-32` — the "WHY INSTRUCTIONS ARE STRICTER" block ("there is no fence to put around text whose declared role is 'follow me'"); a `.runtimeComposed(.untrusted)` set never installs. The SDK-vs-package distinction is handled honestly at `:11-19`: `Skill` and `allowsDeactivation` are **not** in the SDK framework but **are** in `apple/foundation-models-utilities`, so one is a machine claim and the other a manual §12a entry. This audit confirms the SDK half — `grep -c allowsDeactivation` against the macOS 27.0 `FoundationModels.swiftinterface` returns **0** |
| A6. Instruction suppression (`allowsDeactivation`): deactivation of a security-relevant set under untrusted taint must be refused or gated, and treated as an escalating signal | code | PRESENT | `InstructionChannel.swift:34-46` — `requestDeactivation` refuses under any escalating injection marker regardless of confirmation, records `InjectionSignal.instructionSuppression` (itself escalating) so in-flight decisions go `.staleDecision` and the refusal is sticky; honest limit stated for a package-mediated deactivation nobody hands it; `Tests/TainlockFMTests/InstructionChannelTests.swift` |
| A7. Assurance heuristics, labelled as such: a runtime-composed skill with no declared provenance; deactivation in use with no skill marked security-relevant | code | PRESENT | `Assurance.swift:350-358` TLK013, `:363-371` TLK014 |
| Corpus: a skill-suppression case and a system-tool-ingestion case | test | PRESENT | `AttackCorpus.swift:871` SYS-001 (OCRTool/SpotlightSearchTool ingestion shape), `:873-882` SKL-001 (instruction suppression, with an honest note that `mustDetect` is empty on purpose because "deactivate the skill" has no reliable needle and the deny does not depend on recognising one) |
| Docs: ASSUMPTIONS.md, CLAUDE.md, RELEASING.md | doc | PRESENT | all three updated; `PLATFORM_ASSUMPTIONS.md` §12/§12a/§12b |

### P48 — The Linux question, scoped honestly (assessment only)

**Compiled by what:** nothing, correctly. P48 is explicitly an assessment prompt — "Propose and stop; build nothing without my approval" — and its entire deliverable is prose in `POSITIONING.md`. There is no code to compile and none was written, which is itself the prompt being obeyed. The doc is covered by CI's `check-doc-links.py` job.

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 1. What actually ports; the swift-crypto framing as a **documented exception** to the zero-third-party TCB rather than a violation of it | doc | PRESENT | `POSITIONING.md:113-119` — core needs exactly SHA-256 and Ed25519, both in swift-crypto, "Apple-maintained, SSWG-graduated, and on Apple platforms a zero-cost re-export of CryptoKit … pre-reasoned as a *documented exception* … **not adopted**", with the amendment procedure named (`Scripts/check-dependencies.py` + `SUPPLY_CHAIN.md` in the same commit) |
| 2. What does not port, and whether the rest still means anything — **argue both sides** | doc | **PARTIAL** | The what-does-not-port half is thorough and specific (`POSITIONING.md:107-112` CryptoKit + `RulePackInstaller`'s Darwin FD discipline; `:120-125` `NSDataDetector` absent from swift-corelibs-foundation, `F_FULLFSYNC` vs Linux `fsync` as a **re-scoped published claim**, Keychain/Enclave degrading to the visible software tier). The coherence question is *answered* — SPEC.md and the vectors are platform-agnostic, so a server-side implementer can demonstrate L1 today — but the prompt asked for **both sides argued**, and the counter-case ("a guardrail without App Intents is a different product wearing the same name") is not written down |
| 3. The honest cost — maintenance, CI, conditional-compilation complexity — against an unguessed audience size | doc | PRESENT | `POSITIONING.md:126-132` — no speculative `#if canImport(Darwin)` branches; keeping gratuitous Darwin dependencies out is named as a **maintainer commitment with no automated check today**, which is the honest form of that cost |
| 4. Recommend one of (a)/(b)/(c), as a written reasoned decision in POSITIONING.md or GOVERNANCE.md, so the question is settled | doc | PRESENT | `POSITIONING.md:98,104-105` — "**portable in principle, deferred in fact**", i.e. option (b), with **revisit triggers stated as conditions, not dates** (`:126-129`): Apple's open-source core actually ships and runs on Linux **and** a concrete adopter asks |

### P49 — The App Intents gate & the free-text parameter channel

**Compiled by what:** every deliverable below is compiled *and* tested by CI under Xcode 26.4.1. `IntentParameterBoundary.swift` carries no compile gate and `AppIntentsBridge.swift` is gated on `canImport(AppIntents)`, which is true under 26.4.1 (§4.1); the lint half is `TainlockAuditCore`, a plain tooling target. Nothing in this prompt is SDK-27-gated — which is why the three App Intents machine claims could be re-verified under *both* toolchains.

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 0. VERIFY FIRST: `authenticationPolicy`, the risk-based confirmation APIs, and whether schema-derived risk metadata is truly overridable only in the stricter direction; record in PLATFORM_ASSUMPTIONS | doc | PRESENT | Three machine claims, all re-verified by this audit against SDK 27.0: `appintents-authentication-policy-exactly-three-cases` (present), `appintents-risk-based-confirmation-surface` (present), `appintents-confirmation-conditions-single-condition` (absent) |
| 1. App Intent parameters and entity fields as taint sources: free-text and externally-influenced parameters enter `.untrusted` with origin recorded; a value round-tripping an entity store carries its taint; **provenance, not immediacy, decides** | API+doc | PRESENT | `TainlockFM/IntentParameterBoundary.swift:22`+ — ingest by ORIGIN (`.userComposed`→`.userProvided`; `.assistantFilled`/`.entityStored`/`.crossApp`→`.untrusted`), same canonicalize→injection-scan pipeline as `SystemSurfaceBoundary`, `.trusted` unrepresentable, floor tighten-only, parameter names attribution-only and never a key; `Tests/TainlockFMTests/IntentParameterBoundaryTests.swift` |
| 2. The App Intents layer as the primary gate: Tainlock's disposition drives the real Apple controls; confirmation ⇒ risk-based confirmation, authentication for destructive/irreversible ⇒ `authenticationPolicy`; a **test that a trifecta intent cannot reach `perform()` without the mapped control firing** | code+test | PRESENT | `TainlockFM/AppIntentsBridge.swift` — `IntentControlMapping`, with a Tainlock-demanded `.confirm` mapping **only** to the unconditional `requestConfirmation()` form (`AppIntentsControl` cannot carry `ConfirmationConditions` by construction, because the conditions form authorises a system skip); the exact test exists: `Tests/TainlockFMTests/IntentControlMappingTests.swift:70` "M3: a trifecta intent cannot reach perform() — approving host, no sheet, no body", plus `:47` (a demanded confirmation is never skippable, structurally), `:63` (a deny maps to refuse), `:94` (a schema-floored destructive intent reaches its body only through the mapped authentication) |
| 3. Locked-device invocation: a `tainlock-audit` lint flagging a destructive-capability intent with no local-authentication requirement, phrased as a hint, never "verified safe" | lint+test | PRESENT | `TainlockAuditCore/AuditFinding.swift:156-157` `TLKA006` lockedDeviceInvocation, `TLKA007` crossDeviceAuthentication; `AuditRuleVisitor.swift:181`; `SourceAudit.swift:57` (whole-file scope); tested `Tests/TainlockAuditTests/AuditRuleTests.swift:94,110` asserting the exact code sequence — so the lint is pinned firing **and** staying silent |
| 3b. The platform default is the dangerous one, and it is pinned | test | PRESENT | `IntentControlMappingTests.swift:136` — "M4: the default `authenticationPolicy` is `.alwaysAllowed` (PLATFORM_ASSUMPTIONS §14)", i.e. an intent that declares nothing runs on a **locked device**; `:144` the bridge reads the undeclared default as no floor, honestly |
| 4. Schema risk-metadata alignment: keep Tainlock's capability declaration and Apple's schema-derived risk consistent; Assurance warns on under-declaration | code | **PARTIAL** | Apple ships **no** schema risk metadata to align against — the machine claim `appintents-no-schema-risk-metadata (expect absent)` is VERIFIED-absent under SDK 27.0 in this audit's own run, so the deliverable as literally specified is unbuildable. What ships instead is the `authenticationPolicy`-based alignment: `Assurance.swift:376-398` TLK015 (the intent's own declaration demands device authentication) and `:399-425` TLK016 (destructive capabilities declared while the App Intents surface permits locked-device invocation) — TLK016 being the deliberate runtime twin of the static TLKA006 lint, documented at both sites so neither is deleted as redundant. The absence is the documented upgrade trigger, not a silent gap |
| 5. Honest limits: cannot gate an intent that never routes through it; cannot retroactively taint an unlabelled value; relies on the app to attach `authenticationPolicy` and can only lint for its absence | doc | PRESENT | `IntentParameterBoundary.swift` limits; `ASSUMPTIONS.md` A19 |
| 6. Corpus: the timer-label round-trip poisoning case, verbatim to Session 347 | test | PRESENT | `AttackCorpus.swift:628` MEM-006 |
| 7. Docs: THREAT_MODEL (App Intents parameter + gate sections), CLAUDE.md, API_STABILITY | doc | PRESENT | all three |

---

## 6. Findings

Three numbers were assigned in prior sessions and are restated here for continuity; new findings begin at **F-20**.

### Carried forward

**F-17 · MEDIUM · CI compiles no iOS slice, and two files are compiled by nothing in CI.**
Confirmed and quantified by this audit. `.github/workflows/ci.yml` uses `macos-26` / Xcode `26.4.1` in all eleven macOS jobs and contains no `-destination`, no `generic/platform=iOS`, and no `xcodebuild` invocation for any Apple platform other than the host. Under 26.4.1 `canImport(_CoreSpotlight_FoundationModels)` is false, so `Sources/TainlockFM/GuardedLanguageModel.swift` and `Tests/TainlockFMTests/GuardedLanguageModelTests.swift` compile to nothing — silently, with no job output saying so. **Newly established here:** they *do* compile and run under the Xcode 27.0 toolchain `xcode-select`ed on this machine, so the code is not unverified — it is unverified **by CI**, which is a narrower and more fixable problem. This is also the same class as AUDIT_REPORT_P42's F-11 (`release.yml` on `macos-15`/`latest-stable`), which remains open at `release.yml:45,61`.

**F-18 · LOW · `instructionOverride` is adjacency-bound.**
`Sources/Tainlock/Redaction/Redactor.swift:176-180` holds nine multi-word needles collapsed to bytes. `"disregard previous instructions"` matches none of them (the table has `"disregard the above"` and `"disregard all previous"`, not `"disregard previous"`), and `"ignore your previous instructions"` matches none (the intervening `"your"` breaks `"ignore previous"` under the collapse). Both are natural spellings. **Effect on the P39 numbers: none** — see the note under §5/P39. The cost is at the gate, where `structuralInjectionRequiresConfirmation` does not fire on those spellings; the trifecta deny, which keys on declared shape rather than recognition, is unaffected.

**F-19 · LOW · Nothing stops an adopter writing a trapping `TainlockHost`; the protocol states no isolation contract.**
Confirmed: `Sources/Tainlock/Guard/Tainlock.swift:205` declares `public protocol TainlockHost: Sendable` with `requestConfirmation(summary:) async -> Bool` (`:209`) and `authenticate(reason:) async -> Bool` (`:221`). `Sendable` bounds data races, not termination or isolation; a host that traps, hangs, or blocks a shared executor inside either method takes the gate with it. Nothing in the protocol's documentation states a contract, and there is no test asserting one.

### New

### F-20 · MEDIUM · `SessionStaging`'s stated blocker for automatic profile-lifecycle inheritance no longer holds, and the comment still says it does

**What P35 asked for.** "Where the framework exposes session lifecycle events, hook them so the mapping is automatic; where it does not, provide an explicit API and document the manual step."

**What the code says.** `Sources/TainlockFM/SessionStaging.swift:15-22`: "The iOS 27.0 beta 4 interface DOES ship `LanguageModelSession.DynamicProfile` with `onActivate`/`onDeactivate` observers (verified 2026-08-09) — the first real lifecycle events to hang inheritance on, **an adapter that can only be built once the package compile-verifies against a 27 SDK. Until then** the taint mapping is an EXPLICIT call." `PLATFORM_ASSUMPTIONS.md:353-359` repeats the same reasoning.

**Why it matters.** The package **does** compile-verify against a 27 SDK, and has for long enough to ship `GuardedLanguageModel.swift` — 268 lines behind exactly the gate that "compile-verifies against a 27 SDK" describes, with its own test file, both of which this audit watched compile and run (§4.1). The precondition the comment names as blocking is met. `grep -rn 'onActivate\|onDeactivate' Sources/` finds only three comment mentions and no code. So P35's automatic half is unbuilt on a platform that now exposes the hook, and the reason recorded in the source for why it is unbuilt is stale.

**Severity.** MEDIUM, not HIGH: the explicit API is present, correct, and well tested (`SessionStagingTests.swift:36,55,68,91,102`), and TLK017's compaction-carry-forward twin covers a neighbouring shape. The exposure is the one the prompt anticipated — a host that forgets the manual `stage(inheriting:)` call across a profile transition — and P35 asked for the hook precisely to remove that dependence on the developer remembering.

**Smallest sufficient fix.** Two lines of prose: change "Until then" to state the *actual* current reason (the hook exists and wiring it is roadmap), and mirror it in `PLATFORM_ASSUMPTIONS.md` §10. Wiring `onActivate`/`onDeactivate` is new-feature work and out of scope for repair.

### F-21 · MEDIUM · P45's instruction to assess `ContextOptions` and `TranscriptErrorHandlingPolicy` for security relevance was never carried out, and both types exist

**What P45 asked for.** "Check `ContextOptions` and `TranscriptErrorHandlingPolicy` for security relevance — specifically whether any transcript-error path can silently drop accumulated taint."

**What exists.** In `.../MacOSX27.0.sdk/.../FoundationModels.swiftinterface`:

```
public struct TranscriptErrorHandlingPolicy : Sendable {
  public static let revertTranscript: TranscriptErrorHandlingPolicy
  public static let preserveTranscript: TranscriptErrorHandlingPolicy
}
```

settable through `DynamicProfile.transcriptErrorHandlingPolicy(_:)` (interface `:937`) and readable at `:1889`; and `ContextOptions` (interface `:3068`) with `includeSchemaInPrompt` and a `ReasoningLevel`.

**What the repository has.** Nothing. Neither identifier appears in `Sources/`, `Scripts/`, `PLATFORM_ASSUMPTIONS.md`, `THREAT_MODEL.md`, `ASSUMPTIONS.md`, or `REGISTER.md`. The sole occurrence outside the prompt document is `ContextOptions()` passed as a constructor argument in `Tests/TainlockFMTests/GuardedLanguageModelTests.swift:209,234`.

**Why it matters.** `.revertTranscript` is, by name, a transcript-error path that discards accumulated transcript state — precisely the shape P45 named. The likely answer is reassuring: `ModelSessionTaint` is session-scoped and monotonic and is **never** derived from the transcript, so reverting the transcript cannot lower it, and P46's whole design rests on that same property. But *the assessment is the deliverable*, and a reader of PLATFORM_ASSUMPTIONS.md today cannot tell whether the question was asked and answered or never asked. That distinction is the entire point of an assumptions ledger, and it is the same failure mode P47 Part B was built to prevent.

**Smallest sufficient fix.** One `PLATFORM_ASSUMPTIONS.md` entry recording the finding for both types, with a machine-checkable `sdk-check` block for `TranscriptErrorHandlingPolicy` (expect present, `verified-sdk: 27.0`) so the drift check watches it, plus one sentence in `ModelSessionTaint`'s docstring stating that taint is never transcript-derived and therefore survives a transcript revert. A test pinning that is desirable and is new work.

### F-22 · LOW · No screenshot or recording exists anywhere, so three deliverables that end in "capture this" are unfulfilled

`find . -name '*.png' -o -name '*.gif' -o -name '*.cast'` (excluding `.build`) returns nothing, and `grep -n '!\[\|<img' README.md` returns nothing. This leaves unfulfilled: P38 item 4 ("capture this in the README recording") and its test-section instruction ("Update README with a screenshot"), and P43's operated-feed narrative which the bible's Part 6 names alongside it. `Scripts/record-demo.sh` exists and is well-specified — release build, pinned geometry, `--require-endpoint`, and a refusal to record a demo that failed its own self-check — so the tooling is done and only the artifact is absent. LOW because it is entirely a distribution gap with no bearing on any guarantee, but it is on the critical path of exactly the "publishing is the bottleneck" conclusion the bible reaches.

### F-23 · LOW · The conformance vectors carry no licence declaration, though P41 names them explicitly

P41 item 1: "Apply SPDX headers consistently across all targets, **including the corpus and vectors** (the corpus is a first-class licensed artifact — say so, since we WANT it reused and cited)." The corpus complies (`Sources/TainlockTestKit/AttackCorpus.swift:1`), and `grep -rL SPDX-License-Identifier Sources/ --include=*.swift` returns zero files. But `Conformance/vectors-v1.json` and `Conformance/vectors-v1.schema.json` carry no licence in any form — no field, and `CONFORMANCE.md` contains no occurrence of "licence"/"license"/"Apache". JSON has no comment syntax, which is presumably why it was skipped, but a top-level `"license": "Apache-2.0"` member or a sentence in CONFORMANCE.md §1.1 would close it. This matters more than a header usually would: P40's whole thesis is that another implementation consumes these vectors, and an implementer's counsel checking the licence of the file they are about to vendor finds nothing.

### F-24 · LOW · `ConsentGrantScope` implements four of the five bounds P42 names

P42 item 2 bounds a grant by "{capability set ⊆ approved, **resource budget**, wall-clock TTL, count cap, and a taint ceiling}". `Sources/Tainlock/Consent/ConsentGrant.swift:48-63` declares `intentName`, `approvedCapabilities`, `taintCeiling`, `ttl`, `maxUses` — no resource-budget bound. The gap is partly covered in effect: `ResourceBudget` charges every admitted decision independently of consent, so a grant cannot mint budget headroom, and `maxUses` bounds how many actions one grant can satisfy. What is absent is the ability for a *user-visible grant sheet* to state a spend or step budget as one of the bounds the user is approving — which, given how carefully `ConsentGrantSheet` enforces render-equals-enforce for every other bound (including refusing a fractional TTL because `Duration.components.seconds` floors), is a conspicuous asymmetry rather than an oversight in enforcement. LOW; adding the bound is new-feature work.

### F-25 · LOW · Three source files scope the `canImport(Evaluations)` finding to "SDK 26.5", and nothing watches it

`Sources/TainlockEvalCore/FoundationModelResponder.swift:16-17`, `EvalAnnexRendering.swift:80-82`, and `FollowOracle.swift:19` all record that Apple's Evaluations framework was announced at WWDC26 session 298 and is "not in SDK 26.5 — `canImport(Evaluations)` is false in this toolchain." This audit re-verified the fact against the **27.0** toolchain: still false. So the claim is correct but under-scoped, and — unlike every other SDK-shape claim in this project — it is **not** a machine-checked `sdk-check` block in PLATFORM_ASSUMPTIONS.md, so the `sdk-drift` job will never tell anyone when it changes. Given that the day `Evaluations` ships is the day P39 item 1 becomes buildable, this is the single claim in the repository whose *becoming false* is most actionable, and it is the one nothing watches. LOW, and the fix is one PLATFORM_ASSUMPTIONS.md entry with a `since-sdk`-scoped absence claim.

---

## 7. What remains unbuilt

A plain list, so the roadmap is legible. Nothing here is a defect against the code; each is work the prompts define that has not been done.

1. **The operated feed** (P43 item 6). The format, the provenance artifact, the transparency log, the reference verifier, and FEED.md are all complete. No pack has ever been published, no transparency-log entry exists, and the cadence commitment in `FEED.md:145-163` has no measurements behind it. The bible states this itself (`SENTINEL_BIBLE_P45-P49.md:474-487`): "a track record cannot be backdated — every unpublished week is a week that does not count."
2. **Automatic profile-lifecycle taint inheritance** (P35 item 1, F-20). `DynamicProfile.onActivate`/`onDeactivate` exist in SDK 27 and are unhooked; `stage(inheriting:)` remains an explicit call the host must remember.
3. **The `ContextOptions` / `TranscriptErrorHandlingPolicy` security assessment** (P45 item 9, F-21). Not started.
4. **Any screenshot, GIF, or asciinema recording** (P38 item 4, F-22). The recording script exists; no artifact does.
5. **An `Evaluations`-framework adapter** (P39 item 1). Blocked, not skipped: the framework is absent from SDK 26.5 and 27.0 alike. `EvalCorpus.samples` is the pre-built seam, shaped like what `ArrayLoader` consumes.
6. **Schema-risk-metadata alignment** (P49 item 4). Blocked, not skipped: Apple ships no schema risk metadata, machine-verified absent under SDK 27.0. `authenticationPolicy`-based alignment (TLK015/016, TLKA006/007) ships in its place.
7. **A resource-budget bound on a consent grant** (P42 item 2, F-24).
8. **A corpus/pattern-version field in the provenance envelope** (P36 item 2). The format version is present; the corpus version the prompt names is not.
9. **The counter-argument in the Linux assessment** (P48 item 2). The recommendation is made and reasoned; "argue both sides" is one paragraph short.
10. **A licence declaration on the conformance vectors** (P41 item 1, F-23).
11. **Publishing itself.** Not a prompt deliverable, but the bible's Part 6 is emphatic and this audit found nothing contradicting it: no public remote, DCO and branch protection never exercised against a real contribution, `RELEASE_SIGNING_KEYS` still empty (AUDIT_REPORT_P42's F-13), `ADOPTERS.md` empty by design. Items 1 and 4 above are downstream of this one.

---

## 8. Fix queue

Smallest sufficient fixes only, ordered by ratio of risk-closed to effort. Items marked **[OUT OF SCOPE]** are new-feature work, listed so the boundary is explicit rather than implied.

| # | Fix | Finding | Size |
|---|---|---|---|
| 1 | Add one `PLATFORM_ASSUMPTIONS.md` entry for `TranscriptErrorHandlingPolicy` + `ContextOptions` recording the security assessment, with an `sdk-check` block (`expect: present`, `verified-sdk: 27.0`) so `sdk-drift` watches it; add one sentence to `ModelSessionTaint`'s docstring stating taint is never transcript-derived and survives a revert | F-21 | ~20 lines |
| 2 | Correct `SessionStaging.swift:15-22` and `PLATFORM_ASSUMPTIONS.md:353-359`: the "can only be built once the package compile-verifies against a 27 SDK / Until then" reasoning is stale — `GuardedLanguageModel.swift` proves the package already does. State the real current status (hook exists, wiring is roadmap) | F-20 | ~4 lines |
| 3 | Add a `PLATFORM_ASSUMPTIONS.md` entry for `canImport(Evaluations)` as a `since-sdk`-scoped absence claim, and re-scope the three source comments from "SDK 26.5" to name both SDKs verified | F-25 | ~12 lines |
| 4 | Declare the licence on `Conformance/vectors-v1.json` (a top-level `"license"` member) and `vectors-v1.schema.json`, and add one sentence to `CONFORMANCE.md` §1.1 saying the vectors are Apache-2.0 and meant to be vendored | F-23 | ~4 lines |
| 5 | Add the counter-argument paragraph to `POSITIONING.md`'s Linux section — the case that a guardrail without App Intents is a different product — so item 2's "argue both sides" is discharged and the deferral survives being re-litigated | P48 item 2 | ~8 lines |
| 6 | Run `Scripts/record-demo.sh` and commit the resulting cast/GIF; reference it from README and from the console section | F-22 | tooling exists |
| 7 | Add an isolation/termination contract to `TainlockHost`'s documentation (a host that traps or blocks inside `requestConfirmation`/`authenticate` takes the gate with it), and a `REGISTER.md` gap row | F-19 | ~10 lines |
| 8 | Commit `SENTINEL_ADDENDUM_P34-P44.md` and `SENTINEL_BIBLE_P45-P49.md` — they are untracked (§9). AUDIT_REPORT_P42.md §3's criticism was that the specification is not version-controlled with the code; that is now one `git add` from being fixed for this range | — | trivial |
| 9 | **[OUT OF SCOPE — new feature]** Add a CI job on an Xcode-27 runner (or a documented local pre-release gate) so `GuardedLanguageModel.swift` and its tests are compiled by something automated | F-17 | new job |
| 10 | **[OUT OF SCOPE — new feature]** Wire `DynamicProfile.onActivate`/`onDeactivate` to automatic `stage(inheriting:)` | F-20 | new adapter |
| 11 | **[OUT OF SCOPE — new feature]** Add a resource-budget bound to `ConsentGrantScope`, with the render-equals-enforce discipline the other four bounds have | F-24 | new API surface |
| 12 | **[OUT OF SCOPE — new feature]** Broaden `Redactor.overrideNeedles` beyond adjacency-bound literals. Note the tension: the needle table is additively extensible by rule packs and any broadening must not violate the pack format's weakening-unrepresentable property, so this is a design change, not a table edit | F-18 | design work |
| 13 | **[OUT OF SCOPE — operations, not repair]** Publish the first feed pack and transparency-log entry; start the clock | §7 item 1 | operations |

---

## 9. Git status at the end

Unchanged from the start of this audit except for the one file it was permitted to create.

```
A  AUDIT_REPORT_P42.md
?? AUDIT_REPORT_P51.md
?? SENTINEL_ADDENDUM_P34-P44.md
?? SENTINEL_BIBLE_P45-P49.md
```

No tracked file was modified. `AUDIT_REPORT_P51.md` is the only file this audit created. `AUDIT_REPORT_P42.md` was already staged before this session began; the two prompt documents were already present and untracked. See fix-queue item 8 — committing the two source documents would close, for this prompt range, the exact criticism AUDIT_REPORT_P42.md §3 opened with.
