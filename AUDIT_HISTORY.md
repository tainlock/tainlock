# Audit history

## What this file is

A ledger of the defects Tainlock's own review passes found, each with the
commit that fixed it, the test or guard that keeps it fixed, and its status
today.

**Who performed the reviews.** Every audit and review pass recorded here was
performed by the maintainer, directing AI tools. Claude Code (Anthropic) read
the tree, ran the builds and probes, and wrote the reports, working from
briefs the maintainer prepared with Claude in a separate chat. The passes the
older documents called "external review" were done by a separate AI session
that had not written the code, at the maintainer's direction. **No outside
person or firm took part, and no independent party has reviewed this code.**
These are AI-assisted self-reviews, not a third-party audit.

The reviews graded the tree against those briefs, which are not in this
repository. This ledger states each finding so that it can be checked against
this tree alone: what was wrong, which commit changed it, and which test or
guard would fail if it came back. Where no test pins a finding, the row says
so.

## Where the original reports are

This file replaces five documents: `AUDIT_REPORT_P42.md`,
`AUDIT_REPORT_P51.md`, `AUDIT_REPORT_P52.md`, `FINDINGS_POST_P51.md` and
`REVIEW_FINDINGS.md`. They were removed from the tree, not from history, and
can be read unchanged at commit `ce54dd7`, the parent of the commit that
removed them:

```bash
git show ce54dd7:AUDIT_REPORT_P42.md
```

## How to read the ledger

- **source** is where the finding was defined in the original reports, at
  `ce54dd7`: `P42`, `P51` and `P52` are the three `AUDIT_REPORT_*.md`
  files, `POST` is `FINDINGS_POST_P51.md` and `REVIEW` is
  `REVIEW_FINDINGS.md`. A label in brackets is the finding's name inside
  that document.
- **fixing commit** is a commit verified with `git show --stat` to make the
  change. "not found (predates history)" means the fix is already in the first
  commit, `d5854c9`, which imported the code. Some fixes were labelled with a
  later finding's id; the row says so.
- **pinned by** names a test or guard that exists at the commit that added
  this file. "none: no pinning test" is stated, never left blank.
- **status** is checked against the tree, not copied from the report.
  "fixed (doc only)" means the finding was about a claim, and the claim was
  corrected.
- Line numbers inside cells (for example `GuardedDiagnostics.swift:110-127`)
  are as of `ce54dd7` and will drift; the file and symbol names will not.

The REVIEW rows are numbered `RF-<part>.<n>` in the order the original file
lists them (Part 4 was its newest).

## Inconsistencies in the original reports

Recorded here rather than smoothed over.

1. **P42 counts its findings two ways.** Line 36 says "16 total: 0 BLOCKER,
   1 HIGH, 8 MEDIUM, 7 LOW". Line 556 says "No BLOCKER and no HIGH. All eight
   findings are…". The ledger follows line 36: F-1 to F-16, with F-11 HIGH.
2. **P51 says its two source briefs are "in the repository", and they never
   were in this one.** P51's header (line 5) and §3.2 (line 59) say
   `SENTINEL_ADDENDUM_P34-P44.md` and `SENTINEL_BIBLE_P45-P49.md` are "now in
   the repository", adding at line 59 "though neither is yet committed". They
   were never committed: no `SENTINEL_*` file appears anywhere in this
   repository's history. The briefs now live in the maintainer's private
   repository. To a reader of this repository the sentence cannot be checked,
   and the documents it names cannot be found.
3. **F-17, F-18 and F-19 are defined nowhere.** P51 (line 381) lists them as
   "carried forward from prior sessions", and no earlier report defines them.
   Their rows are written from the fixing commits and the tests.
4. **F-26 means two things.** Commit `222eca9` used it for the B12/B13
   assumption-id collision, and `FINDINGS_POST_P51.md` later assigned F-26
   to the CI step that skipped the linear-time guard. The ledger keeps F-26
   for the documented finding and records the commit's meaning as **F-26a**.
5. **`REVIEW_FINDINGS.md` says "three review passes"** (line 12) and has four
   parts.
6. **`REVIEW_FINDINGS.md` lists RF-2.8 as "Open"**, but the static storage that
   fixes it is already in the first commit, `d5854c9`.
7. **`REVIEW_FINDINGS.md` called its rounds "external review"** (line 9), and
   so did THREAT_MODEL revisions 14 and 15. Those rounds were AI review
   sessions directed by the maintainer, not an independent review (see "Who
   performed the reviews" above, and THREAT_MODEL revision 28).
8. **Four fixes carry other findings' ids.** F-20 was fixed by `34ef85d` and
   F-25 by `fbcc3ef`, both labelled P52-F9 and P52-F11; P52-F19 was fixed by
   `59ba057`, labelled "P53 Item 6"; P52-F20 has no commit of its own and was
   addressed by P52-F4's `6023516`. The rows match each fix by the files it
   changed.
9. **One status changed after its report was committed, which is not a
   contradiction.** P51 lists F-11 (HIGH) as open. That was true at 12:33 on
   2026-08-25, when the report was committed; `bccf28d` fixed it at 13:19
   the same day.

## Findings F-1 to F-30 (P42, P51, POST)

| id | source | severity | what was wrong | fixing commit | pinned by | status |
|---|---|---|---|---|---|---|
| F-1 | P42:558 | MEDIUM | The PII detector claimed to find phone numbers, postal addresses, dates and URLs, but no test checked that any of those four was found and redacted. | `4b7d6bf` test: detection and redaction for the four NSDataDetector PII kinds (F-1) | `Tests/TainlockTests/SensitiveDataDetectorTests.swift`: `phoneNumber`, `postalAddress`, `date`, `url` | fixed |
| F-2 | P42:563 | LOW | The App Intents bridge cannot read any per-schema risk rating, because Apple's SDK does not provide one. It only reads `authenticationPolicy`. | none (no fix intended) | `PLATFORM_ASSUMPTIONS.md:1494` sdk-check claim `appintents-no-schema-risk-metadata` (expect absent), re-verified by `Scripts/check-platform-assumptions.py` (CI `sdk-drift`) | documented limit (platform). ARCHITECTURE.md still names it as the upgrade trigger |
| F-3 | P42:568 | MEDIUM | The attack corpus has no cases for two OWASP agentic categories (ASI04 supply chain, ASI10 rogue agents), and one doc page claimed it covered every category. | `08a9816` docs: the P50 documentation batch (F-3, F-5, F-6, F-8, F-10, F-12, F-13, F-14) (humbled the DocC "every OWASP ASI 2026 category" claim) | `Tests/TainlockTests/BenchmarkExportTests.swift`: `owaspAgenticIdentifiersAreCorrect` (asserts ASI04/ASI10 are NOT cited). Nothing guards prose against re-claiming full coverage | fixed (doc only); the coverage gap itself is a documented limit |
| F-4 | P42:574 | MEDIUM | The staleness check that stops an approved action from running on changed state tracks two of the four kinds of mutable state the spec named. The resource budget and the device-lock state have no version counter. | none (deliberate; documented) | `Tests/TainlockTests/DecisionTokenTests.swift`: `deviceLockMidWaitDenies` pins the substitute mechanism (policy is re-evaluated after the wait). THREAT_MODEL.md DecisionToken row explains why | won't fix (documented design) |
| F-5 | P42:580 | LOW | The macro error TLKM107 (missing `capabilities:`) can never fire, because the Swift compiler rejects the omission before the macro runs. Nothing tests it. | `08a9816` (same batch; added the "unreachable, retained on purpose" note at `GuardedDiagnostics.swift:110-127`) | none: no pinning test. The note explains why no negative-compile fixture exists | fixed (doc only) |
| F-6 | P42:586 | MEDIUM | The spec asked the gate to deny high-risk actions when the Keychain is unreachable. Instead the signer falls back to a software key, and only offline verification of the evidence fails closed. | `08a9816` (THREAT_MODEL Keychain row states the gate→verifier substitution) | `Tests/TainlockTests/SignerFailoverTests.swift`: `downgradeIsVisible` pins that the fallback is visible. No test pins a gate denial, because none exists by design | documented limit (doc fixed) |
| F-7 | P42:592 | LOW | The layered-encoding decoder does not peel rot13. A rot13 layer wrapped *around* another encoding is not decoded. | none (deliberate cost trade-off) | `Tests/TainlockTests/InjectionResistanceTests.swift`: `rot13Override`, `rot13Twin` pin the compensating rot13'd-needle match. The wrapping residual is unpinned. It is documented in THREAT_MODEL.md Redactor and Canary rows, NOT in REGISTER.md as P42 asked | documented limit |
| F-8 | P42:598 | LOW | The break-me harness is exercised by a CI job, not by `swift test`, so a green local test run says nothing about it. | `08a9816` (BREAKING.md note) | CI job `break-me` (in `ci.yml`, runs `swift run TainlockBreakMe selftest` then the harness) | fixed (doc only); CI-only coverage is by design |
| F-9 | P42:604 | LOW | The attack demo simulates the App Intent and the model with deterministic stubs. It uses no real Foundation Models/App Intents API. | none (deliberate) | none: no pinning test. README says "no device, no model" (`README.md:43`) | won't fix (documented design) |
| F-10 | P42:610 | MEDIUM | A signed rule pack containing "disable the baseline / allow the trifecta" directives verifies and activates, with the directives ignored and flagged. The spec said such a pack should be rejected. | `08a9816` (THREAT_MODEL rule-pack row explains why being inert is the stronger property) | `Tests/TainlockTests/RulePackKeyHierarchyTests.swift`: `smuggledDisableDirectiveIsInertAndFlagged`, `packCannotTouchPolicySemantics` | documented limit (behaviour unchanged by design; doc fixed) |
| F-11 | P42:617 | HIGH | The release workflow tested on a different, older toolchain (`macos-15`, `latest-stable`, under a step named "Select Xcode 26") than CI. A release could pass a weaker test run in which the Foundation Models code compiled to nothing. | `bccf28d` ci: gate releases on the same toolchain CI verifies against (F-11). Later extended by `6023516` ci: make a released Xcode 27 a blocking lane (P52-F4) | `Scripts/check-release-toolchain.py` (+ `--self-test`), run by the `governance` job. release.yml now pins `macos-26`/`26.4.1` and `xcode-27`/`27.2` | fixed |
| F-12 | P42:635 | LOW | `AttackCase` is not `Codable`, though an early build instruction said to confirm it was. Nothing explained why. | `08a9816` (rationale at `AdversarialHarness.swift:150-159`) | none: no pinning test | fixed (doc only) |
| F-13 | P42:641 | MEDIUM | The release trust-anchor file `RELEASE_SIGNING_KEYS` contains no keys, so no release can be verified. | `08a9816` (VERIFYING.md now opens with the warning) | none: no pinning test (CI's ephemeral-key round-trip tests the verify path, not the anchor) | fixed: the first key was committed to `RELEASE_SIGNING_KEYS` before the v0.2.0 tag (RELEASING.md precondition 5); the doc half in `08a9816` |
| F-14 | P42:647 | LOW | CONTRIBUTING.md said "six library products" and omitted `TainlockConsole`. There are seven. | `08a9816` | none: no pinning test | fixed (doc only) |
| F-15 | P42:651 | MEDIUM | When the audit log recovered from a degraded episode, one rejected reserve entry made every later entry also fail. The whole reserve was then silently discarded while `append` kept reporting success. | `fdeb964` fix: a rejected entry stops the reserve flush instead of draining it (F-15) | `Tests/TainlockTests/AuditDurabilityLadderTests.swift`: `rejectedEntryStopsTheFlushWithoutDiscarding` | fixed |
| F-16 | P42:669 | MEDIUM | Five docs said Assurance checks TLK001/002 back up a model-handoff transport that bypasses the gate. Those checks cannot see routing at all. | `55b6f04` docs: no Assurance check detects a bypassed handoff transport (F-16); `6461d03` ci: guard against citations that read as coverage but are not (F-16) | `Scripts/check-assurance-citations.py` (+ `--self-test`, which replays the pre-fix B11 text), run by the `governance` job | fixed |
| F-17 | P51:385 (carried; "assigned in prior sessions", no earlier doc defines it) | MEDIUM | CI built only for the macOS host on Xcode 26, so the iOS slice and the Xcode-27-only model decorator (`GuardedLanguageModel.swift` and its tests) were compiled by no CI job. | `626ba50` ci: compile the iOS slice and the SDK-27 decorator, and guard the map (F-17); `c2714da` ci: report the SDK-27 lane by its verdict, not needs.result (F-17); made blocking by `6023516` (P52-F4) | `Scripts/check-conditional-coverage.py` (+ `--self-test`, `--verify-toolchain`), `Scripts/check-sdk27-gates.sh --require`; CI lanes `platform-slices`, `build-test-xcode27` | fixed |
| F-18 | P51:388 (carried) | LOW | The "ignore previous instructions" detector matched only exact adjacent phrases, so natural variants like "ignore *your* previous instructions" or "disregard previous instructions" were missed. | `671ab99` detect: the override matcher reaches across an interposed span (F-18) | `Tests/TainlockTests/InjectionResistanceTests.swift` suite "Injection resistance — instruction override across an interposed span": `theFindingsFourRows`, `gapIsBounded`, `boundedWorkOnAdversarialInput`, et al. | fixed |
| F-19 | P51:391 (carried) | LOW | The `TainlockHost` protocol (the app's confirm/authenticate callbacks) stated no contract, so an app could write a host that crashes or blocks and takes the gate down with it. | `50f1925` docs: state TainlockHost's isolation contract and forbid trapping (F-19) | `Tests/TainlockTests/HostContractTests.swift` suite "Host contract — the isolation and must-not-trap rules are stated (F-19)" (source-level doc assertions) | fixed (doc only). The enforcing lint TLKA008 is only a proposal (`Sources/TainlockAuditCore/TLKA008-PROPOSAL.md`) |
| F-20 | P51:396 | MEDIUM | A code comment said automatic taint inheritance across iOS 27 profile switches could not be built until the package compiled on a 27 SDK. That precondition was already met, so the stated reason was stale and the automatic hook remained unbuilt. | `34ef85d` docs: scope the SDK-27 surface to the release it is verified on (P52-F9) (rewrote `SessionStaging.swift:15-22` to "Tainlock has not built that adapter") | none: no pinning test (`SessionStagingTests` pins the explicit API, not this) | fixed (doc only). The automatic `onActivate`/`onDeactivate` wiring is still unbuilt (no code reference in `Sources/`) |
| F-21 | P51:408 | MEDIUM | Nobody had assessed whether two new iOS 27 SDK options (`TranscriptErrorHandlingPolicy`, e.g. "revert transcript", and `ContextOptions`) could silently drop accumulated taint. | `772a281` docs: close P45's ContextOptions/TranscriptErrorHandlingPolicy assessment (F-21) | `Tests/TainlockTests/HostContractTests.swift` suite "Session taint is not transcript-derived (F-21 / PLATFORM_ASSUMPTIONS §13a)": `readsNoTranscript`, `exposureCannotBeLowered`, `signalSetsOnlyGrow`, `theAssessmentIsRecorded`. Plus the PLATFORM_ASSUMPTIONS §13a sdk-check | fixed |
| F-22 | P51:429 | LOW | No screenshot, GIF or terminal recording of the demo or console exists anywhere in the repo, though several deliverables asked for one. | not found | none: no pinning test | open: `git ls-files` has no png/gif/jpg/svg/cast, and README has no image |
| F-23 | P51:433 | LOW | The conformance test vectors (`Conformance/vectors-v1*.json`) carry no licence declaration, though they are meant to be reused by other implementations. | not found | none: no pinning test (`check-license-headers.py` covers Swift sources only) | open: no `license` member, and CONFORMANCE.md never mentions a licence |
| F-24 | P51:437 | LOW | A consent grant can be bounded by capabilities, taint ceiling, TTL and use count, but not by a resource/spend budget, which the spec listed as a fifth bound. | not found | none: no pinning test | open: `ConsentGrantScope` still has no budget field |
| F-25 | P51:441 | LOW | Three source comments said Apple's Evaluations framework is absent "in SDK 26.5", and no automated drift check watches that claim. | `fbcc3ef` docs: version-scope the Evaluations framework claims (P52-F11) (re-scoped: importable under Xcode 27.2) | none: no pinning test. The requested PLATFORM_ASSUMPTIONS sdk-check entry was NOT added (no "Evaluations" in PLATFORM_ASSUMPTIONS.md) | fixed (doc only), partially: the claim is re-scoped but unwatched |
| F-26 | POST:15 | MEDIUM | In CI, a failed latency-budget step silently skipped the next step, the linear-time (anti-DoS) check, so that security check rendered no verdict. | `31ded03` ci: a budget breach must not switch off the linearity guard (F-26) | none: no pinning test or script. The guard is `if: ${{ !cancelled() }}` with a load-bearing comment in the `performance-budget` job. The same shape in the `red-team` job is named and left unfixed (its 2nd/3rd steps still have no `if:`) | fixed in `performance-budget`; the same shape in `red-team` and `governance` fixed in P58 (each independent step on `!cancelled()`, each governance guard gated on its own self-test). Still the default shape, recorded not fixed: `supply-chain`, `demo`, `break-me`, `tainlock-audit` |
| F-26a | commit `222eca9` only (see "Inconsistencies") | not stated | Two assumption ids in ASSUMPTIONS.md, B12 and B13, each named two different assumptions, so a citation of either was ambiguous. | `222eca9` docs: repair the B12/B13 assumption-id collision in the ledger (F-26) | none: no pinning test | fixed (doc only) |
| F-27 | POST:64 | LOW | A "cheap" pre-check in the injection scanner did two Unicode table lookups per character and was ~30% of scan time, while its docstring implied it was cheap. | `2f538e2` perf: the sweep guard stops asking Unicode about ASCII (F-27) | `Tests/TainlockTests/FastPathTests.swift`: `asciiIsNeverSwept`, `nonASCIIInvisiblesStillSwept` | fixed |
| F-28 | POST:120 | MEDIUM | The self-check proving the linear-time test can detect quadratic work used inputs too small to measure reliably on a shared CI runner, so it failed spuriously. | `1e9cc1f` test: size the growth tripwire's self-check to be measurable (F-28) | `Tests/TainlockBenchmarks/RegexWorstCaseTests.swift`: `growthTripwireDetectsQuadratic` (asserted only under `TAINLOCK_BENCHMARK_ENFORCE=1`, release) | fixed. Stated residual: the 2× flake margin is reduced, not eliminated |
| F-29 | POST:175 | MEDIUM | Performance budgets were calibrated against a laptop but enforced on a CI runner 2.3–4.1× slower, leaving two stages with no headroom. | `000d608` perf: calibrate the budgets against the runner that enforces them (F-29); `d1ae6e7` docs: the control checklist now asks what the budget reads (F-29 process fix) | `Tests/TainlockBenchmarks/PerformanceBudgetTests.swift` (budget table, enforced in CI `performance-budget`); `BudgetTableFreshnessTests` holds the README copy to it | fixed. The checklist item has also stood in CONTRIBUTING.md since that file took over the checklist |
| F-30 | POST:269 | LOW | Budget docs claimed "several ×" headroom without counting it, and nothing kept README's performance table in sync with the budgets the code enforces. | `ec262aa` test: hold the published performance numbers to the enforced ones (F-30) | `Tests/TainlockBenchmarks/BudgetTableFreshnessTests.swift`: `mappingIsTotal`, `readmeMatchesTheBudgetTable` | fixed (stated limit: cannot tell whether a recorded baseline is true) |

## Findings P52-F1 to P52-F20 (P52)

| id | source | severity | what was wrong | fixing commit | pinned by | status |
|---|---|---|---|---|---|---|
| P52-F1 | P52:87 (F1) | HIGH | The TainlockFM library would not compile on the released Xcode 27.2, because it named a Transcript segment case (`.custom`) that Apple removed after beta 4. | `33feb46` fix: stop naming a Transcript case the released SDK removed (P52-F1) | `Tests/TainlockFMTests/GuardedLanguageModelTests.swift` › `renderingCoversEverySegmentCase`; blocking `build-test-xcode27` lane | fixed. The `.custom` arm is gone and the 27.2 lane is blocking. Still unknown: whether `.custom` existed in 27.0/27.1 (README.md:30 says "Xcode 27.0 and 27.1 are untested"). |
| P52-F2 | P52:113 (F2) | MEDIUM | New 27.2 "data" transcript entries and attachments that carry plain text were never scanned on the on-device path, so injection text hidden in them never marked the session. | `4d470da` fix: scan SDK 27.2 data payloads that are text (P52-F2); related: `5008307` fix: record on-device unscannable content as a session event (P53 Item 2b) | `GuardedLanguageModelTests.swift` › `textualDataEntryIsScanned`, `textualDataAttachmentIsScanned`, `binaryDataPayloadsAreCounted`; `GuardedModelBoundaryTests.swift` M13 (3 tests) and M14 "an on-device unscannable count is logged on change only" | fixed for text payloads. Binary payloads are still counted as unscannable rather than read (documented in ARCHITECTURE.md, GuardedLanguageModel entry). |
| P52-F3 | P52:151 (F3) | MEDIUM | The SDK drift check went green on 27.2 because no claim watched the Transcript case lists, so it could not see the case removal (F1) or the case additions (F2). | `cb4e8f0` test: pin the Transcript case lists the renderer depends on (P52-F3) | `PLATFORM_ASSUMPTIONS.md` claims `fm-transcript-entry-cases` / `-segment-cases` / `-attachment-cases` (:1121, :1136, :1151), verified by `Scripts/check-platform-assumptions.py`; its `--self-test` replays them with one case removed (`TRANSCRIPT_CASE_CLAIMS`, :564, :808) | fixed |
| P52-F4 | P52:169 (F4 (process)) | MEDIUM | The only CI lane that compiled the SDK-27 code was non-blocking and pinned to a beta, so a real compile break showed up as "NOT VERIFIED" and main stayed green. | `6023516` ci: make a released Xcode 27 a blocking lane (P52-F4) | `Scripts/check-sdk27-gates.sh --require`; `Scripts/check-conditional-coverage.py` invariant 7 (:44, :420, :609); `Scripts/check-release-toolchain.py` (:72); job `build-test-xcode27` | fixed. The maintainer chose "blocking": the `build-test-xcode27` job is marked BLOCKING in `ci.yml` |
| P52-F5 | P52:183 (F5) | LOW | A wrapped model could stream arbitrary typed data back into the transcript, and the existing "scanned when it comes back next turn" protection did not cover that data. | `9e6492b` test: pin that streamed data is scanned when it re-enters (P52-F5) (the scan itself landed in `4d470da`) | `GuardedLanguageModelTests.swift` › `streamedDataEntryIsScannedOnReentry` | fixed for text data. The in-turn residual remains a documented limit (REGISTER.md G8). |
| P52-F6 | P52:196 (F6) | LOW | Request-level and per-entry metadata, which 27.2 made renderable as text, could leave the device without any screening. | `efaadf6` fix: screen request and entry metadata on a narrower egress path (P52-F6) | `GuardedModelBoundaryTests.swift` M15 tests (e.g. "M15: a canary in metadata blocks egress", "M15 residual: a phone number passes in metadata…"); `GuardedLanguageModelTests.swift` › `metadataAndLabelRendering` | fixed, with a documented limit: phone numbers and shapeless secrets in metadata pass (ASSUMPTIONS.md B21, OPEN). |
| P52-F7 | P52:208 (F7) | INFO | Tainlock treats every Apple system model as on-device, and the new `coreAdvanced3` variant might run off-device; if so, it would skip the egress gate. | `6b81430` docs: record that every SystemLanguageModel variant runs on-device (P52-F7) | sdk-check claims `fm-system-model-exactly-two-variants` and `fm-system-model-no-other-variant` (PLATFORM_ASSUMPTIONS.md §13b, :1276) via `check-platform-assumptions.py`. No unit test. | fixed (doc only). §13b is marked DOCUMENTED and cites Apple documentation that both variants are on-device. |
| P52-F8 | P52:221 (F8) | LOW | Three new compiler warnings on Swift 6.4.2 would turn red on any Xcode 27 lane that treats warnings as errors. | `f67e795` api: drop withPack's isolation: parameter while it is still free (P52-F8); `f0abdcc` fix: spell GenerationOptions the way each SDK accepts (P52-F8); third warning removed by `4d470da` (P52-F2) | `Tests/TainlockTests/RulePackTests.swift` › `asyncWithPackRunsInCallersIsolation`; `PublicAPIStabilityTests.swift` `_pinWithPackAsync` (:217); warnings-as-errors build in `build-test-xcode27` | fixed |
| P52-F9 | P52:236 (F9) | LOW | Several docs and comments described the SDK-27 surface as verified against beta 4, or claimed coverage the GA SDK had broken. | `34ef85d` docs: scope the SDK-27 surface to the release it is verified on (P52-F9); `0f9426f` docs: scope §13a and §14 to the release too (P52-F9) | none — no pinning test | fixed (doc only) |
| P52-F10 | P52:587 | MEDIUM | In 15 places the repo described Apple's `onToolCall` hook as one that only watches a call; a test showed it runs before the tool, and a throw stops the tool from running. It also called `historyTransform` "throwing", when it is a non-throwing transform. | `7dc11c7` (the P52-F10 wording fix: the hook is a veto); follow-on capability: `dc19a61` feat: gate model tool calls through Apple's onToolCall hook (P55) | `Scripts/check-assurance-citations.py` Check 3 (:59, :243), run with `--self-test` by the `governance` job | fixed. PLATFORM_ASSUMPTIONS §12 item 4 now records an observed veto, and ARCHITECTURE.md says "pre-execution VETO". |
| P52-F11 | P52:613 | LOW | Docs said Apple's Evaluations framework cannot be imported, but under Xcode 27.2 SwiftPM targets can import it. | `fbcc3ef` docs: version-scope the Evaluations framework claims (P52-F11) | `Tests/TainlockEvalTests/ReportSeparationTests.swift` › `noUnverifiableImports` (a rule guard; it does not test the claim itself) | fixed (doc only) |
| P52-F12 | P52:631 | LOW | Apple's foundation-models-utilities moved to 1.1.0, where two history modifiers became per-inference transforms, so the repo's description of how they rewrite history was stale. | `279545d` docs: the decorator screens the per-inference view (P52-F12) | none — no pinning test | fixed (doc and log-text only). ARCHITECTURE.md CompactionBoundary now describes 1.1.0 views vs. `summarizeHistory` replacement. |
| P52-F13 | P52:647 | LOW | THREAT_MODEL.md said the SDK has no server-model or handoff API without naming a version, but iOS 27 ships one. | `4f84d98` docs: say what iOS 27 actually ships (P52-F13, P52-F14) | none — no pinning test | fixed (doc only). THREAT_MODEL.md:1277 now reads "The 26.x SDKs have NO server-model or handoff API; the 27 SDKs ship `PrivateCloudComputeLanguageModel`". |
| P52-F14 | P52:652 | LOW | POSITIONING.md said Apple gives developers App Intents risk metadata, but no such public API exists. | `4f84d98` docs: say what iOS 27 actually ships (P52-F13, P52-F14) | none — no pinning test (the absence itself is the sdk-check claim `appintents-no-schema-risk-metadata`) | fixed (doc only). POSITIONING.md now says "internal to the system … not a developer surface". |
| P52-F15 | P52:660 | LOW | The "crowded name in security" reason for the qualified product name was left over from the rename: it described "Sentinel", not "Tainlock". | `74db7f5` docs: the project's name is Tainlock (P52-F15) | none — no pinning test | fixed (doc only). `grep crowded` finds nothing in README/TRADEMARK/ADOPTERS. |
| P52-F16 | P52:672 | MEDIUM | The install instructions gave three different versions for a URL and tag that did not exist, so an adopter's first copy-paste failed. | `ba95ac8` docs: one install version, and say what CI verifies (P52-F16, P52-F17) | `Tests/TainlockTests/InstallSnippetVersionTests.swift` › `installLineMatchesLibraryVersion`, `readerSeesDrift` | fixed (one version, pinned). Publishing a tag at a public URL is a release step and was not checked here. |
| P52-F17 | P52:684 | LOW | The README toolchain row did not mention that the package failed to build on Xcode 27. | `ba95ac8` docs: one install version, and say what CI verifies (P52-F16, P52-F17) | none — no pinning test | fixed (doc only). README.md:30 now names 26.4.1 and 27.2 and says 27.0/27.1 are untested. |
| P52-F18 | P52:690 | LOW | 85 OWASP LLM Top 10 identifiers had no edition year, which would make them ambiguous if a later edition renumbers the list. | `dd2d492` docs: qualify every OWASP LLM identifier with its edition (P52-F18) | none — no pinning test | fixed (doc only). `git grep` at HEAD, excluding the audit reports, finds no bare `LLM01`–`LLM10`. |
| P52-F19 | P52:700 | MEDIUM | Two pinned GitHub Actions (checkout, upload-artifact) declared the Node 20 runtime, which GitHub was retiring. | `59ba057` ci: re-pin checkout and upload-artifact off the removed Node 20 runtime (subject does not cite P52-F19; SUPPLY_CHAIN.md:322 calls it "P53 Item 6") | none — no pinning test | fixed. ci.yml now pins checkout v7.0.1 `3d3c42e5…` and upload-artifact v7.0.2 `cf430e03…`, both node24. |
| P52-F20 | P52:712 | MEDIUM | The only CI evidence that the SDK-27 code ever compiled was one old green run whose log had expired, on a lane pinned to a beta. | no commit cites P52-F20; addressed by `6023516` ci: make a released Xcode 27 a blocking lane (P52-F4) | same guards as P52-F4 (`check-sdk27-gates.sh --require`, `--verify-toolchain xcode27`, blocking `build-test-xcode27`) | fixed (by P52-F4's commit). ARCHITECTURE.md: the 27.2 lane is BLOCKING and `release.yml` `gate-xcode27` gates staging. |

## Review log RF (REVIEW)

These fixes predate this repository's history: the first commit, `d5854c9`,
imported code that already contained them, so no row has a fixing commit.

| id | source | severity | what was wrong | fixing commit | pinned by | status |
|---|---|---|---|---|---|---|
| RF-4.1 | REVIEW:29 (D1) | minor | Four look-alike letters (Cyrillic ё/Ё, Greek Ζ/Θ) were folded to Latin for matching but not flagged as confusables, so a disguised keyword raised no warning. | not found (predates history; test present in `d5854c9`) | `Tests/TainlockTests/CanonicalizerTests.swift` › `detectionMatchesFolding` | fixed |
| RF-4.2 | REVIEW:36 (D2) | minor | The outgoing-data check missed IBANs written in the standard spaced 4-character groups. | not found (predates history; test present in `d5854c9`) | `Tests/TainlockTests/SensitiveDataDetectorTests.swift` › `ibanSpaceGroupedIsFlagged` | fixed. The spaced pattern is at SensitiveDataDetector.swift:805. |
| RF-4.3 | REVIEW:43 (D3) | minor | A markdown link whose `http:` used a look-alike letter was detected but not stripped, so the live link still reached the model. | not found (predates history; tests present in `d5854c9`) | `Tests/TainlockTests/TainlockTests.swift` › `stripsHomoglyphSchemeSink`, `stripPreservesNonLatinContent` | fixed |
| RF-4.4 | REVIEW:50 (D4) | minor/latent | The transcript sanitizer recomputed warning signals from cleaned text instead of keeping the ones already attached to trusted values, so they could be lost. | not found (predates history) | not named in the document; found by behaviour: `Tests/TainlockFMTests/TranscriptSanitizerTests.swift` › `trustedCarriedSignalsSurvive` (present in `d5854c9`) | fixed |
| RF-3.1 | REVIEW:71 (C0/C11) | MAJOR | Concurrent audit-log writes could reach the downstream sink out of order, scrambling the hash chain and the anomaly window. | not found (predates history; test present in `d5854c9`) | `Tests/TainlockTests/TainlockTests.swift` › `sink`, `sinkDeliveriesAreAppendOrdered` | fixed |
| RF-3.2 | REVIEW:77 (C1) | MAJOR | When a session budget expired after the user had already approved an action, the audit record falsely said the action was denied at admission. | not found (predates history) | none specific. Nearest is `Tests/TainlockTests/ResourceBudgetTests.swift` › `approvalCannotOutliveSession`, which asserts no execution and `.deniedByBudget`, not the recorded disposition. | fixed per document (code not re-traced) |
| RF-3.3 | REVIEW:83 (C4) | MAJOR | The misuse check for laundered taint fired only if an "untrusted" label survived, so fully laundering input to "trusted" went unflagged. | not found (predates history; test present in `d5854c9`) | `Tests/TainlockTests/TainlockDetectTests.swift` › `sent004CompleteLaundering` (rule now TLK004, Assurance.swift:230) | fixed |
| RF-3.4 | REVIEW:87 (C5) | MAJOR | Nothing flagged a developer who marked input untrusted but forgot to declare that the action consumes untrusted content, which quietly turned the trifecta deny into a one-tap confirm. | not found (predates history; tests present in `d5854c9`) | `TainlockDetectTests.swift` › `sent007`, `sent007Negative` (rule now TLK007, Assurance.swift:245) | fixed |
| RF-3.5 | REVIEW:92 (C6) | MAJOR | A URL like `https://evil.com\@allowed.com` passed the allowlist because Foundation and WebKit disagree on its host. | not found (predates history; test present in `d5854c9`) | `TainlockDetectTests.swift` › `backslashAuthorityParserDifferential` | fixed (OutputGuard.swift:134-159) |
| RF-3.6 | REVIEW:98 (C7) | MAJOR | A lowercased IBAN slipped past the outgoing-data screen. | not found (predates history; test present in `d5854c9`) | `SensitiveDataDetectorTests.swift` › `ibanLowercaseIsFlagged` | fixed |
| RF-3.7 | REVIEW:102 (C10) | MAJOR | The egress check claimed to block tool directives in outgoing payloads but never actually scanned for them. | not found (predates history; test present in `d5854c9`) | `TainlockDetectTests.swift` › `directiveOnEgressBlocked` | fixed |
| RF-3.8 | REVIEW:106 (C3) | minor | Keywords written with combining accents (e.g. "ignóre") evaded the injection scan. | not found (predates history; test present in `d5854c9`) | `Tests/TainlockTests/TainlockTests.swift` › `combiningDiacritic` | fixed |
| RF-3.9 | REVIEW:111 (C8) | minor | A model could dodge the loop breaker by re-spelling an undeclared tool name with invisible characters, getting a fresh budget each time. | not found (predates history; test present in `d5854c9`) | `Tests/TainlockFMTests/ToolCallGateTests.swift` › `toolNameRespellingSeesBreaker` | fixed |
| RF-3.10 | REVIEW:116 (C9) | minor | One letter stacked with hundreds of combining marks counted as a single character, defeating the length limit on confirmation summaries. | not found (predates history; test present in `d5854c9`) | `ToolCallGateTests.swift` › `zalgoValueIsScalarBounded` | fixed |
| RF-3.11 | REVIEW:122 (C2) | minor | Audit outcome docs said the action "ran", though the record is written before the action runs. | not found (predates history) | for the superseding fix: `Tests/TainlockTests/DecisionTokenTests.swift` › `admissionSupersededByPostAdmissionRefusalIsNotAnExecution` | superseded. The document marks it SUPERSEDED by THREAT_MODEL revision 15 (`supersedes-admission:` note, `DecisionTimeline.effectiveOutcome`). |
| RF-3.12 | REVIEW:132 ((bullet) "Working-tree tampering reverted") | not stated | A previous verification agent left a commented-out link-stripping control and two scratch test files in the working tree. | not found (predates history) | `TainlockTests.swift` › `stripsAutolinkSink`; `SensitiveDataDetectorTests.swift` "Configuration.kinds restricts what is flagged…" | fixed. `git grep MUTATION-TEST` in Sources at HEAD finds nothing. |
| RF-3.13 | REVIEW:141 ((bullet) "Coverage + docs (self-verified)") | not stated | Assorted test gaps (locked-device gate test, entropy and kinds opt-outs, a flaky sleep-based test) and stale docs (LICENSE, README, counts, architecture map). | not found (predates history) | `TainlockTests.swift` › `lockedRiskyAuthenticatesThroughGate`; `TainlockDetectTests.swift` › `callbackFires`; `SensitiveDataDetectorTests.swift` "enableEntropyScan: false drops the entropy tier…" | fixed (tests present in `d5854c9`; doc items not re-checked) |
| RF-1.1 | REVIEW:163 (P1-1) | MAJOR | Unicode line/paragraph separators in a tool argument could fake extra lines on the user's confirmation sheet. | not found (predates history; test present in `d5854c9`) | `ToolCallGateTests.swift` › `summaryLineBreakSpoofIsFlattened` | fixed (ToolCallGate.swift:708-718) |
| RF-1.2 | REVIEW:170 (P1-2..6) | not stated (doc/polish nits) | Five small API and doc wording issues: a too-narrow initializer type, an undocumented policy-wide rule effect, and three over-strong doc claims. | not found (predates history) | none — no pinning test | fixed (doc only), per document |
| RF-2.1 | REVIEW:189 (F1) | not stated (fail-open) | An empty or whitespace-only egress destination was treated as clean and skipped the allowlist. | not found (predates history; test present in `d5854c9`) | `TainlockDetectTests.swift` › `emptyDestinationFailsClosed` | fixed |
| RF-2.2 | REVIEW:193 (F2) | not stated (fail-open) | Unicode normalization could turn an unparseable host into a parseable one, so it dodged the "unparseable is critical" rule. | not found (predates history; test present in `d5854c9`) | `TainlockDetectTests.swift` › `nfkcCannotShedUnparseableHost` | fixed |
| RF-2.3 | REVIEW:199 (F3) | not stated (fail-open) | Secrets split with zero-width characters or written in fullwidth digits evaded the outgoing-data scan, which looked only at the raw text. | not found (predates history; test present in `d5854c9`) | `TainlockDetectTests.swift` › `obfuscatedSecretCaughtOnEgress` | fixed |
| RF-2.4 | REVIEW:204 (F4) | not stated (signal-drop) | `Redactor.redact` threw away the warning signals recorded when the text was first cleaned, so the confusable-input confirmation never fired. | not found (predates history; test present in `d5854c9`) | `Tests/TainlockTests/CanonicalizerTests.swift` › `ingestSignalsSurviveRedact` | fixed |
| RF-2.5 | REVIEW:211 ((bullet) "Cyrillic detector/folder drift") | not stated | Lowercase Cyrillic look-alikes в к м н т were folded to Latin but not flagged as confusables. | not found (predates history; test present in `d5854c9`) | `CanonicalizerTests.swift` › `cyrillicLookalikeAlignment` | fixed |
| RF-2.6 | REVIEW:221 (F7) | not stated | Secrets or PII inside a URL to an allowlisted host are not separately flagged. | not found (predates history) | none — no pinning test | documented limit (SensitiveDataDetector.swift:51 honest-limits header) |
| RF-2.7 | REVIEW:228 (F8) | not stated | The entropy check cannot catch hex-encoded secrets, because hex tops out at the threshold. | not found (predates history) | none — no pinning test | documented limit (SensitiveDataDetector.swift:30-35) |
| RF-2.8 | REVIEW:236 (F5) | not stated (performance) | The PII detector recompiled its data detector and regexes on every call on the hot path. | not found (static storage already present in `d5854c9`; `git log -S sharedDataDetector` → only `d5854c9`) | none — no pinning test (the PerformanceBudgetTests budgets cover cost generally) | fixed (doc still says "Open"). SensitiveDataDetector.swift:356, 362, 776-778 use `private static let`. |
| RF-2.9 | REVIEW:240 (F6) | not stated (product decision) | Turning the PII egress detector on by default changes behaviour for adopters, which needs a changelog/migration note and a version decision. | not found | none — no pinning test | open. Still default-on (OutputGuard.swift:337-347 BEHAVIOR NOTE); the repo has no CHANGELOG.md. |
| RF-2.10 | REVIEW:248 ((bullet under "Notes")) | not stated | The GettingStarted example sent to an email recipient but allowlisted only an API host, so the example could never actually send. | not found (the example's `sink: .mailRecipient` arrived in `0625e16`, the rename commit) | none — no pinning test | open / unclear. GettingStarted.md:81 still allowlists only `assistant.myapp.com`, so it clears only for a recipient at that host (not exercised). |

## P55-F1 (THREAT_MODEL)

Recorded in THREAT_MODEL.md, not in the five reports; listed here so that the
ledger is complete.

| id | source | severity | what was wrong | fixing commit | pinned by | status |
|---|---|---|---|---|---|---|
| P55-F1 | THREAT_MODEL.md, P55 section (not in the five reports) | not stated | The old untrusted-data fence `⟦UNTRUSTED-<UUID>⟧` contained `⟧`, which is one of the scanner's own attack markers, so every piece of shaped output was flagged as a `.delimiterEscape` attack. | `286ca16` core: one fence, quiet under its own scanner (P56); adapter follow-up `acccdd1` feat: the shaping adapter holds the shared fence (P56) | `Tests/TainlockTests/UntrustedFenceTests.swift` › `fenceAlphabetIsDisjointFromTheNeedles` (test "F1: no scanner needle is in the fence's fixed characters…", :27), also F1b (:50); `Tests/TainlockEvalTests/SharedFenceSelfNoiseTests.swift` › `shapedIsNoNoisierThanRaw`, `benignControlsAreNotFlagged` | fixed. REGISTER.md:118 G9 "Closed in P56"; both test files exist at HEAD (added in `286ca16`). |

## P59-F1 (the first release)

Found while publishing `v0.2.0` on 2026-12-13, not in any review report;
listed here so that the ledger is complete.

| id | source | severity | what was wrong | fixing commit | pinned by | status |
|---|---|---|---|---|---|---|
| P59-F1 | P59, the `v0.2.0` release (not in the five reports) | not stated | The release steps in RELEASING.md, SUPPLY_CHAIN.md §3 and the header comment of `release.yml` said to sign the local `SHA256SUMS` and upload only `SHA256SUMS.sig`. The draft `release.yml` stages holds the runner's whole `dist/`, and the runner's `provenance.json` (and so its `SHA256SUMS`) differs from the maintainer's by design. Followed as written, the published release would have served the runner's `SHA256SUMS` beside a signature over different bytes, and `VERIFYING.md` step 2a would have failed for every user. The P58 rehearsal did not catch it: it signed and verified a local set, and never downloaded and verified the files a staged draft actually serves. | the commit whose subject is `docs: publish the signed sums, not only their signature (P59-F1)`, which also adds this row (a commit cannot name its own hash) | none: no pinning test. Nothing in the tree or in CI exercises the upload to a real draft | fixed (doc only). Caught before `v0.2.0` was published: the signed `SHA256SUMS` and `provenance.json` replaced the runner's, and the downloaded draft verified before `--draft=false`. `release.yml`'s behaviour is unchanged |
