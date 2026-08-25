# AUDIT_REPORT_P42 — Completeness, Correctness, and Drift Audit

**Date:** 2026-08-21 · **Commit:** `0625e16` · **Branch:** `main` · **Tree:** clean
**Scope:** P0–P33 graded against their source prompts. P34–P41 reported as a single ungraded UNSOURCED gap (§3).
**Nature:** Read-only. The only file created by this audit is this one.

---

## 1. Verdict

**Yes, with one scope caveat.** For every prompt whose source text could be obtained (Stage 0 Phases 0–4, P0–P33), the repository is a faithful implementation: 178 of 190 graded deliverables are PRESENT with cited code, 12 are PARTIAL, and there are **zero MISSING and zero DRIFT** rows. No BLOCKER was found — the four non-negotiable principles are enforced by tests and by structural guards that would fail if violated, not merely asserted in prose. The caveat is coverage, not quality: the P34–P41 prompt document does not exist on this machine, so roughly a fifth of the nominal prompt range could not be audited at all.

Two things distinguish this repository from the usual "faithful implementation" verdict, and both cut against the audit's own skepticism. First, the corrections in P25–P30 were genuinely applied rather than papered over: the trust-keyed fast path P27 ordered removed is gone, and its removal is pinned by a test whose own comment forbids its deletion. Second, the repo publishes its gaps where an auditor will actually find them — `REGISTER.md` carries eight structural gaps (G1–G8) including "wrong developer declarations" as "the largest residual risk in the whole system," and `TainlockDemo` mode 3 *demonstrates* that gap by exfiltrating a canary through a live gate rather than describing it.

**The two findings that matter most are not in the security core.** The single HIGH (**F-11**) is a release-process gap: `release.yml` builds and tests on `macos-15` with `latest-stable` under a step named "Select Xcode 26," while every CI job pins `macos-26` / Xcode 26.4.1 — so the release gate may run on reduced coverage, with the entire `canImport(FoundationModels)` adapter layer silently excluded. The most interesting MEDIUM (**F-15**) is in the audit chain's degradation ladder, where a defense-in-depth branch behaves worse than its own comment promises: one rejected reserve entry cascades into discarding the whole reserve while `append` keeps returning success. Neither is reachable in normal operation; both sit in code whose stated purpose is to hold up when normal operation has already failed.

Beyond those, the honest criticism available is not that claims outrun code. It is that a handful of claims are backed by narrower evidence than their phrasing implies (F-1, F-3, F-5), and that two deliberate divergences from the prompts are under-documented relative to how much they change the guarantee (F-6, F-10).

---

## 2. Counts

| Status | Count |
|---|---|
| PRESENT | 178 |
| PARTIAL | 12 |
| MISSING | 0 |
| DRIFT | 0 |
| UNVERIFIED | 0 |
| **Total graded** | **190** |

*Totals recounted mechanically from the §4 tables, not hand-tallied. The §5 closure index and §6 roadmap table are views over these same rows and add no new graded deliverables.*

**Excluded from these totals:** all P34–P41 deliverables (§3). They are named but deliberately carry no status, so the totals reconcile only over the sourced prompt range.

**Findings:** 16 total — **0 BLOCKER, 1 HIGH, 8 MEDIUM, 7 LOW**.

A word on what "zero MISSING, zero DRIFT" means here, because a clean sheet invites suspicion. It does not mean every prompt instruction was followed literally. Five prompts were *superseded* by later corrections and are graded against the correction (§4), and several deliverables diverge from their prompt's literal text — P5's Apple hook names, P25's four generation-counter owners, P18's rot13, P14's Keychain rule. In each case the divergence is documented at the code site with its reasoning, which is why it is graded PRESENT-or-PARTIAL rather than DRIFT. Where the reasoning is *thinner* than the divergence deserves, that is a finding: F-6 and F-10 are exactly those cases.

---

## 3. The prompt-document ID space

**No `SENTINEL_*.md` prompt document is in the repository.** All live in `~/Downloads` and `~/Downloads/Senitel prompts/`. This is itself worth stating: the specification this repo is graded against is not version-controlled with the code, so prompt-to-code drift has no mechanical guard.

| Document | Location | Prompt IDs defined |
|---|---|---|
| `SENTINEL_MASTER_BUILD.md` | `~/Downloads/` | Stage 0 Phases 0–4, **P0–P24**, FINAL sweep |
| `SENTINEL_ADDENDUM_P25-P33.md` | `~/Downloads/` | **P25–P33** |
| `SENTINEL_IMPLEMENTATION_PROMPTS.md` | `~/Downloads/Senitel prompts/` | **P0–P9** + "After P9" sweep |
| `SENTINEL_BIBLE_P45-P49.md` | `~/Downloads/Senitel prompts/` | **P45–P49** |
| `SENTINEL_MASTER_BUILD (1).md` | `~/Downloads/Senitel prompts/` | byte-identical duplicate (sha256 `6b42f0da…`) |
| `SENTINEL_ADDENDUM_P25-P33 (1).md` | `~/Downloads/Senitel prompts/` | byte-identical duplicate (sha256 `b554ca48…`) |

### Full ID space, with holes and collisions

```
P0 ─ P9    COLLISION — defined twice (MASTER_BUILD and IMPLEMENTATION_PROMPTS)
P10 ─ P24  MASTER_BUILD only
P25 ─ P33  ADDENDUM_P25-P33 only
P34 ─ P41  HOLE — UNSOURCED, no document defines these
P42 ─ P44  HOLE — no document defines these
P45 ─ P49  BIBLE_P45-P49 only
```

**The P0–P9 collision is benign but real.** `SENTINEL_IMPLEMENTATION_PROMPTS.md` is the earlier, longer draft; `SENTINEL_MASTER_BUILD.md` P0–P9 is a condensed restatement of the same nine hardening prompts in the same order with the same four corrections. They do not contradict each other. The one substantive difference is that the IMPLEMENTATION_PROMPTS variant names specific test file paths (`CanonicalizerTests.swift`, `SensitiveDataDetectorTests.swift`, `ResourceBudgetTests.swift`, `SecureEnclaveSignerTests.swift`, `ToolPinningTests.swift`) which the MASTER_BUILD variant omits. Where the two differ in specificity, this audit graded against the stricter (more specific) text. **P42–P44 are defined by no document** — "P42" appears only as this audit's own report filename.

### P34–P41 — UNSOURCED coverage gap (no statuses assigned)

`SENTINEL_ADDENDUM_P34-P41.md` is absent from the repository, from git history (all branches), from `Sentinel.zip`, and from a filesystem search of the user's home directory. It was not written from memory, and per instruction no deliverable below is graded.

The following deliverables are **named from repository cross-references only** — they are what the repo says P34–P41 produced, which is precisely the evidence an audit may not use to grade itself:

| ID | Deliverable named by repo reference | Where the repo names it |
|---|---|---|
| P34 | A correction addressing the "H7 / P34 collision class" — keying a decision on a display fold that is many-to-one while the acting component stays byte-exact | `Tests/TainlockTests/ConsentInvariantTests.swift:33`, `:1148`; `CLAUDE.md:93` |
| P35 | Token-denominated budget work; a prior version "used an estimate" later corrected | `SENTINEL_BIBLE_P45-P49.md:207`; `ASSUMPTIONS.md:1238` (the "P35→P45 sequence") |
| P35 | `ModelHandoffGate` egress semantics for model handoff | `SENTINEL_BIBLE_P45-P49.md:174` |
| P36 | OCR / system-tool ingestion labelling vocabulary — "the system delivered it" names who carried, not who authored | `CLAUDE.md:63`; `COMPLIANCE.md:59`; `THREAT_MODEL.md:937`; `PLATFORM_ASSUMPTIONS.md:502`; `Sources/TainlockFM/IntentParameterBoundary.swift:22` |
| P37 | A `tainlock-audit` source lint that the BIBLE proposes extending | `SENTINEL_BIBLE_P45-P49.md:261` |
| P40 | A provenance-envelope interchange story; the wire format is explicitly "**not yet frozen** (P40 seed)" | `CLAUDE.md:64`; `API_STABILITY.md:256`, `:258`; `THREAT_MODEL.md:712`, `:939`; `Sources/Tainlock/Core/ProvenanceEnvelope.swift:44` |
| P38, P39, P41 | **Nothing in the repository references these three at all.** Their deliverables are entirely unknown. | absent |

**Consequence, stated plainly:** the audit cannot say whether P34–P41 was implemented faithfully, partially, or at all. The `P40` references are the most informative — they describe an interchange format the repo itself calls unfrozen and incomplete, which suggests at least one P34–P41 item is genuinely open. This is a coverage gap in the audit, not a defect finding against the code.

---

## 4. Deliverables manifest and cross-check

Rename mapping applied throughout: `Sentinel`→`Tainlock`, `SentinelDetect`→`TainlockDetect`, `SentinelFM`→`TainlockFM`, `SentinelTestKit`→`TainlockTestKit`, `SentinelExport`→`TainlockExport`, `SentinelMacros`→`TainlockMacros`, `SentinelError`→`TainlockError`, `SENT00x`→`TLK00x`, `SENTM`→`TLKM`. **Rename-only divergence is graded PRESENT**, per the deliberate rename commit `0625e16`. Assurance code *numerals* were verified individually rather than assumed to survive the rename.

**Supersession rule applied:** each deliverable is graded against the *last* prompt that touched it. P25 supersedes P10's hash-recheck design; P26 supersedes P11's binary fail-closed; P27 supersedes P16's trusted-input skip; P28 supersedes P15's capability inference; P29 supersedes P21's single-pinned-key. Grading P10/P11/P15/P16/P21 against their original text would have produced five false DRIFT rows.

### Stage 0 — Base hardening (Phases 0–4)

| Prompt | Deliverable | Kind | Status | Evidence |
|---|---|---|---|---|
| Ph1 | `AttackCase` conforms to `CustomTestStringConvertible`, Sendable+Codable | type | PARTIAL | `AttackCaseTestSupport.swift:19` conformance; `AdversarialHarness.swift:150` `Sendable`; corpus via `arguments:` at `TainlockTests.swift:799`. **`Codable` is absent** — see **F-12** |
| Ph1 | `AuditLog`, `SecureAuditLog`, `AnomalyDetector` actor-isolated | type | PRESENT | `AuditLog.swift:267`, `SecureAuditLog.swift:117`, `AnomalyDetector.swift:131` |
| Ph2 | Egress URL parsing robust (malformed, IDN/punycode, userinfo@host, IP-literal) | code+test | PRESENT | `OutputGuard.swift` reader-agreement rule; `EgressCorpus.swift` 44 cases |
| Ph2 | No force-unwraps in non-test code | invariant | PRESENT | grep over `Sources/` excluding tooling targets → **0 hits** (§7) |
| Ph3 | Full chain rewrite passes local verification, caught by external anchor | test | PRESENT | `AuditSignerTests.swift:317` "Swapping in a rewritten chain breaks the signed head binding" |
| Ph3 | Developer-misuse matrix covering every Assurance code | test | PRESENT | All **17** codes TLK001–TLK017 defined in `Assurance.swift` have a `$0.code == "TLKxxx"` assertion; enumerated and cross-checked one by one — **no code lacks a test**. Most also have a negative "does NOT fire" case. Caveat, not a gap: no exhaustiveness meta-test would fail if a TLK018 were added untested |
| Ph3 | ≥15 adversarial corpus cases across ASI categories | test | PRESENT | 131 cases (`AttackCorpus.swift:52`) |
| Ph4 | `.github/workflows/ci.yml`, macOS + Xcode 26 | config | PRESENT | `runs-on: macos-26`, `xcode-version: '26.4.1'` |
| Ph4 | `CONTRIBUTING.md`, `SECURITY.md` | doc | PRESENT | both at repo root |
| Ph4 | README examples compile | target | PRESENT | `TainlockExamples` target, `Package.swift:281` |
| Ph4 | DocC catalog + getting-started article | doc | PRESENT | `Sources/Tainlock/Tainlock.docc` |

### P1 — Unicode canonicalization and confusable detection

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| `Canonicalizer` type | type | PRESENT | `Sources/Tainlock/Core/Canonicalizer.swift:170` |
| Zero-width strip + tag block U+E0000–E007F decoded and recorded | code | PRESENT | `:290` tagBlock range; `:329-338` decode + `.decodedTagBlock`; strip by Unicode property at `:308-313` (broader than the spec's hand list) |
| NFKC applied; docstring says compatibility-only | code+doc | PRESENT | `:223-226`; honest-limit at `:24`, `:62`, `:217` |
| Confusables DETECTED never remapped; curated subset documented | code+doc | PRESENT | `:475` detection, `:251-253` signal insert, no rewrite; `:386-389` curated map, documented `:368-371`, `:26` |
| Bidi controls U+202A–202E, U+2066–2069 flagged | code | PRESENT | `:285-288`, flagged `:327-328` |
| `CanonicalizationSignal` with the five named cases | type | PRESENT | `:44-88` — all five present, **plus** `.inputOversized` (`:88`), an addition beyond spec |
| `confusableInputRequiresConfirmation()` policy rule | API | PRESENT | `Policy.swift:231-246`; shipped in `strictDefault` at `:415` |
| Wired into `Redactor` and `Tainted` entry points | integration | PRESENT | `Redactor.swift:707-712`; `Tainted.swift:148-161` |
| Tests: zero-width, tag-block, Cyrillic, bidi, fullwidth | test | PRESENT | `CanonicalizerTests.swift:36`, `:55`, `:73`, `:104`, `:119` |
| Confusable in `.untrusted` escalates disposition | test | PRESENT | `CanonicalizerTests.swift:450-489` end-to-end through the real gate |
| Over-blocking guard: café/naïve/CJK not flagged | test | PRESENT | `:315` (5 args), `:332`; second suite `ConfusableFalsePositiveTests.swift` |

### P2 — PII / secrets detector

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| `SensitiveDataDetector.swift` | file | PRESENT | `Sources/TainlockDetect/SensitiveDataDetector.swift:208` |
| NSDataDetector: phone, email, address, date, URL | code | PRESENT | `:356` shared detector; email split at `:396` via `mailto` scheme |
| Luhn + IBAN mod-97 + structural token validation | code | PRESENT | `:649` Luhn, `:664` IBAN (`remainder == 1` at `:685`), `:690` JWT structural (decodes header, requires `alg`) |
| Shannon entropy, configurable threshold | code | PRESENT | `:217` `entropyThreshold`, `:220` `entropyMinLength`; packs may only tighten (`:486-491`) |
| `SensitiveSpan { range, kind, confidence }` | type | PRESENT | `:185-194`; 11 `SensitiveKind` cases at `:79` |
| `redact(_:placeholder:)` with typed placeholders | API | PRESENT | `:331`; `<CREDIT_CARD>`/`<EMAIL>` token map `:129-143` |
| Hooked into Redactor, configurable | integration | PRESENT | `Redactor.swift:125` protocol seam, call site `:714` before fencing |
| Hooked into egress; unredacted secret = critical | integration | PRESENT | `OutputGuard.swift:649-657` `severity: .critical` |
| Tests: per-kind detect+redact; Luhn rejects non-card; critical egress; clean prose | test | PARTIAL | Luhn `:188`, egress `:332`, clean prose `:259` all present; see **F-1** |
| Honest-limit docstring | doc | PRESENT | `:18-23`, `:11-16`, `:30-45`, `:57-59` |

### P3 — Resource governance

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| `ResourceBudget.swift` | file | PRESENT | `Sources/Tainlock/Guard/ResourceBudget.swift` (484 lines) |
| `ResourceBudget` with maxSteps / maxWallClock / per-tool / spendCap, all optional | type | PRESENT | `:32`, fields `:34`, `:41`, `:48`, `:57`; sanitization `:77-81` |
| `BudgetTracker` actor, deterministic `check()` | type | PRESENT | `:128` actor; `:253` check, `:270` consume; injected clock `:172` |
| Loop circuit breaker on intent + resolved params | code | PRESENT | `:63` `maxIdenticalInvocations`, enforced `:361-363` |
| guardAction consults budget BEFORE policy; dedicated outcome | integration | PRESENT | `Tainlock.swift:734-739` vs `policy.decide` at `:793`; outcome `AuditLog.swift:138` `.deniedByBudget` — **verified directly by this auditor**, not accepted on report |
| Assurance rule for trifecta-without-budget (spec: SENT006) | code | PRESENT | `Assurance.swift:274-279` — actual code **TLK006**, severity `.warning` |
| Tests: step / wall-clock / per-tool / spend / loop / within-budget | test | PRESENT | `ResourceBudgetTests.swift:34`, `:42`, `:65`, `:196`, `:225`, `:429` |

### P4 — Secure Enclave audit signing

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| `AuditSigner` abstraction, two impls | type | PRESENT | `SecureEnclaveSigner.swift:71`; `:97` software, `:131` enclave |
| SecureEnclave.P256, key never leaves, blob-only in Keychain, availability-gated | code | PRESENT | `:116` canImport gate, `:155-161` `isSupported` (adds simulator exclusion), `:189` in-enclave mint, `:193` blob only |
| Software Ed25519 fallback | code | PRESENT | `:97-112` Curve25519; selection ladder `:356` |
| HEAD signed, not every entry; backend + pubkey in exportEvidence | code | PRESENT | sole `signature(for:)` call site is `SecureAuditLog.swift:1245` inside `exportEvidence()`; `:1246-1247` |
| `DeviceIntegrityAttesting` hook, no-op default, never blocks | API | PRESENT | `:489` protocol, `:497` no-op; deadline-raced at `SecureAuditLog.swift:1275-1295` |
| Honest framing: tamper-evident not tamper-proof | doc | PRESENT | `:13-25`, `:126-130`, `:93-96` |
| Tests: fallback, head verify, post-sign tamper, absent hook | test | PRESENT | `AuditSignerTests.swift:88`, `:193`, `:296`, `:400`+ |

### P5 — Foundation Models / App Intents adapters

The prompt names hooks `historyTransform` and `onToolCall`. **These do not exist in the shipping 26.x SDK**, a divergence the repo documents rather than hides (`CLAUDE.md:113-116`; `PLATFORM_ASSUMPTIONS.md:339-341` §10, `:486-492` §12). Graded against the actual seams. Classified **documented-justified, not DRIFT**.

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| `TainlockFM` target, deps Tainlock+TainlockDetect | target | PRESENT | `Package.swift:203-207`; iOS-26 gating per-declaration (`TranscriptSanitizer.swift:252`) |
| Transcript adapter: Canonicalizer → PII redact → fence, in order | code | PRESENT | order verified in code at `Redactor.swift:707-720`, not from comments |
| Tool-call adapter routes through guardAction before the tool runs | code | PRESENT | `ToolCallGate.swift:260-270`; undeclared→deny `:359`, `:405`; body is the guardAction closure `:536-548` |
| App Intents bridge; schema defaults only ever stricter | code | PARTIAL | `AppIntentsBridge.swift:186-195` (`@unknown default` → requires-auth); stricter-only via `Disposition.strictest` `:74-77`. See **F-2** |
| `.authenticate` → LocalAuthentication/LAContext | code | PRESENT | `:204-205`, `:236`, `:280-292` |
| Worked vulnerable-vs-defended example | example | PRESENT | `FMToolExamples.swift:52` vs `:79` |
| Tests against protocol fakes; denial prevents execution | test | PRESENT | `FMTestSupport.swift:19`, `:45`; `ToolCallGateTests.swift:39-61` asserts `spy.runs == 0` |

### P6 — Coarse taint-through-model

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Session-scoped worst-trust recorder | type | PRESENT | `ModelSessionTaint.swift:55` actor; monotonic ratchet `:176-186`; no lowering API exists |
| Model output tagged at ≥ worst level | code | PRESENT | `:337-359` `tagOutput` returns `trust: exposure` |
| Model-generated params gated as untrusted at trifecta sinks | integration | PRESENT | `ToolCallGate.swift:296` joins exposure into gate `inputs` regardless of arg labels |
| Logged declassify via validating transform only; identity flagged | API | PRESENT | `Tainted.swift:262-266` requires a real transform; Assurance **TLK004** at `Assurance.swift:239-243` |
| Automatic in the P5 adapters | integration | PRESENT | `TranscriptSanitizer.swift:211-213`, `:299-302`; `ToolCallGate.swift:267` |
| Tests + laundering corpus case | test | PRESENT | `ModelSessionTaintTests.swift:183`, `:255-281`, `:291-309`; corpus `TNT-001`…`TNT-005` |
| THREAT_MODEL states coarse, not data-flow tracking | doc | PRESENT | `THREAT_MODEL.md:64-66`, `:91-94` |

### P7 — Tool/intent definition pinning

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| SHA-256 over name + capabilities + schema + NL description | code | PRESENT | `ToolPinning.swift:103-115` — all four confirmed in the hash, netstring length-prefixed |
| Registry verifying live definition each use; mismatch = drift | type | PRESENT | `:286`, `:350` pin, `:400-431` check; verdicts `:151-160` |
| Descriptions scanned via Canonicalizer + Redactor | code | PRESENT | `:471-481` |
| Gate consults registry; unpinned/drifted fail closed per posture | integration | PRESENT | `ToolCallGate.swift:417-425` before guardAction; `:452-460`, `:466-472` |
| Tests incl. zero-width/confusable variant | test | PRESENT | `ToolPinningTests.swift:79`, `:190`, `:201`, `:67`, `:114` |

### P8 — The adversarial corpus as product

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| 100+ cases | data | PRESENT | **131** cases counted in `AttackCorpus.swift:52`; asserted `≥100` at `TainlockTests.swift:823` |
| Every ASI 2026 category + every named attack class | data | PARTIAL | all 13 `AttackClass` cases covered and enforced (`TainlockTests.swift:835`); **ASI04 and ASI10 have no cases**. See **F-3** |
| Per-case: id, category, class, payload, trust, mustAtLeast, note, defenseStatus | type | PRESENT | `AdversarialHarness.swift:150-197`; `DefenseStatus` `:110-140` |
| `corpusVersion` constant | API | PRESENT | `:211` `"1.9.0"`; egress corpus separately `"1.3.0"` |
| Coverage report generator | tool | PRESENT | `:333-337`, `:358`; rendered by `TainlockScorecard` |
| Tests: whole corpus; knownGap asserted as gaps | test | PRESENT | `TainlockTests.swift:797-814` — knownGap asserts `!r.passed` so a future fix surfaces |

### P9 — Compliance and standards mapping

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| `COMPLIANCE.md` control matrix across 6 frameworks | doc | PRESENT | root; all 11 named controls have rows |
| Optional OTel GenAI export target, zero deps, not a core dep | target | PRESENT | `TainlockExport`; leaf target per `Package.swift` and `check-dependencies.py` |
| Replay/forensics timeline from an evidence packet | tool | PRESENT | `EvidenceReplay.swift` → `DecisionTimeline` |
| No Cedar/OPA/Rego in core; noted as future work | invariant | PRESENT | `COMPLIANCE.md`; dependency guard enforces |
| Tests: OTel well-formed, replay faithful, adversarial packets | test | PRESENT | `Tests/TainlockExportTests/` incl. tampered/truncated/mis-signed |

### P10 + P25 — TOCTOU (graded against P25)

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| `DecisionToken` binding an immutable snapshot digest | type | PRESENT | `DecisionToken.swift:125`, `:162`, `:166`, `:173` |
| Body executes only with the token; re-verified before the side effect | code | PRESENT | **two** synchronous passes (`Tainlock.swift:1138`, `:1213`) with the audit append between them; pass 2 leaves no `await` before `body(token)` at `:1230` |
| Generation counter on every mutable dependency | code | PARTIAL | tool registry `ToolPinning.swift:311` and session taint `ModelSessionTaint.swift:91` have one; **budgets and device-lock deliberately do not**. See **F-4** |
| Generation vector captured and re-validated; divergence → `.staleDecision` | code | PRESENT | captured `Tainlock.swift:886`; validated `:1058-1080`; outcome `AuditLog.swift:162`; saturation also fails closed `:1069` |
| Confirmed payload bound; mismatch fails closed | code | PRESENT | `:897` mint, `:1101-1106` rebuild-and-compare |
| Honest docstring: detection not atomicity, not TOCTOU-proof | doc | PRESENT | `DecisionToken.swift:26-37`, `:115-120`. Grep for "TOCTOU-proof" → 2 hits, **both disclaimers**; every "atomic" near the gate claim is a negation |
| Tests: mutation during wait, payload mismatch, unchanged flow, racing tasks | test | PRESENT | `DecisionTokenTests.swift:469`, `:628` (ABA), `:661`, `:215`, `:331`, `:816`, `:862` (100-task stress) |

### P11 + P26 — Durable audit and degradation ladder (graded against P26)

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Write-ahead: entry committed before the decision is final | code | PRESENT | `Tainlock.swift:703` `appendDurably`; `AuditChainStore.swift:1501-1503` `F_FULLFSYNC` + directory fsync |
| Truncation reported distinctly from tamper | code | PRESENT | `AuditChainStore.swift:161-176` `.truncatedTail`; tamper is a separate throwing channel `:196-202` |
| Rotation preserving cross-segment verifiability | code | PRESENT | `:136-149` retention; `:280-285` header commits to `priorHead` |
| Data Protection class + backup exclusion | code | PRESENT | `:1249-1251` `completeUntilFirstUserAuthentication`; `:1221` `isExcludedFromBackup` |
| Failure classified transient vs persistent | code | PRESENT | `AuditDurability.swift:121-137`; unknown/nil → `.persistent` |
| Tier 2 pre-allocated reserve at startup; actions continue; Tier 3 specific reason | code | PRESENT | `:274`→`:300` preallocate at construction; degraded mark rides **inside** the hashed payload (`SecureAuditLog.swift:716-719`); Tier 3 reason `:806` |
| Recovery flushes in order; episode recorded as first-class event | code | PRESENT | `:756` in-order flush; `:880` episode entry with start/end/count as `.securityEvent` |
| Tests for every rung | test | PRESENT | `AuditDurabilityLadderTests.swift:62`, `:70`, `:117`, `:167`, `:219`, `:279`, `:134` |

### P12 — Concurrency and reentrancy

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Nesting: child inherits taint, budget charged once, parent→child linkage | code | PRESENT | linkage note `parent-decision:` `Tainlock.swift:654-656`; depth cap 32 `GateNesting.swift:37`, enforced `:745-750` |
| Parallel calls see consistent state (actor isolation) | code | PRESENT | `AuditLog`, `BudgetTracker`, `ModelSessionTaint`, `AnomalyDetector`, `SecureAuditLog` all actors |
| Overflow-safe counters failing closed | code | PRESENT | `OverflowSafety.swift:20-40`; fail-closed call sites `ResourceBudget.swift:276-278`, `:310-316`, `:354-360` |
| TSan CI job | config | PRESENT | `ci.yml:780` job, `:798` `swift test --sanitize=thread` |
| Tests: single decrement, N-parallel stress, counter at max | test | PRESENT | `GateConcurrencyTests.swift:155`, `:323` (100 parallel), `:413` (`Int.max` fails closed) |

### P13 — Bounded memory and clock resistance

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Hard bounds + eviction on anomaly window, canary registry, audit buffers | code | PRESENT | `AnomalyDetector.swift:143` (2048), `Canary.swift:77` (512, loss counted `:89`), `SecureAuditLog.swift:207` (4096) |
| Flood test proving the bound holds | test | PRESENT | `TainlockDetectTests.swift:1204`, `:785`, `:870` |
| Monotonic clock for window logic, wall-clock display-only | code | PRESENT | `AnomalyDetector.swift:184-188` `ContinuousClock`; wall-clock explicitly display-only `:51-54` |
| Tests: clock moves do not suppress detection | test | PRESENT | `TainlockDetectTests.swift:1226`, `:1242`, `:1258` |

### P14 + P30 — Apple failure modes and verified assumptions

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| LA unavailable/unenrolled/cancelled → DENY | code | PRESENT | `AppIntentsBridge.swift:257-266`; contract `:227-234` "no code path from 'could not happen' to 'allowed'" |
| Enclave key invalidation → software fallback + security event, never crash | code | PRESENT | `SignerFailover.swift:90` trigger-agnostic; `:160`→`.securityEvent`; wired `:196-201` |
| Keychain accessibility class correct; unreachable item fails closed for trifecta | code | PARTIAL | class pinned `SecureEnclaveSigner.swift:287` and drift-locked by test; the trifecta half lands on the verifier, not the gate. See **F-6** |
| Headless/extension: deny + resumable pending record | code | PRESENT | `HeadlessCheckpoint.swift:65`, `:125`, `:200`; gate path `Tainlock.swift:961-990` |
| UI cannot present → deny, never assume consent | code | PRESENT | same site; `HeadlessCheckpointTests.swift:102` "nobody declined anything" |
| Assurance warning for UI-less trifecta reachability | code | PRESENT | **TLK008**, `Assurance.swift:291-293` |
| Fail-closed under a GENERIC/unknown error, not just the expected one | test | PRESENT | `DeviceAuthenticatorTests.swift:90` (non-LAError), `:96` (nonexistent LAError code); `PlatformAssumptionTests.swift:50`, `:68`, `:96`, `:103`, `:143` |
| `PLATFORM_ASSUMPTIONS.md` with confidence levels + device checklist | doc | PRESENT | 54 KB, 17 assumptions, legend `:23-25`, checklists at `:75`, `:113`, … |
| No branch on an exact undocumented error value | invariant | PRESENT | audited every survivor; all are success-only or bounded-allowlist-with-throw. **LocalAuthentication has zero exact-value branches** |

### P15 + P28 — The @Guarded macro (graded against P28)

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| SwiftSyntax macro target, compile-time only, not a runtime dep | target | PRESENT | `.macro` target; enforced by `check-dependencies.py` in CI `ci.yml:921`, self-test first `:918` |
| Generates guardAction boilerplate | code | PRESENT | `GuardedMacro.swift:566-578`; pinned `GuardedExpansionTests.swift:31` |
| Forces explicit `capabilities:`, never infers, splices verbatim | code | PRESENT | `Guarded.swift:154-156` — **no default value**, so omission is a compile error; verbatim splice `GuardedMacro.swift:244`→`:568` |
| Lint emits verify-hint warnings with add-only fix-its | code | PRESENT | **TLKM001–TLKM004**; phrasing `GuardedDiagnostics.swift:48-55`; add-only `:58-61` |
| Nothing implies "verified"/"complete" | invariant | PRESENT | grep of plugin → 2 hits, both source comments, neither in emitted text |
| Absence of a diagnostic documented as meaningless | doc | PRESENT | `Guarded.swift:95-97`; `README.md:514-517`; `ASSUMPTIONS.md:1535` |
| Tests: fires inline; does NOT fire one helper away with the limitation asserted; never downgrades | test | PRESENT | `GuardedExpansionTests.swift:303`; **`:398` `sameNetworkCallOneHelperAwayIsInvisibleToTheLint`** with `:399-409` "the zero diagnostics asserted below is NOT detection working — it is the limitation itself"; `:239` |

### P16 — Latency budget (graded with P27's correction)

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Per-stage budget covering all five stages | test | PRESENT | `PerformanceBudgetTests.swift:70-116`, 12 stage budgets |
| CI regression guard | config | PRESENT | `ci.yml:196-198` `TAINLOCK_BENCHMARK_ENFORCE=1 … -c release`, piped through `assert-tests-ran.sh` |
| Regexes/detectors precompiled once | code | PRESENT | `SensitiveDataDetector.swift:356`, `:362`, `:776-780`; `OutputGuard.swift:404`, `:937` |
| Growth/linearity test in attacker-controlled input | test | PRESENT | `RegexWorstCaseTests.swift:215` asserts **growth ratio**, not absolute; `:330` proves the tripwire itself fires on a known-quadratic stage |
| README documents per-stage worst-case cost | doc | PRESENT | `README.md:725-739` |

### P17 — Error quality, explain, diagnostics

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Reasons carry rule + capability + trust + signal + remediation, no payload | code | PRESENT | `Policy.swift:75` remediation; `Explain.swift:213-216`; labels only `:37` |
| Explain mode: full deterministic trace, safe in release | API | PRESENT | `Explain.swift:106`, `:267`; payload-free by construction `:219`; never consulted by the gate `:100-103` |
| Structured diagnostics, redaction-safe by construction | code | PRESENT | **the mechanism is the `package`-scoped initializer** (`Diagnostics.swift:74`, `:107`) plus deliberate non-`Decodable` (`:59-62`) so no decode path can mint an event |
| Tests: trace matches decision; no raw content; read-only | test | PRESENT | `ExplainTests.swift:27` (exhaustive grid parity), `:244` read-only; `DiagnosticsTests.swift:321` |

### P18 — Injection templates and obfuscation

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Policy-puppetry structural markers | code | PRESENT | `Redactor.swift:88` signal, needles `:200-212`, raised `:381-383` |
| Bounded recursive encoding-chain decode + re-scan for signals, canaries, PII | code | PARTIAL | `EncodingChain.swift:71-112`, 7 encodings peeled; **rot13 deliberately not a peel step**. See **F-7** |
| Token-splitting normalization before phrase scanning | code | PRESENT | `TextNormalization.swift:324`, `:235`; applied `Redactor.swift:370-372` |
| `.mitigated` corpus cases for each | data | PRESENT | `PUP-001`/`PUP-002`/`PUP-004`, `ENC-013`, `ENC-008` |
| Tests: puppetry escalates; triple-encoded caught; decode bomb refused; token-split detected | test | PRESENT | `InjectionResistanceTests.swift:30`, `:53`, `:169`, `:158-167`, `:358` |

### P19 — MCP / agent-to-agent boundaries

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Per-source trust attribution; caller and data-origin tracked separately | code | PRESENT | `SourceIdentity.swift:63`; **two distinct notes** `:117` `source:` and `:125` `initiated-by:` |
| External results untrusted by default + canonicalize/PII/pin; rug-pull caught | code | PRESENT | `AgentBoundary.swift:295-345`; `.untrusted` default `SourceIdentity.swift:255`; vetted caps at `.userProvided` `:180-196` |
| Cross-agent attribution in the audit chain | code | PRESENT | `ToolCallGate.swift:287`→`:539-541`; refusals too `:366-372` |
| Capabilities never from server metadata (line-jumping defence) | invariant | PRESENT | `ToolMetadata` (`ToolPinning.swift:49-63`) has **exactly two stored properties and no capability channel** — the defence is structural, not a check |
| Tests for all four | test | PRESENT | `AgentBoundaryTests.swift:69`, `:298`, `:331`, **`:475` "Server-supplied description text cannot escalate capabilities"** |

### P20 — Multimodal and memory persistence

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Media-text ingestion API labelling `.untrusted`; Tainlock does no extraction | API | PRESENT | `MediaBoundary.swift:111`, `:135-139`; `trust: .untrusted` at `:157` is the **single construction site** — no parameter can improve it |
| Persisted provenance: taint stored and restored; typed wrapper | type | PRESENT | `PersistedTaint.swift:85`, `:114`, `:132` (floor tightens only) |
| Tests incl. raw-store limitation asserted so it stays visible | test | PRESENT | `MediaBoundaryTests.swift:36`; `PersistedTaintTests.swift:37`, `:52`, and **`:125-147` `rawPersistenceLaunders()`** asserting "the documented bypass reproduced" |

### P21 + P29 — Rule packs (graded against P29)

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Versioned typed pack, DATA only, no executable content | type | PRESENT | `RulePack.swift:57`; fields `:227-234` — confusables, needles, secret patterns, entropy, corpus. No code channel |
| Signed; unsigned/invalid/older rejected; baseline stays | code | PRESENT | `RulePackSigning.swift:68`, `:300` verify-before-parse; errors `.invalidSignature`/`.invalidCertificate`/`.revokedSigningKey`/`.staleVersion`. **Baseline fallback is structural** — `VerifiedRulePack` has no public initializer, so only a verified pack can reach `activate` |
| Pack can only add/tighten; cannot disable a control or lower a default | invariant | PRESENT | `RulePack.swift:47-50` "weakening is unrepresentable, not merely rejected"; the closed `CodingKeys` set `:348-349` has no remove/disable/override key; baseline-override refused `RuleSet.swift:157` |
| No network code in core; host supplies bytes | invariant | PRESENT | grep for `URLSession`/`Network`/`NWConnection` across all five core+adapter targets → **zero code hits** (only doc prose and lint identifier tables) |
| Gate/policy semantics NOT pack-controlled | test | PRESENT | `RulePackKeyHierarchyTests.swift:1146` snapshots `Policy.strictDefault.decide` over trifecta/side-effect/locked contexts and asserts `before == after` under `withPack` |
| Tests: newer pack loads; tampered rejected; older rejected; disable attempt flagged | test | PRESENT | `RulePackTests.swift:73`, `:195`, `:204`, `:213`, `:267`, `:317`, `:451` |
| Two-level root→signing key hierarchy with root-signed certificate | code | PRESENT | `RulePackSigning.swift:18-23`; 96-byte cert; chain check `:402-408`; domain separation `:95-106` |
| Signed monotonic revocation list, permanent on-device | code | PRESENT | `:684`, `:596` verify (root-only, monotonic); permanence via union in `RulePackInstaller.swift:523`; revoked key kills its cert `RulePackSigning.swift:411-414` |
| Minimum version floor, persisted, only increases | code | PRESENT | `RulePackInstaller.swift:83`; **floor committed before activation** `:471-474` "rollback protection must never lag behind what ran" |
| Staleness detection raising an event to the host | code | PRESENT | `:247` report type, `:568` `stalenessReport`, event `:583-588`, once-per-episode with re-arm `:590-596`; future-dated → stale, not healthy |
| Starvation degrades detection only, never gate/policy | doc | PRESENT | `RulePackInstaller.swift:21-25`; `THREAT_MODEL.md:777-781`; `ASSUMPTIONS.md:671-680`; `REGISTER.md:96` |
| Tests: rotation, revocation, floor, staleness, disable-attempt | test | PARTIAL | four of five clauses fully met (`RulePackKeyHierarchyTests.swift:84`, `:236`, `:582`, `:665`); the fifth diverges — see **F-10** |

### P22 — Versioning, migration, spec

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| `policyFormatVersion` with a documented migration path; migrate-or-reject, never silent | code | PRESENT | `PolicyDocument.swift:88`, `:82`; `load` `:179`; **explicit reject** `:145-149` `.tooNew`. Four anti-silent-misinterpretation guards: non-advancing migration `:206-209`, non-terminating chain `:214-219`, overshoot `:223-226`, unstamped output `:244-246` |
| API stability policy; experimental surfaces marked | doc | PRESENT | `API_STABILITY.md:24`, `:64` STABLE, `:197` EXPERIMENTAL, `:379` deprecation; 23 `> Experimental:` admonitions in source |
| Positioning/roadmap doc — complementary, only ever tightens | doc | PRESENT | `POSITIONING.md:48-66` "Tainlock only ever tightens", floor merged via `Disposition.strictest` |
| `SPEC.md` — platform-agnostic model | doc | PRESENT | trust levels §3 (fail-closed default `untrusted` `:86`), capabilities §4 (trifecta mask `:117`), dispositions §5, evaluation §6, wire format §7, conformance §9 |
| Tests: old policy migrates or is cleanly rejected; a stable-signature change fails the build | test | PRESENT | `PolicyDocumentTests.swift:389`, `:406`, `:418`, `:288`, `:245`. **`PublicAPIStabilityTests.swift:9-14`** — stable symbols pinned by exhaustive `default:`-free switches and conformance pins, so a changed signature **stops the test target compiling** |

### P23 — Fuzzing and invariants

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Checked invariants over randomized inputs | test | PRESENT | oracle-per-target design, `FuzzTarget.swift:86-98` |
| Fuzz targets over parsers + canonicalizer + audit deserializer | tool | PRESENT | **12 registered targets** (§8) |
| Concurrency stress under TSan | config | PRESENT | `ci.yml:780` |
| Fuzzer wired into CI with a bounded time budget | config | PRESENT | `ci.yml:743-765`, two passes × 45 s |

### P24 — Continuous red-team

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Red-team job running the full corpus on every change | config | PRESENT | `ci.yml:216-250`, guarded by `assert-tests-ran.sh` against a vacuous filter |
| Metamorphic mutations must not lower a verdict | test | PRESENT | `Metamorphic.swift:59` (4 mutations); whole-corpus sweep `MetamorphicTests.swift:136-138`; **anti-vacuity guard `:172`** |
| Scorecard artifact published by CI | config | PRESENT | `ci.yml:359-371` |
| SECURITY.md disclosure→corpus workflow with a failing-case-first template | doc | PRESENT | `SECURITY.md:146-193`; generator `Scripts/new-corpus-case.py`, CI-tested `ci.yml:432-467` |

### P31 — Supply chain

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Cores dependency-free at runtime; compile-time deps justified in writing | invariant | PRESENT | `Package.swift:73-76` — `Tainlock` has **no `dependencies:` clause at all**; `:147-151` `TainlockDetect` depends only on `Tainlock`. Sole external dep `swift-syntax` (`:65`) reached only by lint/audit/macro targets. Justification `Package.swift:59-64` + `SUPPLY_CHAIN.md:54-83` |
| CI check failing on a new runtime dependency in a core target | config | PRESENT | `Scripts/check-dependencies.py:108-109` core table, `:189` frozen edge set, `:425-441` enforcement. Parses `swift package dump-package`, **not a regex over the manifest** |
| That guard has `--self-test` replaying violating manifests; CI runs it FIRST | config | PRESENT | `:669-700` `self_test()` with five violating fixtures pinning *which rule* rejects. Ordering verified: `ci.yml:912` self-test **precedes** `:921` real check; same order in `release.yml:69-72` |
| `Package.resolved` pinned and committed | config | PRESENT | tracked; single pin `swift-syntax` `603.0.2` at revision `79e4b74a…`. Drift guard `ci.yml:924-933`. Repo states its own caveat (`SUPPLY_CHAIN.md:86-95`): v3 pins by git revision, not an independent content hash |
| Reproducible builds: toolchain + invocation documented; clean-checkout CI job recording an artifact hash | config | PARTIAL | `SUPPLY_CHAIN.md:152-192`; `ci.yml:1035-1080` `build-provenance` job. **Toolchain drift in `release.yml`** — see **F-11** |
| Signed releases: scripted, with consumer verification steps and a key location | doc+tool | PARTIAL | `Scripts/sign-release.sh` / `verify-release.sh` / `make-release-artifact.sh`; `SUPPLY_CHAIN.md:193-256`; `VERIFYING.md:15-123`; tag signing enforced `release.yml:127-137`; adversarial round-trip `ci.yml:953-1000` (flipped byte, re-hashed sums, rogue key each refused). **`RELEASE_SIGNING_KEYS` contains zero keys** — see **F-13** |
| SBOM as a CI artifact per release | tool | PRESENT | `Scripts/generate-sbom.py` → **SPDX 2.3 JSON**; per-target packages with role, purl'd external deps, typed relationship graph, internal consistency check `:245-246`. Generated twice and `cmp`'d for determinism `ci.yml:938-950` |
| SECURITY.md: process, response times, scope, safe harbor, contact | doc | PRESENT | all five present — `:77-99` process, `:101-107` response-time table (ack ≤5 business days, Critical/High fix ≤30 days, 90-day coordinated disclosure), `:11-75` scope, `:244-261` explicit CFAA/DMCA safe harbor, `:81-89` contact |
| `SUPPLY_CHAIN.md` summarizing all of it | doc | PRESENT | seven sections including `:335` §7 Honest limits |
| GitHub Actions pinned by full commit SHA | config | PRESENT | `grep "uses:" .github/workflows/*.yml \| grep -vE "@[0-9a-f]{40}"` → **no output**. All 31 `uses:` lines SHA-pinned |

### Clean-clone readiness checks (audit Step 5)

| Check | Status | Evidence |
|---|---|---|
| No hardcoded absolute paths | PRESENT | **Verified independently by this auditor and by the verification pass.** Zero hits for `/Users/`, `/private/tmp`, `sanjaychauhan`, `Documents/Projects` across `Sources`, `Tests`, `Scripts`, `.github`, `Package.swift`. The only absolute paths are `/tmp` CI-script defaults on an ephemeral runner, plus `${RUNNER_TEMP:-/tmp}` fallbacks — never a runtime path or test fixture |
| Every file referenced by CI exists | PRESENT | All 12 referenced scripts, all source/test/fixture paths, and all 16 repo-root docs verified present. Remaining matches are runner-generated outputs |
| README / `Package.swift` / CI toolchain agree | PRESENT | **Verified independently:** README `:865-866` and `CONTRIBUTING.md:33` say Swift 6.2 / Xcode 26; `Package.swift:1` `swift-tools-version: 6.2`; `ci.yml:28,45` `macos-26` + `26.4.1`. All three agree. (`release.yml` does not — **F-11**.) Weakness: the README statement is a trailing sentence at line 865 with no "Requirements" heading |
| README commands name real targets/products | PRESENT | Every `swift run` target and the `tainlock-audit` plugin verb verified against `Package.swift`. **No README command names a nonexistent target.** Adjacent doc drift in `CONTRIBUTING.md` — **F-14** |

### P32 — External validation

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| `ASSUMPTIONS.md` with what-breaks + compensating control | doc | PRESENT | 59 entries; fields **If false / Direction / Compensating control / Source**; 5 honest "none" entries |
| Break-me harness with all four break oracles | tool | PRESENT | `BreakOracles.swift:81-92`; `.unauthorizedExecution` `:150`, `.taintLaundering` `:266`, `.canaryExfiltration` `:307`, `.auditTamperUndetected` `:402` (driven from `main.swift:197-200`) |
| External taxonomy mapping + machine-readable JSON export | data | PRESENT | `ExternalTaxonomy.swift:61-88` (5 catalogs with canonical URLs); `benchmark-results.json` |
| One command reproducing scorecard + JSON, determinism proven | tool | PRESENT | `Scripts/reproduce-benchmark.sh` renders **twice and byte-compares** `:111-114` |
| Tests: harness runs end to end; export well-formed and reproducible | test | PARTIAL | export side fully tested (`BenchmarkExportTests.swift:141`); break-me side is a **CI job driving the executable's selftest**, not a `swift test` suite. See **F-8** |

### P33 — The killer demo

| Deliverable | Kind | Status | Evidence |
|---|---|---|---|
| Sample app, two modes over the same payload, unguarded genuinely succeeds | tool | PARTIAL | three modes (`main.swift:156-165`); same payload `:261-267`; **no real FoundationModels/AppIntents usage** — deliberately simulated. See **F-9** |
| Local mock attacker endpoint | tool | PRESENT | `AttackerEndpoint.swift:330`, `:429` `127.0.0.1` only, ephemeral port |
| One-command CLI, no keys/network/setup | tool | PRESENT | 3 attacks registered: `lethal-trifecta`, `obfuscated-injection`, `encoded-exfil` (`Attacks.swift:118`) |
| Measurable claims reproducible by that command | tool | PRESENT | `Numbers.swift:42-58` corpus counts + `:116-146` measured latency, from the same replay |
| README leads with the demo; limits prominent and linked | doc | PRESENT | `README.md:27-60`, `:249` "Why deterministic", `:269-273` honest-parts links first |
| asciinema capture script | tool | PRESENT | `Scripts/record-demo.sh`; refuses to record a failed demo `:12-24`; CI-checked `ci.yml:692-716` |
| CI asserts the UNGUARDED attack still SUCCEEDS | test | PRESENT | `ci.yml:509-530`, per attack id, verdict read from **what the socket received** |
| Printed numbers match the benchmark artifact | test | PRESENT | `ci.yml:553-587` diffs 11 value pairs; `ReadmeNumbersTests.swift:99`, `:142` |

---

## 5. Audit-repair closure check (P25–P30, P34)

For each repair prompt: the flaw it claimed to fix, whether the fix is in the code, and whether a **regression test exists that would catch the flaw's return**. "Fixed but untested" is PARTIAL. These rows index evidence already graded in §4 and add nothing to the §2 totals.

| Prompt | The flaw it claimed to fix | Fix in code | Regression test that would catch its return | Closure |
|---|---|---|---|---|
| **P25** | The TOCTOU defence was a hash re-check, which is not atomic in Swift's concurrency model — any `await` is a re-entry point, so the gate claimed atomicity it did not have | Optimistic concurrency: a generation vector captured at decision time and re-validated in **two** synchronous passes (`Tainlock.swift:886`, `:1058-1080`, `:1138`, `:1213`) | `DecisionTokenTests.swift:469` (advance during the confirmation wait → `.staleDecision`), `:628` (**ABA** — mutate-and-restore, invisible to a digest, still caught), `:661` (stale landing inside the admission append), `:816`/`:862` (racing tasks; 100-task stress) | **CLOSED** |
| **P26** | "Fail closed if the log cannot be written" shipped a denial-of-service against the host's own users — a full disk or a locked file disabled every high-risk feature | Three-tier degradation ladder; reserve pre-allocated at construction (`AuditDurability.swift:274`→`:300`); trifecta deny only at reserve exhaustion | `AuditDurabilityLadderTests.swift:70` (locked file → actions continue), `:117` (disk-full → pre-allocated reserve accepts), `:167` (exhaustion → specific reason), `:279` (in-order flush, episode recorded), and **`:134`** — "a lethal-trifecta action CONTINUES during a primary outage — the DoS is repaired" | **CLOSED** |
| **P27** | The performance fast path was keyed on developer-supplied trust labels — the exact input Principle 4 says can be wrong. One mislabel skipped all scanning | Trust-keyed skips removed; the only surviving skip is content-determined (`TextNormalizer.isPureASCII` reads bytes, `TextNormalization.swift:43-45`) | **`FastPathTests.swift:53-80`** — a value mislabelled `.trusted` carrying a homoglyph *and* a zero-width injection *and* an API key is still canonicalized, scanned, and redacted. Its comment reads "This test pins that removal; it must never be deleted, weakened, or made conditional." Plus `:121-136` (a label cannot force the ASCII path onto non-ASCII input) | **CLOSED** |
| **P28** | The macro claimed to infer capabilities, which a syntax-only macro cannot do — producing false assurance | `capabilities:` has **no default** (`Guarded.swift:154-156`), so omission is a compile error; the lint is warnings-only, verify-hint phrased, add-only fix-its | **`GuardedExpansionTests.swift:398-445`** `sameNetworkCallOneHelperAwayIsInvisibleToTheLint` — asserts *silence*, and its comment states "the zero diagnostics asserted below is NOT detection working — it is the limitation itself." Plus `:303` (fires inline), `:239` (never downgrades a declaration) | **CLOSED** |
| **P29** | A single pinned key could never be rotated; and a blocked-delivery starvation attack silently degraded devices to baseline | Root→signing key hierarchy with root-signed certificates, monotonic revocation list, persisted version floor committed *before* activation, staleness detection | `RulePackKeyHierarchyTests.swift:84` (rotation), `:236` (revoked key refused), `:582` (floor survives relaunch), `:665` (staleness event). **The fifth clause diverges** — a pack carrying smuggled disable directives verifies and activates with findings rather than being rejected (`:1169`) | **PARTIAL** — see **F-10** |
| **P30** | Apple platform behaviours in the failure paths came from forum posts and WWDC transcripts, implemented as if confirmed | `PLATFORM_ASSUMPTIONS.md` (17 assumptions, DOCUMENTED/FORUM-SOURCED/INFERRED, degradation-if-wrong, device checklists); no branch on an exact undocumented error value | **`DeviceAuthenticatorTests.swift:90`** (a non-`LAError` failure denies) and **`:96`** (an LAError code *that does not exist yet* denies — a future OS shipping a new code cannot fail open). Plus `PlatformAssumptionTests.swift:50`, `:68`, `:96`, `:103`, `:143`. Machine-rechecked by the `sdk-drift` CI job | **CLOSED** |
| **P34** | — | — | — | **UNCHECKABLE** — the prompt is unsourced (§3). The repo names a "H7 / P34 collision class" at `ConsentInvariantTests.swift:33`, `:1148`, but an audit cannot verify closure against a flaw statement it has only from the repo being audited |

**Reading of this table.** Five of six sourced repairs are fully closed with a regression test that targets the *specific* flaw rather than the general area. Three of those tests are unusually well-constructed for closure purposes: P25's ABA case catches a mutation a digest provably cannot see, P27's pin carries a self-protecting comment, and P28's test asserts silence and explains why silence is the finding. That is the difference between "fixed" and "fixed so it stays fixed."

---

## 6. Security-gap roadmap status

**First, an honest correction to the audit's own premise.** The task refers to "the ~12-gap / three-stage plan." No document on disk contains a twelve-gap enumeration. The roadmap document is `SENTINEL_IMPLEMENTATION_PROMPTS.md`, and what it actually contains is **nine hardening prompts (P1–P9) plus four corrections applied to the raw audit** stated up front (NFKC does not defeat homoglyphs; no heavy deps in the core TCB; taint-through-model cannot be proven mechanically; "Presidio-grade" is an overclaim). The table below covers all nine roadmap gaps plus the six named in the task prompt, and states the four corrections separately. Where the task named a gap the roadmap doc does not enumerate as its own prompt (supply-chain trust, OTel export), it is mapped to the prompt that owns it.

| # | Roadmap gap | Owning prompt | Status | Evidence |
|---|---|---|---|---|
| 1 | Unicode / ASCII-smuggling normalization + confusable detection | P1 | **IMPLEMENTED** | §4 P1 — 11/11 PRESENT |
| 2 | Deterministic PII / secrets detector ("Presidio-lite") | P2 | **IMPLEMENTED** | §4 P2 — 9 PRESENT, 1 PARTIAL (test coverage, F-1) |
| 3 | Resource governance: budgets, rate limits, loop breakers | P3 | **IMPLEMENTED** | §4 P3 — 7/7 PRESENT |
| 4 | Secure Enclave-anchored, hardware-rooted audit signing | P4 | **IMPLEMENTED** | §4 P4 — 7/7 PRESENT |
| 5 | Foundation Models & App Intents native adapters | P5 | **IMPLEMENTED** | §4 P5 — 6 PRESENT, 1 PARTIAL (no SDK schema risk metadata, F-2) |
| 6 | Coarse taint-through-model + laundering defence | P6 | **IMPLEMENTED** | §4 P6 — 7/7 PRESENT |
| 7 | Tool / intent definition pinning & drift detection (**tool supply-chain trust**) | P7 | **IMPLEMENTED** | §4 P7 — 5/5 PRESENT |
| 8 | The adversarial corpus as a versioned public benchmark | P8 | **IMPLEMENTED** | §4 P8 — 5 PRESENT, 1 PARTIAL (ASI04/ASI10, F-3) |
| 9 | Compliance & standards mapping pack + **OpenTelemetry export** | P9 | **IMPLEMENTED** | §4 P9 — 5/5 PRESENT; `TainlockExport` emits OTLP/JSON with `gen_ai.*` conventions, zero external deps, and is a leaf target |
| 10 | Tainlock's **own** supply-chain integrity (deps, reproducible builds, signed releases, SBOM) | P31 | **IMPLEMENTED** | §4 P31 — 8 PRESENT, 2 PARTIAL (F-11 toolchain drift, F-13 empty key file) |

**Every roadmap gap is IMPLEMENTED. None is PLANNED-NOT-STARTED. None is NOT-IN-ANY-PROMPT.** The four PARTIALs above are test-coverage or process gaps inside implemented controls, not unstarted work.

**The four roadmap corrections, checked against the code:**

| Correction the roadmap ordered | Honoured? | Evidence |
|---|---|---|
| NFKC does **not** defeat cross-script homoglyphs — detect-and-flag, never silently remap | **Yes** | `Canonicalizer.swift:16` states the rule; `:251-253` inserts a signal with no rewrite; docstring `:24` scopes NFKC to compatibility variants only |
| No heavy deps in the core TCB — OTel/Cedar/OPA must be optional separate modules | **Yes** | `Tainlock` has no `dependencies:` clause at all; grep for Cedar/OPA/Rego across `Sources/` returns one false positive ("fo**rego**ne"); enforced mechanically by `check-dependencies.py` |
| Taint-through-model cannot be proven mechanically — document the rule as coarse and over-broad | **Yes** | `THREAT_MODEL.md:64-66`, `:91-94` "not precise data-flow tracking… will over-tag" |
| "Presidio-grade" is an overclaim — say Presidio-lite, detection-tier only | **Yes** | `SensitiveDataDetector.swift:11-16` "Presidio-lite… NOT semantic NER parity" |

---

## 7. The four non-negotiable principles — enforced or merely asserted?

### Principle 1 — Deterministic security path

**ENFORCED.** Three independent mechanisms, only the first of which is a grep:

- Direct check by this auditor: `grep -rnE "LanguageModelSession|\.respond\(|SystemLanguageModel\(|generate\(" Sources/Tainlock/ Sources/TainlockDetect/` → **zero hits**.
- **Structural, not stylistic:** `Scripts/check-dependencies.py:128` classifies `TainlockEvalCore` (the one target that talks to a real model) as `tooling-library`, and `:152-157` permits only tooling/test roles to depend on a tooling-library. A runtime edge onto model-measuring code **does not compile past the guard**. The guard runs in CI (`ci.yml:921`) after its own self-test (`:918`).
- Source-level pin: `EvalSourceRuleTests` (a suite inside `Tests/TainlockEvalTests/ReportSeparationTests.swift:330`) asserts no file in the eval layer calls `guardAction`, evaluates a `Policy`, or reaches for a model judge. *Note: CLAUDE.md refers to this by suite name, not filename — I verified it exists rather than reporting a phantom.*

### Principle 2 — Honest limits

**ENFORCED**, unusually well. Beyond docstrings, three mechanical guards:

- `ReadmeNumbersTests.swift:99` regenerates the README's measured-numbers block from `BenchmarkResults` and requires the committed README to say exactly that; `:142` requires **every** `knownGap` to be named in both directions (an unnamed gap *and* a stale one already closed).
- `RegisterFreshnessTests` pins that every knownGap corpus case and every not-fully-defended egress case is NAMED in `REGISTER.md` — a new gap cannot land unpublished.
- `Tests/TainlockEvalTests/ReportSeparationTests.swift` enforces claim separation over the *rendered bytes*: the empirical annex may not use the deterministic artifacts' verdict labels.

`BenchmarkResults` is measured, not declared — it replays the corpus through the real engine and publishes `declarationsMatchObservedBehavior` as a fact about the build.

### Principle 3 — Fail closed

**ENFORCED.** Direct check by this auditor: `grep -rnE "try\?|\?\? true|\?\? \.allow|catch \{ *\}" Sources/Tainlock/Guard/ Sources/Tainlock/Policy/` → **zero hits**. No path in the gate or the policy fold nil-coalesces to a permissive default or catches-and-continues.

Positive evidence at the boundaries where fail-open is tempting:
- Unknown enum cases: `AppIntentsBridge.swift:186-195` `@unknown default` → requires-auth.
- Unknown error values: `DeviceAuthenticatorTests.swift:96` proves a *nonexistent* LAError code denies — a future OS shipping a new code cannot fail open.
- Counter saturation: `ResourceBudget.swift:276-278` treats a saturated counter as exhaustion, and `Tainlock.swift:1069` treats a generation counter saturated at capture as stale outright.
- Malformed persisted input: `PersistedTaint.swift:185` restores `.untrusted` on any decode failure.
- Ambiguity between two readers of an egress destination resolves to refusal (`OutputGuard`).

The one deliberate exception is documented rather than hidden: P26's ladder makes fail-closed the **last** rung, not the first, so a locked file cannot disable every high-risk feature in the host app. That is a correction the prompts explicitly ordered, and `AuditReservePolicy.disabled` (`AuditDurability.swift:103-105`) restores the strict binary for adopters who want it.

### Principle 4 — Developer as threat model

**ENFORCED, and honestly bounded.** `Assurance` defines TLK001–TLK017. The load-bearing point is that the repo does not overclaim what static checks can do:

- The macro's blind spot is pinned by a test that asserts **silence** and documents that the silence is the limitation, not detection working (`GuardedExpansionTests.swift:398-445`).
- `REGISTER.md:112` names wrong developer declarations as "the largest residual risk in the whole system."
- `TainlockDemo` mode 3 **demonstrates** it: a mis-declared capability exfiltrates a canary through a live gate, confirmed by what a loopback server actually received — then shows exactly where the lint and Assurance each stop short.

A framework that ships a working demonstration of its own worst residual risk is doing Principle 4 correctly.

---

## 8. Fuzzing verdict

**`fuzz-artifacts/` is empty because it is the expected state of a passing suite — not because the fuzzer has never run.** The prior audit's premise is wrong, and the evidence is direct:

1. **Artifacts are written only on violation.** `Sources/TainlockFuzz/Artifacts.swift:58` `ArtifactStore.write` is called solely on an oracle violation; `:52-53` documents the directory as "Git-ignored; uploaded by CI on failure."
2. **The directory is git-ignored** (`.gitignore:14`) and `git log --all -- fuzz-artifacts/` returns nothing — it was never committed, by design.
3. **A runnable invocation path exists and is wired into CI.** `ci.yml:722` job `fuzz`, release build (`:744`), then two passes: a fixed baseline seed as the regression gate (`:749` `--seed 5E27171E10FA2200 --seconds 45`) and a run-id-derived exploration seed (`:759-764`). Failing artifacts upload on failure (`:773-779`).

**Smoke run performed** (≤60 s, this machine, release build, CI's exact baseline seed):

```
$ swift build -c release --product TainlockFuzz     # Build complete! (36.86s)
$ ./.build/release/TainlockFuzz --seed 5E27171E10FA2200 --seconds 20
OK — 2028 cases, no oracle violated (20.1s).
  canonicalizer=169 consent=169 console=169 evalOracle=169 feed=169 outputguard=169
  persistence=169 pii=169 policydoc=169 provenance-envelope=169 rulepack=169 textnorm=169
  slowest case: 0.5111s of its 20.00s cap (3% used, 39.1× headroom)
EXIT=0
```

**All 12 registered targets compile and execute** (`FuzzTarget.swift:86-98`): canonicalizer, textnorm, pii, outputguard, policydoc, **rulepack**, feed, persistence, provenance-envelope, console, consent, evalOracle.

**The RulePack deserializer fuzz target exists** — `Sources/TainlockFuzz/Targets/RulePackTarget.swift:56` `let name = "rulepack"`, and it ran 169 cases in the smoke run above. Its oracles are the right ones for this parser: verify-before-parse, and a flipped payload byte must fail as `.invalidSignature` rather than as a parse error (`:29`, `:281`). It carries a deliberate anti-vacuity oracle at `:210` so a verifier that simply rejects everything cannot satisfy it. Whatever the unsourced P34 did or did not do, **the gap the prior audit reported is closed in the current tree**.

Honest scope note: this is *seeded generative* fuzzing with assertion oracles, not coverage-guided fuzzing. There is no instrumentation, no corpus evolution, and no minimization, and `ci.yml:735-742` says so in the workflow itself rather than letting the word "fuzzing" imply more.

---

## 9. Findings

No BLOCKER and no HIGH. All eight findings are places where the evidence is narrower than the claim's phrasing, not places where a security claim is unbacked.

### F-1 · MEDIUM · Four PII kinds are detected but never tested end-to-end
**Evidence:** `Tests/TainlockTests/SensitiveDataDetectorTests.swift` — card `:24`, IBAN `:32`, API key `:39`, JWT `:48`, email `:58`, entropy `:65`. No detection/redaction test exists for `.phoneNumber`, `.postalAddress`, `.date`, or `.url`. They appear only inside `:363-370`, which asserts tier-skip *equivalence*, not that a phone or address is actually found and replaced.
**Why it matters:** P2 says "prove detection + redaction of each kind." An NSDataDetector type change or a `kinds` filter regression could silently stop detecting addresses with no test failing.
**Smallest fix:** four `#expect` cases in the existing suite, one per kind.

### F-2 · LOW · The App Intents bridge reads authentication policy but no schema risk metadata
**Evidence:** `Sources/TainlockFM/AppIntentsBridge.swift:186-195` reads `authenticationPolicy` and fails closed on `@unknown default`; `:20-27` states the SDK "exposes `authenticationPolicy` but NO per-schema risk metadata."
**Why it matters:** P5 asked for "schema risk metadata **and** authenticationPolicy." Half the input is unavailable.
**Assessment:** correctly handled — the absence is documented at the code site, in `PLATFORM_ASSUMPTIONS.md` §14, and the initializer is left as the seam where richer metadata would be read. **No fix; this is a platform limit, recorded as one.** Listed so the manifest reconciles.

### F-3 · MEDIUM · Two OWASP ASI 2026 categories have no corpus cases
**Evidence:** `Sources/TainlockTestKit/ExternalTaxonomy.swift:137-140` — ASI04 (Agentic Supply Chain) and ASI10 (Rogue Agents) have no mapping. `benchmark-results.json` cites only ASI01–ASI03, ASI05–ASI09.
**Why it matters:** P8 says "EVERY OWASP ASI 2026 category." The corpus covers 8 of 10.
**Assessment:** the omission is stated in the source and in the published export rather than hidden, and the stated reason (a single-device trust boundary does not address either) is defensible. **The claim, not the code, is what drifts** — any prose implying full ASI coverage should be checked.
**Smallest fix:** confirm no document claims complete ASI coverage; if one does, humble the claim.

### F-4 · MEDIUM · Two of the four P25-named generation-counter owners have no counter
**Evidence:** P25 names budgets, session taint, pinned tool set, and device-lock state. Counters exist for the tool registry (`ToolPinning.swift:311`) and session taint (`ModelSessionTaint.swift:91`). `grep GenerationCounter Sources/Tainlock/Guard/ResourceBudget.swift` → no hits; no device-lock counter exists.
**Why it matters:** a literal reading of P25 would call this incomplete.
**Assessment:** deliberate and justified, with live alternate mechanisms. `THREAT_MODEL.md:926`: a device-lock generation check "would deny every successful authenticate flow," and concurrent decisions legitimately consume budget. Both are covered instead — directional policy re-eval at `Tainlock.swift:1107-1134` and budget re-screens at `:1025` and `:1201`.
**Smallest fix:** none to the code. The divergence from P25's literal text is already documented in three places; no action required beyond not "fixing" it later by mistake.

### F-5 · LOW · Macro diagnostic TLKM107 is unreachable and untested
**Evidence:** `Sources/TainlockMacrosPlugin/GuardedDiagnostics.swift:110` defines TLKM107 for a missing `capabilities:` argument. But `Guarded.swift:154-156` gives `capabilities:` no default, so omission is a **Swift compile error** before the macro ever runs. No `TLKM107` reference exists under `Tests/`, and `Tests/NegativeCompile/Fixtures/` has no missing-capabilities fixture.
**Scope correction:** this is a **macro** diagnostic (TLKM series), not an `Assurance` code. The Assurance matrix itself is complete — all 17 codes TLK001–TLK017 have tests (see the Stage 0 Phase 3 row). Stage 0 Phase 3's requirement is met; this is a separate, smaller gap.
**Why it matters:** TLKM107 is defence-in-depth against a future refactor that adds a default to `capabilities:` — exactly the scenario where an untested diagnostic silently stops working.
**Smallest fix:** one negative-compile fixture asserting the diagnostic, or a comment at `:110` recording that it is unreachable-by-construction and why it is retained.

### F-6 · MEDIUM · "Unreachable Keychain fails closed for trifecta actions" is enforced at the verifier, not the gate
**Evidence:** P14 item 3 asks that an unreachable Keychain item fail closed for trifecta actions. `SecureEnclaveSigner.swift:421-425` instead degrades to a per-process software key and continues logging. The gate's trifecta denial (`Tainlock.swift:1177-1183`) fires only on durable-commit failure, which the signer Keychain never feeds.
**Why it matters:** the literal deliverable — a *gate* denial — is not implemented. What is implemented is that the evidence packet reports the backend honestly and **pinned verification fails closed** (`PLATFORM_ASSUMPTIONS.md:210-217`).
**Assessment:** a defensible design choice (refusing every trifecta action because the Keychain is briefly unreachable is the P26 self-inflicted-DoS shape again), but it is a *different* guarantee from the one P14 wrote down, and the difference is worth a reader's attention.
**Smallest fix:** state the substitution explicitly in the P14 row of `THREAT_MODEL.md` — "fails closed at verification, not at the gate, and why."

### F-7 · LOW · rot13 is not a peel step in the encoding chain
**Evidence:** `Sources/Tainlock/Core/EncodingChain.swift:200-206` peels base64, base64url, hex, percent, HTML-entity, `\uXXXX`, quoted-printable. P18 lists rot13. `:23-27` documents the omission; `Redactor.swift:229-231` compensates by matching rot13'd needles against the surface text.
**Why it matters:** rot13 *inside* another layer is caught; rot13 *wrapping* another encoding is not.
**Assessment:** documented as a deliberate cost trade-off on a CI-budgeted hot-path stage. Detection depth, not gate reach.
**Smallest fix:** none required. Confirm the residual appears in `REGISTER.md` alongside G7 (which covers the closely related separator-interleaving case).

### F-8 · LOW · The break-me harness is tested by a CI job, not by a test suite
**Evidence:** `ci.yml:400-431` runs `swift run TainlockBreakMe selftest`, then the harness, then a two-process byte-reproducibility check. Grepping `Tests/` for `TainlockBreakMe|BreakOracles` returns only incidental hits.
**Why it matters:** P32 says "Tests: the break-me harness runs end to end." It does run end to end — in CI, not under `swift test`. A developer running `swift test` locally gets no signal on it.
**Assessment:** defensible (the harness is an executable whose value is the exit code), and the CI coverage is genuinely stronger than a unit test would be, since it includes a defeated-gate negative control that requires the oracles to report BROKEN.
**Smallest fix:** note in `BREAKING.md` that break-me coverage lives in CI, so a green local `swift test` is not evidence about it.

### F-9 · LOW · The demo simulates the App Intents / Foundation Models flow
**Evidence:** `grep -rn "FoundationModels|AppIntents|LanguageModelSession" Sources/TainlockDemo/` → **zero hits**. The intent is a string literal (`MailAssistant.swift:490`) and the model is `TurnedModel`, an already-injected deterministic stub (`:168-176`).
**Why it matters:** P33 asks for "an App Intent + Foundation Models flow."
**Assessment:** a correct trade-off, made for a stated reason: the demo must run in CI with no Apple Intelligence, no device, and no network, and a deterministic already-turned model is what makes the byte-reproducibility check (`ci.yml:538-548`) possible. The security path being demonstrated is real; only the model and intent plumbing are stubs.
**Smallest fix:** none to the code. Ensure README does not imply a live FM session — it currently says "no device, no model," which is honest.

### F-10 · MEDIUM · A pack carrying smuggled disable directives verifies and activates
**Evidence:** verified directly by this auditor at `Tests/TainlockTests/RulePackKeyHierarchyTests.swift:1169-1186`. A pack whose payload is `{"formatVersion":1,"version":1,"disableBaseline":true,"policyOverrides":{"denyLethalTrifecta":"allow"}}` is signed, and the test asserts `try fixture.verifier().verify(envelope)` **succeeds**; the two directives surface only as `.unknownField` findings.
**Why it matters:** P29 asks that "a pack attempting to disable a built-in control or lower a default is **rejected** and flagged." The implemented behaviour is *inert and flagged* — the pack verifies and its legitimate detection data activates.
**Assessment, honestly:** this is **not a security hole.** The directives are inert because the decoder has no such fields — `RulePack.swift:47-50` makes weakening unrepresentable rather than merely rejected, and `RulePackKeyHierarchyTests.swift:1146` independently pins that no loaded pack changes any policy decision. The design follows a documented split (`RulePack.swift:37-40`): entry-level problems ignore-and-flag, only structural problems reject the whole pack. It satisfies P21's wording ("ignored/flagged") exactly while diverging from P29's ("rejected").
**The residual worth a reader's attention:** a pack showing *evidence of tampering intent* still activates. Whether that should be refused outright is a policy question the repo has answered one way; the answer is defensible but is not the one P29 wrote down.
**Smallest fix:** documentation, not code — record in `FEED.md` or the P29 row of `THREAT_MODEL.md` that a smuggled-directive pack activates-with-findings rather than being refused, and why inertness is considered sufficient.

### F-11 · HIGH · The release workflow gates on a different toolchain than CI verifies against
**Evidence (all verified directly by this auditor):**
- `.github/workflows/ci.yml` — every job: `runs-on: macos-26`, `xcode-version: '26.4.1'`.
- `.github/workflows/release.yml:45` — `runs-on: macos-15`.
- `.github/workflows/release.yml:58-61` — the step is **named** `Select Xcode 26` but pins `xcode-version: latest-stable`, not `'26.4.1'`.
- `Package.swift:1` — `// swift-tools-version: 6.2`.
- Commit `3826756` moved CI to "macOS 26 / Xcode 26.4.1 for FoundationModels `tokenCount(for:)` SDK". **`release.yml` was not moved with it.**

**Why it matters.** `release.yml:74-81` runs `swift build --build-tests -Xswiftc -warnings-as-errors`, `swift test`, and `swift build -c release` as the gate before staging the draft release. All the FM/App Intents glue is behind `#if canImport(FoundationModels)`. On an older SDK that `canImport` is **false**, so the adapter layer silently compiles to nothing and the release gate's `swift test` never exercises it — the release would be blessed by a strictly weaker test run than the one CI performs on `main`, and nothing in the job output would say so. A step named "Select Xcode 26" that pins `latest-stable` is exactly the kind of name-versus-behaviour divergence this project's own review discipline flags elsewhere.

**What I verified vs. what I did not.** The configuration mismatch is fact. The *consequence* depends on what `latest-stable` resolves to on the `macos-15` image, which I cannot determine without running CI — so the failure mode above is **UNVERIFIED**. Both outcomes are bad in different ways: if Xcode 26 is unavailable there the release job fails outright (safe but broken); if an older Xcode is selected the job passes on reduced coverage (silent, and worse).

**Mitigating context, stated fairly.** The release *artifact* is a deterministic source archive (`git archive` + `gzip -n`), so its bytes do not depend on the toolchain. And `RELEASING.md:15-17` requires the CI jobs — including `sdk-drift` — to be green on `main` before a tag is cut, so the SDK-drift gate is satisfied by the CI run rather than by `release.yml`. This is a gap in the release *gate*, not a corruption of released bytes.

**Corroboration:** found independently twice in this audit — once by direct inspection of the two workflows, and once by the supply-chain verification pass, which flagged the same mismatch against `SUPPLY_CHAIN.md:161-162`'s claim that the build uses "Swift 6.2+ / Xcode 26 … the versions CI selects."

**Smallest fix:** two lines in `.github/workflows/release.yml` — `runs-on: macos-26` and `xcode-version: '26.4.1'`, matching `ci.yml`.

### F-12 · LOW · `AttackCase` is not `Codable`
**Evidence:** `Sources/TainlockTestKit/AdversarialHarness.swift:150` declares `public struct AttackCase: Sendable` — no `Codable`. Grepping `Sources/` and `Tests/` for an `AttackCase` Codable conformance returns zero hits; all four `extension AttackCase` headers are bare.
**Why it matters:** Stage 0 Phase 1 says "confirm Sendable/Codable hold under strict concurrency." `Sendable` holds; `Codable` was never added. Unlike the `CustomTestStringConvertible` placement, which carries a written rationale at `AdversarialHarness.swift:390-398`, the `Codable` absence has none.
**Assessment:** harmless in practice — serialization happens through `BenchmarkResults` / `Scorecard`, which have their own Codable models, so nothing needs `AttackCase` to encode. This is an unmet literal instruction, not a defect.
**Smallest fix:** one sentence near `:150` recording that serialization is `BenchmarkExport`'s job, so a future reader does not add the conformance to "fix" a phantom gap.

### F-13 · MEDIUM · `RELEASE_SIGNING_KEYS` contains no keys, so no release is verifiable today
**Evidence:** `RELEASE_SIGNING_KEYS` is 26 lines with **zero non-comment lines**. Its own trailing comment says: "No release has been signed yet: the first signed release appends the first key here. Until then, verification (correctly) fails closed."
**Why it matters:** P31 item 3 asks for a signed-release process "including the public key location." The location exists, the scripts exist (`sign-release.sh`, `verify-release.sh`), the tag-signing gate is enforced (`release.yml:127-137`), and CI proves the verify path refuses a flipped byte and a rogue key (`ci.yml:953-1000`). But a consumer following `VERIFYING.md` today can verify nothing, because the trust anchor is empty.
**Assessment, fairly:** this fails closed and says so in the file itself, which is the correct behaviour for an unsigned-yet project — an empty anchor that refused nothing would be far worse. It is a *readiness* gap, not a correctness one.
**Smallest fix:** none until the first release is cut. Worth stating in `VERIFYING.md`'s opening so a consumer is not surprised mid-procedure.

### F-14 · LOW · `CONTRIBUTING.md` undercounts the library products
**Evidence:** `CONTRIBUTING.md:28` — `swift build # builds all six library products (Tainlock, TainlockDetect, TainlockTestKit, TainlockFM, TainlockExport, TainlockMacros)`. `Package.swift` declares **seven** `.library` products (lines 18, 20, 23, 28, 33, 41, 47); `TainlockConsole` (`:41`) is omitted and the count is stale.
**Smallest fix:** add `TainlockConsole` and change "six" to "seven".

### F-15 · MEDIUM · The reserve-flush drop path cascades: one rejected entry silently discards the whole reserve
**Evidence (mechanics verified directly by this auditor):**
- `Sources/TainlockDetect/SecureAuditLog.swift:778-783` — in `attemptPrimaryRecovery`'s flush loop, an `.entryRejected` failure calls `reserve.markOldestFlushed()` and `continue`s, dropping that entry.
- `Sources/TainlockDetect/AuditChainStore.swift:518-524` — `append` refuses unless `entry.sequence == expecting.nextSequence`.
- `Sources/TainlockDetect/AuditChainStore.swift:570` — `nextSequence` advances **only on a successful append**.

**The defect.** Dropping entry *k* leaves the store still expecting *k*. Entry *k+1* therefore fails the same sequence guard, is also `.entryRejected`, and is also dropped — and so on. The comment at `:773-775` says "Dropping the one entry the primary will never accept keeps the flush moving," but mechanically there is no such thing as *one* entry here: the first drop guarantees every subsequent pending entry is rejected. The flush does not keep moving; it drains the entire reserve into nothing.

**Concrete failure scenario.** Pending reserve entries at sequences k, k+1, k+2 during an active degradation episode; the primary becomes writable but rejects k as `.entryRejected`. All three are dropped. The episode-end record (`:792-793`) is then also sequence-rejected, and its `try?` swallows the failure — so `degradationEpisode` is never cleared. From then on every `append` routes through `appendDegraded` and **returns success to the caller** (`:729-730`) while the next recovery probe discards the entry. The reserve never fills, so the Tier-3 `durabilityExhausted` denial never fires. Net: `append` reports success while writing nothing durable, for the remainder of the process — exactly the "an append can succeed without extending the chain" class.

**Reachability — stated plainly, because it changes the severity.** I could not construct a trigger in the current tree. The reserve and the primary share the same encoder and the same `maxPayloadBytes` (`AuditDurability.swift:545-547` vs `AuditChainStore.swift:506-508`), and `adoptPending` enforces strict contiguity (`AuditDurability.swift:497-514`). So `.entryRejected` appears genuinely unreachable on this path today.

**Why it is still worth reporting.** This branch exists precisely because the authors declined to rest on that unreachability argument — the comment says so, and cites `AuditChainStore`'s sibling defense-in-depth guards. A defense-in-depth branch whose behaviour is *worse* than its comment promises (total, silent, unbounded evidence loss instead of bounded single-entry loss) is a latent defect in the one subsystem whose entire purpose is that evidence is not silently lost.

**Partial mitigations, fairly noted:** `isDurabilityDegraded` remains `true` throughout, so a policy using `Rule.requiresDurableAudit` still denies. The on-disk chain stays contiguous, so no false `.tamperEvident` at next launch, and relaunch self-heals from the store's real head. The episode's entries are permanently gone.

**Smallest fix:** in the `.entryRejected` branch, stop the flush and stay degraded rather than dropping and continuing — or renumber the remaining pending entries to the store's actual `nextSequence` before retrying. Either way the comment should describe what the code does.

### F-16 · MEDIUM · Five docs name TLK001/002 as the handoff-bypass backstop; they backstop a different failure
**The claim.** `THREAT_MODEL.md:164-165` — "The gate governs transports routed through it; a transport call that bypasses `guardHandoff` is invisible (Assurance TLK001/002 are the best-effort backstop)."

**Why it is wrong.** TLK001 and TLK002 test declaration hygiene, not routing (`Assurance.swift:207-220`): TLK001 fires on `performsNetworkIO && !declaredCapabilities.contains(.externalSideEffect)`; TLK002 on `.externalSideEffect` declared with `!hasActivePolicy`. A developer who declares `.externalSideEffect` honestly, wires an active policy, and then performs the server transport outside `guardHandoff` satisfies both conditions and gets **silence**. Neither rule can see routing, and structurally neither could: `IntentProfile` has 19 fields and none describes model handoff, server transport, or decorator wiring. Compare `TLK017`, which performs exactly this kind of boundary-bypass heuristic for compaction and works only because the profile carries `compactsSessionHistory` / `carriesTaintAcrossCompaction`.

**The repo already contains the accurate statement — in the detail, not the summaries.** `ASSUMPTIONS.md:820-824` (B11 detail) ends: "**None of these see a transport that was simply never declared.**" And `ASSUMPTIONS.md:108` (B14) is blunter still: "**none beyond docs**; a bare-model session has no boundary … and **no 'bare model used' heuristic is proposed**." So this is not a claim the project got wrong — it is a precise limit stated correctly once and then flattened into "best-effort backstop" everywhere it is summarized.

**All five sites carrying the imprecise version:**

| # | Site | Text |
|---|---|---|
| 1 | `THREAT_MODEL.md:165` | "(Assurance TLK001/002 are the best-effort backstop)" |
| 2 | `COMPLIANCE.md:185` | same sentence, mirrored |
| 3 | `THREAT_MODEL.md:922` | control-table mitigation cell — "Assurance TLK001/002 (undeclared/ungated egress, best-effort)" |
| 4 | `ASSUMPTIONS.md:105` | B11 summary row — "TLK001/002 (best-effort)" |
| 5 | `REGISTER.md:165` | B11 row — "TLK001/002 best-effort" |

**Smallest fix — the maintainer's own wording, with one correction.** Replace site 1 with:

> The gate governs transports routed through it; a transport call that bypasses `guardHandoff` is invisible, and no Assurance check detects it (see ASSUMPTIONS B11/B14). TLK001/002 backstop undeclared capabilities, which is a different failure.

**Cite B11, not B14 alone.** B11 *is* the `guardHandoff`-routing row; B14 is its instance at the iOS 27 executor seam (`ASSUMPTIONS.md:108` says so in as many words — "B11's instance at the executor seam"). A sentence about bypassing `guardHandoff` that cites only B14 points at the decorator case and skips the row actually on point.

**Two process notes.** Sites 1 and 2 are the same sentence in two files, and `CLAUDE.md`'s standing rule is that THREAT_MODEL.md and COMPLIANCE.md change in the same commit — so they must move together. And sites 4 and 5 should be corrected in the same pass, or B11's *summary* will keep contradicting B11's *detail* four hundred lines below it. Fixing only site 1 leaves four copies of the claim it was correcting.

### Bug hunt (Step 8)

The bounded adversarial read of the core decision path — taint assignment → policy → `guardAction` → redaction → egress → audit — found **no defects meeting the reporting bar** in the gate itself. Specific negative results worth recording, since a negative is a finding:

- **No fail-open path in the gate or policy fold.** Grep for `try?`, `?? true`, `?? .allow`, and empty `catch` across `Sources/Tainlock/Guard/` and `Sources/Tainlock/Policy/` returned zero hits.
- **No force-unwraps in non-test source.** Zero hits across `Sources/` excluding tooling targets.
- **The two re-validation passes are correctly placed.** `Tainlock.swift:1044` `revalidate()` is entirely synchronous by construction; the audit append (an unbounded `await` that can run a whole degradation-ladder episode) sits *between* the two passes, and pass 2 at `:1213` leaves no suspension point before `body(token)` at `:1230`. The comment at `:1185-1200` records that an earlier version had exactly the bug this structure prevents — a session whose wall clock expired during the append would still have dispatched the body — and that it was found and fixed.
- **The single-use token claim** at `:1222` is described as unreachable-by-construction through the public API and retained as defence-in-depth. That is the correct posture.
- **The mandatory oversized-input floor** is enforced in the gate independently of policy (`:772-780`), so a custom policy omitting `Rule.oversizedInputRequiresConfirmation` cannot miss it.

One documented-by-design window, not a bug: `auditDurability` is read once at `:754-759` and deliberately not re-read by the synchronous pass-2, on the reasoning that a degradation beginning mid-wait is caught by the next decision and, for the trifecta, by the unconditional fail-closed denial at `:1177-1183`. The reasoning holds.

The deep read of `Redactor`, `Canonicalizer`, `EncodingChain`, `ScanInputBudget`, `TextNormalization`, `OutputGuard`, and `SecureAuditLog` produced **one** finding, **F-15**. The negative results are recorded here because in an audit a checked-and-clean is worth as much as a hit:

- **Catastrophic backtracking — clean across all seven files.** Every `NSRegularExpression` literal was read. No nested quantifier over an overlapping character class exists anywhere. The two that look risky are not: `Redactor.swift:427-431` uses `[^\]]{0,256}` whose class cannot match the `\]` that terminates it, so backtracking is bounded at 256 steps per start position rather than exponential; `Redactor.swift:532` `(?:&#x?[0-9A-Fa-f]{1,8};){4,}` bounds the inner quantifier and terminates each repetition with a mandatory `;`, and `x` sits outside the hex class so `x?` is unambiguous.
- **Integer / length / index handling on untrusted input — clean.** Boundaries re-derived at `EncodingChain.decodePercent:416`, `decodeQuotedPrintable:571/576/581`, `hexQuad:530`, `byteRuns:299/303`, and `ByteSearch.contains:369-378` (where `limit = count - n` is guarded by a prior `haystack.count >= n`). `UInt32(digits, radix:)` at `EncodingChain.swift:460` is failable and returns nil on overflow rather than trapping. `Redactor.stripSinksOnce:669` cannot invert its range. Sequence arithmetic in `SecureAuditLog` is uniformly saturating or `addingReportingOverflow`.
- **Inverted conditions / logic errors — clean.** Checked `RedactionResult.isClean:59-63`, `isHighRisk` vs `needsEscalation:140-155`, `containsMixedScriptConfusable:486-546`, `hasEncodingMarker:228-254` (the `prev*` flags are set *after* the checks, so they always refer to the preceding byte), and `verify:1096-1104` (recomputes against the running `prev`, never against the entry's own claimed hash).
- **Swallowed errors / permissive nil-coalescing — clean apart from F-15.** The three `try? NSRegularExpression` sites are each backed by a `precondition` (`Redactor.swift:492`) or a documented fail-closed fallback (`OutputGuard.swift:470-472`). `SecureAuditLog.swift:1090` returns `.broken` rather than hashing an empty preimage.
- **Dropped signals / taint propagation — clean.** `Redactor.redact:730` unions carried and recomputed canonicalization signals; `shape:787-791` names both sets explicitly (the fix for the historical `(prompt, _)` discard); `.inputOversized` is raised on both the pre-pass cut and the post-NFKC re-bound. The only signal discards are on matching-only views that feed no policy decision.
- **Hash-chain / signing skips — one finding (F-15); otherwise clean.** `link()` is unconditional on every path into `finishAppend`; no path admits an entry to the chain before it reached a medium; `exportEvidence:1244-1248` rethrows a signer failure rather than emitting an unsigned-but-plausible packet.

`ScanInputBudget.swift` and `TextNormalization.swift` are clean on all six categories.

---

## 10. Clean-clone readiness

**Build and test both pass from the committed tree on this machine.**

```
$ swift build     → Build complete! (4.92s)
$ swift test      → all 8 test bundles pass
```

| Bundle | Tests | Suites | Result |
|---|---|---|---|
| (main) | 1102 | 150 | passed, **1 known issue** |
| — | 260 | 30 | passed |
| — | 93 | 12 | passed |
| — | 60 | 3 | passed |
| — | 42 | 4 | passed |
| — | 41 | 4 | passed |
| — | 37 | 6 | passed |
| — | 19 | 2 | passed |
| **Total** | **1654** | **211** | **passed** |

The one known issue, verbatim:

```
━ Test "Keychain persistence: the same tag restores the same key across instances"
  recorded a known issue at AuditSignerTests.swift:171:27: Caught error: .keychain(-34018)
```

`-34018` is `errSecMissingEntitlement` — expected for an unsigned SwiftPM test binary with no keychain-access-group entitlement. It is correctly registered as a *known issue* rather than skipped or ignored, so the suite stays green while the failure stays visible. Not a finding.

One build warning, benign:

```
warning: 'sentinel': found 1 file(s) which are unhandled; explicitly declare them as
resources or exclude from the target
    Sources/Tainlock/Tainlock.docc
```

The DocC catalog is not declared in `Package.swift`. Cosmetic; DocC builds via `xcodebuild docbuild`.

The remaining clean-clone checks — hardcoded absolute paths, CI referencing files that do not exist, README/toolchain version agreement, and README commands naming real targets — are tabulated at the end of §4 ("Clean-clone readiness checks"). All four pass. The one release-path exception is **F-11**.

**Verdict on this step:** a stranger can `git clone && swift build && swift test` following only the README, and it works. The single friction point is that the toolchain requirement (Swift 6.2 / Xcode 26) appears as a trailing sentence at `README.md:865` rather than under a "Requirements" heading, so a reader on an older Xcode would hit a build failure before hitting the sentence explaining it.

---

## 11. Prioritized fix queue

Ordered by value, smallest sufficient fix only. **Nothing here is new-feature work** — this audit adds no capability. Items F-2, F-4, F-7, and F-9 are deliberately excluded: each is a documented, defensible design choice where the correct action is *not* to change the code.

| # | Finding | Sev | Fix | Effort |
|---|---|---|---|---|
| 1 | **F-11** — release workflow gates on a different toolchain than CI | HIGH | Set `runs-on: macos-26` and `xcode-version: '26.4.1'` in `.github/workflows/release.yml`, matching `ci.yml` | 2 lines |
| 2 | **F-15** — reserve-flush drop cascades into total evidence loss | MEDIUM | In the `.entryRejected` branch at `SecureAuditLog.swift:778-783`, stop the flush and stay degraded instead of dropping-and-continuing; correct the comment to describe the actual behaviour | ~5 lines |
| 3 | **F-1** — four PII kinds detected but never tested | MEDIUM | Add four `#expect` detection+redaction cases (phone, postal address, date, url) to `SensitiveDataDetectorTests.swift` | ~20 lines |
| 4 | **F-6** — Keychain fail-closed lands at the verifier, not the gate | MEDIUM | One sentence in the P14 row of `THREAT_MODEL.md` stating the substitution and why | 1 paragraph |
| 5 | **F-16** — five docs name TLK001/002 as the handoff-bypass backstop | MEDIUM | Apply the corrected sentence at `THREAT_MODEL.md:165` and its mirror at `COMPLIANCE.md:185` (same commit, per CLAUDE.md), plus `THREAT_MODEL.md:922`, `ASSUMPTIONS.md:105`, `REGISTER.md:165`. Cite B11/B14, not B14 alone | 5 sites, 1–2 lines each |
| 6 | **F-10** — smuggled-directive pack activates with findings | MEDIUM | Record in `FEED.md` or the P29 row of `THREAT_MODEL.md` that such a pack activates rather than being refused, and why inertness is deemed sufficient | 1 paragraph |
| 7 | **F-13** — `RELEASE_SIGNING_KEYS` is empty | MEDIUM | One line at the top of `VERIFYING.md` so a consumer learns this before starting the procedure, not midway | 1 line |
| 8 | **F-3** — ASI04/ASI10 have no corpus cases | MEDIUM | Grep the docs for any claim of complete ASI coverage and humble it if found. Do **not** add cases for out-of-scope categories | 1 grep, possible 1-line edit |
| 9 | **F-5** — TLKM107 unreachable and untested | LOW | One negative-compile fixture, or a comment at `GuardedDiagnostics.swift:110` recording why it is retained | ≤10 lines |
| 10 | **F-14** — `CONTRIBUTING.md` says six library products | LOW | Add `TainlockConsole`; change "six" to "seven" | 1 line |
| 11 | **F-8** — break-me coverage is CI-only | LOW | One line in `BREAKING.md`: a green local `swift test` is not evidence about the harness | 1 line |
| 12 | **F-12** — `AttackCase` is not `Codable` | LOW | One sentence near `AdversarialHarness.swift:150` recording that serialization is `BenchmarkExport`'s job | 1 line |
| 13 | Build warning (not a finding) | — | Declare or exclude `Sources/Tainlock/Tainlock.docc` in `Package.swift` | 1 line |

**Deliberately excluded — do not "fix" these.** F-2 (no schema risk metadata in the SDK), F-4 (budgets and device-lock carry no generation counter), F-7 (rot13 not a peel step), and F-9 (the demo simulates the FM flow) are each a documented, defensible design decision with reasoning recorded at the code site. Changing any of them would make the system worse, not better. They appear in §9 so the manifest reconciles, not because they need work.

### The one structural recommendation

**The prompt documents are not in the repository.** `SENTINEL_MASTER_BUILD.md`, `SENTINEL_ADDENDUM_P25-P33.md`, and the roadmap live only in `~/Downloads`, one of them exists in no location at all, and two ID ranges (P34–P41, P42–P44) have no definition anywhere. For a project whose entire discipline is that claims must be checkable against artifacts, the specification being un-versioned is the largest process gap this audit found — larger than any code finding above. Committing the prompt documents under `docs/prompts/` would cost nothing and would make a future audit of this kind mechanical rather than archaeological.
