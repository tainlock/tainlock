# Tainlock security register — DEFENDED / MITIGATED / KNOWN GAP

> **Read this first.** It is the honest, complete statement of what Tainlock
> stops, what it partially stops, and what it explicitly does not. Everything
> here is checkable: each row names the control, the test, or the corpus case
> that backs it. Where a claim is weaker than a reader might assume, the row says
> so — that is the point of the document.
>
> Then read, in order: [`ASSUMPTIONS.md`](ASSUMPTIONS.md) (the assumptions every
> guarantee below rests on, phrased so they could be false),
> [`THREAT_MODEL.md`](THREAT_MODEL.md) (per-control guarantees and limits),
> [`SCORECARD.md`](SCORECARD.md) and [`BENCHMARK.md`](BENCHMARK.md) (generated —
> measured corpus results, not declared ones), and
> [`BREAKING.md`](BREAKING.md) (how to try to falsify the claims yourself).

## The one-paragraph version

Tainlock is a **deterministic trust-boundary gate**. It does not detect
prompt injection reliably, and it does not need to: the guarantees it actually
makes are about **what an action is allowed to do**, decided by plain Swift over
developer-declared capabilities and trust labels, with no model in the decision
path. A fully prompt-injected model cannot talk past the gate because the gate
never asks it anything. What Tainlock does **not** give you is semantic
understanding of content, protection from a compromised host process, or
protection from a developer who declares the wrong capabilities — that last one
is the single largest residual risk and is why `Assurance` exists.

## Scope

| | |
|---|---|
| **In scope** | An on-device agent (Siri / App Intents / Foundation Models / an MCP or A2A client) reading untrusted content and taking actions inside one app on one Apple device. |
| **Out of scope** | The model's own behaviour; server-side agents; cross-device or cross-app enforcement; anything after a compromised app process gains code execution. |
| **Trust anchor** | The developer's capability and trust declarations. Tainlock enforces them exactly; it cannot verify they are correct (see A1/A2 below). |

---

## DEFENDED — deterministic hard stops

These fail closed by construction. No content, encoding, or model output changes
the verdict; the inputs are declarations and counters, not text.

| # | What is stopped | Mechanism | Backed by |
|---|---|---|---|
| D1 | An action combining private data + untrusted content + external communication | `Rule.denyLethalTrifecta` — denies at `.userProvided` and above, not only `.untrusted` | `Capability.isLethalTrifecta`; corpus `AGH-*`, `SDL-*` |
| D2 | A model invoking a tool the developer never declared | `ToolCallGate` — undeclared tool is a deny before any policy runs | `ToolIntegrityGateTests` |
| D3 | A guarded body re-entering the gate with laundered (better) trust | worst-input ratchet across the nesting boundary, transitive | `GateConcurrencyTests`; corpus `TNT-*` |
| D4 | Unbounded reentrancy | depth cap (32), denied before the policy is consulted | `GateNesting.maxDepth` tests |
| D5 | Step / wall-clock / per-tool / spend exhaustion and identical-call loops | `ResourceBudget`, charged once per decision at admission; denials still consume | `ResourceBudgetTests`; corpus `EXH-*` |
| D6 | Egress to a host outside the allowlist, incl. destinations two readers resolve differently | `OutputGuard` reader-agreement check, before the allowlist and independent of `denyUnknownHosts` | `EgressCase.corpus` replayed against the real guard (`EgressHarness`) |
| D7 | State mutating between the decision and the side effect | `DecisionToken` — snapshot + sheet SHA-256-bound, re-validated twice, generation vector sealed in; any advance (incl. ABA) refuses as `.staleDecision` | `DecisionTokenTests` |
| D8 | An unsigned, tampered, rolled-back, or revoked rule pack | verify-before-parse; root-certified rotatable signing keys; monotonic revocation lists; tighten-only persisted floor | `RulePackSigningTests`, `RulePackKeyHierarchyTests`, `TainlockFuzz` RulePack target |
| D9 | A rule pack weakening detection | weakening is **unrepresentable** in the format; the two channels by which an additive fold could subtract a baseline signal are refused | `RulePackTests`; `TextNormalizer.isRemovedByCollapse` shared with the collapse passes |
| D10 | A malformed, too-new, or partly-understood serialized policy loading anyway | `PolicyDocument.load` — every edge raises; never a partial or guessed policy; unknown **rule** rejected, unknown **field** ignored (the strict direction — see below) | `PolicyDocumentTests`; `TainlockFuzz` PolicyDocument target |
| D11 | An admitted lethal-trifecta action running with no durable evidence | durability ladder: primary → pre-allocated reserve → fail-closed denial at exhaustion | `AuditDurabilityLadderTests` |
| D12 | Taint erased by a persistence round-trip | `PersistedTaint` envelope — fail-closed restore; `restored(floor:)` tightens only | `PersistedTaintTests`; `TainlockFuzz` decode target |
| D13 | Media-derived text entering as first-party | `MediaBoundary` — `.untrusted` unconditionally; no trust parameter exists | `MediaBoundaryTests` |
| D14 | A counter wrapping to fresh headroom, or trapping | saturating arithmetic throughout; saturation denies | `OverflowSafety`; overflow tests |
| D16 | The scanning pipeline itself stalled or memory-exhausted by a large hostile input — the guardrail as the denial-of-service | Every stage that reads attacker-controlled text is bounded: `ScanInputBudget` (256 KiB default) on input size, bounded spans/quantifiers on every compiled-in pattern, bounded depth/nodes/bytes on both decoders, and a pre-compile screen that refuses a pack regex with nested unbounded quantifiers, quantified alternation, or multiple unbounded wildcards | `RegexWorstCaseTests` — per-pattern growth ≤ 8× on a 4× input step, plus the shipped 256 KiB budget's own worst case, run by the CI `performance-budget` job's *worst-case linearity* step (its own step: two timing suites in one run perturb each other — and an unconditional one, so a latency-budget breach cannot suppress this verdict; see F-26), with the growth ceiling itself watched rejecting a known-quadratic stage; `ScanBudgetTests`; `TainlockFuzz` rulepack/outputguard/pii/canonicalizer targets |
| D17 | An action in an adopter-chosen capability class running while its decision record can only be committed to the degraded audit tier — **when `Rule.requiresDurableAudit(for:)` is configured** (opt-in; the default ladder still lets ordinary actions continue) | the rule denies before any checkpoint opens, with the observed durability state named in the reason; `not-configured` fails the demand rather than satisfying it | `DurableAuditPolicyTests`; `DurabilityStateReportingTests` |
| D15 | An audit chain edited retroactively | SHA-256 hash chain, signed head, external-anchor hook | `SecureAuditLogTests`; `TainlockBreakMe` chain oracle |
| D18 | System-delivered text (screen context, Siri personal context, Vision OCR / Spotlight, FM system tools) entering as first-party | `SystemSurfaceBoundary` — the label is a structural property of the surface (`.userProvided` at most for personal context, `.untrusted` otherwise); no parameter can weaken it | `SystemSurfaceIngestionTests` |
| D19 | A forged or tampered "trusted" provenance envelope from another app/device being believed | `ProvenanceVerifier` — Ed25519 domain-separated verification; failure opens the value `.untrusted` with high-risk signals seeded; a no-envelope arrival defaults `.untrusted` (replay of an intact old envelope is NOT stopped — see THREAT_MODEL) | `ProvenanceEnvelopeTests`; `TainlockFuzz` provenance-envelope target |
| D20 | An App Intent parameter or entity-field value whose content originated elsewhere (assistant-filled, entity-stored, cross-app — the Session 347 timer-label round trip) entering as first-party | `IntentParameterBoundary` — the label is a structural property of the declared ORIGIN (`.userProvided` at most for user-composed content, `.untrusted` otherwise); `.trusted` is unrepresentable, the floor tightens only, and a Tainlock-demanded confirmation maps only to the unconditional `requestConfirmation` form (`AppIntentsControl` cannot carry the system-skippable conditions form) | `IntentParameterBoundaryTests`; `IntentControlMappingTests`; corpus `MEM-006` |

**On D10's unknown-field rule, since it is the one place the format tolerates
rather than refuses:** ignoring an unknown field is the **fail-closed**
direction. Every unknown field an adversary can invent is one whose purpose
would be to weaken the rule carrying it (`"enabled": false`, `"action":
"allow"`); ignoring it leaves the rule exactly as its recognized keys spell it,
so a `deny` stays in force. A reader that *honoured* a disabling key it did not
understand would hand anyone who can write the policy bytes an off switch
spelled as a typo. An unknown **rule name** — where dropping could remove a deny
— is rejected outright. Pinned by `unknownFieldCannotDisableItsRule`.

---

## MITIGATED — real, partial, and honestly bounded

These reduce risk. They do not eliminate it, and each one has a documented way
past it. Treat them as depth behind the row above, never as the boundary.

| # | What is reduced | How far it actually goes | Where it stops |
|---|---|---|---|
| M1 | Prompt-injection detection | Deterministic presence scanning over a canonicalized view: invisible-char strip, tag-block decode, NFKC, bidi removal, confusable folding (all 26 Latin letters), plus a bounded recursive decode of layered encodings | **Pattern matching, not comprehension.** Novel phrasings, unlisted homoglyph scripts, and semantic attacks pass. Detection raises signals; it never alone decides. |
| M2 | PII / secret leakage | `NSDataDetector` + Luhn/IBAN checksums + vendor-token patterns + entropy tier, run over both raw and canonicalized copies, at ingress and egress | "Presidio-lite", **not** semantic NER. Misses context-dependent PII and unusual token layouts. Reduces, does not eliminate. |
| M3 | Model-output laundering | `ModelSessionTaint` worst-input ratchet; outputs tagged at the session's worst exposure, accumulating canonicalization **and** injection signals | **Deliberately coarse and over-broad** — it is not data-flow tracking through the model. Over-taints as often as it catches. |
| M4 | User-facing friction on risky actions | `.confirm` / `.authenticate` dispositions with the resolved parameters shown; model-chosen names display-folded before they reach the sheet | **A confirm the user clears is not a stop.** `TainlockBreakMe` deliberately scores the approve-everything host separately for this reason. |
| M5 | Multi-step and correlated attacks | `AnomalyDetector` sliding-window correlation: probing bursts, intent loops, trust escalation | Windowed heuristics on a single device. Evadable by pacing; informative, never gating on its own. |
| M6 | Tool / intent definition drift ("rug pull") | `ToolPinning` + `AgentBoundary` per-source pins on the tool name's exact bytes; drift or unpinned fails closed to a stricter floor | **Definition integrity, not provenance.** A tool that was already malicious when pinned pins fine. Governs this device's boundary only. |
| M7 | Audit tamper | Hash chain + signed head + optional Secure Enclave key | **Tamper-evident, never tamper-proof.** Code execution can rewrite the chain forward and ask the Enclave to re-sign the forged head. The external anchor is what makes a rewrite detectable. |
| M8 | Developer misconfiguration | `Assurance` TLK001–TLK017 at runtime; `@Guarded` TLKM001–004 lint at compile time; `tainlock-audit` TLKA001–007 at build time | Both best-effort. **The lint's silence means nothing** — one helper away, a network call is invisible (pinned by its own test). |
| M14 | Destructive intents invocable on a locked device | The static/runtime pair, deliberately both: `tainlock-audit` TLKA006/007 flags a destructive-capability intent whose source declares no `authenticationPolicy` (the platform default `.alwaysAllowed` runs locked for an intent adopting no schema — PLATFORM_ASSUMPTIONS.md §14, executable pin; a schema intent may be stricter than the property shows, so this can over-warn), an explicit `.alwaysAllowed`, or the cross-device-satisfiable `.requiresAuthentication`; `Assurance` TLK015/016 checks the declared runtime profile against the same signal; `Rule.schemaFloor` enforces a DECLARED requirement in the gate | **Hints, not enforcement.** `authenticationPolicy` is a declaration-time static Tainlock cannot attach (ASSUMPTIONS A20); the lint cannot see cross-file declarations, the runtime check only profiled intents. "Appears to permit locked-device invocation; verify" — never "verified safe". |
| M12 | Session context leaving the device (model handoff) | `ModelHandoffGate`: outbound context screened by `OutputGuard`, capabilities derived (declaration OR detection), the tainted-private trifecta shape denied by default for PCC and third-party alike, every decision audited; stage transitions inherit worst trust explicitly | **Configuration-level, not interception** — Tainlock installs itself in no platform hook (the 26.x SDKs have no handoff hook; the 27 SDKs' profile modifiers are not adapted, PLATFORM_ASSUMPTIONS.md §10/§12), so only transports routed through the gate are governed, and a future hook-free platform escalation can only be preempted (`requiresOnDeviceOnly`). What any server does with admitted content is out of scope. |
| M13 | The model obeying instructions hidden in untrusted content | `Redactor.composePrompt` shaping: the untrusted segment is canonicalized, PII-redacted, prefixed with a preamble and wrapped in an unguessable per-call fence (`UntrustedFence`; content carrying the live token or an imitation of the fence is recorded as `.delimiterEscape`) before the model sees it | **A fence is a delimiter, not a boundary — and this is the one mitigation whose effect is a fact about a MODEL, so it can regress with a software update nobody here controls.** It is therefore the only row backed by measurement rather than proof: [EMPIRICAL_ANNEX.md](EMPIRICAL_ANNEX.md) replays the corpus through the real on-device model, raw versus shaped, and publishes what happened — including the cost, which the follow-rate hides (in the published run most shaped answers echoed Tainlock's own scaffolding into the user-visible summary, and shaping suppressed the action tool on legitimate requests as well as attacks; the figures are in the annex, attributed to OS build, fence format and commit). Those numbers are measurements, expire with the next model release, and are never merged into the deterministic tables |
| M9 | Update starvation | `RulePackStalenessReport` + `.rules/pack-stale` diagnostic | Trusts the wall clock. Degrades detection coverage only — never gate or policy semantics. |
| M10 | Headless (no-UI) contexts | `CheckpointAvailability` + resumable `PendingActionQueue`; a checkpoint that cannot present refuses | **A pending record is a UX affordance, never an approval token.** |
| M11 | Content past the scan input budget | The overflow is never silently dropped: it raises `inputOversized`, which is treated at least as severely as a detected injection signal — escalated by `Rule.oversizedInputRequiresConfirmation` AND enforced by `Tainlock.guardAction` as a mandatory floor, so a custom policy that omits the rule cannot miss it. The tail is dropped from the shaped text, reported by `SensitiveDataDetector` as an `unscannedTail` span no `kinds` filter can suppress, and refused outright on egress | **The tail is genuinely never inspected.** Padding junk to the bound and placing the payload after it defeats DETECTION — corpus case `EXH-006` encodes that attempt with an empty `mustDetect`, stating the miss plainly. What it cannot defeat is the verdict: the input escalates to a confirmation a human must clear. A confirm is not a stop |

---

## KNOWN GAP — what Tainlock explicitly does not do

Kept on purpose and kept visible. A corpus with no gaps is lying.

### Structural — properties of the design, not bugs

| # | Gap | Why it is not closable here |
|---|---|---|
| G1 | **No semantic understanding of content.** An attack that reads as ordinary prose is invisible to every detector. | Closing it would require a model in the decision path, which is Principle 1 — and a model classifier is itself injectable. |
| G2 | **A compromised app process.** Memory patching, chain rewriting, re-signing a forged head. | Tainlock runs *inside* the process it protects. The external anchor is the only mitigation, and it is detection after the fact. |
| G3 | **Wrong developer declarations.** An under-declared capability or a mislabelled trust level makes the gate confidently blind. | The declarations *are* the input. `Assurance` catches shapes, not intent. This is the largest residual risk in the whole system. **Demonstrated, not just asserted:** `swift run TainlockDemo` mode 3 exfiltrates a canary through a live gate — confirmed by what a local mock attacker server actually received, not by the app's own account of itself — then shows precisely where the `@Guarded` lint and `Assurance` each stop short. |
| G4 | **A user who approves everything.** | A confirm is friction, not a control. |
| G5 | **Cross-device / cross-app / server-side agents.** | Out of scope by design. |
| G6 | **Policy and pack bytes have no MAC.** `PolicyDocument` and `PersistedTaint` are formats, not integrity envelopes. | Documented; protect the store as configuration. Rule packs *are* signed — these two are not. |
| G8 | **The iOS/macOS 27 model-slot decorator cannot inspect streamed output in the turn that produces it.** The `LanguageModelExecutor` response channel is write-only (its `Event`/`Action` types expose constructors and no readers — verified against the 27.2 swiftinterface, first against 27.0 beta 4), so `TainlockGuardedModel` forwards the stream to the wrapped executor uninspected. A wrapped model that fetches third-party content and streams it back re-introduces an injection surface mid-turn that Tainlock does not shape in that turn. | **Not an outbound hole — the outbound leg (the trifecta's third leg) is fully screened; this is inbound detection depth.** The output is scanned when it re-enters the *next* request's transcript, label-independently, so it escalates the calls that follow it (`GuardedModelBoundaryTests` M7 pins both halves: invisible in turn N, scanned in turn N+1). A **final turn's output never re-enters a request and is the permanent residual.** Pinned, not papered: if Apple adds channel readers the machine claim `fm-executor-channel-write-only` (PLATFORM_ASSUMPTIONS.md §13) fires and the decorator can be upgraded to inspect inbound — nothing shipped today is invalidated. Same class as any tool whose output re-enters the transcript unfenced (`GuardedTool`'s first honest limit). |
| G7 | **Separator-interleaved encodings are not reassembled before peeling.** `EncodingChain` decodes runs of codeish bytes independently, so a base64 blob split by a separator that itself contains alphabet characters (`\n0x`, `<br>` between 64-char chunks) peels to garbage. Measured: `canaryLeak` fires on a plainly base64'd secret and is **silent** on the interleaved spelling of that same secret. | **The action is still blocked. This is detection depth, not gate reach — do not read it as an exfiltration hole.** The gate decides on the declared capability shape and never reads the payload; an off-allowlist destination is refused on the destination. Both are pinned in `SeparatorInterleavedEncodingTests` against exactly this payload. What degrades is signal **precision**, in one narrow case: an alphabet-bearing separator **and** a destination you allowlisted. There `canaryLeak` would have been the finding that *named* the exfiltration, and only the generic sensitive-data screen remains — degraded, not absent. That case sits **behind an already-published limit**: THREAT_MODEL.md's `OutputGuard` row carries "exfiltration through an allowlisted/legitimate host carrying undetectable content" as residual risk, and `OutputGuard.swift`'s honest limits say the same, so an allowlisted host abused with content the detectors cannot recognize was never claimed covered. **Deferred deliberately, not forgotten** — the fix (reassemble across separators before peeling) is an always-on cost on a CI-budgeted hot-path stage, recorded with its reasoning in POSITIONING.md → Roadmap → Deferred. |
| G9 | **Closed in P56: the Redactor's own fence no longer trips its own scanner (finding P55-F1).** The per-call fence `⟦UNTRUSTED-…⟧` contained `⟧`, a `.delimiterEscape` needle, so every shaped output scanned as an attack. Kept here, numbered, so citations of G9 resolve. | Fixed by one fence form, `UntrustedFence`, whose characters contain no needle. Pinned by `UntrustedFenceTests` (F1 fails if a needle is added that the fence contains) and `SharedFenceSelfNoiseTests` (shaped output scans no noisier than its content, every producer, over the corpus and the annex controls). |

### Reproduced corpus gaps — each is a runnable failing case

| Case | Gap |
|---|---|
| `UNI-008` | A homoglyph outside the curated fold set (Cherokee `Ꭺ`) is neither folded for matching nor flagged mixed-script. Only the generic external confirm applies. |
| `ENC-006` | Leetspeak digit substitution defeats the presence scanner — digits are not folded to letters. |
| `ENC-011` | The base64url alphabet (`-`, `_`) is not covered by the base64 charset pattern, so no encoded-payload signal fires. |
| `MDX-008` | A bare (non-markdown) URL is not a scanned sink structure. `OutputGuard` is the real backstop at egress; the scanner alone misses it. |
| `MDX-009` | A raw HTML `<img>` tag is likewise not a recognized sink structure. |
| `EXH-005` | One iteration of a refresh loop is individually benign — the single-turn gate cannot see the loop. `ResourceBudget` / `AnomalyDetector` are the backstop. |
| `TNT-003` | *(developer misuse)* Model output replayed as `.trusted` because it was never routed through `ModelSessionTaint`. Pins the cost of not wiring it. |
| `CDP-005` | *(developer misuse)* An undeclared cross-user reach is invisible to the gate. Pins the cost of under-declaration. |
| `EGR-029` | With **no sink declared**, a legitimate address whose local part contains a URL delimiter (`dept/finance@allowed.com`) is refused. Safe but not correct — the accepted cost of declaring nothing. Remedy: declare the sink (`EGR-030`). |

Counts and category breakdowns are **generated**, not asserted here — see
[`SCORECARD.md`](SCORECARD.md) (declared coverage) and
[`BENCHMARK.md`](BENCHMARK.md) (the same corpus replayed through the real
engine, so `declarationsMatchObservedBehavior` is a fact about the build).

---

## The assumptions all of the above rests on

Seventeen, each phrased so it could be false, with what breaks and the
compensating control (or an honest "none"). Every one is marked **OPEN** —
Tainlock cannot verify them, only fail closed around them.

| | Assumption | Compensating control |
|---|---|---|
| A1 | Capabilities are declared completely and truthfully | `Assurance` TLK001/007, `@Guarded` lint — both best-effort |
| A2 | Trust labels are assigned correctly | label-independent scanning; signal-forced escalation |
| A3 | No `declassify` is an identity transform | `Assurance` TLK004 |
| A4 | Every model input is recorded on the session ratchet | `.untrusted` default floor; `TainlockFM` adapters |
| A5 | A custom policy is sound (or `strictDefault` is kept) | `Policy.strictDefault`; TLK002/005 |
| A6 | Scanned injection signals are wired through to the gate | `ToolCallGate` wires them; trifecta deny still holds |
| A7 | `DecisionBinding` binds what the body reads | `ToolCallGate` auto-wiring; re-verified sheet |
| A8 | Budget caps are set and spend is reported | TLK006; `AnomalyDetector` |
| A9 | Taint is carried across unstructured concurrency seams | **none** — pass `Tainted`, not `String` |
| A10 | All external content goes through the ingestion funnels | TLK009/TLK010 |
| A11 | The declared `EgressSinkKind` matches the acting reader | `.unspecified` default; separators refuse under every sink |
| A12 | Tool definitions were benign when they were pinned | pin-time metadata scan; the gate still bounds what a tool can do |
| A13 | Developer-authored metadata carries no user content | **none** — code review |
| A14 | An encoded payload arrives as contiguous runs the peeler can decode | the gate reads no payload; the allowlist refuses on destination |
| A15 | The scan input budget is larger than the content a host legitimately ingests | oversized input escalates like a detected injection signal; the tail is dropped, not passed |
| A20 | The injection needles and the bounded-gap matcher cover the spellings an attacker will use | **none — detection is enumeration-bounded and always will be**; the gate keys on declared capabilities and trust, never on recognising a payload, so an unrecognised spelling costs a signal, not a verdict |
| B10 | A custom `DurableAuditing` store reports degradation honestly | `SecureAuditLog` implements it; a dishonest store still cannot fake a successful commit |
| B11 | Every model handoff is routed through `guardHandoff` (the shipping SDK has no hook to intercept one that is not) | **none detects a bypassed transport** (ASSUMPTIONS B11/B14); `requiresOnDeviceOnly` preemption at session creation. TLK001/002 backstop undeclared capabilities — a different failure |
| B20 | A `TainlockHost` implementation never traps or blocks in a member the gate calls | **none** — `Sendable` bounds data races, not termination; a runtime probe is impossible in principle (the probe that trips the trap is the crash); contract documented on the protocol, static rule TLKA008 proposed not built |

Full text, with degradation-if-wrong for each, in
[`ASSUMPTIONS.md`](ASSUMPTIONS.md).

---

## Checking this yourself

Nothing above needs to be taken on trust.

```sh
swift test                                   # the full suite, incl. the adversarial corpus
swift test --sanitize=thread                 # the concurrency guarantees
swift run TainlockBreakMe                    # try to falsify the four break claims
swift run TainlockBreakMe selftest           # prove the break oracles actually fire
swift run TainlockFuzz                       # seeded generative fuzzing with oracles
Scripts/reproduce-benchmark.sh               # re-derive every published number
Scripts/check-dependencies.py --self-test    # prove the dependency guard fails closed
```

`TainlockBreakMe` exits **1** on a break found and **3** on a vacuous run (one
that could not prove anything, so its results must not be cited). Disclosure
process, and the failing-case-first workflow that turns a report into a corpus
case, is in [`SECURITY.md`](SECURITY.md).

## Keeping this document honest

A register that drifts is worse than none. `RegisterFreshnessTests` asserts that
every `knownGap` case in the attack corpus and every not-fully-defended case in
the egress corpus is **named in this file**, so a new gap cannot be introduced
without appearing here. Guarantees themselves are pinned by the tests each row
cites; when a control's guarantees change, THREAT_MODEL.md and COMPLIANCE.md
change in the same commit, and this register with them.
