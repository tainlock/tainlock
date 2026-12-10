# Tainlock — Compliance Control Mapping

**Applies to library:** 0.2.0 · **Policy format version:** 1 ·
**Companion threat model:** [THREAT_MODEL.md](THREAT_MODEL.md) revision 17.

> **How to read this document.** Tainlock is a Swift library, not a compliance
> program. A library cannot *make* an app compliant with anything: every
> framework below places obligations on an **organization** (risk processes,
> documentation, personnel, monitoring) that no dependency can discharge. What
> Tainlock provides is **deterministic technical controls and exportable
> evidence** that an app team can cite when demonstrating specific obligations
> to an assessor. Each mapping states what the control *helps evidence* — and
> the [Honest gaps](#honest-gaps-and-partial-mappings) section states where the
> mapping is partial, so this document survives a diligence review instead of
> collapsing at the first probing question.
>
> Framework versions referenced: OWASP Top 10 for LLM Applications (2025),
> OWASP Top 10 for Agentic Applications (2026), ASI01–ASI10, OWASP Agentic AI —
> Threats and Mitigations v1.0 (Feb 2025), T1–T15, NIST AI RMF 1.0 (with the
> Generative AI Profile, NIST-AI-600-1), NIST SP 800-53 rev. 5 (control
> **families**, deliberately not individual control claims), Google Secure AI
> Framework (SAIF) including its agent guidance, EU AI Act (Regulation (EU)
> 2024/1689), ISO/IEC 42001:2023.
>
> A 2026 edition of the OWASP Top 10 for LLM Applications exists (published
> 2026-08-04, per the project's repository,
> <https://github.com/GenAI-Security-Project/GenAI-LLM-Top10>, read
> 2026-12-09) and it renumbers entries; every `LLMxx` here is mapped to the
> **2025** edition, written `LLMxx:2025`.

## The control inventory

Every control below is **deterministic plain Swift — no model inference in any
security decision** — and every gate decision it produces lands in the audit
stream, so each row's evidence is exportable (`SecureAuditLog.exportEvidence()`,
rendered by `TainlockExport` as OTel GenAI-style spans or a replayed timeline).

| # | Control | Module | What it does (one line) |
|---|---|---|---|
| C1 | Taint / provenance (`Tainted`, `ModelSessionTaint`) | `Tainlock` | Contagious trust labels; session-scoped worst-input ratchet so model output cannot launder provenance; explicit logged `declassify`; masked printing (interpolation/reflection never disclose the payload) |
| C2 | Capability declaration + `Policy` | `Tainlock` | Declares what an action can DO; detects the lethal trifecta; deterministic rule DSL, strictest disposition wins |
| C3 | The gate (`guardAction` dispositions + `DecisionToken`) | `Tainlock` | allow / confirm / authenticate / deny **before** the body runs; the decision snapshot, approved summary, and the generation vector of registered mutable dependencies are bound into a single-use token and re-validated before execution — twice, with the second pass after the last suspension point — failing closed on any divergence (`.invalidatedBeforeExecution` / `.staleDecision`; intervening-mutation **detection**, not atomicity); reentrant-safe — nested guarded actions inherit the parent's incoming trust, link parent→child in the audit trail, and are cut off by a fail-closed depth cap |
| C4 | `Redactor` (+ `EncodingChain`) | `Tainlock` | Canonicalize → fence tainted content as data (one fence form, `UntrustedFence`, whose characters contain no scanner needle, so shaped output does not flag itself; content carrying the live token or an imitation of the fence is recorded as `.delimiterEscape`, non-escalating, and a live token is neutralized; a caller may hold one fence per session through EXPERIMENTAL `fence:` overloads, which is weaker against an attacker who sees it) → scan for injection signals → strip exfil sinks → redact PII, before the model sees it — **label-independent**: every value takes the identical path regardless of its declared trust (no trust-keyed scanning skip; the developer's label is part of the threat model). Adds four defense-in-depth resistances: structural policy-puppetry detection (escalates the policy on non-first-party input), token-split reunification, bounded recursive layered-encoding decoding + rot13'd-needle matching, and a bounded-gap override matcher that reaches across an interposed word (`ignore your previous instructions`). Detection is enumeration-bounded with no compensating control and ASSUMPTIONS A20 says so; the gate keys on declared shape, never on recognition |
| C5 | `Canonicalizer` | `Tainlock` | Deterministic Unicode canonicalization: invisible-char strip, tag-block decode, NFKC, bidi removal, confusable detection |
| C6 | `SensitiveDataDetector` | `TainlockDetect` | Presidio-lite PII/secrets detection (pattern + checksum + entropy); feeds `Redactor` (pre-model) and egress inspection |
| C7 | `ResourceBudget` | `Tainlock` | Enforced session caps (steps / wall-clock / per-tool / spend) + loop circuit breaker, charged before policy; ledgers are actor-serialized (consistent under parallel gate calls, one charge per decision — nested decisions included) with overflow-checked counters that fail closed at saturation, and the breaker's model-controlled per-fingerprint ledger is itself hard-bounded (a distinct-invocation flood is denied fail-closed at a fixed ceiling, so it cannot grow memory even without a step cap) |
| C8 | `SecureAuditLog` (+ signing/attestation) | `TainlockDetect` | SHA-256 hash-chained decision record; signed-head evidence export; external-anchor hook. The admission record attests that the gate ADMITTED, not that the body ran: three paths write it and then refuse, so each such refusal carries the same `decision:` id plus an explicit `supersedes-admission:` note and `TainlockExport.DecisionTimeline` reports the EFFECTIVE outcome (`didExecute`). A file in the audit directory that cannot be LINKED to the recovered chain is quarantined and announced as a `.securityEvent` rather than refusing the launch — refusing was a permanent denial of every lethal-trifecta action for anyone able to write one file there; tamper INSIDE the recovered chain remains fatal |
| C9 | `AnomalyDetector` | `TainlockDetect` | Sliding-window correlation (time-pruned on a **monotonic clock** — wall-clock steps cannot erase a window — and hard-capped in size, so a decision flood cannot exhaust memory): probing bursts, intent loops, trust escalation, repeated auth failures |
| C10 | `Assurance` | `TainlockDetect` | Static self-check for developer misconfiguration (TLK001–TLK017) |
| C11 | `ToolIntegrityRegistry` | `TainlockDetect` | SHA-256 fingerprint pins over tool definitions; verify-on-use; drift/unpinned fail closed; metadata poisoning scan |
| C12 | `OutputGuard` + `Canary` | `TainlockDetect` | Egress allowlist + directive detection + honeytoken leak tripwires on output/outbound payloads AND on the destination string itself (a canary or detectable secret in an allowlisted URL's query is a critical finding); canary registry hard-capped with counted eviction — a mint flood cannot exhaust memory or slow the egress scan without bound. Destination screening fails closed on READER DISAGREEMENT — checked BEFORE the allowlist and independently of `denyUnknownHosts`, since "which host is this?" is a different question from "may unlisted hosts receive data?": a scheme-less destination is cleared only when it is unambiguously ONE host or ONE `local@host` recipient — specifically, it is refused if it contains a backslash (an RFC-3986-vs-WHATWG host differential), a recipient separator (`,`, `;`, whitespace, a control character — the string may name more than one destination), more than one `@` (a URL parser takes the LAST one), or if the host a mail reader resolves differs from the host a URL reader resolves. That last check is what makes `allowed.com/@evil.com` a refusal: `/`, `?` and `#` are valid RFC 5322 `atext`, so it is a real address delivering to evil.com that a URL parser reads as the allowlisted host. These are the enumerated conditions the code tests, not a general claim about every possible reader. When the caller DECLARES which component will act on the destination (`EgressCheck`'s `EgressSinkKind` — `.url` or `.mailRecipient`), that grammar becomes authoritative instead, so a legitimate address whose local part contains a URL delimiter clears while the same string shape read as an attack does not; the declaration resolves a grammar and never the allowlist, cannot arbitrate between two readers of the same grammar (a second `@` stays refused), and holds only until the OTHER grammar names a second REACHABLE host (a dotted name or an IP literal) — there the destination is refused under BOTH declarations, so a mis-declared sink alone re-opens neither the recipient-list bypass nor the delimiter one (`evil.example/@allowed.com` read as mail, `allowed.com/@evil.example` read as URL). A legitimate address whose local part contains a delimiter still clears, because a single bare label is not a reachable destination. `mailto:` is judged BY THE ALLOWLIST, under the address grammar, not by its scheme — it was previously scheme-classified, so the allowlist did not apply to the one scheme this control's own documentation names as an exfiltration channel (EGR-042/043/044). The sink kind is a trusted developer declaration (Principle 4); `.unspecified` is the default and the strictest option |
| C13 | `TainlockTestKit` attack corpus | `TainlockTestKit` | Versioned adversarial benchmark organized by Tainlock's own agentic-risk categories (`AgenticRisk`; the external OWASP ASI/T/LLM mapping lives in `BENCHMARK.md`) with an honest defended / mitigated / known-gap scorecard, plus a separately versioned **egress-destination corpus** (`EgressCase.corpus`) replayed against the real `OutputGuard` — it carries both live allowlist bypasses as named, permanently retained cases, and roughly half its cases must PASS so a guard that has stopped working cannot satisfy it vacuously. Its posture is published in the committed `SCORECARD.md` as its own section — kept out of the per-category tallies because it asserts a different engine — with every not-fully-defended case NAMED alongside its destination and its stated reason, so an accepted cost is reviewable rather than a digit in a column; the same CI job renders the scorecard and replays the corpus |
| C14 | `TainlockExport` (OTel export + replay) | `TainlockExport` | Renders the evidence chain as OTLP/JSON GenAI spans; replays an evidence packet into a verified, integrity-labelled timeline |
| C15 | `@Guarded` macro | `TainlockMacros` | COMPILE-TIME ergonomics + misdeclaration net: generates the `guardAction` wrapper (derived taint always included, declared capabilities spliced verbatim, tainted values masked in auto-summaries) and warns when a body's apparent side effects are missing from the declared capabilities (TLKM001–004) — suggestions are stricter-only and never applied silently. Runs in the compiler; not part of the runtime TCB |
| C16 | Decision legibility (`Tainlock.explain`, enriched `TainlockError` reasons, `DiagnosticSink`) | `Tainlock` (+ `TainlockDetect` emitters) | READ-ONLY explainability: full per-rule decision traces, rule/floor attribution in errors and audit notes (`decided-by:`, `egress-findings:` — kinds only), and structured redaction-safe diagnostic events (payload-free by construction; never consulted by any decision) |
| C17 | A2A/MCP boundary (`SourceIdentity`, `SourceTrustRegistry`, `AgentBoundary`) | `Tainlock` + `TainlockDetect` | Per-source trust attribution for external agents/MCP servers: first-party trust unrepresentable, undeclared/spoof-spelled sources `.untrusted`; deterministic result ingestion (canonicalize + injection scan + PII detect, source stamped in provenance); per-source tool-definition pins keyed on the tool name's exact bytes — the same key the MCP/A2A client dispatches on, so a re-spelled name cannot resolve to another tool's pin (rug-pull and cross-server name collisions fail closed; capabilities only ever pin-declared, never from server metadata); separate `initiated-by:` vs `source:` audit notes (confused-deputy reconstruction) |
| C18 | Multimodal & persistence boundaries (`MediaBoundary`, `PersistedTaint`) | `Tainlock` + `TainlockDetect` | Media-extracted text (OCR, PDF text, transcripts) ingests through the untrusted pipeline and is `.untrusted` unconditionally — no parameter can weaken the label; `PersistedTaint` stores trust/provenance/signals WITH a persisted value and restores them fail-closed (unknown version/trust or any structurally missing field → `.untrusted`), so a session boundary cannot launder taint for enveloped values |
| C19 | Signed rule packs (`RulePack`, `RulePackVerifier`, `TainlockRules`, `RulePackInstaller`) | `Tainlock` (+ consumers in `TainlockDetect`) | On-device updatable DETECTION data (confusables, injection needles, secret patterns, tighten-only entropy, adversarial corpus) — data-only, Ed25519-verified BEFORE parsing against a pinned key or a pinned-root key hierarchy (rotatable certified signing keys, root-signed revocation lists with permanent on-device union semantics), monotonic-version rollback protection persisted across launches (an UNREADABLE state load never writes zeros back over an intact floor, and a full revoked-key union can no longer refuse a freshly verified revocation list — both were rule-pack downgrade primitives), staleness detection (`maxPackAge` → typed report + diagnostic event), additive-only by construction (weakening is unrepresentable; attempts are ignored + flagged — including the two channels through which an ADDITIVE confusable fold could SUBTRACT a baseline signal: a fold keyed on a structural needle scalar, and a fold keyed on a scalar the presence-matching collapse passes remove, the latter found by external review) |
| C20 | Portable versioned policy format (`PolicyDocument`, `PolicyRule`, `PolicyFormatError`) | `Tainlock` | Serializable, `policyFormatVersion`-stamped policy over the built-in rule vocabulary (data-only, no closures) that compiles to a `Policy`; loading is fail-closed on every edge (missing/too-new/invalid version, unknown rule, malformed bytes RAISE — never a partial/guessed policy); older formats migrate-or-reject through a versioned in-binary migrator table. The change-controlled, auditable representation of the policy an app enforces (SPEC.md defines the wire format; API_STABILITY.md freezes the wire values) |
| C21 | Scan input budget + linear-time discipline (`ScanInputBudget`, `RegexWorstCaseTests`) | `Tainlock` (+ CI enforcement) | Bounded, declared input size on the untrusted scanning path with the overflow escalated as a signal (never read as clean), plus CI-enforced growth ratios per compiled-in pattern — a guardrail hostile input can stall IS the denial of service, and one whose bound can be padded past IS the bypass |
| C22 | Model-handoff boundary + token budgets (`ModelHandoffGate`, `ModelHandoffPolicy`, `SessionStaging`, `TokenBudget`) | `TainlockFM` (over `Tainlock` + `TainlockDetect`) | Session context leaving the device for a server model is gated as an egress event: `OutputGuard`-screened payload, capabilities derived (declaration OR detection), PCC distinguished from third-party providers per destination class, the tainted-private trifecta shape denied by default, stage transitions inheriting worst trust explicitly. CONFIGURATION-LEVEL — Tainlock installs itself in no platform hook (the 26.x SDKs have none; the 27 SDKs' profile modifiers are not adapted; PLATFORM_ASSUMPTIONS.md §10), so the gate governs the host's own transport and can only preempt a future hook-free platform escalation. Token caps enforced against the platform tokenizer (iOS 26.4+); unenforceable declarations flagged loud (TLK011), never estimated |
| C26 | Model-slot decorator (`TainlockGuardedModel`, `GuardedModelBoundary`, `SessionToolPosture`; iOS/macOS 27) | `TainlockFM` (over `Tainlock` + `TainlockDetect`) | Wraps any 27 `LanguageModel` so every generation request is screened before the wrapped executor runs — REUSING C22's gate, not a new policy (equivalence pinned: a wrapped call = a hand-written `guardAction`). Destination derived (`SystemLanguageModel`→on-device, `PrivateCloudComputeLanguageModel`→PCC, declared→its *server* class — a wrapped type's self-declared `.onDevice` is clamped to `.server(.unknown)` so it cannot self-exempt from the gate, else→`.server(.unknown)` = strictest-of-both-rows). Tool definitions ride the egress screen; SDK 27.2 typed data payloads (`Entry.data`/`Attachment.data`) are scanned when declared `public.text` AND valid UTF-8, counted as unscannable otherwise — and on the on-device path an unscannable count is recorded as a session-log event (on change), never as taint; request/entry metadata (27.2) is injection-scanned like content but egress-screened only for canaries and the card/IBAN/API-key/JWT/e-mail kinds — a phone number or shapeless secret in metadata is NOT caught (named residual, P52-F6); the screen acts on the per-inference `historyTransform` view the executor receives, not the stored transcript, so a host redacting inside the transform is screened on the redacted text — correct only if the server executor sends the request it is given (ASSUMPTIONS.md B22, not probed against PCC); a per-inference view logs a rewrite line every inference, which can crowd older lines out of the capped `exposureLog` (named limit); prewarm forwards on-device only; `SessionToolPosture` maps to the coarse per-request `ToolCallingMode` kill-switch and structurally cannot force `.required`. INBOUND RESIDUAL, pinned by test: the executor response channel is write-only, so streamed output is scanned only when it re-enters the next request's transcript; a final turn's output never does (PLATFORM_ASSUMPTIONS.md §13). The per-CALL gate remains `GuardedTool`. 27.2's `onToolCall` is a documented pre-execution veto with no verdict type, and Tainlock ships no adapter for it (PLATFORM_ASSUMPTIONS.md §12 item 4) |

| C23 | WWDC26 system-surface front doors + travelling provenance (`SystemSurfaceBoundary`, `ProvenanceEnvelope`/`ProvenanceVerifier`) | `Tainlock` (+ `Assurance` TLK012 in `TainlockDetect`) | Explicit, correctly-tainted ingestion for system-delivered content (onscreen awareness, Siri personal context, Vision OCR / Spotlight, FM system-tool results): canonicalize → injection-scan, label a structural property of the surface (`.userProvided` at most for personal context, `.untrusted` otherwise; the one knob only tightens). A `Tainted` label crosses a process/device boundary in an Ed25519 domain-separated signed envelope over the fail-closed `PersistedTaint` record; forged/tampered envelopes open `.untrusted` with high-risk signals seeded, envelope-less arrivals default `.untrusted`. No freshness/replay protection and no key distribution — stated as honest limits (ASSUMPTIONS.md A16/F13) |
| C25 | iOS 27 system tools as untrusted ingestion + runtime-instruction ("skills") channel (`SystemSurfaceBoundary` `.visionOCR`/`.barcodePayload`/`.spotlightResult`/`.foundationModelsToolResult`, `TainlockFM.InstructionChannel`) | `Tainlock` + `TainlockFM` (+ `Assurance` TLK013/TLK014 in `TainlockDetect`) | Every system-shipped FM tool whose output originates outside the app (`OCRTool`, `BarcodeReaderTool`, `SpotlightSearchTool`; PLATFORM_ASSUMPTIONS.md §12) ingests `.untrusted` with origin recorded — P36's OCR rule generalized. Runtime-composed instruction sets (`DynamicInstructions`) are an instruction channel treated MORE strictly than untrusted text: untrusted-source sets are refused (instructions cannot be fenced, only obeyed), user-provided sets taint the session; deactivating a security-relevant set is gated, and refused under escalating injection evidence with the escalating `instructionSuppression` marker recorded (stales in-flight decisions). Configuration-level like C22: Tainlock installs itself in no platform hook, so the host must call the channel and honor its verdicts (PLATFORM_ASSUMPTIONS.md §12 item 4). Corpus `SYS-001`/`SKL-001`; ASSUMPTIONS.md B12 |
| C27 | App Intents parameter + gate integration (`IntentParameterBoundary`, `IntentSchemaDefaults`/`Rule.schemaFloor`, `IntentControlMapping`; TLKA006/007 in C24, TLK015/016 in C10) | `TainlockFM` (over `Tainlock` + `TainlockDetect`) | App Intent parameter and entity-field values ingest by ORIGIN — provenance, not immediacy: `.userComposed`→`.userProvided`, assistant-filled/entity-stored/cross-app→`.untrusted`, `.trusted` unrepresentable, canonicalize → injection-scan label-independent, bounded (closes the Session 347 timer-label round trip, corpus MEM-006). The intent's declared `authenticationPolicy` floors the policy (stricter-only), and the gate's disposition names the Apple control the host operates — a Tainlock-demanded confirmation maps ONLY to the unconditional `requestConfirmation()` form (the conditions form authorizes a system skip; unrepresentable in the mapping by construction). The locked-device surface (platform default `.alwaysAllowed` runs locked for an intent adopting no schema; §14 executable pin; a schema intent's stricter schema default is invisible to the property, so the checks can over-warn on it) is watched by the TLKA006/007 static lint and the TLK015/016 runtime heuristics — a deliberate static/runtime pair. Tainlock cannot gate an unrouted intent nor attach `authenticationPolicy` (ASSUMPTIONS.md A19/A20/B16) |
| C28 | Context-compaction taint carry-forward (`TainlockFM.CompactionBoundary` — `ingestSummary`/`recordCompaction`; TLK017 in C10) | `TainlockFM` (over `Tainlock`) | Transcript compaction (dropped tool calls, rolling window, model-pass summarization — the `foundation-models-utilities` history modifiers; PLATFORM_ASSUMPTIONS.md §12b) may reduce TOKENS but never TAINT. Carry-forward is unconditional by construction: `ModelSessionTaint` is session-scoped and monotonic, never transcript-derived, so no rewrite lowers it. `ingestSummary` re-enters a summary at the session's exposure (model output, never cleaner than what the summarizer read), scans it label-independently under C21's budget, and advances the exposure generation on a new marker so an in-flight decision stales; `recordCompaction` carries no trust knob (trim is not forgetting — audit chain + signal sets untouched). From utilities 1.1.0, `rollingWindow`/`droppingCompletedToolCalls` are per-inference views that remove nothing from the session, so TLK017 and `recordCompaction` over-warn on them (kept for hosts on older versions); `summarizeHistory` still replaces stored history. NO dependency on / hook inside the utilities package — the host calls the seams; TLK017 flags a compacting profile with no carry-forward; a new session rebuilt from a compacted transcript needs `stage(inheriting:)`. Corpus MEM-007/MEM-008 (the Unit 42 / V-S3 shapes); ASSUMPTIONS.md B17 |
| C29 | `onToolCall` hook adapter (`TainlockProfileHooks.tainlockGatedToolCalls`; iOS/macOS 27, EXPERIMENTAL) | `TainlockFM` (over `Tainlock` + `TainlockDetect`) | Each model tool call in a composed `DynamicProfile` is decided by C3's gate (`ToolCallGate.run`) from inside Foundation Models' own `onToolCall` hook, with the request `GuardedTool` builds — the same decision for the same inputs (pinned). Unregistered tools refused on the gate's chain; `GuardedTool` passed through (one decision, one charge, one prompt); output recorded at its declared trust from `onToolOutput`. A tripwire records an output for a refused or never-seen call as a `.securityEvent`, raises the session to `.untrusted` and ends the turn. Weaker than `GuardedTool` and labelled so on every record: the tool body runs after the hook returns, outside the gate, without re-validation. ASSUMPTIONS.md B23 |
| C30 | `historyTransform` shaping adapter (`TainlockProfileHooks.tainlockShapedHistory`; iOS/macOS 27, EXPERIMENTAL) | `TainlockFM` (over `Tainlock`) | Each inference's history is shaped by entry trust with C9's sanitizer configuration (untrusted text fenced, sink-stripped, PII-redacted) behind one `UntrustedFence` per session (the shared fence form, C4) that raises no signal of its own and is stable across inferences; a live fence token in content is neutralized and logged on its own line, and an imitation of the fence is recorded, both non-escalating. Detection is independent of the shaping: every pre-shape text reaches the session through its synchronous inbox and is absorbed before any read, so a marker in a redacted span still reaches a server handoff in the same inference, in any reader order. Measured cost stated first (EMPIRICAL_ANNEX.md). Cannot refuse; one inference's view only. ASSUMPTIONS.md B24 |
| C24 | `tainlock-audit` command plugin (`TainlockAuditPlugin`, `TainlockAuditCore`) | SwiftPM plugin (build host; not a runtime target) | BUILD-TIME misuse audit for ADOPTING packages: `swift package tainlock-audit` statically scans sources for the TLK misuse patterns that are visible in syntax (TLKA001–007: undeclared capability at a guard site, identity declassify, trifecta with no budget, raw persistence of `unsafeValue`, unguarded `AppIntent.perform()`, and the locked-device pair — a destructive-capability intent with no/`.alwaysAllowed` authenticationPolicy, or the cross-device-satisfiable `.requiresAuthentication`), rendering human/JSON/SARIF reports with a configurable exit-code gate. Findings are HINTS to verify — never "verified safe" — and an unscannable file is a visible TLKA100 finding, never a silent skip. Shares one heuristics table with the C15 macro (`TainlockSyntaxLint`); declares no plugin permissions (write-refusal is sandbox-enforced where SwiftPM sandboxes plugins — macOS by default); dogfooded in Tainlock's own CI |

### Process controls: Tainlock's own supply chain

The inventory above is the *runtime* control set. Tainlock's own build
integrity — the zero-third-party runtime TCB enforced by a CI dependency
guard with an adversarial self-test, exact-revision dependency pinning,
deterministic release artifacts with recorded build provenance, OpenSSH-signed
releases with a committed append-only signer list, and a deterministic SPDX
SBOM per release — is a **process** control surface, documented with its own
honest-limits section in [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md) (consumer
verification steps in [`VERIFYING.md`](VERIFYING.md)). For mapping purposes it
addresses: NIST SP 800-53 **SR** (supply-chain risk management), **CM-14**
(signed components), **SA-10/SA-11** (developer configuration management and
testing); NIST SSDF (SP 800-218) PO.3/PS.1–PS.3/PW.4; OWASP LLM05:2025
Supply Chain Vulnerabilities (the library's own chain, complementing C19's
coverage of updatable detection data); and the software-integrity expectations
in Google SAIF. It claims no SLSA level and no third-party attestation —
what is and is not guaranteed is stated there, not here.

## Control-mapping matrix

Legend: **Direct** = the control substantially implements the cited concern at
the application layer. **Partial** = it addresses a slice; the remainder is
organizational or out of scope (details in [Honest gaps](#honest-gaps-and-partial-mappings)).

> **Two OWASP agentic artifacts, two numbering schemes.** OWASP publishes two
> distinct agentic-security documents: *Agentic AI — Threats and Mitigations*
> v1.0 (February 2025), a threat taxonomy numbered **T1–T15**, and the *OWASP
> Top 10 for Agentic Applications* (announced December 2025 as the 2026 list),
> numbered **ASI01–ASI10**. The agentic column below cites each by its own
> scheme and never conflates them: a `T`-numbered cite means the concern has no
> slot in the ASI 2026 top ten, and "no ASI 2026 equivalent" means exactly that.

| Control | OWASP LLM Top 10 (2025) | OWASP Top 10 for Agentic Applications (2026), ASI01–ASI10 | NIST AI RMF / SP 800-53 families | Google SAIF | EU AI Act / ISO/IEC 42001 |
|---|---|---|---|---|---|
| **C1 Taint / provenance** | LLM01:2025 Prompt Injection (Direct — injected content stays labelled untrusted at the gate); LLM04:2025 Data & Model Poisoning (Partial — context poisoning only, not training data) | ASI06 Memory & Context Poisoning (Direct); ASI09 Human-Agent Trust Exploitation (Direct); ASI01 Agent Goal Hijack (Partial — provenance feeds the gate) | MANAGE (untrusted flows constrained); MAP (provenance = context mapping). Families: **AC**, **SI** | "Limit agent powers" (data provenance bounds what input can drive); input trust boundaries | AI Act Art. 15 (Partial — resilience to data-poisoning-style manipulation at app layer); ISO 42001 Annex A data-management support (Partial) |
| **C2 Capability + Policy** | LLM06:2025 Excessive Agency (Direct — capability ceilings + trifecta detection) | ASI02 Tool Misuse (Direct); ASI03 Identity & Privilege Abuse (Direct — `crossUserAccess` never safe via agent identity) | GOVERN (declared risk appetite as code); MANAGE. Families: **AC**, **CM** | "Agent powers must be limited" (Direct — this is that control, as code) | AI Act Art. 9 risk-management measures (Partial — technical measure an Art. 9 process can adopt); ISO 42001 A.6 life-cycle controls (Partial) |
| **C3 Gate dispositions** | LLM06:2025 Excessive Agency (Direct — human confirmation/authentication before high-impact actions, and the approved summary plus every `DecisionBinding`-bound parameter are digest-verified before execution); LLM05:2025 Improper Output Handling (Partial — model output cannot directly actuate) | ASI01 Agent Goal Hijack (Direct — a hijacked plan still meets the gate; the decision→execution TOCTOU window is re-verified fail-closed via the single-use `DecisionToken`); ASI08 Cascading Failures (Partial — deny stops propagation) | MANAGE (risk response at act time); GOVERN. Families: **AC**, **IA** (authenticate disposition), **SI** (check-to-use integrity) | "Agents must have well-defined human controllers" (Direct — confirm/authenticate are the human-in-the-loop seam, bound to the executed action) | AI Act **Art. 14 Human Oversight** (Direct at app layer — confirm/authenticate implement oversight measures a provider designs in; the TOCTOU re-verify fails closed when the overseen and executed action diverge on any bound or re-verified input — see the honest-gaps C3 bullet for what it does not cover); ISO 42001 A.9 responsible-use / human-oversight support |
| **C4 Redactor** | LLM01:2025 Prompt Injection (Partial — signal, not boundary; the gate is the boundary; strengthened against policy-puppetry templates, token-splitting, layered encodings, and rot13); LLM02:2025 Sensitive Info Disclosure (Partial — strips PII pre-model via C6) | ASI01 (Partial); ASI06 (Partial — fencing untrusted context); sensitive-data leakage: no ASI 2026 equivalent — see LLM02:2025 (Partial); AML.T0068 LLM Prompt Obfuscation (MITRE ATLAS) (Partial — bounded decoding + structural template detection; detection evasion has no ASI 2026 equivalent) | MEASURE (injection signals are measurements); MANAGE. Families: **SI**, **SC** | Input sanitization / validation layer of the SAIF risk map | AI Act Art. 15 (Partial — input-manipulation resilience); ISO 42001 A.6 (Partial) |
| **C5 Canonicalizer** | LLM01:2025 (Partial — defeats Unicode/encoding evasion of other controls) | AML.T0068 LLM Prompt Obfuscation (MITRE ATLAS) (Direct for the covered evasion classes: invisible chars, tag blocks, bidi, curated confusables; no ASI 2026 equivalent) | MEASURE (deterministic signal extraction). Families: **SI** | Input validation (canonicalize-before-inspect) | AI Act Art. 15 (Partial); ISO 42001 A.6 (Partial) |
| **C6 SensitiveDataDetector** | LLM02:2025 Sensitive Info Disclosure (Direct at app layer, honest recall limits — pattern/checksum/entropy, not NER) | no ASI 2026 equivalent for sensitive-data leakage — see LLM02:2025 (Direct, same limits) | MEASURE; MANAGE. Families: **SI**, **SC** | Data-leakage controls on model I/O | AI Act Art. 10/15 support (Partial — a data-governance *measure*, not the governance); ISO 42001 A.7 data-related controls (Partial) |
| **C7 ResourceBudget** | LLM10:2025 Unbounded Consumption (Direct — enforced caps, not heuristics) | T4 Resource Overload (Agentic Threats & Mitigations v1.0) (Direct — resource exhaustion has no slot in the ASI 2026 top ten; LLM10:2025 is the LLM-list home); ASI02 (Partial — per-tool caps) | MANAGE (operational limits). Families: **SC** (resource availability), **AC** | "Limit agent powers" (rate/step/spend ceilings) | AI Act Art. 15 robustness (Partial — bounded agent loops); ISO 42001 A.6 operation controls (Partial) |
| **C8 SecureAuditLog** | LLM09:2025-adjacent traceability (Partial); primarily cross-cutting evidence for every other row | T8 Repudiation & Untraceability (Agentic Threats & Mitigations v1.0) (Direct — tamper-EVIDENT record of every decision) | GOVERN + MAP + MEASURE + MANAGE all lean on it (accountability substrate). Families: **AU** (core), **IR** (forensics feed) | "Agent actions must be observable" (Direct); SAIF logging/detection | AI Act **Art. 12 Record-Keeping** (Direct at app layer — automatic, tamper-evident event records over the system's operating life-window it covers); Art. 19/26 log-retention support; ISO 42001 A.6.2.6 operation & monitoring evidence |
| **C9 AnomalyDetector** | LLM01:2025 (Partial — probing-burst detection); LLM10:2025 (Partial — heuristic loop signal beside C7's enforcement) | T4 Resource Overload (Agentic Threats & Mitigations v1.0) (Partial — heuristic tier); ASI01/ASI09 (Partial — trust-escalation events) | MEASURE (Direct — this is the measurement layer); MANAGE (triage signals). Families: **SI** (monitoring), **IR** | "Agent actions must be observable" — detection atop the observation stream | AI Act Art. 15 monitoring support (Partial); Art. 72 post-market-monitoring *input* (Partial — the plan itself is organizational); ISO 42001 A.6.2.6 (Partial) |
| **C10 Assurance** | LLM06:2025 (Partial — catches the developer declaring powers wrongly, which would blind every other control) | ASI03 (Partial — TLK-rules catch under-declared capabilities); AML.T0068 LLM Prompt Obfuscation (MITRE ATLAS) (Partial — misconfiguration that would blind the detection tier; no ASI 2026 equivalent) | GOVERN (Direct-ish for config governance: codified misuse checks); MEASURE. Families: **CM** (config correctness), **CA** (self-assessment) | SAIF "secure by default" posture checks for the integrating developer | AI Act Art. 9 (Partial — a technical verification step inside a risk process); ISO 42001 A.6.2.4 verification & validation support |
| **C11 ToolIntegrityRegistry** | LLM03:2025 Supply Chain (**Partial — definition integrity only, NOT provenance**: no signed upstream manifest, no registry trust); LLM01:2025 (Partial — metadata-poisoning scan) | ASI02 Tool Misuse (Direct for definition drift — drifted/unpinned fails closed); ASI06 (Partial — poisoned descriptions) | MANAGE; MAP (tool inventory as pins). Families: **CM** (Direct — configuration baseline + change detection), **SI** | "Limit agent powers" + tool-integrity guidance | AI Act Art. 15 cybersecurity (Partial); ISO 42001 A.10 third-party/tooling support (Partial — technical layer only) |
| **C12 OutputGuard + Canary** | LLM05:2025 Improper Output Handling (Direct — egress allowlist, directive detection); LLM02:2025 (Direct on egress); LLM07:2025 System Prompt Leakage (Partial — canary trips on leaks, detection not prevention) | no ASI 2026 equivalent for sensitive-data leakage — see LLM02:2025 (Direct); ASI01 (Partial — directive detection on output); ASI05 (Partial — output cannot silently actuate) | MEASURE; MANAGE. Families: **SC** (boundary protection), **SI**, **AU** (canary events) | Output filtering + exfiltration detection layers | AI Act Art. 15 (Partial); ISO 42001 A.6 (Partial) |
| **C13 Attack corpus (`AttackCase.corpus`)** | Exercises LLM01:2025/02/05/06/10 adversarially with a public defended/mitigated/known-gap label per case | Exercises Tainlock's own agentic-risk categories (`AgenticRisk`), mapped to OWASP ASI01–ASI10 / T1–T15 / LLM Top 10 in `BENCHMARK.md` | MEASURE (Direct — repeatable, versioned adversarial testing); Families: **CA** (assessment), **SA** (developmental testing) | SAIF "adversarial testing / red-teaming" guidance (app-layer slice) | AI Act **Art. 15** accuracy/robustness *testing evidence* (Partial); AI Act Art. 9(6)–(8) testing support; ISO 42001 A.6.2.4 V&V evidence |
| **C14 TainlockExport** | Cross-cutting: renders the evidence for any row into standard tooling | T8 Repudiation & Untraceability (Agentic Threats & Mitigations v1.0) (Partial — makes evasion *visible* in standard observability stacks) | GOVERN/MEASURE reporting surface. Families: **AU** (audit reduction & report generation), **IR** (incident timeline reconstruction) | "Agent actions must be observable" — interop with existing telemetry pipelines | AI Act Art. 12 *access/usability* of records (Partial); Art. 26 deployer log-keeping support; ISO 42001 A.8 information-for-interested-parties support (Partial) |
| **C15 @Guarded macro** | LLM06:2025 Excessive Agency (Partial — compile-time reduction of the mis-declared powers that would blind C2/C3/C10) | ASI03 Identity & Privilege Abuse (Partial — the same under-declaration class C10 catches at runtime, moved to compile time); ASI02 (Partial — capability/body consistency for tool methods) | GOVERN at build time (safe path codified as the generated path); MEASURE (deterministic build-time signals). Families: **CM** (configuration correctness before ship), **SA** (developmental security checks) | SAIF "secure by default" — the guarded wrapper is the path of least resistance | AI Act Art. 9 (Partial — a development-time verification measure inside a risk process); ISO 42001 A.6.2.4 verification & validation support (Partial) |
| **C16 Decision legibility** | Cross-cutting: makes every other row's decisions explainable to reviewers (LLM06:2025 Partial — attribution shows *which* agency limit fired) | T8 Repudiation & Untraceability (Agentic Threats & Mitigations v1.0) (Partial — structured, redaction-safe observability of gate/egress/budget/anomaly activity) | MEASURE (decisions are reproducible and traceable); GOVERN (policy behavior is reviewable pre-ship via explain). Families: **AU** (content of audit records — attribution notes), **SI** (developer feedback on refusals) | "Agent actions must be observable" — human-legible traces + unified-logging signposts | AI Act Art. 13 transparency support (Partial — deterministic explanation of automated refusals); ISO 42001 A.8 transparency/information support (Partial) |
| **C17 A2A/MCP boundary** | LLM03:2025 Supply Chain (**Partial — per-source definition integrity for external/MCP tools, NOT registry provenance**: no signed manifest, no peer authentication); LLM01:2025 (Partial — external results canonicalized/scanned as untrusted before the model) | ASI02 Tool Misuse (Direct for external-tool definition drift — per-source pins make a server rug-pull or cross-server name collision fail closed, and capabilities cannot be taken from server metadata); ASI07 Insecure Inter-Agent Communication + ASI09 Human-Agent Trust Exploitation (Direct — external sources can never reach first-party trust; spoof-spelled/undeclared identities fail to `.untrusted`; calling vs data-origin identity separated in audit); ASI06 (Partial — external results ingest as tainted, scanned context) | MAP (the declared source registry + per-source pins are a machine-readable inventory of external counterparties); MANAGE. Families: **AC** (source-scoped trust ceilings), **CM** (per-source pins as change-detected baselines), **AU** (attribution notes), **SI** | Inter-agent trust boundaries: "limit agent powers" applied per counterparty, with attribution for observability | AI Act Art. 15 cybersecurity (Partial — resilience against manipulated third-party tool surfaces); ISO 42001 A.10 third-party/tooling support (Partial — technical layer for external agent/tool-server relationships) |
| **C18 Multimodal & persistence boundaries** | LLM01:2025 Prompt Injection (Partial — image-borne/OCR'd instructions ingest labelled `.untrusted` and scanned, so the pixel detour cannot launder trust); LLM04:2025 Data & Model Poisoning (Partial — context/memory poisoning at the app layer, not training data) | ASI06 Memory & Context Poisoning (Direct for the covered seams — a poisoned "memory" stored through `PersistedTaint` is still `.untrusted` when read back, and media-extracted text cannot enter first-party; raw persistence outside the envelope remains the developer's seam, flagged by TLK009) | MAP (provenance survives storage — context mapping across sessions); MANAGE. Families: **AC** (trust ceilings survive persistence), **SI** (fail-closed decoding of stored labels), **AU** (`restored-from-persistence` / media-origin provenance notes) | Input trust boundaries extended to modal detours (pixels) and temporal detours (storage); "limit agent powers" fed by honest labels | AI Act Art. 15 (Partial — resilience to indirect/persisted input manipulation at app layer); ISO 42001 Annex A data-management support (Partial) |
| **C19 Signed rule packs** | LLM01:2025 Prompt Injection (Partial — keeps the detection tier current against evolving injection phrasing/homoglyphs without a release); LLM02:2025 (Partial — updatable secret/PII patterns); LLM03:2025 Supply Chain (Partial — the update channel itself is signed, pinned-root with rotatable certified signing keys + revocation, verify-before-parse, rollback-protected across launches, starvation-visible) | AML.T0068 LLM Prompt Obfuscation (MITRE ATLAS) (Partial — evasion families discovered post-ship become detectable via delivered needles/confusables; no ASI 2026 equivalent); no ASI 2026 equivalent for sensitive-data leakage — see LLM02:2025 (Partial — new secret formats detectable) | MANAGE (timely control updates as a managed process input); MEASURE (pack corpus entries are repeatable detection evidence). Families: **SI** (security-relevant update mechanism), **CM** (signed, versioned change control for detection data) | "Secure by default" update path: additive-only, signed, cannot weaken the baseline posture | AI Act Art. 15 cybersecurity (Partial — maintained resilience over the lifecycle at app layer); ISO 42001 A.6 life-cycle / continual-improvement support (Partial — a technical mechanism, not the management process) |

| **C20 Portable versioned policy** | LLM06:2025 Excessive Agency (Partial — the agency limits an app enforces become a reviewable, change-controlled artifact); LLM03:2025 Supply Chain (Partial — a policy distributed as config is version-checked and fail-closed on load, though the format carries no signature of its own) | ASI02 Tool Misuse / ASI01 Agent Goal Hijack (Partial — same policy that gates these, now portable and version-stable); T8 Repudiation & Untraceability (Agentic Threats & Mitigations v1.0) (Partial — a policy cannot be silently down-versioned or partly loaded into a weaker form) | GOVERN (Direct-ish — declared risk posture as a versioned, migratable, reviewable document); CM (Direct — configuration change control: version stamping + migrate-or-reject + frozen wire values). Families: **CM**, **AC** | "Secure by default" — `strictDefault` is the serialized starting point; loading is fail-closed on malformed/unknown/too-new input and cannot weaken taint/budget/audit semantics, though a syntactically valid over-permissive document compiles to an over-permissive policy — developer declarations are trusted (see the C20 gap) | AI Act Art. 9 risk-management measures (Partial — the technical policy artifact a risk process versions and reviews); Art. 12 record-keeping support (Partial — the enforced policy is itself an auditable, versioned record); ISO 42001 A.6 life-cycle / change-control support (Partial) |

| **C21 Scan input budget + linear-time discipline** | LLM10:2025 Unbounded Consumption (Direct at the *guardrail* — a bounded, declared input size and per-pattern linear-time budgets stop hostile input from stalling or memory-exhausting the scanning path itself); LLM01:2025 (Partial — the bound's overflow escalates like a detected injection signal, so padding past it cannot buy a clean verdict) | T4 Resource Overload (Agentic Threats & Mitigations v1.0) (Direct — the *defensive* side of T4: this bounds the DEFENDER's cost, where C7 bounds the agent's); resource exhaustion has no ASI 2026 slot — see LLM10:2025 | MANAGE (bounded worst-case cost as a design constraint); MEASURE (the enforced growth benchmarks are the measurement). Families: **SC** (resource availability/DoS resistance), **SI** (input validation with bounded processing) | "Limit agent powers" applied to the guardrail: a control that can be stalled has been removed | AI Act Art. 15 robustness & cybersecurity (Partial — resilience of the safety mechanism against attempts to exhaust it); ISO 42001 A.6 operation controls (Partial) |

| **C22 Model-handoff boundary + token budgets** | LLM02:2025 Sensitive Information Disclosure (Partial — an unredacted secret, live canary, or unscannable tail in the outbound session context refuses as critical egress before it leaves the device; detection is the C6 tier, with its stated recall limits); LLM06:2025 Excessive Agency (Partial — escalating a session off-device becomes a declared, policy-gated, audited action rather than an implicit one); LLM10:2025 Unbounded Consumption (Partial — token-denominated caps on what the host admits, counted by the platform tokenizer, never estimated) | Sensitive-data leakage has no ASI 2026 slot — see LLM02:2025; ASI01 Agent Goal Hijack (Partial — an injected "escalate to the cloud model" instruction meets the same trifecta deny as any other injected external transfer; corpus PII-009/IND-009); T4 Resource Overload (Agentic Threats & Mitigations v1.0) (Partial — token caps bound the agent's admitted context cost, complementing C7's step/spend caps) | MANAGE (the handoff is a managed, deniable action with a declared policy); MAP (destination classes make off-device processing an inventoried boundary). Families: **AC** (per-destination-class ceilings), **SC** (boundary protection for content leaving the device), **AU** (every handoff decision audited under a `model-handoff:` intent) | Input/output trust boundaries extended to the model-selection seam; "limit agent powers" applied to WHERE the model runs, not only what it may call | AI Act Art. 15 (Partial — resilience against manipulated escalation of processing off-device, at app layer); ISO 42001 A.6/A.10 support (Partial — a technical control over third-party processing of session content, not the management process) |
| **C23 System-surface front doors + travelling provenance** | LLM01:2025 Prompt Injection (Partial — system-delivered content enters labelled and scanned, so screen-context/personal-context injection meets the gate labelled; detection stays presence-based); LLM04:2025 Data & Model Poisoning (Partial — context poisoning via system surfaces enters `.untrusted`) | ASI06 Memory & Context Poisoning (Partial — the cross-boundary label survives the crossing or fails closed to `.untrusted`); ASI09 Human-Agent Trust Exploitation (Partial — a forged "trusted" claim from another process is detected, entering `.untrusted`); ASI03 Identity & Privilege Abuse (Partial — a sender cannot mint first-party trust without the sealing key) | MAP (provenance across process/device boundaries); MANAGE. Families: **AC**, **SI**, **SC** (envelope integrity in transit) | Input trust boundaries extended to system-delivered and cross-app arrivals; data provenance carried, not asserted | AI Act Art. 15 (Partial — resilience to label forgery at the app boundary); ISO 42001 Annex A data-management support (Partial) |
| **C24 tainlock-audit plugin** | LLM06:2025 Excessive Agency (Partial — the C15 under-declaration net, extended from macro-annotated functions to a whole package's sources and to CI of packages that never adopt the macro) | ASI03 Identity & Privilege Abuse (Partial — under-declared capabilities and taint laundering flagged pre-ship); ASI06 Memory & Context Poisoning (Partial — TLKA004 flags raw persistence of unwrapped tainted values, the C13 laundering seam, at build time) | GOVERN at build time (misuse checks codified as a CI gate the org configures); MEASURE (deterministic, machine-readable findings — JSON/SARIF). Families: **CM** (configuration correctness before ship), **SA** (developmental security testing), **CA** (self-assessment artifacts) | SAIF "secure by default" — the audit makes the misuse patterns visible in every adopter's CI, with honesty rules preventing it being read as a verification | AI Act Art. 9 (Partial — a development-time verification measure inside a risk process); ISO 42001 A.6.2.4 verification & validation support (Partial) |

| **C25 Risk-proportional consent (P42)** | LLM06:2025 Excessive Agency (Partial — standing consent is bounded by capability subset, taint ceiling, monotonic TTL and use count, and can never widen what an action may do; a grant only ever satisfies a `.confirm` the policy had already reached) | **T10 Overwhelming Human-in-the-Loop (Direct — the primary control; the only deterministic mitigation we are aware of, and the one this control exists for)**; ASI09 Human-Agent Trust Exploitation (Direct — the attack is exhausting the human reviewer's attention, and a detected flood ESCALATES every tier rather than relaxing any); ASI01 Agent Goal Hijack (Partial — an `InjectionSignal.escalating` marker forces the high tier, so content carrying a structural injection template can never ride a grant) | GOVERN (human oversight is allocated deterministically rather than uniformly, and the allocation rule is written down and auditable); MANAGE (prompt volume no longer scales with attacker-controlled action count); MEASURE (`AnomalyDetector.confirmationFlood`). Families: **AC** (standing authorization with explicit bounds and revocation), **AU** (`.confirmedByGrant` + `consent-tier:` make the auditor's query mechanical), **SI** | "Keep a human in the loop" — SAIF's guidance assumes the human is ATTENTIVE, which an attacker can attack; this control defends the assumption itself by rationing what reaches the human | AI Act **Art. 14 human oversight** (Partial — oversight measures are effective only if the overseer is not swamped; this makes the high-risk checkpoint rare, distinct and non-batchable, but it **cannot guarantee the overseer reads it** — see ASSUMPTIONS A18, direction NONE); ISO 42001 A.9 human oversight support (Partial) |
| **C26 Model-slot decorator (iOS/macOS 27)** | LLM02:2025 Sensitive Information Disclosure (Partial — a wrapped model's outbound request is screened by the C22 egress path before leaving the device, tool definitions included; inbound streamed output has the write-only-channel residual, scanned only on re-entry); LLM06:2025 Excessive Agency (Partial — routing a session to a server model becomes a declared, policy-gated action at the executor seam; the coarse `ToolCallingMode` kill-switch withdraws tools from a session under escalating injection evidence) | Sensitive-data leakage has no ASI 2026 slot — see LLM02:2025; ASI01 Agent Goal Hijack (Partial — an injected "escalate to the wrapped cloud model" instruction meets the same trifecta deny as any other injected off-device transfer; corpus MDL-001) | MANAGE (model selection is a managed, deniable action); MAP (destination classes make the model slot an inventoried boundary). Families: **AC** (per-destination-class ceilings at the model seam), **SC** (screening content leaving through the wrapped model), **AU** (each wrapped request audited under the C22 `model-handoff:` intent) | Trust boundaries extended to the model slot itself; the decorator is a new *entry point* to existing semantics, not new semantics | AI Act Art. 15 (Partial — resilience against manipulated escalation to a server model, at app layer); ISO 42001 A.10 support (Partial — a technical control over third-party model processing of session content) |
| **C27 App Intents parameter + gate integration** | LLM01:2025 Prompt Injection (Partial — parameter/entity values enter labelled by origin and injection-scanned, so a stored injected value meets the gate labelled; detection stays presence-based); LLM06:2025 Excessive Agency (Partial — the intent's declared `authenticationPolicy` floors the policy stricter-only, and the gate's demand names the Apple control, with the skippable confirmation form unrepresentable) | ASI06 Memory & Context Poisoning (Partial — the Session 347 entity-store round trip re-enters `.untrusted`; corpus MEM-006); ASI03 Identity & Privilege Abuse (Partial — TLKA006/007 + TLK015/016 flag destructive intents invocable on a locked device or under-declared relative to their own schema demands) | GOVERN (the schema's declared protections and Tainlock's capability declarations are checked for agreement); MANAGE (locked-device invocation becomes a named, reviewable exposure). Families: **AC** (authentication floors at the intent seam), **SI** (origin-labelled parameter ingestion), **IA** (device-owner authentication mapped from the disposition) | Input trust boundaries extended to App Intent parameters; "keep a human in the loop" backed by the platform's own authentication control, never a skippable dialog | AI Act Art. 14 human oversight support (Partial — the demanded confirmation cannot be silently skipped by a system heuristic); ISO 42001 A.9 support (Partial) |
| **C28 Context-compaction taint carry-forward** | LLM01:2025 Prompt Injection (Partial — a poisoned history summary is injection-scanned label-independently on re-entry, so a compacted transcript cannot launder an injected directive past the gate; detection stays presence-based); LLM04:2025 Data & Model Poisoning (Partial — context poisoning via summarization at the app layer, not training data) | ASI06 Memory & Context Poisoning (Direct for a session that keeps its taint object — compaction may reduce tokens but never taint; a summary of untrusted content stays `.untrusted`, and the manipulable-trigger variant is inert because carry-forward is unconditional); ASI09 Human-Agent Trust Exploitation (Partial — a summary dressed as clean first-party context cannot lower the session's exposure) | MAP (taint survives the compaction boundary — context mapping within a session); MANAGE (summarization becomes a taint-preserving transform, not a laundering channel). Families: **AC** (the session exposure ceiling survives compaction), **SI** (label-independent scan of re-entered summaries), **AU** (compaction events logged, audit chain untouched) | Input trust boundaries extended to the temporal detour of compaction; "limit agent powers" fed by labels that a token-saving rewrite cannot strip | AI Act Art. 15 (Partial — resilience to summarization-poisoning manipulation at app layer); ISO 42001 Annex A data-management support (Partial) |
| **C29 `onToolCall` hook adapter** | LLM06:2025 Excessive Agency (Partial — every model-chosen tool call in a composed profile reaches the deterministic gate through the platform's own veto; weaker than C3's wrapped-tool path because the body runs outside the gate) | ASI02 Tool Misuse & Exploitation (Partial — same gate, same disposition as `GuardedTool`; the tripwire detects a veto the platform stopped honouring) | MANAGE (tool use gated at the framework's own interception point). Families: **AC** (per-call capability gate), **AU** (every hook record says execution is outside the gate; tripwire events recorded), **SI** (arguments and outputs scanned) | "Limit agent powers" at the platform's own tool-call seam, with the residual between decision and execution stated | AI Act Art. 14 (Partial — human confirmation at the tool-call seam); Art. 15 (Partial) |
| **C30 `historyTransform` shaping adapter** | LLM01:2025 Prompt Injection (Partial — spotlighting of untrusted content in the model's view; detection of markers is independent of the shaping); LLM02:2025 Sensitive Information Disclosure (Partial — PII redaction of untrusted tool output in the model's view) | ASI06 Memory & Context Poisoning (Partial — shapes one inference's view; stored history is C28's) | MANAGE (defence-in-depth shaping at the platform's own history seam). Families: **SI** (label-independent scan of pre-shape text), **SC** (content separation by fence) | Input trust boundaries at the model's input, with the measured utility cost stated | AI Act Art. 15 (Partial — robustness measure with a stated utility cost) |

### Reading the NIST AI RMF column

The four functions recur deliberately rather than being force-fit one-to-one:

- **GOVERN** — Tainlock turns several governance intentions into *code the
  organization can point to*: declared capabilities and strict-by-default
  policy (C2/C3), misuse self-checks (C10). The governance *program* remains
  the adopter's.
- **MAP** — capability declarations, tool pins, and provenance labels are a
  machine-readable map of what the agentic feature can touch (C1/C2/C11).
- **MEASURE** — injection signals, PII spans, anomaly events, and the versioned
  attack-corpus scorecard are repeatable measurements (C4/C5/C6/C9/C13).
- **MANAGE** — the gate, budgets, and egress blocking are the operational risk
  responses (C3/C7/C12).

SP 800-53 is cited at the **family** level (AU, AC, SI, SC, CM, IA, IR, CA, SA)
on purpose: claiming satisfaction of individual controls (e.g. "AU-9") requires
assessing the whole system context, which a library cannot do. The families
indicate where an assessor should look for Tainlock-supplied evidence when
building an SSP.

### Reading the EU AI Act / ISO 42001 column

Most apps embedding on-device agentic features will not be "high-risk AI
systems" under the Act — but when one is (or when a customer's procurement
process asks anyway), the two rows that matter most are:

- **Art. 12 Record-keeping** — `SecureAuditLog` provides automatic,
  tamper-evident recording of events (decisions, dispositions, provenance,
  signals) with exportable packets; `TainlockExport` makes them reviewable.
- **Art. 14 Human oversight** — the confirm/authenticate dispositions are
  concrete, testable oversight measures "built into" the system — including
  when oversight *cannot happen*: a checkpoint required in a context that
  cannot present UI (extension process, backgrounded app) is denied
  fail-closed with a distinct audit note and an optional resumable
  pending-action record, never silently waived (see the Apple-dependency
  failure-mode map in THREAT_MODEL.md).

ISO/IEC 42001 is an organizational management-system standard; Tainlock maps
only as **technical evidence supporting** Annex A controls (chiefly A.6 system
life-cycle, A.7 data, A.9 responsible use, A.10 third parties), never as
conformity with the standard itself.

## Honest gaps and partial mappings

Stated per Tainlock's principle 2 (honest limits over bold claims). A diligence
team should treat everything below as *by design and documented*, not as
discovered deficiencies.

**C22 Model-handoff boundary + token budgets** — configuration-level, not an
interception: this control is installed in no platform hook, so the gate
governs the HOST'S own transport call. Under the 26.x SDKs there was no hook:
FoundationModels exposed no server-model, escalation, or handoff API
(verified against the iOS 26.5 swiftinterface — PLATFORM_ASSUMPTIONS.md
§10). The 27 SDKs ship `PrivateCloudComputeLanguageModel`, profile model
switching, and the `onToolCall` veto (§10, §12 item 4). Tainlock adapts
neither handoff surface; its experimental `onToolCall` adapter gates tool
calls, not handoffs. A transport that bypasses `guardHandoff` is invisible to it, with
**no Assurance check that detects it** (ASSUMPTIONS B11/B14) — TLK001/002
backstop undeclared capabilities, which is a different failure. If a future OS
escalates a session internally without a hook, Tainlock can only PREEMPT
(`requiresOnDeviceOnly` keeps policy-unacceptable sessions on-device at
creation), never gate. Tainlock cannot see inside Private Cloud Compute or
any server: the guarantee ends at "scanned, gated, logged before leaving."
Private-data derivation inherits C6's stated recall limits, and token caps
count only what the host admits through the ledger — an unbacked declaration
is loudly unenforceable (TLK011), never silently estimated.

**C26 Model-slot decorator** — the 27 `LanguageModel`/`LanguageModelExecutor`
seam is the first platform interception point Tainlock installs itself in,
and this control USES it, but three
limits are structural and pinned by test (PLATFORM_ASSUMPTIONS.md §13). The
executor response channel is write-only, so streamed output cannot be
inspected in the turn that produces it — it is scanned when it re-enters the
next request's transcript, and a final turn's output never does. The wrapped
executor receives the full request value; nothing forces a dishonest provider
to limit itself to the screened content, so wrapping a provider is not an
endorsement of its data handling. `generationOptions` and anything
below the wrapped executor are out of scope. The control adds screening to an
existing entry point; it does not exist for a session created with the bare
wrapped model, and the coarse `ToolCallingMode` kill-switch is not a
substitute for the per-call `GuardedTool` gate.

**C29 `onToolCall` hook adapter** — EXPERIMENTAL, and weaker than C3's
`GuardedTool` path by construction: the gate decides with an empty body and
the platform runs the tool after the hook returns, outside the gate, so a pin
or exposure change between the two is not caught, the decision token is not
bound to the execution, and argument identity between hook and body is
observed (macOS 27.2.1), not guaranteed. The veto itself is stated in WWDC26
Session 347 and observed on macOS 27.2 with the on-device model, not stated in
the API reference and not checked on iOS, visionOS, PCC or third-party models;
the tripwire detects a veto that stopped working only after the body ran. A
refusal ends the whole turn and the platform discards it, so the host
resends; when one of several parallel calls is refused, its admitted siblings
still start (observed), and one that ignores cancellation runs unobserved.
It governs only profiles the host composes with the modifier (ASSUMPTIONS
B23).

**C30 `historyTransform` shaping adapter** — EXPERIMENTAL. Its measured cost
comes first: on Apple's on-device model most shaped answers echo the
preamble and shaping suppresses legitimate tool use on benign mail (figures in
EMPIRICAL_ANNEX.md, attributed to OS build, fence format and commit), and untrusted tool output is PII-redacted in the model's view,
so a contacts tool needs a declared output trust. It cannot refuse, it changes
one inference's view only, and it does not make the model obey the fence. The
fence is per session and therefore weaker than a per-call one against an
attacker who sees it; a live token in content is neutralized and recorded. It
relies on the host's `promptTrust` for prompts that embed third-party content
(ASSUMPTIONS B24).

**C27 App Intents parameter + gate integration** — configuration-level like
C22/C26: Tainlock cannot gate an App Intent that never routes through
`guardAction` (TLKA005/TLK002 are the best-effort backstop), cannot
retroactively taint a parameter whose origin the app never labelled (a raw
`String` bypasses the boundary like any raw string), and cannot attach
`authenticationPolicy` — a declaration-time static only the app can declare;
the TLKA006/007 lint flags its absence and TLK016 warns over the profile,
but neither can enforce it into existence (ASSUMPTIONS.md A19/A20/B16). The
origin label is the developer's declaration, bounded by `.trusted` being
unrepresentable at the boundary. `authenticationPolicy` is an authentication
requirement the platform enforces, not a risk rating — AppIntents ships no
app-visible schema risk metadata (absent on 27.2), and the §14 absence claim is the machine-checked
upgrade trigger if that changes.

**C15 @Guarded macro** — a static heuristic over a fixed identifier table.
Dynamic dispatch, indirect calls, and effects inside helper functions are
invisible to it; it runs only where the developer opts into the macro; and the
raw unguarded function remains exactly as callable as declared. It REDUCES
capability mis-declaration, it does not guarantee correct declaration — runtime
C10 Assurance and code review remain the backstop, and no runtime control
depends on the macro (its swift-syntax dependency is compile-time only, outside
the runtime TCB).

**C24 tainlock-audit plugin** — the same class of static heuristic as C15,
with the same blindness: it sees syntax, not types or data flow, so a misuse
one helper away is invisible and a hint can be wrong. Its findings are
phrased as things to verify; its exit-code gate is a team's policy choice,
not a safety proof; and its silence is explicitly documented as meaningless
(an unscannable file is surfaced as a TLKA100 finding rather than skipped).
It runs only when invoked — it cannot audit a package that never runs it —
and runtime C10 Assurance remains the backstop.

**C16 Decision legibility** — read-only narration, not a control that blocks
anything: explain traces and diagnostic events are payload-free by
construction, but they render developer-authored metadata (intent names, rule
names/reasons, remediation text), so user content embedded there by the
developer would surface; attribution is honest-but-degraded for impure rules
(`unattributed`); and the diagnostic stream is fire-and-forget observability —
it is NOT the evidence record (C8 is) and must not be cited as one.

**C18 Multimodal & persistence boundaries** — coverage is exactly the two
funnels, no wider. `MediaBoundary` performs no OCR/transcription and screens
only what the host's extractor produced (extraction fidelity is the
extractor's; text that bypasses `ingest` is unlabelled — TLK010 is the
detective backstop). `PersistedTaint` is honest storage, not tamper-evident
storage: the record carries no MAC or signature, so an adversary with write
access to the store can rewrite labels — protect the store with platform data
protection, or restore with `floor: .untrusted` — and values the app persists
raw, outside the envelope, lose provenance entirely (TLK009 flags the
pattern; a test reproduces the launder so the limitation stays visible).

**C19 Signed rule packs** — an update mechanism for DETECTION data, nothing
more. A valid signature proves origin and integrity, not the signer's
judgment: a signed pack can add false-positive noise (extra confirmations and
redaction — fail-closed, but a utility cost) and patterns whose backtracking
behavior degrades scan latency (structural caps and the nested-quantifier
screen bound the worst family, not all ICU regex pathology — signing-key
hygiene is the operative control, and the key hierarchy makes that hygiene
operable: the root stays offline, the day-to-day signing key rotates by
root-signed certificate and dies by root-signed revocation list). Cross-launch
rollback protection and the revocation union are persisted by
`RulePackInstaller` through a host-controlled store — tighten-only state,
raised before activation; the store is honest storage, not tamper-proof (a
local writer can delete it, never forge a pack). Update starvation is
detectable, not prevented: `maxPackAge` staleness raises a typed report and a
diagnostic event, and degrades only detection COVERAGE — never gate
semantics. Packs cannot touch gate/policy/taint/budget semantics — by format, not
by policy — so the update channel can never weaken detection *semantics*
(they only ever tighten); the residual channel is cost, not semantics — the
scan-latency caveat above (regex pathology under a compromised signing key)
is the remaining exposure. Equally, no pack can *fix* a mis-declared
capability or a permissive custom policy.

**C20 Portable versioned policy** — a `PolicyDocument` is a FORMAT, not an
integrity envelope: there is no signature or MAC over the bytes, so loading
trusts whoever supplied the document (protect the store/transport as you would
any config). It covers only the built-in rule vocabulary — custom-closure rules
are not serializable (data-only by design) — and it constrains *representation*,
not the author's judgment: an over-permissive document compiles to an
over-permissive policy (`strictDefault` is the safe starting point; TLK002/
TLK005 flag missing/absent policy). Its contribution to LLM03:2025/CM is version
discipline and fail-closed loading (migrate-or-reject, unknown-rule rejection,
frozen wire values pinned by `PublicAPIStabilityTests`), NOT supply-chain
provenance of the policy source.

**Framework areas Tainlock does NOT address at all:**

- **LLM08:2025 Vector & Embedding Weaknesses** — Tainlock has no RAG/embedding
  layer. (Retrieved documents *fed to a session* are covered as untrusted
  input by C1/C4, but embedding-store attacks are out of scope.)
- **LLM09:2025 Misinformation** — factuality of model output is a semantic judgment;
  Tainlock is deterministic by principle and does not attempt it.
- **Training-data poisoning** (the model-side half of LLM04:2025) — Tainlock starts
  where the model's weights end; only *context/memory* poisoning is covered.
- **NIST AI RMF concerns about model fairness, bias, validity** — entirely out
  of scope; Tainlock governs actions, not model quality.
- **SAIF platform/model-level controls** (model provenance, training-pipeline
  security, weight protection) — Apple's platform, not Tainlock.
- **EU AI Act obligations that are organizational by nature** — risk-management
  *systems* (Art. 9), technical documentation (Art. 11), conformity assessment,
  registration, transparency duties to users (Art. 13/50), post-market
  monitoring *plans* (Art. 72). Tainlock contributes inputs (evidence, test
  results), never the obligation itself. The same applies to every ISO 42001
  management-system clause (4–10).

**Partial mappings a probing assessor will find, pre-answered:**

- **C4's DETECTION is label-independent: every value — `.trusted` included —
  takes the identical canonicalize → scan → strip → PII path.** An earlier
  build fenced strictly-`.trusted` values verbatim as a performance fast path;
  that skip was **removed**, because it keyed a security decision on the one
  input Principle 4 says can be wrong, so a single mislabel silently disabled
  every content defense in exactly the case this framework exists to catch.
  *Shaping* still honors the label (trusted text stays verbatim inside the
  fence) — what no longer depends on it is whether the content is examined at
  all. The fast paths that remain are content-derived and exact by
  construction (pure-ASCII identity, marker-gated decoding,
  configuration-scoped detector tiers), never trust-derived. `FastPathTests`
  pins the regression the removal exists to prevent: a mislabelled `.trusted`
  value carrying a homoglyph payload, a zero-width injection, and an API key
  is still canonicalized, scanned, and caught. The per-stage latency budget is
  CI-enforced (`Tests/TainlockBenchmarks`) and is met without the skip.

- **C3's nesting linkage follows the task tree only:** the parent→child
  linkage and trust inheritance ride a task-local, so `Task {}` and structured
  children inherit them — but an unstructured handoff (`Task.detached`, a
  continuation, a dispatch queue) is a seam the task-local cannot follow: such
  work starts a new gate-nesting top level, and taint must be carried across
  it explicitly (pass `Tainted` values, not raw strings). See the gate row in
  THREAT_MODEL.md.
- **C12 canary eviction is a real detection loss, not just a cap:** the canary
  registry is hard-capped with counted eviction (`droppedCanaries`), so a mint
  flood cannot exhaust memory or slow the egress scan — but an **evicted
  canary is no longer detected**: its planted token leaking after eviction
  goes unseen. The loss is visible (the counter), not prevented — mint per
  context, revoke on teardown, and alarm on a nonzero eviction count.
- **C3's TOCTOU defense is detection, not atomicity — in-process and
  cooperative:** the `DecisionToken` re-validation binds the decision (and
  the human approval) to the execution — digests over bound values, plus
  generation validation over registered mutable dependencies (which also
  catches mutate-and-restore, invisible to a digest) — and fails closed on
  any divergence with distinct evidence (`.invalidatedBeforeExecution` /
  `.staleDecision`). But it verifies only what the `DecisionBinding` reads or
  generation-tracks, shrinks (does not eliminate) the final check-to-use
  window — every `await` is a suspension point, so decision→execution is
  never one atomic step — and offers no defense against an attacker who
  already has code execution in the process and can patch memory or forge
  generations between check and use. See the TOCTOU row in THREAT_MODEL.md.
- **C11 vs LLM03:2025 (Supply Chain):** `ToolIntegrityRegistry` is *definition integrity*
  (drift detection on name/capabilities/schema/description after pin time),
  not supply-chain provenance. There is no signed upstream manifest, pins do
  not persist across launches, and a definition malicious *at pin time* is
  caught only if the poisoning scan matches. Dependency provenance for the
  package itself is delegated to SwiftPM + code review.
- **C17 governs THIS device's boundary only:** a `SourceIdentity` is an
  attribution label assigned by the integrating code — there is no
  cryptographic peer authentication, and Tainlock cannot vouch for what a
  remote agent or server does internally (what it stores, forwards, or lets
  its own model do with a payload). "Vetted" is a statement about an
  operator, capped at `.userProvided`, not a verified property. Per-source
  pinning inherits every C11 limit (definition integrity after review, not
  registry provenance or malicious-at-pin-time detection), and content that
  reaches the model without passing through `AgentBoundary.ingest` is
  neither attributed nor screened. The LLM03:2025/ASI02 rows are scoped to
  exactly that.
- **C8 is tamper-EVIDENT, not tamper-proof:** an attacker with code execution
  can rewrite the chain forward and re-sign; the external-anchor hook is the
  real defense and requires the adopter to *operate* an anchor endpoint. The
  packet's signing metadata is self-asserted until the verifier pins a key.
  A signing-key failure of ANY cause (vanished Keychain item, undecryptable
  blob after a restore, or an OS-level invalidation — the response is
  trigger-agnostic, see PLATFORM_ASSUMPTIONS.md) degrades head signing to
  the software backend — continued, visible (`signingBackend` + a
  `.securityEvent` audit entry), and failing pinned verification closed
  until re-enrollment. Every claim in the Art. 12 row inherits these limits.
- **C8 durability is opt-in and bounded:** the Art. 12 "operating-life"
  record holds only when the log is constructed with
  `init(persistingTo:retention:)` — the default `init()` is in-memory and its
  chain dies with the process. Even persistent, retention prunes by policy
  (export or anchor before history ages out), crash recovery is honest about
  loss (a torn tail — or an edit indistinguishable from one — is reported as
  truncation, bounded by the anchor, never silently absorbed), and when the
  primary store cannot commit a decision record, durability **degrades
  through defined tiers** (bounded pre-allocated emergency reserve, entries
  marked degraded-durability, episode recorded as first-class evidence)
  before the gate denies **only** lethal-trifecta actions fail-closed at the
  last rung; non-trifecta actions proceed at every rung with the failure
  counted — availability is preserved until the reserve is exhausted, and the
  reserve region itself trades Data Protection for pre-first-unlock
  writability (bounded, flushed into class-C storage on recovery — see
  THREAT_MODEL.md). That trade makes the reserve the one attacker-writable
  file in the audit directory, so it is treated as hostile input: opened
  `O_NOFOLLOW` and judged through the file descriptor, capped in entries and
  bytes on both the append and adoption paths, and adopted only against an
  **unauthenticated linkage check** — which rejects crash debris and
  mis-numbered plants but cannot distinguish a correctly-linked forgery, the
  same limit (and the same anchor-based defense) as the segments themselves.
  Reserve content that is quarantined or trimmed rather than adopted, and a
  reserve region that could not be prepared at all, are recorded as
  `.securityEvent` chain entries so the Art. 12 record shows the degradation
  of its own medium. One further bound the adopter must plan for: recovery
  re-verifies every retained segment by reading it, so the audit directory's
  size is the launch-time memory cost and is capped by a budget scaled off
  `AuditRetentionPolicy`. A directory grown past that budget (or planted) is
  refused at construction as a resource condition — archive it, or raise the
  policy, before the log will open.
- **C6 recall:** pattern + checksum + entropy tiers, honestly "Presidio-lite."
  Novel formats, homoglyph-substituted tokens, and context-dependent PII can
  pass. The LLM02:2025 sensitive-information rows are "reduce," not "eliminate."
- **C4/C5/C9 are signals, not boundaries:** injection scanning, confusable
  detection, and anomaly correlation all have documented bypasses (novel
  phrasings, uncurated homoglyphs, slow-paced attacks). The added resistances
  are MITIGATIONS with their own honest limits: policy-puppetry detection is
  structural (a novel template evades it), token-split reunification covers only
  full character fragmentation, and layered decoding is BOUNDED by depth (a
  chain nested past the cap, or a scheme outside base64/base64url/hex/percent/
  entity/JSON-`\uXXXX`/quoted-printable, is not peeled — though a peel the budget stops short is surfaced, as
  an `.encodedPayload` scan signal and an `.encodedPayload` warn finding on
  egress, never silently reported as complete coverage). The deterministic
  gate (C3) is the boundary; the
  corpus (C13) publishes the known gaps as `.knownGap` cases that must keep
  reproducing.
- **C13 coverage:** the corpus exercises Tainlock's own claims; it is not a
  general-purpose agent-security benchmark, and passing it is not a robustness
  certification under Art. 15.
- **C14 spans are a rendering, not the evidence:** the OTLP/JSON export carries
  no hash chain of its own. Verification happens on the `EvidencePacket`
  (chain + head signature ± anchor ± pinned key); the spans/timeline are for
  human and tooling consumption downstream of that verification.
- **The developer is in the threat model (principle 4):** every mapping above
  assumes capabilities and trust levels are declared truthfully. C10 catches
  seventeen known misuse patterns (TLK001–TLK017); an empty findings list means no
  known misconfiguration was detected — it is not a proof of safety.
- **A previous revision of this document miscited the OWASP ASI list.** Before
  2026-08-01, the agentic column used an ASI numbering that does not exist in
  the published *OWASP Top 10 for Agentic Applications* (2026): the entries
  this document called ASI04 "Resource Exhaustion", ASI07 "Trust
  Exploitation", ASI08 "Sensitive Data Leakage", ASI09 "Cascading Failures",
  and ASI10 "Governance Evasion" did not match OWASP's actual ASI04–ASI10
  identifiers, and two of those categories (resource exhaustion,
  sensitive-data leakage) have no slot in the ASI 2026 top ten at all. The
  citations were corrected on 2026-08-01 after verification against the OWASP
  announcement (2025-12-09), re-homing the slotless categories to the T1–T15
  taxonomy or the LLM Top 10 and stating "no ASI 2026 equivalent" where none
  exists. A wrong external ID is exactly the overclaim this section exists to
  prevent; it is recorded here rather than silently rewritten.

## Future optional work (explicitly out of the TCB)

- **Policy-interop bridge (Cedar / OPA-Rego / XACML):** a separate, optional
  target that *translates* Tainlock `Policy` rules to/from an external policy
  language for organizations standardizing on one. Deliberately not built into
  the core: the trusted computing base stays small, auditable, and free of
  policy-engine dependencies. Evaluation would remain Tainlock's deterministic
  strictest-wins engine; the bridge would be a build-time converter, not a
  runtime authority.
- **OTLP forwarding adapter:** `TainlockExport` emits conformant OTLP/JSON with
  zero dependencies; a thin adapter (OTLP/HTTP POST, or the OTel Swift SDK in
  the app target) can forward the bytes unchanged. Kept out of this package so
  the core never links a telemetry stack.

---

*This document is maintained alongside THREAT_MODEL.md; when a control's
guarantees change, both must change in the same commit. Mapping claims are the
maintainers' good-faith reading of the cited frameworks as of 2026; they are
not legal advice and not a conformity assessment.*
