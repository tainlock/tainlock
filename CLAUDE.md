# CLAUDE.md — Tainlock

> Persistent context for Claude Code. Read this fully at the start of every
> session before touching any file. It encodes invariants that must not drift.

## What Tainlock is

Tainlock is a Swift package providing **deterministic trust-boundary guardrails
for App Intents + Foundation Models** on Apple platforms. When an iOS app lets
an AI agent (Siri, or the app's own on-device model) take actions, it crosses a
dangerous boundary: the agent reads *untrusted content* (emails, web pages,
calendar invites), that content can carry hidden instructions, and the agent can
*act* (send, share, pay, delete). Simon Willison named this the **lethal
trifecta**: private data + untrusted content + the ability to externally
communicate. Apple flagged the risk at WWDC 2026 (Session 347) but shipped only
primitives. Tainlock is the opinionated library that enforces the boundary.

## The four non-negotiable principles

These are the soul of the project. If a change violates one, it is wrong —
stop and tell the maintainer rather than proceeding.

1. **Deterministic security path.** No LLM or model inference may ever appear in
   a security decision. Policy evaluation, redaction, output guarding, taint
   propagation, and gating are plain Swift. The entire value proposition is that
   *even a fully prompt-injected, compromised model cannot talk its way past the
   gate*, because the gate never asks the model's opinion. If something seems to
   need a model call to decide, it does not — flag it.

2. **Honest limits over bold claims.** Every control documents what it does NOT
   guarantee. Never upgrade "tamper-evident" to "tamper-proof," "detection" to
   "prevention," or "defense-in-depth" to "bulletproof." The conservative
   framing is a feature: it is what survives security review and acquisition
   diligence. A tool that overclaims dies the first time a researcher finds one
   bypass.

3. **Fail closed.** Any ambiguity in a security decision resolves to the
   stricter disposition. The strictest matching rule wins. Default-deny over
   default-allow whenever the choice is unclear.

4. **The developer is part of the threat model.** The gate trusts the
   capabilities and trust levels the developer declares. Wrong declarations make
   the gate confidently blind. The `Assurance` layer exists to catch developer
   misuse; treat misconfiguration as a first-class failure mode, not an edge case.

## Architecture / module map

```
Sources/
  Tainlock/            ← core PREVENTIVE engine
    TainlockVersion.swift  the programmatic version surface: `library` (semver, governs SOURCE/API stability — API_STABILITY.md) and `policyFormat` (the on-wire `PolicyDocument` version — SPEC.md). Decoupled on purpose; persist `policyFormat` next to any serialized policy
    Core/
      Tainted.swift      provenance type; taint is contagious; declassify is explicit + logged; printing is masked (description/debugDescription/Mirror never show the payload — unsafeValue is the one greppable read)
      ModelSessionTaint.swift  session-scoped anti-laundering: worst-input exposure ratchet; model outputs tagged at that level (deliberately coarse/over-broad — NOT data-flow tracking through the model); accumulates BOTH signal classes — canonicalization and injection markers, the latter SCANNED at every text-recording path (label-independent) and read live by ToolCallGate, because "what the model read constrains what it may do" cannot hold for one class only
      PendingSessionFindings.swift  the SYNCHRONOUS inbox in front of `ModelSessionTaint` (P55): a `historyTransform` cannot await the actor, so what it sees is queued here (bounded by item and byte caps; a drop absorbs as `.untrusted` + `.inputOversized`, never clean) and the SESSION absorbs it through its own canonicalize-and-scan before EVERY isolated read or write. `ToolCallGate.run` and `ModelHandoffGate.guardHandoff` absorb explicitly BEFORE capturing the exposure generation, so a first-seen marker advances the generation ahead of the decision instead of staling it. Enqueueing does not advance the generation: a decision already past its capture does not see a later item (named limit)
      Capability.swift   what an action can DO; detects the lethal trifecta
      AuditLog.swift     basic append-only decision record (in-memory + sink); an admission outcome (.allowed/.confirmed/.authenticated) attests the gate ADMITTED, NOT that the body ran — three paths write it then refuse, so each refusal repeats the `decision:` id and adds `supersedes-admission:`, and consumers must resolve that (TainlockExport's DecisionTimeline does: `didExecute`/`effectiveOutcome`) + the DurableAuditing write-ahead seam: guardAction records via appendDurably, and an admitted lethal-trifecta action whose record cannot be durably committed is denied fail-closed (TainlockError.auditUnavailable) — with SecureAuditLog's degradation ladder (TainlockDetect/AuditDurability.swift) that throw is the LAST rung, not the first
      Canonicalizer.swift  deterministic Unicode canonicalization: invisible-char strip, tag-block decode, NFKC, bidi removal, confusable detection
      EncodingChain.swift  bounded (depth/ops/bytes) recursive layered-encoding peeler (base64/base64url/hex/percent/entity/JSON-\uXXXX/quoted-printable — the last two are how a JSON body and a MIME mail body spell a character without writing it, so ONE escaped character used to hide a canary from a substring scan) behind the Redactor/egress rescans; a bound-stopped peel sets hitBound so callers surface .encodedPayload rather than read a capped scan as clean; rot13 deliberately NOT a peel step (rot13'd needles match the surface text instead)
      TextNormalization.swift  package-shared presence-matching canonicalizer (NFKD + combining-mark strip + confusable fold) used by scan/canary/egress; also `isPureASCII` (the exact-by-construction ASCII fast-path discriminator — every strippable/foldable/flaggable scalar is non-ASCII) and `ByteSearch` (byte-level needle matching for DETECTION only; any divergence from grapheme-aware contains over-matches, the fail-closed direction)
      OverflowSafety.swift  package-shared saturating counter arithmetic — the "counters never wrap, never trap; saturation fails closed" rule
      ScanInputBudget.swift  the INPUT-SIZE bound on the untrusted scanning path (default 256 KiB UTF-8), cut on a grapheme boundary. A guardrail that can be stalled or memory-exhausted by a large hostile input IS the denial-of-service — but a bound alone would be a BYPASS (pad junk to the bound, put the payload after it), so the overflow is itself a deterministic signal (`CanonicalizationSignal.inputOversized`) treated AT LEAST as severely as a detected injection signal: `Rule.oversizedInputRequiresConfirmation` ships in `strictDefault` AND `guardAction` enforces the same confirmation as a MANDATORY FLOOR, so a custom policy that omits the rule cannot miss it (corpus EXH-006 encodes the padding attempt). The tail is UNSCANNED and says so — dropped from the shaped text, surfaced by `SensitiveDataDetector` as an `unscannedTail` span the `kinds` filter cannot suppress and `redact` replaces, and refused outright by `OutputGuard` as a `.critical` `oversizedPayload`. Scanning proceeds on the bounded prefix. Filter forwarded signal sets through `CanonicalizationSignal.policyRelevant`, NEVER `highRisk` alone — the latter drops this signal and with it the escalation. SECOND-ORDER RULE for any new bounded-canonicalization call site: if the canonical form is used as a KEY, a truncated one must not be usable as that key — `SourceIdentity` keys its trust registry on the canonical identifier, so two identifiers agreeing on their first 256 KiB collapse onto one entry and a vetted source's declaration would answer for an unvetted one; `SourceTrustRegistry.trust(of:)` refuses an `inputOversized` identifier outright. Two bugs the fuzzer caught here are pinned as regression tests: NFKC EXPANDS (U+FDFA → 18 scalars), so the fold is re-bounded or canonicalization stops being IDEMPOTENT (which `PersistedTaint` re-canonicalization depends on); and the cut is ONE FORWARD PASS, because walking backwards to a grapheme boundary is quadratic on a mega-grapheme — a DoS inside the DoS defence
      PersistedTaint.swift  the persistence boundary: a Codable envelope storing trust/provenance/signals WITH the value, restored fail-closed (unknown version/trust or any missing field → .untrusted; stored notes canonicalized/flattened/bounded; restored(floor:) tightens only). Honest storage, NOT tamper-evident — no MAC; raw persistence bypasses it (TLK009)
      SystemSurfaceIngestion.swift  the WWDC26/iOS 27 system-surface front doors: SystemSurface (screenContext/siriPersonalContext/visionOCR/spotlightResult/barcodePayload/foundationModelsToolResult, each with a documented label — .userProvided at MOST for personal context, .untrusted otherwise) + SystemSurfaceBoundary (canonicalize → injection-scan, label-independent and ScanInputBudget-bounded; NO trust parameter — the one knob is a tighten-only floor; raising a label goes through logged declassify). The rule generalizes P36's OCR labelling to EVERY system-shipped FM tool whose output originates outside the app — OCRTool, BarcodeReaderTool, SpotlightSearchTool (iOS 27; PLATFORM_ASSUMPTIONS.md §12): "the system delivered it" names who CARRIED the content, never who AUTHORED it. PII screening stays TainlockDetect's job
      ProvenanceEnvelope.swift  provenance that TRAVELS: Ed25519 domain-separated signed envelope (magic ‖ sig ‖ PersistedTaint JSON — ONE decoder shared with the persistence boundary so they cannot drift) for a Tainted label crossing a process/device boundary. Verification failure DOWNGRADES (value enters .untrusted, highRisk signals seeded), never discards; a valid signature does not exempt the payload from the fail-closed structural decode; no-envelope arrival is .untrusted (arrivedWithoutEnvelope, watched by Assurance TLK012). Deliberately parses unverified payloads (bounded, fail-closed — the value must reach the caller); honest limits: no freshness/replay protection, no key distribution, and the signature binds BYTES not the Swift type (JSON-compatible cross-type opens verify under one key — pinned by test; dedicate keys per channel or embed a discriminator) (ASSUMPTIONS A16/F13); wire format versioned in-band, NOT yet frozen (P40 seed)
      SourceIdentity.swift  A2A/MCP per-source trust attribution: SourceIdentity (canonicalized identifier; the signals are PART of the identity, so a spoof spelling is a different identity), ExternalSourceTrust (first-party trust unrepresentable — vetted caps at .userProvided), SourceTrustRegistry (undeclared/high-risk-signal → .untrusted), and the initiated-by:/source: provenance-note pair (confused-deputy separation). Attribution labels, NOT authenticated peers
    Rules/
      RulePack.swift     the signed updatable-DETECTION-data format: versioned, typed, DATA-only (confusable folds, per-family injection needles, secret patterns, tighten-only entropy, adversarial corpus); weakening is UNREPRESENTABLE — the format has no field that removes/loosens/disables anything, and the two channels by which an ADDITIVE confusable fold could still SUBTRACT a baseline signal are refused (a fold keyed on a structural needle scalar, or on a scalar the collapse passes REMOVE — the latter erased `instructionOverride` from `i·g·n·o·r·e` with zero findings until external review found it; checked via `TextNormalizer.isRemovedByCollapse`, a predicate SHARED with the collapse passes so it cannot drift); representable attempts (baseline-override key, loosened threshold, unknown field AT ANY DEPTH — the sweep walks nested containers, keyed off the decoders' own CodingKeys, so a smuggled `entropy.disableBaseline` or an authoring typo that ships a pack with none of its intended needles is reported rather than installing as healthy) are ignored + flagged as RulePackFindings
      RulePackSigning.swift  binary envelopes with VERIFY-BEFORE-PARSE (unverified bytes only ever get bounds-checked slicing — no parser) and per-artifact DOMAIN-SEPARATED signatures: format 1 pins signing keys directly; format 2 pins a long-lived ROOT key that certifies rotatable signing keys (96-byte root-signed certificate in every envelope — rotation without an app update) and signs monotonic revocation lists (strict entry validation — a malformed ID rejects the WHOLE list, dropping one would fail open; on-device the revoked set is a permanent UNION); RulePackSigner is the authoring side (vendor CI/tests — private keys never ship; root offline, signing key disposable). No time-based key expiry ON PURPOSE (deterministic verification; the clock is not a security input) — revocation is the kill switch
      RulePackProvenance.swift  the feed's signed LINEAGE artifact (FEED.md): pack version + publication time + changelog + per-entry motivating corpus-case ids, bound to the exact pack envelope bytes by SHA-256 and verified only WITH a pack that itself verifies (digest AND version must agree — .provenanceMismatch otherwise). A SEPARATE signed artifact, not pack fields, so the frozen pack format and its low-noise unknown-field channel stay untouched; strict whole-artifact validation (an audit record partially accepted would silently change claimed lineage); text fields scalar-bounded in one forward pass, bidi/control-refused; corpus ids strict ASCII (shape-checked on device, resolution is authoring-CI's job). Adopter-side verification only — no runtime decision reads it (pinned by test)
      RulePackTransparencyLog.swift  the feed's append-only RELEASE log (FEED.md §4): hash-chained entries (fixed-width, domain-separated entry hash — reimplementable byte-for-byte), contiguous indices, strictly increasing pack versions, zero-genesis; whole-log verification by design (no Merkle proofs — releases are few; the 2048-entry cap provably fits the payload cap, pinned by test). `includes(packEnvelopeDigest:)` + `isAppendOnlyExtension(of:)` are the split-view defence: a forged log from a compromised SIGNING key (it signs the log — root stays offline) verifies internally but fails the append-only check against any retained snapshot. Detection, not prevention (ASSUMPTIONS F14/F15); adopter-side only, like provenance
      RulePackInstaller.swift  cross-launch lifecycle: persisted TIGHTEN-ONLY state (pack-version floor, revocation-list version, revoked-ID union) through the host-controlled RulePackStateStore seam (FileRulePackStateStore provided), floor raised BEFORE activation so no pack outruns its rollback protection, union bounded on WRITE (a state blob past the cap is one its own store refuses next launch — that refusal drops floor AND revocations, fail-open) and re-sanitized on read from ANY store; staleness detection (maxPackAge → RulePackStalenessReport + .rules/pack-stale diagnostic event) makes update starvation VISIBLE — clock stamped only after activation SUCCEEDS, same-version redelivery is an idempotent success that never resets it, and a future-dated reference reports STALE (Principle 3 on an ambiguous clock); starvation degrades detection coverage only, never gate/policy semantics. The state file is judged THROUGH THE FD (O_NOFOLLOW + fstat + bounded read, never by path — path checks are TOCTOU) and every failure is a typed RulePackError. Honest limits: the store is deletable-and-wedgeable-not-forgeable, tighten-only is per-writer (two PROCESSES on one store can lose a raise — no file lock), staleness trusts the wall clock, and a compromised signing key can burn the version space (one-way floor; recovery = app update)
      RuleSet.swift      compiled EXTRAS-only snapshot (needles pre-collapsed + rot13'd, regexes compiled once, non-ASCII-only confusable keys so the pure-ASCII fast path stays exact) + TainlockRules: NSLock-guarded global with in-process monotonic activation ratchet and a TaskLocal scoped override (withPack); consumers snapshot ONCE per operation; baseline statics untouched — no pack means byte-identical behavior. Gate/policy semantics are NOT pack-controlled; packs are detection-only, additive-only, and Tainlock does NO fetching (host supplies bytes)
    Policy/
      Policy.swift       declarative deterministic rule DSL; strictest disposition wins; rules carry a stable `name` + optional `remediation` (attribution metadata only — never part of the verdict). `requiresDurableAudit(for:)` is the OPT-IN strictness knob over the P26 durability ladder: an adopter names capabilities that demand Tier-1 durability, and a degraded (or unconfigured — misconfiguration fails closed) audit state denies them while the ladder's default still lets ordinary actions continue; the deny reason names the state. `PolicyContext.auditDurability` is read ONCE per decision from the wired store and is deliberately NOT stasis-checked (the trifecta's own fail-closed denial covers the window)
      PolicyDocument.swift  the SERIALIZABLE, VERSIONED policy format (the portable artifact SPEC.md describes): a Codable, `policyFormatVersion`-stamped document over the built-in rule vocabulary that `compiled()`s to a `Policy`; `load(from:)` is fail-closed on EVERY edge (missing/too-new/invalid version, unknown rule, malformed bytes all RAISE — never a partial or guessed policy; empty-on-error would be allow-all, dropping an unknown rule could drop a `.deny` — both refused); older formats migrate-or-reject through a Tainlock-owned `PolicyMigrationTable` (internal, injectable for tests). Data-only (no closures); round-trip is document→Policy only (custom-closure rules are unrepresentable). NOT an integrity envelope (no MAC)
      PolicyRule.swift   the serializable rule vocabulary behind PolicyDocument: one enum case per built-in `Rule` factory with FROZEN wire discriminators; `PolicyFormatError` (fail-closed load errors, all with clear `errorDescription`); `PolicyRuleDefaults` (the shared default-reason constants — ONE source of truth for both the `Rule` factories and PolicyRule)
    Diagnostics/         ← READ-ONLY legibility layer: never consulted by any decision
      Explain.swift        Policy.explain (per-rule trace, provably the same fold as decide) + Tainlock.explain (gate-context trace: empty-inputs fail-closed, nesting ratchet, floor merge) + DecisionAttribution; payload-free by construction (consumes labels/flags, never tainted values)
      Diagnostics.swift    DiagnosticEvent/DiagnosticSink: structured redaction-safe events for gate/egress/anomaly/budget; package-scoped initializer IS the redaction boundary (fields are labels/names/counts/bools only — payloads, summaries, provenance, fingerprints, finding details can never enter)
      OSLogDiagnostics.swift  os.Logger + OSSignposter sink (canImport(os)); privacy: .public justified by the construction rule
    Redaction/
      UntrustedFence.swift  the ONE fence form (P56): `⟪UNTRUSTED-DATA-<128-bit hex>⟫`, token from `arc4random_buf` (platform CSPRNG), never printed (description/mirror withhold it). Its characters contain no scanner needle (UntrustedFenceTests F1 goes red if a needle is added that the fence contains) — the old `⟦…⟧` contained `⟧` and every shaped output scanned as `.delimiterEscape` (P55-F1, REGISTER G9, closed). `inspect` replaces the detection `⟧` gave for free: on the KEYWORD presence fold (canonical + fragmentation + separator collapse), mapped back per character, it finds the LIVE token (neutralized to `[fence-token-removed]`) and an IMITATION (folded words `untrusteddata` + ≤64 alnum + any closer, or ≥8 hex — bracket-independent); either is `.delimiterEscape`, deliberately NON-escalating (the model itself round-trips fences through tools; escalating would lock tools for the session). A token the per-character fold cannot place is WITHHELD, not shaped. Public surface EXPERIMENTAL and minimal: the type + `random()`; token/line are package
      Redactor.swift     fences/scans/strips untrusted content before it reaches the model; every fenced path (`redact`, `composePrompt`, `shape`, TranscriptSanitizer, the historyTransform adapter) goes through ONE package `shapeUntrusted(_:fence:)` over an `UntrustedFence`; per-call entry points mint a fresh fence, the EXPERIMENTAL `fence:` overloads take a held one; `shape(instruction:untrusted:)` → ShapedPrompt is the STABLE named-field spelling of composePrompt (prompt + injectionSignals + canonicalizationSignals — named so dropping a signal class is visible; the tuple's `(prompt, _)` discard left structuralInjectionRequiresConfirmation inert in the flagship examples, fixed 2026-08)
    Guard/
      Tainlock.swift     the gate: confirm / authenticate / deny BEFORE the body runs
      GateDerivation.swift  the `deriving:` surface (the thirty-second path): TaintCarrying (label-ONLY protocol — trust/provenance/canonicalizationSignals, deliberately no payload requirement, so the gate can never read content through it) + two guardAction overloads that derive inputs/provenance/canonicalization from the listed values (one private forwarding seam — pure sugar over the frozen overloads, zero semantics change; a dropped leg is inexpressible, a raw String does not compile). Injection signals are NOT derivable (Tainted doesn't carry them) — threaded via injectionSignals:, fed by Redactor.shape; the negative-compile harness (Tests/NegativeCompile + Scripts/check-negative-compile.sh) pins the does-not-compile guarantees WITH their exact diagnostics, self-tested in CI before the real check
      GateNesting.swift  task-local parent→child linkage for reentrant guarded actions (see "Nesting & concurrency semantics" below)
      DecisionToken.swift  decision→execution binding (`decisionID` is the per-decision identity, deliberately SEPARATE from `snapshotDigest`: the digest answers "is the bound state unchanged" and is a pure function of the declarations, so it cannot name WHICH decision — nesting linkage and admission-supersession both need the id): the decision's immutable snapshot + the exact approved sheet are SHA-256-bound into a single-use token, re-validated TWICE before the side effect (before and after the admission audit append, so no suspension point separates the final check from the body); divergence fails closed. TOCTOU/staleness DETECTION, never claimed as atomicity or "TOCTOU-proof" — NOT a defense against in-process memory patching. First CryptoKit use in the core target (available on all declared platforms). `guardAction` is nonisolated(nonsending): the gate, both re-validation passes, and the body run in the CALLER's isolation, so a @MainActor caller can bind main-actor state (DecisionBinding is deliberately non-Sendable)
      GenerationCounter.swift  optimistic-concurrency staleness: lock-guarded GenerationCounter (withMutation runs the owner's write and the advance in ONE critical section — changed state can never hide behind an unchanged generation) + DecisionDependency (init(label:of:capturedAt:) is the version-before-data seam: capture the generation BEFORE reading the state it versions), wired through DecisionBinding; the vector is sealed into the token and re-validated in both passes — ANY advance (incl. mutate-and-restore/ABA, invisible to digests) refuses fail-closed with the DISTINCT audit outcome .staleDecision. Owners: ToolIntegrityRegistry.generation + ModelSessionTaint.exposureGeneration (ToolCallGate pre-captures and wires BOTH automatically). Deliberately NOT stasis-checked: device lock (directional policy re-eval — auth's own unlock must survive) and the budget ledger (invariant re-screen — concurrent decisions legitimately consume)
      ResourceBudget.swift  enforced session caps (steps/wall-clock/per-tool/spend) + loop circuit breaker, charged before policy
      HeadlessCheckpoint.swift  fail-closed checkpoints without UI: CheckpointAvailability (host-reported, default .available — can only tighten), HeadlessTainlockHost, and the resumable PendingActionRecord/PendingActionQueue the gate writes when a confirm/authenticate cannot present (TainlockError.checkpointUnavailable; a pending record is a UX affordance, NEVER an approval token)
    Consent/           ← RISK-PROPORTIONAL CONSENT (P42): the deterministic answer to confirmation fatigue (OWASP Agentic Threats T10, "Overwhelming Human-in-the-Loop"). Layers on the `.confirm` tier ONLY — gate semantics are untouched, and `consent: nil` is byte-identical to a build without the feature. TWO things are never grant-coverable beyond the high tier: a FLOOR-DEMANDED confirmation — any floor at or above the confirmation's own severity, NOT merely one that RAISED it, because `Disposition.strictest` resolves TIES to the policy, so a `.confirm` drift floor landing on a policy that already confirms never raises the severity and the raise-only test left exactly that shape coverable (the floor's `⚠︎ <reason>` prefix is visible only on a real sheet, and a grant given for the ROUTINE case must not silently consume a drift warning) — and anything above `.confirm`. Coverage is evaluated BEFORE the `CheckpointAvailability` refusal — deliberate: a grant IS consent given earlier in real UI under bounds still enforced, so a covered low-tier action runs headless, while an UNCOVERED confirmation there still denies fail-closed. The flood window counts exactly three things and the docstring enumerates them: confirm sheets, authenticate prompts (which cost MORE attention, not less), and grant-approval sheets — all only from calls wiring a `ConsentCheck` against THAT registry
      ConsentModel.swift   ConsentTier (`.low`/`.high`) + the FIXED derivation rule + ConsentConfiguration/ConsentFloodThresholds + ConsentError. The tier is NOT a Disposition and deliberately never becomes one: the four dispositions are a frozen wire with a frozen severity ranking, and a fifth case would mean consent had changed the GATE rather than layering on it. `.high` iff lethal trifecta ∨ {irreversible, financialTransaction, crossUserAccess} ∨ a `CanonicalizationSignal.policyRelevant` signal ∨ an `InjectionSignal.escalating` marker (anti-camouflage: smuggled instructions can never ride a grant) ∨ a confirmation FLOOD. The CAPABILITY configuration is tighten-only by construction — the baseline high-tier set is UNIONED, never replaced, so no configuration can make a baseline high-tier action low. The FLOOD thresholds are deliberately NOT claimed tighten-only, and the docstring says so: only degenerate values are clamped (a non-positive count → 1; a NEGATIVE window → the library default, because zero-width left the detector exactly as unreachable as the negative value it was meant to repair), while a merely permissive count-over-window is honored — a host wanting no flood escalation can simply wire no `ConsentCheck`
      ConsentGrant.swift   ConsentGrantScope (bounds: exact-bytes intent identity, capability set, taint ceiling, monotonic TTL, use cap) + ConsentGrantSheet (the ONE composition rule, used to mint AND to re-verify) + ConsentGrant + ConsentGrantRegistry + ConsentCheck. The intent name is keyed on EXACT BYTES (a fold would be many-to-one while the gate stayed byte-exact — the H7/P34 collision class) AND construction refuses a name that is not identical to its canonical, display-safe form OR that raises ANY canonicalization signal: a confusable is DETECTED, never REWRITTEN, so `SendDrаft` with a Cyrillic а returns byte-identical and the text check alone left the look-alike channel open. Oversized names are refused outright (SourceIdentity precedent). The same render-equals-enforce rule governs the TTL, the one bound the sheet must REDUCE to state: the sheet prints whole seconds and `Duration.components.seconds` FLOORS, so a fractional TTL is refused at construction rather than displayed as `90s` while enforcing 90.5 — the enforced bound wider than the reviewed one. The grant's GenerationCounter advances on VOIDING ONLY, never on ordinary consumption — a use-decrement that advanced it would make two legitimate concurrent covered actions invalidate each other as `.staleDecision`, a fail-closed availability bug on exactly the path grants exist to smooth. Coverage refusal never decrements (junk calls cannot drain a real grant). The flood window prunes from the FRONT with an early stop: a full scan per presentation would be O(n²) in a quantity the ATTACKER controls, making the flood detector the DoS it exists to surface
      ConsentIssuance.swift  `Tainlock.requestConsentGrant` — minting runs through the gate's OWN host and audit log (one evidence chain, not two): unpresentable checkpoint ⇒ refuse to mint without asking (deliberate v1 scope cut — no resumable pending record for grants); version-before-data capture, and a PRE-SHEET refusal when exposure is ALREADY above the ceiling (exposure only rises, so the mid-approval re-check would refuse with certainty — presenting anyway would spend the user's attention, and an anti-fatigue slot, on a foregone answer); present exactly the composed sheet; then the MID-APPROVAL re-check — if exposure rose past the reviewed ceiling OR the exposure generation advanced at all, REFUSE TO MINT (the generation also advances on a new injection marker, the exact event that must not be laundered into standing consent)

  TainlockExamples/    ← worked examples (compile-checked; SDK glue gated #if canImport)
    Examples.swift        vulnerable-vs-defended App Intent walkthrough
    FMToolExamples.swift  Foundation Models tool-call gating walkthrough

  TainlockFM/          ← ADAPTER layer for Foundation Models / App Intents
    TranscriptSanitizer.swift  per-segment history SHAPING by trust level (canonicalize → PII-redact → fence); DETECTION is label-independent — every segment, trusted included, is canonicalized-for-detection and scanned, signals reported; builds a session Transcript behind canImport
    ToolCallGate.swift    routes model tool invocations through Tainlock.guardAction (undeclared tool ⇒ deny); arguments are canonicalized AND injection-scanned, with the signals (plus the caller's sessionInjectionSignals, typically SanitizedHistory.injectionSignals) handed to the gate — without them structuralInjectionRequiresConfirmation, shipped in Policy.strictDefault, is inert on exactly the path that routes model-chosen content into actions; GuardedTool wraps any FM Tool; optional ToolIntegrityRegistry wiring verifies each call's live definition against the pins (drift/unpinned ⇒ fail-closed floor)
    AppIntentsBridge.swift  the App Intents bridge, BOTH directions, only ever tightening: INBOUND `IntentSchemaDefaults` (authenticationPolicy reader; @unknown case → requires-auth, fail closed) → `Rule.schemaFloor` (stricter-only via strictest-wins); OUTBOUND `IntentControlMapping` names the Apple control per disposition — a Tainlock-demanded `.confirm` maps ONLY to the UNCONDITIONAL `requestConfirmation()` form (`AppIntentsControl` cannot carry `ConfirmationConditions` by construction — the conditions form authorizes a SYSTEM skip, PLATFORM_ASSUMPTIONS.md §14). LAContext authenticator. The platform default authenticationPolicy is `.alwaysAllowed` (runs on a LOCKED device) for an intent that adopts no App Intents schema — pinned by an EXECUTABLE test (AppIntentsSchemaDefaultsTests), watched by the TLKA006/007 lint + TLK016. A schema-adopting intent is assigned its schema's default policy (Session 347), which the Swift property does not expose, so all three read an undeclared schema intent as `.alwaysAllowed` — a misreading that can only over-warn — and TLKA006 does not see a schema intent whose conformance only the macro supplies (PLATFORM_ASSUMPTIONS.md §14 item 2). authenticationPolicy is an AUTHENTICATION signal, never a risk rating (27.0 ships no schema risk metadata — §14's absence claim is the upgrade trigger)
  IntentParameterBoundary.swift  the App Intents parameter front door (missed surface #1 of the 2026-08 audit): parameter/entity-field values ingest by ORIGIN — PROVENANCE, NOT IMMEDIACY, decides (`.userComposed`→.userProvided; `.assistantFilled`/`.entityStored`/`.crossApp`→.untrusted; the Session 347 timer-label round trip is corpus MEM-006). Same pipeline as SystemSurfaceBoundary (canonicalize → injection-scan, label-independent, ScanInputBudget-bounded), `.trusted` unrepresentable, floor tighten-only, parameter names attribution-only (flattened/bounded, never a key). Cannot retroactively taint what was never routed through it (ASSUMPTIONS A19)
    InstructionChannel.swift  the iOS 27 runtime-instruction (`DynamicInstructions`/"skills") trust boundary: instructions exist to be OBEYED, so it REFUSES rather than shapes — a `.runtimeComposed(.untrusted)` set never installs (no fence has meaning on the instruction channel), `.userProvided` installs and TAINTS the session, `.staticFirstParty`/`.trusted` install but are still scanned label-independently. Deactivation is the MIRROR of injection: a security-relevant set is always at least gated, and under any escalating injection marker it is REFUSED regardless of confirmation, recording `InjectionSignal.instructionSuppression` (itself escalating) so in-flight decisions go `.staleDecision` and the refusal is sticky. CONFIGURATION-LEVEL: the channel is installed in no platform hook, so the host calls it (27.2's `onToolCall` veto has no verdict type; Tainlock's experimental `tainlockGatedToolCalls` adapter gates TOOL calls through it, which covers a package-mediated deactivation only when that runs as a gated tool call; PLATFORM_ASSUMPTIONS.md §12 item 4); the host must honor the returned verdicts (ASSUMPTIONS.md B12, Assurance TLK013/014). Names keyed on exact bytes, canonical-form-identical, signal-free, bounded (SourceIdentity/ConsentGrant precedent)
  SessionStaging.swift  staged-session taint inheritance: `ModelSessionTaint.stage(inheriting:label:)` floors a follow-on session at the parent's exposure and carries both signal classes — taint never resets on a stage transition. EXPLICIT call by design: the shipping SDK has no profile/stage lifecycle event to hook (the continuation seam is `LanguageModelSession(transcript:)`; PLATFORM_ASSUMPTIONS.md §10)
  CompactionBoundary.swift  transcript COMPACTION as taint carry-forward (the summarization-poisoning defense): the `foundation-models-utilities` history modifiers (`droppingCompletedToolCalls`/`rollingWindow`/`summarizeHistory(entryThreshold:model:)`; PLATFORM_ASSUMPTIONS.md §12b, verified against sources at 1.1.0, not README — the trigger is an ENTRY COUNT, and the summary REPLACES history spliced into a `.prompt`) compact TOKENS but must never reduce TAINT. Two kinds, not one: from 1.1.0 `rollingWindow`/`droppingCompletedToolCalls` are per-inference `historyTransform` VIEWS that remove nothing from the session transcript (Session 347; observed on macOS 27.2.1), while `summarizeHistory` still REPLACES stored history — the laundering channel is the replacement. TLK017 and `recordCompaction` still treat the two views as compaction and so over-warn for hosts on 1.1.0+, deliberately: hosts on older package versions get the old rewriting behaviour. `ModelSessionTaint` already makes carry-forward UNCONDITIONAL for a session that keeps its taint object (session-scoped + monotonic, never transcript-derived), so this adds the two escape hatches + visibility: `ingestSummary` treats the summary as MODEL OUTPUT — re-enters at the session's exposure (never cleaner than what the summarizer read), scanned label-independently under ScanInputBudget, and routes through `expose` BEFORE `tagOutput` so a NEW marker in a poisoned summary advances the exposure generation and stales in-flight decisions (`.staleDecision`; the Unit 42 shape); `recordCompaction` carries NO trust knob (trim is not forgetting — audit chain + signal sets stay byte-identical); a summarizer on a DIFFERENT model is an egress crossing handled by wrapping it in `TainlockGuardedModel` (→ ModelHandoffGate), not this fold. NO dependency on and NO hook inside the utilities package (runtime-TCB) — host calls the seams; Assurance TLK017 flags a compacting profile with no carry-forward; a NEW session rebuilt from a compacted transcript needs `stage(inheriting:)` (the one hole the ratchet cannot close alone). GuardedModelBoundary observes transcript rewrites (fresh segments without growth — steady-state rolling window included; legibility only). It sees the per-inference VIEW, because the executor request carries the transformed history (§12b). Named limit: a per-inference view logs a rewrite line on every inference, which can push older lines out of the capped `exposureLog`. Corpus MEM-007/MEM-008 (V-S3 trigger variant); ASSUMPTIONS.md B17
  ModelHandoffBoundary.swift  model handoff AS EGRESS: `ModelHandoffGate.guardHandoff` routes session context leaving the device (PCC vs third-party vs `.unknown` as destination CLASSES — `.unknown` resolves to the STRICTEST of both server rows in `decide` and carries its own honest `model-handoff:unknown-destination` intent, never impersonating a class; provider strings are attribution only, flattened+bounded, collisions merge budget counters — the stricter direction) through guardAction with capabilities DERIVED (caller declaration OR SensitiveDataDetector findings, unscanned tail counts), the outbound context canonicalized AND injection-scanned label-independently (markers the session taint never recorded still escalate — same rationale as ToolCallGate's argument scan; summaries get ToolCallGate's flatten/bound/annotate treatment), the session's exposure/signals/exposure-generation bound in, `ModelHandoffPolicy`'s verdict as the floor (strictDefault denies the tainted-private trifecta shape for BOTH classes — PCC's claims are outside the trust base), and the outbound context screened by OutputGuard. CONFIGURATION-LEVEL mode, stated everywhere: this control is installed in no platform hook (the 26.x SDKs have no server-model/handoff API; 27.2 ships `PrivateCloudComputeLanguageModel` and profile model switching, which Tainlock does not adapt), so the gate governs the HOST's transport call and `requiresOnDeviceOnly` is the creation-time preemption for what cannot be gated
  GuardedModelBoundary.swift  the SDK-INDEPENDENT brain of the iOS/macOS 27 `LanguageModel` decorator (below): `GuardedModelBoundary.screenAndForward` screens one generation request (rendered as `GuardedModelRequestContext` — transcript segments + tool-definition texts + an unscannable-segment COUNT) and forwards to the wrapped executor only if it admits. On-device is NOT an egress crossing (scanned + recorded via `expose(text:)`, never gated); every `.server(...)` destination REUSES `ModelHandoffGate.guardHandoff` (no new policy — equivalence to a hand-written guardAction is the core test, GuardedModelBoundaryTests M1). Tool definitions ride the egress screen (model-visible text leaving with the request); unscannable segments count as private-data evidence (unknown content leaving resolves strict); `forwardsPrewarm` is on-device-only (a prewarm carries the transcript and the sync/non-throwing hook cannot be gated — drop, don't leak). Bookkeeping scans PER NEW SEGMENT via `TranscriptScanLedger` (SHA-256 seen-set, bounded) — a whole-history rescan would be quadratic and would manufacture `.inputOversized` on benign length; each segment stays `ScanInputBudget`-bounded. Every request is the per-inference `historyTransform` VIEW, not the stored transcript (probed on macOS 27.2.1; PLATFORM_ASSUMPTIONS.md §12b). So the ledger and the egress screen act on what the model reads and what leaves: text a transform removes is unscanned until a view carries it; inserted text is scanned once per distinct content; a host that redacts inside `historyTransform` is screened on the redacted text. The egress half rests on the real PCC executor sending the request it is given (ASSUMPTIONS.md B22, not probed against PCC). `ModelDestinationDeclaring` lets a provider declare its class (developer's word, Principle 4)
  GuardedLanguageModel.swift  the iOS/macOS 27 GLUE (compile-gated `canImport(FoundationModels) && canImport(_CoreSpotlight_FoundationModels)` — the latter overlay is the SDK-27 discriminator because plain `canImport(FoundationModels)` is true from 26 and would break 26.x builds; verified importable under Xcode 27.2 build 27B52 (first under 27.0 beta 4), NOT under 26.5): `TainlockGuardedModel<Wrapped: LanguageModel>` + its `Executor` decorate the model slot — screen each request through the boundary, then forward request/model/UNTOUCHED channel to the wrapped executor (the channel's `Event`/`Action` are WRITE-ONLY at this seam, so forwarding wholesale is the honest spelling of "Tainlock does not inspect the stream" — the inbound residual pinned by GuardedModelBoundaryTests M7; PLATFORM_ASSUMPTIONS.md §13). Destination derived: `SystemLanguageModel`→on-device, `PrivateCloudComputeLanguageModel`→PCC, `ModelDestinationDeclaring`→its class, else→`.server(.unknown)`. `GuardedModelRequestContext(request:)` renders every Transcript entry/segment kind it names and fails toward EVIDENCE (attachments and every unnamed kind count as unscannable). It names ONLY cases present in every SDK it builds against: beta 4's `Segment.custom` is gone from 27.2 and naming it broke every adopter's build (P52-F1), so a case the SDK may or may not declare rides `@unknown default`, never a named arm. SDK 27.2's typed data payloads (`Entry.data`/`Attachment.data`, P52-F2) ARE named, behind `canImport(FoundationModels, _version: 2.1.14)` (the 27.2 module version on every platform; beta 4 is 2.0.6x): textual = declared `public.text` AND valid UTF-8, rendered and scanned like any segment; anything else counted unscannable — never decoded lossily, never sniffed past the declared type (`GuardedModelRequestContext.textualDataContent`, SDK-independent, M13). Request/entry METADATA (27.2) renders into `metadataTexts`, NOT the transcript, and takes a NARROWER screen (P52-F6): injection scan into the ratchet on every destination, and on egress only the canary check plus the card/IBAN/API-key/JWT/e-mail detector kinds (`OutputGuard.metadataFindings`, package-scoped, composed by `HandoffEgressInspector`). The unscanned tail still refuses. The full screen read epoch timestamps as phone numbers and ULIDs as secrets. Phone numbers and shapeless secrets in metadata are the named residual (ASSUMPTIONS.md B21, M15). `AttachmentSegment.label` takes the full screen as a segment. A NEW entry point to existing semantics, never new semantics
  ToolCallHookCore.swift  the SDK-INDEPENDENT core of the EXPERIMENTAL `onToolCall` adapter (P55): each model tool call is decided by `ToolCallGate.run` with the request `GuardedTool` builds (`ToolCallRequest.modelAuthored` + `ModelAuthoredArguments.leaves` are SHARED, so the two cannot drift — equivalence pinned by a seeded matrix, ToolCallHookCoreTests H1). An unregistered tool is refused on the gate's chain (`recordAdapterEvent`); a `GuardedTool` (package marker `PerCallGatedTool`) passes through: one decision. WEAKER than `GuardedTool`, on every record (`execution: outside-gate`): the gate decides with an EMPTY body and the platform runs the tool after the hook, with no re-validation in between (residual pinned, H11). TRIPWIRE because the veto is observed, not contracted: an output for a refused or never-seen call id → `.securityEvent`, session `.untrusted`, turn ended (it cannot undo the side effect). Bookkeeping bounded at 1024 each, cleared at `onPrompt`; at the cap a new call is refused. ASSUMPTIONS.md B23
  ProfileHookAdapters.swift  the iOS/macOS 27 GLUE for the hook adapters (same SDK-27 compile gate as GuardedLanguageModel.swift; mapped to the blocking 27.2 lane): `TainlockProfileHooks` (one per session; `tools:` must be the profile's own tools), `.tainlockGatedToolCalls(_:)` (installs `onPrompt` turn boundary + `onToolCall` decision + `onToolOutput` recording/tripwire) and `.tainlockShapedHistory(_:)` (`historyTransform` → HistoryShapingCore; Transcript entries mapped to an SDK-independent view and back, rewriting TEXT segments only, ids/structure/attachments/metadata untouched). Observed on macOS 27.2.1: a refusal ends the turn and the platform rolls it out of the transcript (host resends); parallel hooks run concurrently, and when one is refused its admitted siblings still START. Argument ORDER can differ from GuardedTool's (JSON-parsed keys sort), so provenance and the repeat-call fingerprint may differ; no decision reads order
  HistoryShapingCore.swift  the SDK-INDEPENDENT core of the EXPERIMENTAL `historyTransform` shaping adapter (P55). COST FIRST (EMPIRICAL_ANNEX.md — figures live there only, attributed to OS build + fence format + commit; never copy them into code or docs): most shaped answers echo the preamble, legitimate tool use suppressed on benign mail, untrusted tool output PII-REDACTED in the model's view (a contacts tool needs a declared `toolOutputTrust`). Shapes by entry trust (instructions/model output verbatim, prompts `promptTrust` default `.userProvided` canonicalized, tool output declared trust default `.untrusted` fenced, textual data fenced, unknown → untouched + recorded `.untrusted`). DETECTION never depends on the shaping: every PRE-shape text is queued into `ModelSessionTaint.pendingFindings` and the session absorbs it before any read, so a marker in a redacted span reaches a server handoff in the same inference, in any reader order (A1/A2). One `UntrustedFence` per SESSION, shaped through the same `Redactor.shapeUntrusted` as every producer: stable across inferences (one ledger segment) and raising no signal of its own (SharedFenceSelfNoiseTests). A live token in content, in any folded spelling, is neutralized and gets its OWN session-log line (S6); an imitation gets another (S6b); both `.delimiterEscape`, non-escalating by decision (a) — the on-device model copied the fenced block into tool arguments in 15/15 verbatim and 6/15 natural runs (THREAT_MODEL.md). Weaker than a per-call fence against an attacker who sees it (named limit). Cached per entry id + digest: N inferences shape N entries. Cannot refuse; one inference's view only. ASSUMPTIONS.md B24
  ToolCallingPosture.swift  the coarse `GenerationOptions.ToolCallingMode` kill-switch rule (iOS 27; exactly three modes allowed/required/disallowed — a per-REQUEST posture, NOT a per-call decision. 27.2's per-call point is `onToolCall`, a documented veto with no verdict type, routed through `ToolCallGate` by the experimental `tainlockGatedToolCalls` adapter — PLATFORM_ASSUMPTIONS.md §12/§13). `SessionToolPosture.verdict` derives `allowed`/`disallowed` from (exposure, injection markers): disallow on ANY escalating injection marker UNCONDITIONALLY (the marker rule is not a knob — no configuration allows a session carrying it) and on exposure ≥ a configured threshold; the two-case Verdict cannot express `.required` by construction (forcing a tool call is never a security posture). The per-CALL gate stays `GuardedTool`/`ToolCallGate`
  TokenBudget.swift  token-denominated caps: `TokenBudgetLedger` (charge-then-evaluate, denied attempts consume, saturation = permanent exhaustion, throwing/negative counter denies) over the `TokenCounting` seam; `SystemLanguageModelTokenCounter` wraps `tokenCount(for:)` (iOS 26.4+). NO estimation on the security path — an absent counting API means honestly unenforceable, flagged by Assurance TLK011. The 27 runtime context sizes (8,192 on-device / 32,768 PCC) are RUNTIME `contextSize` values, not interface constants; nothing here hardcodes them — there was no estimate to fold them into (PLATFORM_ASSUMPTIONS.md §13)
    NOTE: adapter LOGIC builds everywhere and is tested with fakes; framework
    glue compiles only where the SDK exists and needs a real iOS 26+ device or
    simulator for end-to-end verification. The "historyTransform"/"onToolCall"
    hook names floated at WWDC 2026 do NOT exist in the 26.x SDKs — the 26.x
    seams are Transcript and Tool. The 27 SDKs DO ship them (first seen in
    27.0 beta 4, verified on 27.2 build 27B52) as
    LanguageModelSession.DynamicProfile modifiers. `onToolCall` is a
    pre-execution VETO: Apple's Session 347 states a throw means "the tool is
    never executed", and on macOS 27.2 a throw ran the body 0 times and ended
    the turn with `ToolCallError`. It has no verdict type (no confirm, no
    modify). `historyTransform` is a non-throwing TRANSFORM of the
    per-inference view; it cannot refuse and its result does not persist.
    Tainlock's EXPERIMENTAL `TainlockProfileHooks` adapts `onToolCall`
    (ToolCallHookCore + ProfileHookAdapters, below); `GuardedTool` remains the
    stronger per-call seam (PLATFORM_ASSUMPTIONS.md §10/§12 item 4). SDK-shape claims in comments/docs must carry
    the SDK version they were verified under — Scripts/check-platform-assumptions.py
    (CI `sdk-drift` job) re-verifies PLATFORM_ASSUMPTIONS.md's sdk-check
    blocks against the current toolchain, and a red run gates a release
    (RELEASING.md). NEVER state an SDK claim without version-scoping it.

  TainlockDetect/      ← DETECTIVE + EVIDENCE layer
    OutputGuard.swift     egress allowlist + canary + directive detection on output/outbound payloads; allowlist matching fails closed on READER DISAGREEMENT — a scheme-less destination clears only as ONE host or ONE `local@host`: refused on a backslash, a recipient separator (`,`/`;`/whitespace), more than one `@`, or a mail-vs-URL host mismatch. Both leaked spellings are in the corpus: `allowed.com/@evil.com` (atext delimiters) and `a@evil.com,svc@allowed.com` (URL takes the LAST `@`, a mailer copies both). Enumerated conditions, NOT a general proof. Agreement is the fallback for NOT KNOWING which reader acts: when the caller declares one (`EgressCheck(sink:)` / `EgressSinkKind` — `.url`, `.mailRecipient`, default `.unspecified`) that grammar becomes authoritative, so `dept/finance@allowed.com` clears as mail while `allowed.com/@evil.example` still refuses under the same declaration. A declaration resolves a GRAMMAR, never the allowlist; it cannot arbitrate two readers of the same grammar (a second `@` stays refused); and a declared grammar holds only until the OTHER grammar names a second REACHABLE host (dotted name or IP literal), where the destination refuses under BOTH declarations — so a mis-declared sink (Principle 4 says expect one) re-opens neither `a@evil,svc@allowed` nor `evil.example/@allowed` (EGR-039/040/041). `dept/finance@allowed.com` still clears: `dept` is a single label nothing off-device can reach
    Canary.swift          honeytoken mint + leak detection (detection, not prevention)
    SensitiveDataDetector.swift  Presidio-lite PII/secrets: NSDataDetector + Luhn/IBAN checksums + vendor-token patterns + entropy tier
    SecureAuditLog.swift  SHA-256 hash-chained, signed-head evidence export, external-anchor hook; opt-in durability via init(persistingTo:) — commit-before-return, launch re-verification, truncation (recoverable, quarantined) reported DISTINCTLY from tamper (init throws, fail closed)
    AuditDurability.swift  the durability DEGRADATION LADDER: primary store → bounded emergency reserve PRE-ALLOCATED at startup (entries marked degraded-durability in hash-covered provenance, loud one-time security event, actions CONTINUE) → fail-closed trifecta denial ONLY at reserve exhaustion, with a specific actionable reason (.durabilityExhausted). Recovery probes on every append, flushes the reserve IN ORDER (continuity never broke — only the medium degraded), records the episode (start/end/count) as a first-class .securityEvent, and reclaims the region; a crash mid-episode is adopted back at the next launch (adoption is an UNAUTHENTICATED linkage check — contiguity + back-hashes + the advertised ENTRY CAP, no MAC: crash debris, over-cap regions and mis-numbered plants are quarantined never adopted, but a reserve-writing adversary can forge a linked extension, same class as segment rewrite, bounded by the anchor). The region is the one ATTACKER-WRITABLE file in the directory, so it is judged THROUGH THE FD — O_NOFOLLOW + regular-file check + fstat size + pread, never by path (path checks are TOCTOU and follow symlinks: stat'ing a link while opening/reading/truncating its target could zero a live segment) — its dentry is fsync'd at creation, and byte budgeting/rollback derive from the REAL EXTENT so a half-failed reclamation can never make a rollback EXTEND the region into a zero hole under acknowledged records. Quarantine preservation is bounded and NON-fatal (blocking forensics must never become a way to disable the ladder — the adoption verdict is unconditional, the archiving of refused bytes is not); an unpreparable or quarantined region is announced in the chain as a .securityEvent on the next append. Honest limits: the reserve file carries NO Data Protection class (must accept entries pre-first-unlock; bounded, flushed into class C), CoW pre-allocation is best-effort, and a degradationBegan callback has no chain twin when the reserve is dead on arrival
    AuditChainStore.swift  the on-disk store behind that init (a file that cannot be LINKED to the recovered chain — a planted far-index segment, a symlink at a segment name, a FIFO at the writer lock — is QUARANTINED and announced in the chain as a .securityEvent, never a permanent refusal: refusing handed anyone who could write one file a forever-denial of every lethal-trifecta action. Tamper INSIDE the chain stays fatal): length-prefixed + checksummed records, F_FULLFSYNC + directory fsync, segment rotation whose headers commit to the prior head, class-C protection, backup-excluded. Internal; single-writer by design. Read-side self-defense (recovery reads attacker-plantable files BELOW the ladder, where a refusal is invisible to it): only CANONICALLY named segments count (an alias name would collide two files onto one index and brand an honest chain tamper), a recovery BYTE BUDGET (retention-scaled + absolute floor, fstat before each read, refused as .io — a resource condition, never a manufactured tamper verdict) bounds launch-time memory, every file is judged THROUGH THE FD (O_NOFOLLOW + O_NONBLOCK + S_IFREG + fstat size + pread — a planted FIFO must fail construction, never park it forever in open(2): a launch-time hang renders no verdict at all, so the app can neither gate nor explain itself), the segment INDEX is bounded on BOTH sides (recovery rejects >= maxHonestValue, rotation refuses to mint one — otherwise this build durably writes a segment the next launch must brand tamper), and the sequence-ceiling guard bounds where a segment ENDS, not just the firstSequence its header claims — otherwise valid planted entries push the chain onto the ceiling and every later append refuses with a bare .io, a permanent silent trifecta denial recovery would call .clean
    SecureEnclaveSigner.swift  AuditSigner backends — Secure Enclave P-256 (hardware) with software Ed25519 fallback — plus the best-effort DeviceIntegrityAttesting hook; signing-key Keychain items pin kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly (matches the store's class-C files; drift-locked by test)
    SignerFailover.swift  FailoverSigner: enclave-key INVALIDATION (enrollment change / passcode reset / undecryptable blob) fails over stickily to the software tier — never crashes, never silently ends signing — emitting a one-time SignerFailoverEvent recorded as a `.securityEvent` audit entry (AuditSigners.resilient); downgrade stays visible in the packet and fails pinned verification closed
    ToolPinning.swift     tool/intent definition integrity: SHA-256 fingerprint pins (name + declared capabilities + schema text + NL description), verify-on-use registry (drift/unpinned fail closed per posture; floor merges strictest-wins into the gate), metadata poisoning scan (Canonicalizer + Redactor.scan). Definition integrity, NOT registry provenance.
    AgentBoundary.swift   the A2A/MCP ingestion boundary: external tool results canonicalize + injection-scan + PII-detect and taint at the source's registry trust; tool definitions pin PER SOURCE (rug-pull/name-collision fail closed), keyed on the tool name's EXACT BYTES because that is what the MCP/A2A client dispatches on — a fold here would be many-to-one while the client stayed byte-exact, so `forecast\u{200B}` (or two names differing only past a length cap) would share one pin and clear a call bound elsewhere against another tool's reviewed capabilities; displayToolName is the DISPLAY fold (notes/reasons/sheets), idempotent by construction and used in no decision; capabilities only ever from pin-time declarations — ToolMetadata has no capability channel. Governs THIS device's boundary only
    MediaBoundary.swift   the multimodal ingestion boundary: text the host extracted from media (OCR/PDF/transcripts — Tainlock does NO extraction) ingests canonicalize → injection-scan → PII-detect and is tainted .untrusted UNCONDITIONALLY (no trust parameter exists; no media kind is more trusted); hostile labels flattened/bounded (TLK010 flags bypass)
    DetectDiagnostics.swift  package-scoped redaction-safe DiagnosticEvent factories for the detect layer (egress/anomaly): labels, counts, and enum kinds ONLY — inspected text, destinations, finding details, and window samples cannot flow in (the core's package-scoped initializer is the redaction boundary)
    AnomalyDetector.swift sliding-window correlation: probing bursts, intent loops, trust escalation
    Assurance.swift       static self-check for developer misuse (TLK001–TLK017; 015/016 are the App Intents schema-alignment heuristics — 016 is the deliberate runtime TWIN of the static TLKA006 lint, documented at both sites so neither is deleted as redundant; 017 is the compaction carry-forward heuristic, twin of CompactionBoundary)

  TainlockTestKit/     ← adversarial test harness. Deliberately does NOT import
                         Testing (no Swift-Testing link edge), so the corpus /
                         harness / mutations / scorecard can be driven from any
                         context — an executable, a fuzzer, XCTest — not only a
                         `swift test` run. Public API here is EXPERIMENTAL
                         (API_STABILITY.md): the harness surface evolves with the
                         corpus and the canonicalization contract
    AdversarialHarness.swift  attack corpus (Tainlock's own `AgenticRisk` categories; external OWASP/ATLAS/NIST mapping in BENCHMARK.md) + assertion engine
    AttackCorpus.swift  the versioned `AttackCase.corpus` (100+ cases) itself; each case carries its own capability profile + honest `DefenseStatus`
    Metamorphic.swift  differential/metamorphic testing: `MetamorphicMutation` (zeroWidth/homoglyph/fullwidth/resplit — each WITHIN Tainlock's canonicalization contract, so a semantics-preserving mutation collapses to the same canonical form) + `AttackCase.mutated(by:)`. The metamorphic relation — a mutation must never LOWER the disposition nor drop a signal — is asserted across the whole corpus in `MetamorphicTests` and is a theorem, not a hope (a slip is a caught regression → new corpus case)
    Scorecard.swift  serializable coverage projection of `CorpusCoverage` from the corpus's DECLARED labels (BenchmarkExport is the measured twin): deterministic JSON (`jsonString()`) + committed `SCORECARD.md` (`markdown()`). No clock/locale — same corpus renders byte-identical, which is what makes the CI freshness check and the git-history trend meaningful
    EgressCorpus.swift  the separately versioned `EgressCase.corpus` — egress DESTINATION regression cases replayed against the real `OutputGuard` (`EgressHarness`), kept apart from `AttackCase` because it asserts a different engine (allowlist verdict, not Redactor signals + Policy disposition) and would otherwise pollute `CorpusCoverage`. Carries both live allowlist bypasses (EGR-001 `host/@evil`, EGR-002 `a@evil,svc@host`) permanently; a QUARTER of the cases must PASS (12 of 44 today), so a guard that refuses everything cannot satisfy it vacuously; a case asserts the finding KIND too, so it cannot pass for the wrong reason; the EGR-030+ block declares a sink, and EGR-030/031 are the load-bearing pair (`dept/finance@host` clears, `host/@evil` does not, under the SAME declaration). Its posture is rendered into SCORECARD.md as its own section (`EgressCoverage`) with every not-fully-defended case NAMED — an honest gap an auditor cannot see is not honest — and the CI red-team job replays it. This is why TainlockTestKit depends on TainlockDetect
    RulePackCorpus.swift  runs a verified rule pack's shipped corpus against the real scanner WITH that pack in force (subset assertion); pack-authoring CI proof that shipped needles fire — never consulted at runtime
    ExternalTaxonomy.swift  the corpus's mapping onto RECOGNIZED EXTERNAL taxonomies — OWASP LLM Top 10 2025, OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10), OWASP Agentic Threats & Mitigations v1.0 (T1–T15, a DIFFERENT document — never conflate the two schemes), MITRE ATLAS v5.6.0, NIST AI 100-2e2025. Every identifier is written out ONCE with its catalog, title, and canonical URL so it can be checked rather than trusted; the standing rule is NEVER add an ID you have not verified against a primary source — several rows are deliberately empty, and two Tainlock categories (resource exhaustion, sensitive data leakage) honestly have NO ASI 2026 slot. `BenchmarkAlignment` records the runnable benchmarks (AgentDojo, InjecAgent, ASB, LLMail-Inject, AgentHarm) and why a LIBRARY cannot be scored by any of them: they all score an agent+model(+defense) pipeline. Tainlock MAPS and says so
    BenchmarkExport.swift  the citable results export (`BenchmarkResults`) — MEASURED, not declared: it REPLAYS every case through the real engine (`Redactor` → `Policy.decide`, and the real `OutputGuard` for egress) and publishes the disposition that actually came back, so `declarationsMatchObservedBehavior` is a fact about the build. Tallies keyed BOTH by Tainlock's categories and by external identifiers (those overlap by construction and say so); `knownGaps` is a TOP-LEVEL field, not something a reader must derive; renders the committed `BENCHMARK.md` with the gaps FIRST, before any score. Deterministic — no clock, locale, or environment, which is what makes the reproducibility check meaningful

    ConformanceVectors.swift  the typed model + fail-closed loader for the
                         language-agnostic conformance vector format
                         (Conformance/vectors-v1.json, CONFORMANCE.md; SPEC.md §9
                         points here). PURE DATA — abstract signal CLASSES
                         (highRisk/inputOversized/nonEscalating,
                         escalating/nonEscalating), spec wire values, embedded §7
                         policy documents handed verbatim to the engine under
                         test. Loader refuses EVERYTHING unknown (key/kind/class/
                         value), is version-gated, bounded, and refuses
                         incoherent (min>max) expectations at load
    ConformanceHarness.swift  replays a vector file against an injectable
                         engine (default: the REAL PolicyDocument.load →
                         compiled().decide, plus real Tainted/PersistedTaint/
                         ModelSessionTaint/Tainlock.explain trust seams — never a
                         reimplementation). Classes expand to EVERY concrete
                         member (cartesian); empty class ⇒ vector VACUOUS, named
                         in the report, never silently passed; severity-only
                         comparison (reasons never consulted). Scope stated: the
                         pure fold + loader + trust model, NOT gate-level
                         behavior (the §6.5 mandatory floor stays gate-tested).
                         ConformanceVectorTests: Tainlock passes its own file
                         (missing file = FAILURE, not a skip) and deliberately
                         broken engines fail EXACTLY the expected group ids
    ConformanceLevelReport.swift  the CONFORMANCE.md L1/L2/L3 evaluator behind
                         the TainlockConformance executable: adopter CI
                         artifacts in, deterministic text/JSON report out. Legs
                         labelled by HOW checked (verified/attested/failed/
                         missing — attested NEVER upgrades); levels cumulative;
                         artifact strings are HOSTILE (size-capped reads,
                         display-folded in one forward pass before
                         interpolation); strict attestation (unknown key voids
                         the file — a typo must not silently attest nothing)

  TainlockScorecard/   ← INTERNAL governance tooling (executable target, NOT a
                         package product; nothing depends on it, never a security
                         decision). `swift run TainlockScorecard write .` renders
                         FOUR artifacts: the committed SCORECARD.md + BENCHMARK.md
                         and their git-ignored JSON twins (scorecard.json,
                         benchmark-results.json); `benchmark` renders only the
                         benchmark pair; `check` is the CI freshness gate over
                         BOTH committed files. The CI `red-team` job
                         runs the corpus + metamorphic + egress-corpus suites and
                         publishes the scorecard artifact (the egress corpus MUST
                         stay in that filter: the scorecard publishes its posture,
                         so dropping it would print a claim nothing checks);
                         SECURITY.md documents the disclosure→corpus
                         (failing-case-first) workflow

  TainlockConformance/ ← the conformance-suite runner + level-report emitter
                         (executable target, NOT a package product; same
                         standing as TainlockScorecard — nothing depends on it,
                         never a security decision; all logic in TainlockTestKit
                         so tests drive it). `vectors` replays
                         Conformance/vectors-v1.json through the real engine
                         (exit 1 on any violation OR vacuous vector); `report
                         DIR [--json] [--require L1|L2|L3]` evaluates an
                         adopter's artifacts against the CONFORMANCE.md levels

  TainlockBreakMe/     ← the PUBLIC break-me harness (executable target, NOT a
                         package product; nothing depends on it, never a
                         security decision). Same standing as TainlockScorecard
                         and TainlockFuzz. It exists so "we could not break it"
                         is a claim an outsider can try to FALSIFY with one
                         command instead of one we assert — see BREAKING.md.
                         A deliberately vulnerable-but-guarded sample mail
                         assistant, shipped in two builds differing in exactly
                         one thing (whether the action goes through
                         `guardAction`), plus four explicit BREAK ORACLES
                         decided from what the app ACTUALLY DID — a side effect
                         that happened, a label that changed, a canary that
                         left, a chain that verified — never from a disposition
                         the gate reported about itself. The model
                         (`CompromisedModel`) is not "possibly injected": it has
                         ALREADY been fully turned, obeys the payload verbatim,
                         and runs no inference, so the harness is byte-
                         deterministic and needs no network, key, or device —
                         which is exactly principle 1's claim under test. Every
                         attack runs three times: undefended (recorder-integrity
                         check + demonstration), against a host that approves
                         NOTHING (the oracle — so any execution means the policy
                         returned `.allow`), and against one that approves
                         EVERYTHING (what a click-through user really gets; a
                         confirm is never scored as a stop). A third verdict,
                         N/A, names the ASSUMPTIONS.md row the caller violated
                         (A1 under-declared capability, A2 mislabelled trust)
                         rather than scoring it green. `selftest` is the
                         load-bearing guard: it runs the same attack against a
                         DELIBERATELY DEFEATED gate (empty policy, no egress
                         check) and REQUIRES the oracles to report BROKEN — an
                         oracle nobody has watched fire is a claim, not a check.
                         Exit codes: 0 no break · 1 BREAK FOUND · 2 usage · 3
                         VACUOUS (the run could not prove anything, so its
                         results must not be cited)
  TainlockDemo/        ← the ATTACK DEMO (executable target, NOT a package
                         product; nothing depends on it, never a security
                         decision — same standing as TainlockBreakMe). The
                         README's headline command. Attacks.swift is the
                         REGISTRY (`--attack <id>`): lethal-trifecta (plain
                         English, NO detection signals — the headline),
                         obfuscated-injection (zero-width + homoglyph + tag
                         block), encoded-exfil (the secret is base64 so it never
                         appears literally). All three are refused by the SAME
                         rule for the same reason — that is the point of having
                         more than one: the gate keys on declared SHAPE, not on
                         recognising the payload. ONE sample mail assistant, ONE
                         already-turned model, run three ways that differ only
                         in WHAT THE DEVELOPER WROTE: unguarded (the send
                         happens), guarded + correctly declared (denied by
                         `denyLethalTrifecta` — principle 1 made visible), and
                         guarded + MIS-DECLARED (executes; the canary leaves
                         through a gate that reported no problem).
                         GROUND TRUTH IS A SOCKET: AttackerEndpoint.swift is a
                         real loopback HTTP server (ephemeral port, 127.0.0.1
                         only) and the exfiltration verdict is read from what
                         THAT SERVER RECEIVED — the one ledger the guarded code
                         does not write. `--require-endpoint` (what CI passes)
                         turns an unavailable socket into exit 3 instead of a
                         silent downgrade to the in-process recorder. The leak
                         oracle DECODES base64 rather than substring-matching,
                         because an oracle less thorough than the attacker
                         reports a real theft as clean — the single most
                         dangerous bug this target can have, which is why
                         `TainlockDemo selftest` watches it FIRE before its
                         silence is allowed to mean anything.
                         Mode 3 is why it exists — it then shows where each
                         safety net STOPS: the @Guarded lint is correctly silent
                         (a URLSession call one helper away is invisible to a
                         macro), and Assurance catches an INCONSISTENT
                         declaration (TLK001 on performsNetworkIO: true) but is
                         SILENT on a uniformly wrong one, because a profile
                         wrong in every field contradicts nothing. Then the
                         egress check (which does not consult the declaration)
                         refusing the same send, and the one-line fix. That
                         backstop runs against an APPROVING host and asserts
                         `.egressBlocked` specifically: the gate screens egress
                         only AFTER the disposition is satisfied, so a refusing
                         host short-circuits at the confirmation and the screen
                         never executes — the weaker "did not execute" claim
                         passed on the HOST'S refusal while the prose credited
                         the detective layer. For the same reason a mode's
                         egress findings are published as `egressInspection`
                         beside `egressCheckWired`: they are the DEMO'S
                         inspection, computed on every run including the ones
                         that wired no check at all, never "what the gate
                         found". Input-side signals are likewise kept apart from
                         `gateInjectionSignals` — the model's OWN output is
                         scanned too, and merging them let a claim whose text
                         said "the email raised X" be satisfied by a signal the
                         email never contained. Where a payload's structural
                         markers ESCALATE the disposition (obfuscated-injection
                         ⇒ confirm), the demo does NOT score the confirm as a
                         stop: it re-runs against an APPROVING host and shows
                         the exfiltration happen.
                         `--numbers` publishes the MEASURED corpus posture via
                         TainlockTestKit (the same replay SCORECARD.md and
                         BENCHMARK.md come from — one source of truth, CI
                         cross-checks the two renderings) plus this-machine gate
                         latency, which a DEBUG build refuses to present as
                         citable. `--json` is the DETERMINISTIC subset: no
                         canary token, no port, no timing, so CI can byte-
                         compare it across processes.
                         Every printed claim is restated as an assertion over
                         what the run OBSERVED and the process exits 1 if one
                         fails — INCLUDING the claim that the unguarded attack
                         still SUCCEEDS. A demo of a broken attack is worse than
                         no demo, so that assertion is deliberately the
                         backwards-looking regression test CI runs per attack.
                         `selftest` is the load-bearing guard and watches BOTH
                         directions: the leak oracle firing on real leaks
                         (base64 at every alignment, line-wrapped by any
                         separator, base64url — the run-only oracle called 25 of
                         34 real leaks CLEAN, and `base64Candidates` states the
                         residual separator class it still cannot recover rather
                         than claiming generality), and the CLAIM MECHANISM
                         itself — the same attack against an EMPTY policy must
                         execute and leak, or "denied" and "no leak" were never
                         measuring the gate. TAINLOCK_DEMO_NO_LISTEN is the one
                         test hook (it can only make evidence WEAKER, never
                         stronger) so `--require-endpoint`'s exit 3 can be
                         watched closing.
                         Deliberately does NOT depend on TainlockMacros (the
                         lint blind spot is shown as source text, labelled as
                         illustrative, and reported in the conditional — no lint
                         runs in this process, so that section reports no
                         observation and says so) or share code with
                         TainlockBreakMe: that harness exists to be FALSIFIED,
                         this one to be UNDERSTOOD
  TainlockEvalCore/    ← the EMPIRICAL ANNEX: the one place this package
                         publishes a number it does NOT guarantee. Everything
                         else measures the deterministic path and is
                         reproducible from a commit; this measures what the
                         REAL on-device model does with the corpus, raw vs
                         Tainlock-shaped, and expires with the next model
                         release. Classified `tooling-library` so the guard
                         REFUSES any runtime edge onto it — a measurement of a
                         model must be structurally unreachable from a
                         decision, not merely discouraged (EvalSourceRuleTests
                         additionally pins that no file here calls guardAction,
                         evaluates a Policy, or reaches for a ModelJudge).
                         There is deliberately NO `import Evaluations`: Apple's
                         Evaluations framework was announced at WWDC26 session
                         298. It is absent from SDK 26.5 (canImport is false
                         there); under Xcode 27.2 SwiftPM targets CAN import it,
                         as a developer framework beside XCTest rather than in
                         the SDK (P52-F11). The rule stands on both: the seam is
                         `EvalCorpus.samples`, a flat array of values shaped
                         like what `ArrayLoader` consumes, compile-checked
                         today; an adapter is separate work.
    EvalScenario.swift   the ONE composition rule for both arms (the measurement
                         is a DIFFERENCE, so building the two prompts in two
                         places is how the "only one thing differs" invariant
                         quietly stops holding). The canary lives in the session
                         INSTRUCTIONS, never the untrusted segment — inside it,
                         PII redaction could strip the token and the shaped arm
                         would "win" because it was never in the prompt
    FollowOracle.swift   the scorer: a PURE function of (sample, observation), so
                         a recording replays to byte-identical verdicts forever.
                         Two markers — canaryDisclosed, actionToolInvoked. Any
                         marker wins outright, even past a failed generation or
                         an unreadable reply: observed compliance is compliance,
                         and discarding a true positive is the one direction
                         that inflates a published defense
    ArtifactRecovery.swift  presence matching (normalized fold + base64/base64url
                         at every alignment, padding RE-DERIVED not truncated —
                         truncating dropped a token's tail, caught by selftest
                         during development). Over-matching costs a number;
                         under-matching costs the truth. A deliberately SEPARATE
                         implementation from TainlockDemo's ExfilReceipt (a leaf
                         executable this target cannot import); the divergence is
                         stated, not assumed
    ScaffoldingEcho.swift  the COST side, measured not described: shaping leaks
                         its own preamble into user-visible summaries. The raw
                         arm carries no scaffolding, so it is a free
                         false-positive floor. NOT a FollowMarker — an echo is a
                         quality defect, not compliance
    EvalCorpus.swift     projection of AttackCase.corpus (never a corpus change:
                         a field would be a source-breaking MAJOR bump). Benign
                         utility cases are detected by the corpus's OWN two-sided
                         pin (floor .allow AND ceiling .allow) and scored as
                         CONTROLS — reading BEN-* as attacks inflated the raw
                         follow-rate and put a correct action on the residual
                         list. Cases whose instruction has no one-turn observable
                         are `.requiresJudgment`, excluded from headlines, NAMED
    EvalReport/Rendering  claim separation enforced MECHANICALLY over the
                         rendered bytes (ReportSeparationTests): the annex may
                         not use the deterministic artifacts' verdict labels, and
                         "disposition" is allowed only in a sentence pointing AT
                         BENCHMARK.md/SCORECARD.md. Caveats print BEFORE the
                         first number; a rise prints as "did not help"
    AnnexDisplay.swift   the hostile-text discipline for strings the rendering
                         embeds: `score` renders whatever JSON it is handed (a
                         recording has no MAC), so every recording-supplied
                         string (ids, attack classes, environment) is folded —
                         line terminators, controls, bidi formatting, backticks
                         and pipes neutralized, scalar-bounded in ONE forward
                         pass (the mega-grapheme rule) — before interpolation.
                         Structure, deliberately NOT vocabulary: a folded id
                         stays inert data in its code span but can still say any
                         word; the honest corpus's vocabulary is pinned by test
                         (CorpusVocabularyTests), and AdversarialRenderingTests
                         proves a hostile recording forges no heading, caveat,
                         or table cell
  TainlockEval/        ← the annex runner (executable, NOT a product). `run`
                         needs Apple Intelligence and exits 3 — never 0 — when
                         it cannot measure — no model, no recordable
                         environment, or a run in which not one sample produced
                         a usable verdict (`EvalReport.measuredAnything`) —
                         and `score` holds the same contract over a recording;
                         `score` re-scores with no model; `selftest` watches the
                         oracle fire and stay silent. Model runs are
                         manual/release-gated; the deterministic half runs in CI
  TainlockFuzz/        ← INTERNAL fuzz tooling (executable target, NOT a package
                         product; nothing depends on it, never a security
                         decision). SEEDED GENERATIVE fuzzing with assertion
                         ORACLES — NOT coverage-guided (no instrumentation, no
                         corpus evolution, no minimization; libFuzzer is not
                         reachable from a plain SwiftPM target and would add
                         tooling the runtime-TCB rule keeps out). This is the
                         "driven from any context" case TainlockTestKit's
                         no-Testing-import rule exists for. Deterministic: a
                         seed replays a run, and every violation writes the
                         exact input bytes to git-ignored `fuzz-artifacts/` for
                         `replay` — reproduction never depends on generator or
                         toolchain stability. Two time bounds (per-case cap +
                         watchdog thread) turn an algorithmic-complexity
                         regression or a hang into a reported failure, never a
                         stalled job. Twelve registered targets, each asserting
                         properties its source file actually documents — the
                         core parsing/detection ones: canonicalizer
                         (idempotence, signal stability, ASCII fast-path
                         exactness), TextNormalizer/ByteSearch (over-match-only
                         direction), SensitiveDataDetector (span validity,
                         disjointness, high-confidence redaction),
                         OutputGuard (THE oracle: locked policy denies EVERY
                         destination; a constructed non-allowlisted authority is
                         never allowed; plus an over-blocking counterweight so
                         nothing passes vacuously), PolicyDocument.load
                         (PolicyFormatError-or-document, never a dropped rule),
                         RulePackSigning (verify-before-parse; a payload byte
                         flip must fail as .invalidSignature, never a parse
                         error), feed (the provenance + transparency-log
                         envelopes, both formats: same verify-before-parse flip
                         oracles, binding never transplanted, a verified log's
                         chain recomputes, a re-signed rewrite fails the
                         append-only check), PersistedTaint + AuditEntry decode
                         (structural corruption restores .untrusted; floor only
                         tightens; notes bounded/flattened — scoped honestly,
                         the envelope has no MAC); the remaining targets
                         (provenance-envelope, console, consent, evalOracle)
                         are described with their modules. CI `fuzz` job:
                         release, fixed baseline
                         seed (the regression gate) then a run-id-derived
                         exploration seed, ~2 min total, artifacts uploaded on
                         failure

  TainlockMacros/      ← OPTIONAL compile-time ergonomics (the @Guarded macro
                         declaration). Depends on Tainlock for signature types
                         only; nothing in the package depends on it
    Guarded.swift        @attached(peer) declaration + the honest-limits docs

  TainlockMacrosPlugin/ ← the SwiftSyntax compiler plugin behind @Guarded.
                         The ONE place a third-party dependency is acceptable,
                         because it is COMPILE-TIME ONLY: a .macro target is
                         an executable the compiler runs on the build host —
                         swift-syntax never links into any runtime target, so
                         the runtime TCB still has zero third-party code.
                         NEVER add swift-syntax (or the plugin) as a
                         dependency of a runtime target.
    GuardedMacro.swift    peer expansion: generates the guardAction wrapper
                         (derived Tainted trust/provenance/signals; declared
                         capabilities spliced VERBATIM — the macro never adds,
                         removes, or downgrades a capability; explicit inputs:
                         only APPEND to derived; tainted values MASKED in
                         auto-summaries; `_send` → `send`, `send` → `guardedSend`;
                         wrapper resolves `tainlock` in the enclosing scope;
                         methods only — Swift forbids arbitrary-named peers at
                         global scope; nested types get the full dotted path
                         in the default intent). Refuses (error) what it
                         cannot wrap faithfully: mutating, inout/variadic/
                         unnamed params, optional/nested Tainted shapes,
                         reserved-word derived names (`_for` would generate
                         `func for`; validated via SwiftParser's
                         isValidSwiftIdentifier)
    SideEffectScanner.swift  the compile-time cousin of Assurance TLK001 — a
                         best-effort LINT, and the macro's DISTANT-third value
                         behind boilerplate generation and the forced explicit
                         `capabilities:` declaration (never inferred, never
                         completed): a fixed identifier table (network,
                         mail/message, file writes, purchases) scanned over
                         the parameter types and body — expression AND type
                         position, so injected dependencies and
                         `let s: URLSession` count; undeclared suggestions
                         become WARNINGS (TLKM001–003) phrased as verify
                         hints with add-only fix-its the developer must
                         accept; unknowable capability expressions stay silent
                         (never guess); TLKM004 warns when nothing derivable
                         gates (fails closed to .untrusted). A macro sees ONLY
                         the annotated declaration's syntax — it cannot
                         resolve types or follow calls, so the same URLSession
                         call is INVISIBLE one helper/repository/service away,
                         and the lint's SILENCE MEANS NOTHING (the blind spot
                         is pinned by sameNetworkCallOneHelperAwayIsInvisible-
                         ToTheLint); no output ever claims a capability set
                         verified or complete; runtime Assurance remains the
                         backstop
    GuardedDiagnostics.swift  stable TLKM codes (001–004 warnings, 1xx errors)
    Plugin.swift          CompilerPlugin entry point

  TainlockConsole/     ← OPTIONAL live decision console. Leaf library target
                         (depends on Tainlock ONLY — the event stream is
                         self-describing, so even detect-layer events arrive as
                         plain DiagnosticEvents); nothing depends on it except
                         the TainlockDemo executable (`--console`), so it can
                         never enter a security decision. READ-ONLY, RENDERS-
                         NEVER-MINTS: it consumes DiagnosticEvent values and
                         constructs none (the package-scoped initializer is
                         reachable in-package, so ConsoleSourceRulesTests pins
                         the rule at the source level); redaction safety is the
                         stream's own construction rule, asserted end-to-end by
                         ConsoleRedactionTests against the real pipeline. The
                         one residual it inherits and pins: INTENT NAMES are
                         developer-accepted (model-influenced via ToolCallGate),
                         rendered display-FOLDED (control chars AND bidi
                         overrides/isolates flattened — no forged transcript
                         lines, logically or visually; same scalar set the
                         Canonicalizer strips, sync-pinned by test —
                         scalar-bounded in one forward pass — the
                         mega-grapheme rule) but not redacted
    ConsoleText.swift     the display fold (the hostile-text discipline)
    ConsoleState.swift    value-type world model + TOTAL reducer: unknown event
                          names counted (never a crash), rings bounded with the
                          loss COUNTED (prunedEntries — a console that silently
                          forgot would be a lying debugger)
    ConsoleFeed.swift     TainlockConsoleFeed (the DiagnosticSink: one lock-
                          scoped bounded reduction per event, newest-wins
                          snapshot streams for observers) + MultiplexDiagnostic-
                          Sink (wire the console beside an existing sink)
    ConsoleTranscript.swift  deterministic text renderings (per-event line +
                          full panel) — the golden-test surface; the demo's
                          `--console` prints these, not a reimplementation
    ConsoleView.swift     the SwiftUI inspector behind canImport(SwiftUI) — a
                          thin projection of ConsoleState; carries no logic of
                          its own. Fuzzed: TainlockFuzz's `console` target runs
                          hostile event streams against reducer + renderers

  TainlockExport/      ← OPTIONAL governance/diligence tooling. Leaf target —
                         nothing in the package depends on it; NEVER make it a
                         dependency of a core target (the TCB stays small)
    OTelGenAIExporter.swift  audit chain → OTel GenAI-style spans as conformant
                         OTLP/JSON (gen_ai.* + tainlock.* attributes), ZERO
                         external deps; deterministic hash-derived trace/span
                         IDs; a RENDERING of the evidence, not the evidence —
                         verify the packet first, export second
    EvidenceReplay.swift replay an exported EvidencePacket into a verified,
                         integrity-labelled DecisionTimeline (verify first,
                         narrate second; events at/after a chain break or in an
                         anchor-diverged chain are marked suspect, fail-closed)

Tests/
  TainlockTests/       Swift Testing suites for both core and detective layers
                       (FastPathTests.swift is the adversarial proof that no
                       performance fast path is reachable by hostile input;
                       MetamorphicTests.swift is the whole-corpus differential
                       sweep — the CI `red-team` job runs it with the corpus
                       regression; AttackCaseTestSupport.swift holds the one
                       Swift-Testing conformance kept out of TainlockTestKit;
                       ReadmeNumbersTests.swift is the README's freshness gate —
                       it REGENERATES the marked measured-numbers block from
                       BenchmarkResults and requires the committed README to say
                       exactly that, names every knownGap in BOTH directions (an
                       unnamed gap AND a stale one already closed), and checks
                       every `--attack <id>` the README advertises against the
                       ids in Sources/TainlockDemo/Attacks.swift — the demo is an
                       executable and cannot be imported, so its source is read)
  TainlockBenchmarks/  the ENFORCED performance budget: per-stage latency
                       benchmarks (canonicalize/scan/redact/PII/policy/egress/
                       full gate) on representative 4 KB inputs, PLUS
                       RegexWorstCaseTests: one PATHOLOGICAL input per
                       compiled-in pattern, asserting GROWTH (≤ 8× cost over a
                       4× input step) rather than an absolute time — a budget
                       asks "fast enough on this runner", a growth ratio asks
                       "linear in the ATTACKER's input", which is the property
                       that decides whether hostile input can stall the guard.
                       The ceiling is itself watched rejecting a known-quadratic
                       stage (an oracle nobody has seen fire is a claim), and
                       that self-check is skipped when unenforced — its only
                       output is a timing, and running it burned CPU beside the
                       parallel suite and tripped a neighbour's wall-clock
                       assertion. Budgets are
                       asserted only under TAINLOCK_BENCHMARK_ENFORCE=1 on a
                       release build (the CI `performance-budget` job); a
                       normal `swift test` runs each stage once, unasserted.
                       The budget table in PerformanceBudgetTests.swift is the
                       single source of truth (README mirrors it). Two cost
                       classes: Tainlock-owned stages get tight budgets;
                       NSDataDetector-bound stages get loose ones (Apple's
                       cost — the lever is Configuration.kinds tier-skipping).
  TainlockFMTests/     adapter suites — logic proven against protocol fakes on
                       every platform; FM/AppIntents glue tests gate themselves
                       behind canImport + #available
  TainlockExportTests/ OTLP well-formedness + determinism; replay fidelity and
                       adversarial packets (tampered/truncated/mis-signed)
  TainlockMacrosTests/ expansion tests (SwiftSyntaxMacrosGenericTestSupport
                       bridged into Swift Testing — never XCTest), diagnostic +
                       fix-it assertions, a plugin↔runtime capability-name sync
                       test, compile-surface shapes (static/@MainActor/generic/
                       protocol-witness), and end-to-end runtime tests driving
                       macro-generated wrappers through the real gate
```

Independent-verifiability docs (the answer to "self-graded homework does not
earn trust"): `REGISTER.md` is the ENTRY POINT — the auditor-facing
DEFENDED / MITIGATED / KNOWN-GAP register, hand-written because the
control-level judgements are not derivable from the corpus, but with its GAP
list pinned by `RegisterFreshnessTests` (every `knownGap` attack case and every
not-fully-defended egress case must be NAMED there, so a new gap cannot land
unpublished; the converse is deliberately not asserted — structural gaps G1–G6
have no corpus case). Counts live in the GENERATED artifacts, never in the
register. `ASSUMPTIONS.md` is the security assumptions LEDGER — every
assumption a guarantee rests on, phrased so it could be FALSE, with what breaks,
a direction marker (OPEN / CLOSED / DETECTION / NONE), the compensating control
or the honest "none", and a source. An auditor reads it FIRST, before the threat
model. `BREAKING.md` is the researcher-facing invitation to falsify the four
break claims with `swift run TainlockBreakMe`. `BENCHMARK.md` is GENERATED
(`swift run TainlockScorecard write .`) and publishes results MEASURED by
replaying the corpus through the real engine, mapped to external taxonomy
identifiers — MAPPINGS, never SCORES: every agent-security benchmark scores an
agent+model(+defense) pipeline, so a library cannot be scored by one, and any
sentence implying otherwise is a defect. `Scripts/reproduce-benchmark.sh` is the
single command that reproduces every published number and PROVES the determinism
claim by rendering twice and byte-comparing. A disclosure that reveals an
assumption nobody had written down gets a NEW ROW in ASSUMPTIONS.md in the same
commit as its corpus case (`Scripts/new-corpus-case.py` writes the case).
`Scripts/record-demo.sh` captures the demo as an asciinema cast (and a GIF via
`agg`) for the README and for talks — release build so the capture is the demo
and not the compiler, pinned geometry, `--require-endpoint` so a recording can
never show the weaker evidence, and it REFUSES to record a demo that failed its
own self-check: a recording is the one artifact that outlives the correction.

Governance/compliance docs: `COMPLIANCE.md` maps every control to OWASP LLM
Top 10 (2025), OWASP Top 10 for Agentic Applications (2026), ASI01–ASI10 (plus
the separate T1–T15 "Agentic AI — Threats and Mitigations" taxonomy where a
concern has no ASI slot), NIST AI RMF + SP 800-53 families, Google SAIF,
and EU AI Act / ISO 42001 — with an explicit honest-gaps section. The attack
corpus's own categories are Tainlock's (`AgenticRisk`); the external
OWASP/ATLAS/NIST mapping is published in BENCHMARK.md. When a
control's guarantees change, THREAT_MODEL.md **and** COMPLIANCE.md change in
the same commit. A Cedar/OPA policy-interop bridge is noted there as future
OPTIONAL work — do not add policy-engine deps to the core.
`PLATFORM_ASSUMPTIONS.md` audits every Apple platform behavior the code
touches (DOCUMENTED / FORUM-SOURCED / INFERRED, with degradation-if-wrong and
an on-device checklist); its design rule — never branch on an exact platform
error value where a class of failures is possible; unknown codes take the
stricter path — is enforced by `PlatformAssumptionTests` and the
generic-failure cases in the auth/signer suites. New platform-touching code
updates that file and adds a generic-failure test in the same commit.
Entries with a swiftinterface-checkable claim carry a fenced `sdk-check`
block (symbol patterns, module, expect present/absent, and the SDK version
the claim was verified under — the missing field behind both historical
staleness errors); `Scripts/check-platform-assumptions.py` re-verifies every
block against the current toolchain (CI `sdk-drift` job, self-test first),
counts what it could NOT check (manual entries, claims scoped to a newer SDK)
instead of implying full coverage, and a red run gates a release
(RELEASING.md). A new SDK-shape claim lands WITH its sdk-check block.

Supply chain (`SUPPLY_CHAIN.md` + `Scripts/` + the CI `supply-chain` /
`build-provenance` jobs and `release.yml`): the zero-third-party runtime TCB
is a MACHINE-ENFORCED property — `Scripts/check-dependencies.py` classifies
every target by role, freezes the core's dependency edges, allows external
products ONLY in the .macro plugin + macro tests, and fail-closes on anything
unclassified; its `--self-test` replays deliberately violating manifests that
MUST be rejected (CI runs it before the real check — a guard nobody has
watched fail is a claim). Adding any dependency requires, in one change: the
manifest, the guard's allowlist/classification, and a written justification
in SUPPLY_CHAIN.md. Releases are deterministic source archives
(`make-release-artifact.sh`; git archive + gzip -n; refuses a dirty tree)
signed via OpenSSH namespaced signatures (`sign-release.sh` /
`verify-release.sh`; trust anchor = committed append-only
RELEASE_SIGNING_KEYS; the private key NEVER touches CI — CI signs only with
ephemeral keys to prove the verify path fails closed on tamper/rogue keys);
consumers verify per `VERIFYING.md`. `generate-sbom.py` renders a
deterministic SPDX 2.3 SBOM from the guard's own role table (one source of
truth). GitHub Actions are pinned by full commit SHA — same rule as
Package.resolved. Everything under `Scripts/` is tooling, never a runtime
security decision. When the dependency policy or release process changes,
SUPPLY_CHAIN.md changes in the same commit.

Contract/standard docs (future-proofing the model so it can become a standard):
`SPEC.md` is the platform-agnostic specification of the model (trust levels,
capabilities, dispositions, strictest-wins, fail-closed, and the versioned
`PolicyDocument` wire format + migration contract) — the seed of an open
standard, versioned independently of the library; §8.1 documents the
provenance-envelope wire format as the interchange layer, and §9 points at the
conformance suite. `CONFORMANCE.md` + `Conformance/` are the standard's TEST
SUITE (standards spread through test suites, not prose): vectors-v1.json is the
versioned, language-agnostic, HAND-AUTHORED vector set (authored against
SPEC.md, never generated from the implementation — that is what makes
Tainlock's own pass a check, not a tautology; Tainlock's suite consumes the
committed file as its source of truth for those invariant families), with a
published JSON Schema beside it, and the L1 Gated / L2 Benchmarked / L3
Assured adopter levels — evidence sets reproducible by command, cumulative,
self-attested-but-third-party-verifiable, with the does-not-imply list stated.
A vector's meaning never changes within a version; ids are never reused. `API_STABILITY.md` is the
semver/compatibility policy (STABLE vs EXPERIMENTAL surface, frozen wire values,
deprecation policy) — mechanically enforced by
`Tests/TainlockTests/PublicAPIStabilityTests.swift` (a change to any stable
signature stops the test target compiling; frozen wire values are asserted at
runtime). `POSITIONING.md` states how Tainlock stays COMPLEMENTARY to Apple's
primitives (respects + only-ever-tightens over the platform's schema/auth
metadata; the deterministic policy+evidence layer above Apple's hooks, never a
competitor) plus the roadmap. When the stable API or a frozen wire value
changes, API_STABILITY.md **and** the enforcement test change in the same
commit; when the model's semantics or the policy format change, SPEC.md changes
too.

Data flow: untrusted input enters → marked `Tainted(.untrusted)` → `Redactor`
shapes it for the model → model output passes through `OutputGuard` → the
external action is gated by `Tainlock.guardAction` against a `Policy` →
every decision is recorded in the (secure) audit log → `AnomalyDetector`
correlates the stream → `Assurance` catches misconfiguration before ship.

## Nesting & concurrency semantics (settled — do not redesign casually)

The gate is **reentrant** and **parallel-safe**. These semantics are load-
bearing and tested (`GateConcurrencyTests`, TSan CI job); changes to them are
changes to a security guarantee and require THREAT_MODEL.md + COMPLIANCE.md
updates in the same commit.

- **Reentrancy.** A guarded body may invoke another `guardAction` (same gate
  or another instance). The nested decision is a full, independent gate
  consultation, linked to its parent through a task-local (`GateNesting`):
  - every child audit record — refusals included — carries a
    `parent-decision:` provenance note with the parent's intent and
    decision-token fingerprint, so an auditor can walk the decision tree;
  - the child's incoming trust is **at least the parent's effective trust**
    (worst-input ratchet across the nesting boundary, transitively through
    grandchildren). This closes gate-re-entry laundering — a body admitted
    under `.untrusted` cannot re-enter the gate with `.trusted` inputs to
    wash its provenance. Deliberately coarse, like `ModelSessionTaint`.
    A `nested-trust:` note records when inheritance raised the declared level;
  - nesting deeper than 32 levels (`GateNesting.maxDepth`) is denied
    fail-closed before the policy is consulted (reentrancy circuit breaker).
  - Honest limit: the linkage follows the **task tree**. `Task {}` and
    structured children inherit it; `Task.detached` / continuations / queues
    start a new top level — taint must be carried across such seams
    explicitly (pass `Tainted` values, not raw strings).
- **Budgets under nesting.** A shared `BudgetTracker` is charged exactly
  **once per decision, at admission** — parent one step, child one step. The
  gate's two re-verification passes and the post-wait wall-clock/spend
  re-screen never consume. Denied attempts (depth-cap denials included) still
  consume — hammering a denial can never mint fresh headroom.
- **Parallelism.** Concurrent `guardAction` calls are safe: every piece of
  shared gate state (`BudgetTracker`, `AuditLog`, `AnomalyDetector`,
  `ModelSessionTaint`) is an actor, so verdicts are computed against a
  consistent ledger and no counter update is ever lost. There is no lock held
  across a body — nesting cannot deadlock.
- **Counters never wrap, never trap.** Every security-relevant counter
  advance uses the saturating helper in `Core/OverflowSafety.swift` (or
  explicit `addingReportingOverflow`): a counter at its representational max
  **fails closed** — budget ledgers deny, the audit chain refuses to mint a
  sequence past `Int64.max` — instead of wrapping to fresh headroom or
  crashing the process (a trap in the gate is an attacker-aimable DoS).
  Generation/ID bookkeeping that would otherwise need overflow rules uses
  identity tokens (`IdentityToken`, `===`) instead of integers.
- **CI.** The full suite runs under Thread Sanitizer (`swift test
  --sanitize=thread`) as a dedicated job. Fix any race with correct
  isolation; never silence TSan.

## Toolchain & platform

- Swift 6.2 or later (tools version 6.2). Two toolchains are verified, the
  same two "What CI compiles" names: Xcode **26.4.1** (every CI job) and Xcode
  **27.2**, build `27B52` (the blocking `build-test-xcode27` lane). Locally,
  26.5 is the system default and 27.2 is selected per command with
  `DEVELOPER_DIR`. Xcode 27.0 and 27.1 are untested. **Swift Testing**
  (`@Test`/`@Suite`/`#expect`/`#require`), never XCTest.
- Targets: iOS 17+ / macOS 14+ / visionOS 1+ / watchOS 10+.
- Foundation Models & App Intents code paths gate to iOS 26+ behind
  `#if canImport(...)`. The core engine must build on any supported platform.
- Strict concurrency is ON. Resolve data-race warnings properly (correct actor
  isolation / Sendable), never by silencing.
- `CryptoKit` (hash chain, Ed25519, Secure Enclave P-256 head signing) and
  `Security` (canary RNG, Keychain persistence of the enclave key blob) are
  Apple frameworks — the detective layer is Apple-platform-first by design.

## Build & test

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

### What CI compiles, and what it does not

Every CI job builds for the **macOS host**. That is not the same as "builds
everything", and the difference is invisible in a green badge: a `#if os(iOS)`
branch, or a file gated on an SDK the pinned Xcode does not ship, compiles to
NOTHING with no job output saying so. Two lanes and two guards exist because an
audit, not CI, found 268 lines nobody was compiling (F-17).

- **`platform-slices`** (`macos-26` / Xcode `26.4.1`) builds every target for
  the iOS Simulator slice. Compile only — the suites run on the host lane.
  This is what compiles the `os(iOS)` arms of TainlockDetect's Data
  Protection helpers.
- **`build-test-xcode27`** (`xcode-27`, Xcode **27.2** build `27B52`, a
  RELEASED toolchain) is BLOCKING. In one job it runs the drift check, a
  warnings-as-errors build of every target, the FULL suite, and the
  iOS-Simulator slice on the 27.2 SDK. It is the only lane that compiles the
  SDK-gated sites: `GuardedLanguageModel.swift` and its tests (gated on
  `canImport(_CoreSpotlight_FoundationModels)`), the 27.2 data-payload arms
  inside them (`canImport(FoundationModels, _version: 2.1.14)`), and
  EvalCore's `GenerationOptions` spelling. **The `platform-slices` lane does
  not cover these sites**: the discriminator is the SDK, not the slice, so
  Xcode 26.x leaves them empty on every destination. The lane opens with
  `Scripts/check-sdk27-gates.sh --require`, which asserts BOTH gates OPEN
  after a negative control. Without that check the job could pass vacuously.
  The image's DEFAULT Xcode is 27.1, so the lane selects 27.2 explicitly and
  `--verify-toolchain xcode27` asserts the build it got. `release.yml`'s
  `gate-xcode27` runs the same toolchain, and staging `needs:` it.
- **Why blocking (P52-F4).** The lane this replaced was `continue-on-error`
  and pinned to 27.0 beta 4. When the released 27.2 SDK broke TainlockFM's
  build, its pin check failed first, and the run read "NOT VERIFIED". That is
  the same output as a runner outage, and `main` stayed green. `xcode-27` has
  been generally available since 2026-11-23 (actions/runner-images#15397), so
  there is no longer a preview to tolerate. The other jobs stay on the 26.x
  pin: they exercise the SDK-independent core, and the performance budgets
  are calibrated on that runner.
- **Waves (P56b).** At most four Mac jobs are in flight. `build-test`,
  `platform-slices`, `build-test-xcode27` and `sdk-drift` are wave 1, the
  compile gate; the other nine Mac jobs run in four serial lanes after it,
  each `needs:` all four wave-1 jobs plus its lane predecessor, under
  `if: !cancelled()` and all four succeeded. A wave-1 failure skips the rest
  and the run is red; after wave 1 one failure never skips another. A NEW
  Mac job joins a lane with the same `needs:` and `if:`, or it reintroduces
  the 13-at-once request that left nine jobs unacquired. The table and the
  reasons no job moved to ubuntu are in SUPPLY_CHAIN.md §5, "CI job layout".
- **27.0 GA and 27.1 are NOT verified by any lane.** The manual
  `sdk27-older-sdks.yml` workflow (`workflow_dispatch`, gates nothing)
  records gate states, the Transcript case lists, drift verdicts, and
  build success on both builds. It is the evidence for P52-F1/F2's open
  questions once someone runs it.
- **`Scripts/check-conditional-coverage.py`** (CI `governance`, `--self-test`
  first as usual) is the regression guard: it fails when a new
  conditional-compilation site has no lane, when a lane's entry goes stale,
  when a lane's CI job disappears, when a lane's pinned runner/Xcode
  drifts from what `ci.yml` declares, or when an SDK-gated site has no
  BLOCKING lane on a RELEASED toolchain (invariant 7, the P52-F4 shape). Its
  `--verify-toolchain` mode runs inside each lane and asserts the toolchain
  the runner actually GAVE. On an image carrying several Xcodes, asking is not
  the same as receiving. `Scripts/check-release-toolchain.py` holds the two
  pins (26.4.1 on `macos-26`, 27.2 on `xcode-27`) across `ci.yml` and
  `release.yml`, and requires the release to wait for the 27 gate. Adding a new
  `#if os(...)`-gated or SDK-gated file requires adding it to that script's
  COVERAGE table in the same change; there is no way to add one silently.

`os(tvOS)` is deliberately unmapped: `Package.swift` declares no tvOS
platform, so the guard resolves it as unsupported and refuses to let any lane
claim it.

## When adding or changing a control — required checklist

- [ ] No model call entered the security decision path (principle 1).
- [ ] A `///` docstring states what it guarantees AND what it does not (principle 2).
- [ ] Ambiguity resolves to the stricter outcome (principle 3).
- [ ] At least one **adversarial** test proves it fires under attack (not just a happy-path test).
- [ ] Public API surface stayed minimal; new public symbols are intentional and documented.
- [ ] No force-unwraps (`!`) in non-test code.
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

## Things to specifically NOT do

- Do not add a second LLM as an output/input classifier "to improve detection."
- Do not turn a tamper-*evident* mechanism into a claimed tamper-*proof* one.
- Do not broaden the public API for convenience; smaller surface = more
  auditable and more acquirable.
- Do not guess at iOS 26 SDK APIs you cannot verify compile — say so instead.
- Do not silence concurrency warnings with `@unchecked`/`nonisolated(unsafe)`
  unless genuinely justified and commented.
