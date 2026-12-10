# Tainlock — API Stability & Compatibility Policy

> A security library is only adoptable if teams can depend on it not moving under
> them. This document states exactly what Tainlock promises to keep stable, what
> is explicitly experimental, and how compatibility is enforced — mechanically,
> not on trust. It is a companion to [SPEC.md](SPEC.md) (the platform-agnostic
> model + wire formats) and [POSITIONING.md](POSITIONING.md) (how Tainlock stays
> complementary to Apple's primitives).

## Versioning at a glance

Two version numbers move independently, because they answer different questions.
Both are exposed programmatically on `TainlockVersion`:

| Constant | Governs | Contract |
|---|---|---|
| `TainlockVersion.library` (e.g. `"0.2.0"`) | **Source compatibility** of the public Swift API | Semantic Versioning 2.0.0 (see below) |
| `TainlockVersion.policyFormat` (e.g. `1`) | **On-the-wire compatibility** of serialized `PolicyDocument`s | The format contract in [SPEC.md](SPEC.md) — migrate-or-reject |

They are decoupled on purpose: many library releases can share one policy
format, and a policy format can outlive a major library bump. Persist
`policyFormat` next to any serialized policy so a later load knows what it reads.

## Semantic Versioning

Tainlock follows [SemVer 2.0.0](https://semver.org/) for the public API of its
**stable** surface (defined below).

- **MAJOR** (`1.0.0 → 2.0.0`) — a breaking change to a stable symbol: a removed
  or renamed public symbol, a changed function signature, a changed enum case, a
  frozen wire value that moved, or a behavioral change that can make a previously
  `deny`/`confirm`/`authenticate` decision become more permissive.
- **MINOR** (`1.1.0 → 1.2.0`) — additive, source-compatible: a new public symbol,
  a new enum case in a *non-frozen* position, a new optional parameter with a
  default, a new built-in `Rule` or `PolicyRule`, a *stricter* default.
- **PATCH** (`1.1.1 → 1.1.2`) — bug fixes and doc changes that do not alter the
  public API or a documented decision.

**Pre-1.0 caveat (current status).** While `library` is `0.y.z`, SemVer permits
breaking changes in a MINOR bump. Tainlock still treats the *frozen wire values*
below as stable even pre-1.0 (persisted artifacts must survive), and still runs
the enforcement test — but source-level breaking changes may land in a `0.(y+1)`
release until `1.0.0`. The `1.0.0` release is the point at which the stable
surface freezes under full SemVer.

### The fail-closed exception to "additive is MINOR"

Making a default policy **stricter** (e.g. a new rule in `strictDefault`, or a
rule that now escalates a previously-allowed case) is shipped as a MINOR change,
not MAJOR — even though it can change behavior — because it can only *tighten*, never
loosen. This is the one deliberate asymmetry: Principle 3 (fail closed) outranks
strict source-behavior stability. Such changes are always called out in the
changelog. A change that could *loosen* a decision is always MAJOR.

The same asymmetry covers a **mandatory gate floor** — an escalation
`Tainlock.guardAction` applies regardless of the loaded policy. There is exactly
one (the oversized-input floor; see SPEC.md §6.5), and it exists because a rule
alone could be omitted by a custom policy, which for that signal would be a
bypass rather than a choice. A floor can only tighten, so it ships MINOR; but
because it is *not* expressible as "just another rule a reader can inspect", any
addition to that set is called out in the changelog explicitly, never left to be
discovered from a diff.

## What is STABLE

These symbols are covered by the SemVer promise and pinned by
`Tests/TainlockTests/PublicAPIStabilityTests.swift` (see [Enforcement](#enforcement)).
A change to any of them fails the build until the pin — and this list — are
updated deliberately.

### Core model types (`Tainlock`)

- `TrustLevel` — the three cases and their **frozen raw values** (`trusted = 0`,
  `userProvided = 1`, `untrusted = 2`), `Comparable`, `Codable`.
- `Capability` — the seven named members and their **frozen bit values**
  (`readsPrivateData = 1<<0` … `irreversible = 1<<6`), `lethalTrifecta`,
  `isLethalTrifecta`, `OptionSet`, `Codable`.
- `Disposition` — the four cases (`allow`/`confirm`/`authenticate`/`deny`), the
  **frozen `severity` ranking** (`0/1/2/3`), and `strictest(_:_:)`.
- `Tainted<Value>` — `trust`, `provenance`, `canonicalizationSignals`,
  `unsafeValue`, and the `trusted`/`userProvided`/`untrusted` factories —
  including `untrusted(canonicalized:origin:using:)`, the value-only
  canonicalizing ingest of the thirty-second path; the top-level
  `declassify(_:reason:via:)`.
- `TaintCarrying` — the label-only protocol `guardAction(deriving:)` consumes:
  exactly the three requirements `trust` / `provenance` /
  `canonicalizationSignals`, and `Tainted`'s conformance. Deliberately has no
  payload requirement; adding one would be a MAJOR change in both senses.
- `ShapedPrompt` — `prompt`, `injectionSignals`, `canonicalizationSignals` —
  and `Redactor.shape(instruction:untrusted:)`, which produces it. The member
  names are what every adopter's gate call spells
  (`injectionSignals: shaped.injectionSignals`), so they are frozen like any
  other stable signature even though the rest of `Redactor`'s surface stays
  unpinned (see below).

### Policy engine (`Tainlock`)

- `PolicyContext` — its initializer's labelled parameters. New context fields
  arrive as parameters with a fail-closed default (`auditDurability` defaults to
  `.notConfigured`), so existing call sites keep compiling and keep deciding as
  they did.
- `Rule` — the built-in factory vocabulary: `denyLethalTrifecta(reason:)`,
  `confirmExternalEffects(minTrust:)`, `authenticateHighStakes()`,
  `requireAuthWhenLocked()`, `confusableInputRequiresConfirmation(reason:)`,
  `structuralInjectionRequiresConfirmation(reason:)`,
  `oversizedInputRequiresConfirmation(reason:)`, `requiresDurableAudit(for:)`,
  and `custom(name:remediation:_:)`.
- `AuditDurabilityState` — the three cases and their **frozen raw values**
  (`"not-configured"`, `"durable"`, `"degraded"`), which appear in the deny
  reason `requiresDurableAudit` composes.
- `Policy` — `init(@PolicyBuilder)`, `decide(_:)`, and `strictDefault`.

### Serializable policy format (`Tainlock`)

- `PolicyDocument` — `currentFormatVersion`, `init(rules:)`, `load(from:)`,
  `compiled()`, `strictDefault`, `Codable`.
- `PolicyRule` — the eight cases, `compiled`, and its **frozen wire
  discriminators** (`"denyLethalTrifecta"` … `"requiresDurableAudit"`).
  `requiresDurableAudit` serializes its protected set as capability NAMES; those
  names are the `Capability` member names, frozen under the same rule as the bit
  values.
- `PolicyFormatError` — the six cases.
- `TainlockVersion` — `library`, `policyFormat`.

### The gate (`Tainlock`)

- `TainlockError` — the eight cases.
- `Tainlock.guardAction(...)` — both overloads (with and without the
  `DecisionToken` in `perform:`), including every labelled parameter and default.
- `Tainlock.guardAction(deriving:)` — both `deriving:` overloads (token and
  token-free), including every labelled parameter and default — except
  `consent:`, which is EXPERIMENTAL here exactly as on the base overloads
  (see the Consent entry below). Sugar over the base overloads by
  construction (one private forwarding seam, pinned by behavioral test): the
  derivation can never decide differently from the hand-written spelling.
- `EgressCheck` — `init(using:destination:sink:payload:)` with its defaults,
  and the four stored properties.
- `EgressSinkKind` — the three cases (`unspecified`/`url`/`mailRecipient`). A
  new sink kind arrives as a MINOR addition in a non-frozen position; `switch`
  with a `default` that treats unknown kinds as `.unspecified` (the strictest
  reading).
- `Tainlock.init(policy:host:redactor:audit:pendingActions:diagnostics:)` and the
  `TainlockHost` protocol requirements.
- `DecisionBinding.init(parameters:dependencies:)` — both parameters defaulted
  (the `parameters:`-only spelling from 0.2.0 keeps compiling; `dependencies:`
  was added additively for generation-based staleness validation).
- `GenerationCounter` — `init()`, `current`, `withMutation(_:)` (the advance
  and the owner's write are one atomic section, so changed state can never
  hide behind an unchanged generation) — and `DecisionDependency.init(label:of:)`
  plus `init(label:of:capturedAt:)` (version-before-data: a caller-captured
  generation taken before the caller read the tracked state): the
  optimistic-concurrency surface the gate re-validates before execution
  (divergence records the audit outcome `staleDecision`).

### The promoted `TainlockDetect` slice

Exactly the two constructions the thirty-second path writes, and nothing else:

- `OutputGuard.init(egress:)` — the `egress:`-labelled construction. The other
  parameters keep their defaults and stay unpinned.
- `EgressPolicy.init(allowedHosts:denyUnknownHosts:allowDataURIs:)` with its
  defaults, and the three stored properties.

The rest of the detect surface — finding kinds, configuration knobs, report
fields, `OutputGuard`'s inspection methods — deliberately stays EXPERIMENTAL
(see below): detection coverage must be able to grow in a MINOR release.

### Frozen wire values (never change without a MAJOR bump + format version bump)

These are serialized into audit records, `PolicyDocument`s, and `PersistedTaint`
envelopes. Changing one silently corrupts every persisted artifact, so they are
asserted at runtime:

- `TrustLevel` raw values `0/1/2`.
- `Capability` bit values `1<<0 … 1<<6`.
- `Disposition.severity` ranking `0/1/2/3`.
- `PolicyDocument.currentFormatVersion` and the `PolicyRule` discriminator strings.
- `PersistedTaint` format version (`PersistedTaintFormat.version`),
  `RulePack.supportedFormatVersion`, `RulePackRevocationList.supportedFormatVersion`,
  and `RulePackUpdateState.supportedFormatVersion` are frozen under the same rule
  (so are the rule-pack envelope format bytes and signature-domain strings, which
  are burned into every shipped signed artifact). All live in the `Tainlock`
  module; their formats are documented by their own source files
  (`PersistedTaint.swift`, `RulePack.swift`/`RulePackSigning.swift`/
  `RulePackInstaller.swift`) — SPEC.md §7 specifies the `PolicyDocument` wire
  format only.
- `AuditEntry.Outcome` raw string values (`allowed`, `confirmed`,
  `authenticated`, `denied`, `blockedByUser`, `blockedByEgress`,
  `deniedByBudget`, `failed`, `invalidatedBeforeExecution`, `staleDecision`,
  `sinkOverflow`, `securityEvent`, `confirmed-by-grant`) — persisted in evidence chains
  (`SecureAuditLog` / `EvidencePacket`) and consumed by `EvidenceReplay`, so a
  renamed case silently corrupts stored evidence.
- `CanonicalizationSignal` and `InjectionSignal` raw values — persisted in
  `PersistedTaint` envelopes and audit entries, and follow the same
  frozen-wire discipline (runtime pins in `PublicAPIStabilityTests.swift`).

## What is EXPERIMENTAL

Experimental surfaces may change in any release (including MINOR) without a MAJOR
bump. They are **not** pinned by the stability test. Where an experimental
surface is a public type, its docstring carries an `> Experimental:` admonition
(e.g. `OTelGenAIExporter`, `EvidenceReplay`). Depend on them with that in mind.

- **`UntrustedFence` and the `fence:` overloads** (P56) — the type, with only
  `random()` public, and `Redactor.redact(_:fence:)`,
  `Redactor.shape(instruction:untrusted:fence:)`,
  `TranscriptSanitizer.sanitize(_:fence:)` and
  `TranscriptSanitizer.transcript(instructions:history:fence:)`. They exist so
  a caller can hold one fence per model session. The fence BYTES are not a
  wire format and may change in any release; the token and the fence line are
  deliberately not public, because no caller needs them to hold a fence. The
  per-call entry points they sit beside (`redact(_:)`, `shape(instruction:untrusted:)`,
  `composePrompt`, `sanitize(_:)`, `transcript(instructions:history:)`) are
  unchanged and stay as classified elsewhere in this document.
- **`Tainlock.Consent`** — the risk-proportional consent layer (`ConsentTier`,
  `ConsentGrantScope`, `ConsentGrant`, `ConsentGrantRegistry`, `ConsentCheck`,
  `ConsentConfiguration`, `ConsentFloodThresholds`, `ConsentGrantSheet`,
  `ConsentError`, and `guardAction`'s `consent:` parameter). The SEMANTICS are
  the settled part and are specified in THREAT_MODEL.md: grants govern the
  `.confirm` tier only, the high tier is never grant-satisfied, and every bound
  is checked on every use. What is experimental is the SHAPE — scope fields, the
  sheet's exact rendering, the tier rule's tuning knobs, and the flood
  thresholds will move as adopters report what real consent scopes need. Two
  things inside it are NOT experimental: the `.confirmedByGrant` raw wire value
  (frozen above, because it is persisted in evidence chains) and the guarantee
  that no configuration can make a baseline high-tier capability low.
  `ConsentError` is non-frozen: `switch` over it with a `default`.
- **`TainlockExport`** (the whole product) — the OTLP/JSON GenAI span shape and
  `EvidenceReplay` timeline model track evolving external conventions
  (OpenTelemetry GenAI semantic conventions are themselves pre-stable). The
  *evidence* it renders (the verified `EvidencePacket`) is stable; the rendering
  is not.
- **`TainlockMacros` diagnostics** — the `@Guarded` macro's *generated wrapper
  behavior* is stable, but the exact TLKM diagnostic codes, wording, and
  fix-it text may change as the side-effect table grows.
- **Internal migration seam** — `PolicyMigration` / `PolicyMigrationTable` and
  `PolicyDocument.load(from:using:)` are `internal`, exercised by tests. They are
  not public API; the public entry point is `PolicyDocument.load(from:)`.
- **`Assurance` rule set** — the *presence* of `Assurance` and the TLK001–TLK017
  identifiers are stable; the exact set will grow (new TLK rules) over time, and
  a result's phrasing may change.
- **Rule-pack distribution surface** — `RulePackVerifier`, `RulePackSigner`,
  `RulePackInstaller`, `RulePackStateStore` / `FileRulePackStateStore`,
  `RulePackUpdateState`, `RulePackStalenessReport`, `RulePackRevocationList` /
  `VerifiedRulePackRevocationList`, `RulePack`/`VerifiedRulePack`,
  `RulePackError`, `RulePackFinding`, `RulePackLimits`, and `TainlockRules` —
  plus the feed artifacts layered on it (`FEED.md`): `RulePackProvenance` /
  `VerifiedRulePackProvenance` and `RulePackTransparencyLog` /
  `VerifiedRulePackTransparencyLog`.
  The *signed wire formats* these produce are frozen (see above; the feed
  envelopes' magics, signature domains, transparency-log entry-hash layout,
  and payload keys are asserted alongside the pack ones in
  `PublicAPIStabilityTests`) — a shipped envelope, certificate, revocation
  list, provenance, transparency log, or state blob keeps verifying — but
  the Swift surface around them (initializer shapes, new `RulePackError`
  cases, added report fields, new store-protocol requirements) may change in a
  MINOR release as the distribution story evolves. `RulePackError` is
  non-frozen: `switch` over it with a `default`. Detection semantics do not
  depend on this classification: packs are additive-only and can never reach
  gate or policy semantics, whatever the API does — and the feed artifacts
  are adopter-side verification data no runtime decision reads at all.
- **Provenance-envelope surface** — `ProvenanceEnvelope`, `ProvenanceVerifier`,
  `OpenedProvenance`, `ProvenanceEnvelopeError`, `SystemSurface`,
  `SystemSurfaceBoundary`, and `IngestedSystemText` are new in 0.2.x and
  EXPERIMENTAL: the Swift surface (initializer shapes, new error cases, added
  report fields) may change in a MINOR release as the cross-app interchange
  story (P40) firms up. The envelope WIRE format is versioned in-band (magic
  byte 8) and opens fail-closed on an unrecognized version; it is **not yet
  frozen** the way rule-pack envelopes are — freezing is the P40 milestone, and
  until then a sealed envelope is only guaranteed to open under the same
  library minor that sealed it. `ProvenanceEnvelopeError` is non-frozen:
  `switch` over it with a `default`.
- **`TainlockConsole`** (the whole product) — a debug/inspection surface, new
  in 0.2.x. `TainlockConsoleFeed`, `ConsoleState`, `ConsoleTranscript`,
  `TainlockConsoleView`, and `MultiplexDiagnosticSink` may change shape in a
  MINOR release; the transcript layout is explicitly a rendering, not a wire
  format — pin it in tests, never parse it in production. What IS load-bearing
  about the console — that it consumes only `DiagnosticEvent` values and
  cannot render payload content — is a property of the event stream's
  construction rule, and that rule's tests (DiagnosticsTests,
  ConsoleRedactionTests) do not move with this surface.
- **Public `Tainlock` symbols not listed under STABLE** — the STABLE list above
  is exhaustive, not illustrative, so the core module's remaining public surface
  (`ModelSessionTaint`, `Canonicalizer`, `Redactor` beyond the promoted
  `shape`/`ShapedPrompt` slice, the tuple-returning ingest helpers,
  `BudgetTracker`, `HeadlessCheckpoint`, `EgressInspecting`, and the
  diagnostics types) is additive-friendly but not pinned
  (`EgressCheck`/`EgressSinkKind` are no longer in this list — promoted to
  STABLE above, because the thirty-second path wires them): a signal set may gain a class, a `snapshot()` may
  gain a field, and `EgressInspecting` may gain a requirement (it gained the
  sink-aware `isEgressAllowed(destination:sink:payload:)` in 0.2.x). Such
  additions carry a default implementation, so existing conformers keep
  compiling — and, on this seam specifically, the default DROPS the new
  information rather than acting on it, which keeps an un-updated conformer at
  its previous, stricter verdict. The decision path they feed — `guardAction`,
  the `Rule` vocabulary, the dispositions — is what carries the promise.
- **`TainlockDetect` (the detective/evidence product), except its frozen wire
  values and the promoted construction slice** (`OutputGuard.init(egress:)` +
  `EgressPolicy.init(allowedHosts:denyUnknownHosts:allowDataURIs:)`, stable
  above) — `OutputGuard`/`EgressPolicy` beyond that slice, `SecureAuditLog` and its recovery and
  durability reports, `Canary`, `SensitiveDataDetector`, `ToolIntegrityRegistry`,
  `AgentBoundary`, `MediaBoundary`, `AnomalyDetector`, and `Assurance` are not
  pinned by the stability test, and their Swift surface (new finding kinds, new
  configuration knobs, added report fields) may change in a MINOR release as
  detection coverage grows. What IS stable: the frozen wire values listed above
  (`AuditEntry.Outcome`, the signal raw values) and the `EvidencePacket` those
  records form — a stored chain keeps verifying and replaying. Note the
  fail-closed exception: detection getting *stricter* (a finding where there was
  none, a refusal where a permissive parser reading used to clear an allowlist)
  ships as MINOR by policy, so pin a version if you depend on an exact verdict.
- **`TainlockFM` (the Foundation Models / App Intents adapter product)** —
  `ToolCallGate`, `GuardedTool`, `TranscriptSanitizer`, the App Intents
  bridge (`IntentSchemaDefaults`, `Rule.schemaFloor`, and the 2026-08
  additions: `IntentParameterBoundary` / `IntentParameterOrigin` /
  `IngestedIntentParameter`, `AppIntentsControl` / `IntentControlMapping`),
  the model-handoff boundary (`ModelHandoffGate`,
  `ModelHandoffPolicy`, `ModelHandoffDestination` — now with a `.unknown`
  destination class, a source-additive change on this EXPERIMENTAL surface),
  the iOS/macOS 27 model-slot decorator (`TainlockGuardedModel`,
  `GuardedModelBoundary`, `GuardedModelDestination`,
  `GuardedModelRequestContext`, `ModelDestinationDeclaring`,
  `SessionToolPosture`), the iOS/macOS 27 `DynamicProfile` hook adapters
  (`TainlockProfileHooks` and its `.tainlockGatedToolCalls(_:)` and
  `.tainlockShapedHistory(_:)` modifiers, P55), session staging
  (`ModelSessionTaint.stage(inheriting:label:)`), context-compaction
  carry-forward (`TranscriptCompactionKind`, and
  `ModelSessionTaint.recordCompaction`/`ingestSummary`), and the token budget
  surface (`TokenBudget`, `TokenCounting`, `TokenBudgetLedger`,
  `SystemLanguageModelTokenCounter`) sit directly on an Apple SDK that is itself still moving (see the
  naming note in `ToolCallGate.swift`: hooks described at WWDC 2026 do not exist
  in the 26.x SDKs, and the 27 hooks' behaviour is observed, not contracted). The adapter surface therefore tracks that SDK and is not
  pinned. What the adapter delegates to — `Tainlock.guardAction` and the policy
  vocabulary — is stable; how it reaches it is not.
- **The `tainlock-audit` plugin surface** — the plugin verb, its options
  (`--target`, `--format`, `--fail-on`, `--output`), the TLKA rule set, the
  JSON report shape, and the SARIF rendering are all EXPERIMENTAL: rules will
  be added and wording will change as the misuse corpus grows. Two things are
  policy rather than API and will not silently weaken: findings stay
  hint-phrased (never "verified safe"), and an unscanned file is always a
  visible TLKA100 finding, never a silent skip. Exit-code meanings
  (0 clean-at-threshold / 1 findings / 2 usage error — including a run in
  which no file was actually scanned, which must never gate as clean) are
  intended to be stable for CI scripting but are not yet pinned by the
  stability test.
- **`TainlockTestKit` (the entire product surface)** — every public symbol in
  `TainlockTestKit` is EXPERIMENTAL, so nothing falls between the stable and
  experimental classifications: `AgenticRisk`, `AttackClass`, `DefenseStatus`,
  `AttackCase`, `AttackResult`, `CoverageCell`, `ScorecardRow`,
  `RulePackCorpusRunner`, `RulePackCorpusFailure`, the external-taxonomy
  surface (`ExternalCatalog`, `ExternalReference`, `ExternalIDs`,
  `ExternalMapping`, `BenchmarkAlignment`), the benchmark-results export
  (`StatusTally`, `CategoryResult`, `ExternalCategoryResult`, `KnownGapEntry`,
  `CaseResult`, `EgressCaseResult`, `BenchmarkResults`), and everything else
  the product exports, including the harness and corpus surfaces detailed
  below. This classification has been exercised: `AgenticRisk` is the renamed
  `ASIRisk` — the old raw values asserted OWASP identifiers that did not match
  what OWASP published, exactly the correction the experimental status exists
  to permit without a MAJOR bump.
- **`TainlockTestKit` corpus contents** — versioned separately by
  `AttackCase.corpusVersion`. New cases and re-labels arrive continuously by
  design; pin `corpusVersion` alongside any published score.
- **`TainlockTestKit` benchmark-results export** — the JSON that
  `BenchmarkResults` serializes (the machine-readable twin of `BENCHMARK.md`)
  is pinned by `BenchmarkResults.schemaVersion`, versioned independently of
  the corpus: the export's *shape* can change without a corpus change and vice
  versa. A consumer of any published figure pins `schemaVersion` **and**
  `AttackCase.corpusVersion` alongside it.
- **`TainlockTestKit` harness surface** — `AdversarialHarness`, `CorpusCoverage`,
  `MetamorphicMutation` (+ `AttackCase.mutated(by:)`), and `Scorecard` are the
  adversarial-testing and reporting API. They evolve with the corpus and the
  canonicalization contract (new mutations, new report fields) and are not pinned
  by the stability test. The `TainlockScorecard` executable is internal tooling,
  not a product, and carries no compatibility promise.

## What is explicitly NOT public API

- Anything `internal`, `private`, `fileprivate`, or `package`.
- Symbols prefixed `_` (e.g. the raw `_`-prefixed function behind a `@Guarded`
  wrapper), and anything under `@_spi`.
- The `TainlockExamples` target (compiled documentation, not a product).
- The `TainlockEvalCore` / `TainlockEval` targets (the empirical annex). Not
  products, not importable by a consumer, and covered by no compatibility
  promise — the harness surface evolves with what can actually be measured on
  the shipping model. The numbers it produces are likewise outside SemVer:
  they describe a model build, not this library, and are published separately in
  [EMPIRICAL_ANNEX.md](EMPIRICAL_ANNEX.md) for exactly that reason.
- Exact reason/remediation/diagnostic **text**. Reason strings are attribution
  metadata; they may be reworded in any release. Match on `TainlockError` cases,
  `Rule.name`, disposition *severity*, and audit `outcome` — never on prose.
- Timing/latency numbers (governed by the CI performance budget, not SemVer).

## Deprecation policy

When a stable symbol must go:

1. It is marked `@available(*, deprecated, message: "use X instead")` in a MINOR
   release, with a working replacement available in the same release.
2. It keeps working for **at least one MINOR cycle** (post-1.0: at least 6 months
   or the next MAJOR, whichever is later).
3. It is removed only in a MAJOR release, listed in that release's migration notes.

Security-critical exception: if a symbol is found to be actively *unsafe* (it can
make the gate fail open), it may be deprecated and its behavior made fail-closed
immediately, in a PATCH/MINOR, with a `SECURITY.md` advisory — safety outranks
the deprecation window.

### Signature change made before the first tag: `withPack` (P52-F8)

`TainlockRules.withPack(_:operation:isolation:)`, the async variant, took an
`isolation: isolated (any Actor)? = #isolation` parameter and forwarded it to
`TaskLocal.withValue`'s isolation-taking overload. Swift 6.4 (Xcode 27)
deprecates that overload in favour of one whose operation is
`nonisolated(nonsending)`, which already gives the semantics this package
wants: the gate is `nonisolated(nonsending)` so that the caller's isolation
is preserved.

This section used to record that change as MAJOR work to be done
deliberately. It was done deliberately in **0.2.0, before any tag existed**
(P53, 2026-12). The async variant is now:

```swift
nonisolated(nonsending)
public static func withPack<R>(
    _ verified: VerifiedRulePack,
    operation: nonisolated(nonsending) () async throws -> R
) async rethrows -> R
```

- **Why this was not a MAJOR bump.** The repository had no tags, and nothing
  had ever resolved this signature from a release. The version was 0.2.0, so
  the change was free then and would not be free later. It is still a
  source-breaking change to a STABLE signature: a caller that passed
  `isolation:` explicitly no longer compiles. Callers that relied on the
  default compile unchanged.
- **Runtime behaviour.** The operation runs in the caller's isolation, across
  every suspension. `RulePackTests` pins this from a `@MainActor` caller:
  `MainActor.assertIsolated` holds before and after a `Task.yield()`, and the
  pack is in force inside the scope and out of force after it.
- **Toolchains.** The same spelling builds warning-free under the pinned
  26.x toolchain and Swift 6.4.2 (Xcode 27.2). It is the pattern the gate's
  own nesting scope (`Tainlock.swift`) already used, so no conditional
  compilation touches a public signature.
- **Enforcement.** `PublicAPIStabilityTests` pins both `withPack` variants in
  the shape a caller writes them.

## Enforcement

`Tests/TainlockTests/PublicAPIStabilityTests.swift` enforces this document in CI
by two mechanisms:

1. **Compile-time pins.** Every stable symbol is referenced with an explicit
   type, an exhaustive `switch` (no `default:`), or a never-run call of the exact
   caller-facing shape. If a stable signature changes — a renamed/removed/added
   enum case, a changed label, a changed parameter or return type, a lost
   protocol conformance — **the test target stops compiling**, failing CI at the
   exact call site. This is stronger than a runtime assertion: the break is
   caught at build time.
2. **Runtime wire-value assertions.** The frozen raw values, severity ranking,
   format version, and rule discriminators are asserted at runtime, so a silent
   change to a serialized constant fails a test even if it still compiles.

A **deliberate** stable-API change therefore requires editing the pin in that
file, updating this document, and bumping the version — all in the same commit,
which is exactly the review checkpoint we want. An **accidental** change is caught
before merge.

---

*Maintained alongside [SPEC.md](SPEC.md), [THREAT_MODEL.md](THREAT_MODEL.md), and
[COMPLIANCE.md](COMPLIANCE.md). When the stable surface or a frozen wire value
changes, this document and the enforcement test change in the same commit.*
