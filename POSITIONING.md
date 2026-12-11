# Tainlock — Positioning & Roadmap

> Where Tainlock sits relative to Apple's own agentic-security primitives, why it
> stays **complementary** rather than competing, and how that complementarity is
> designed to survive Apple's platform maturing underneath it. Read alongside
> [SPEC.md](SPEC.md) (the model), [API_STABILITY.md](API_STABILITY.md) (the
> compatibility promise), and [THREAT_MODEL.md](THREAT_MODEL.md) (the honest
> limits).

## The one-sentence position

**Tainlock is the deterministic policy-and-evidence layer that sits *above*
Apple's agentic-security primitives — it respects and consumes what the platform
declares, only ever makes decisions *stricter*, and produces the tamper-evident
record the platform does not.** It is not a replacement for anything Apple ships,
and it is architected so that as Apple's primitives mature, Tainlock keeps adding
value at a layer Apple has not occupied.

## What Apple shipped, and the gap

At WWDC 2026 (Session 347, "Secure your app: mitigate risks to agentic
features"), Apple named the risk and shipped **primitives**. What ships in
iOS 27 (SDK 27.2, build 27B52; [PLATFORM_ASSUMPTIONS.md](PLATFORM_ASSUMPTIONS.md)
§12–§14):

- **Risk metadata, internal to the system.** Apple's session says it is
  "internal risk data that is assigned to all intents", assigned "when it
  adopts a schema", and that the system combines it with dynamic state to
  decide when to ask for a confirmation. It is not a developer surface:
  AppIntents has no public field through which an app can read or set it
  (absence verified on the 27.2 SDK, §14).
- **`authenticationPolicy`** — the developer-facing control for a locked
  device: a static declaration on the intent, which a schema can default and
  an intent can only make stricter.
- **Confirmation APIs** — `requestConfirmation()`, its conditions form
  (`ConfirmationConditions.lowConfidenceSource`), and the system's own
  risk-based confirmation driven by the metadata above.
- **Foundation Models seams** — `Transcript` and `Tool` (26.x and 27); in 27,
  the `LanguageModel`/`LanguageModelExecutor` model slot, and
  `LanguageModelSession.DynamicProfile` modifiers, among them `onToolCall`
  (a pre-execution veto: a throw means the tool never runs, which Apple
  recommends for confirmations) and `historyTransform` (a per-inference
  rewrite of what the model sees, which cannot refuse). The 26.x SDKs ship
  neither hook (§10, §12 item 4).

These are necessary and good. None of them is provenance tracking, a policy
engine, egress screening, or an evidence trail. What Apple did **not** ship is
the opinionated layer that turns primitives into an enforced boundary:

- a **deterministic policy engine** that combines capabilities and data
  provenance into a decision the model cannot influence;
- **provenance tracking** (taint) that survives the model, storage, and the
  multimodal/agent-to-agent detours;
- **egress screening** of what leaves the app or the device (canaries,
  secrets, allowlisted destinations);
- a **tamper-evident evidence trail** with exportable, standards-shaped
  audit records;
- **fail-closed handling** of the awkward cases (a checkpoint required where no UI
  can present; an audit store that cannot commit a high-risk decision);
- an **honest, versioned adversarial benchmark** to measure any of it.

Tainlock is exactly that layer. Apple provides the hooks; Tainlock provides the
policy, the provenance, and the proof.

## The complementarity contract

Three rules govern how Tainlock relates to the platform. They are not marketing —
they are enforced by the architecture and the tests.

### 1. Tainlock only ever tightens

Tainlock's schema/auth bridge (`TainlockFM`'s `IntentSchemaDefaults`, alongside
`DeviceOwnerAuthenticator` and `IntentTainlockHost`) reads Apple's declared
protections and folds them into the policy as a **stricter-only floor**,
via the same strictest-wins combinator that governs every rule (see [SPEC.md
§5–6](SPEC.md)). An App Intent that Apple marks as requiring authentication can
be raised to `authenticate` (or denied) by Tainlock — it can **never** be lowered
below what Apple asked for. Concretely: the floor merges with `Disposition.strictest`,
so a platform demand is a lower bound Tainlock can only exceed. If Apple's
primitive already covers a case, Tainlock adds nothing there — and that is the
correct outcome, not a redundancy to remove.

### 2. Tainlock respects the platform as the source of truth for platform facts

Tainlock does not re-implement device authentication, confirmation UI, on-device
model inference, OCR, or transcription. It **consumes** what the platform
produces: `LAContext` for authentication, the host's confirmation surface, the
host's extracted media text, the App Intents schema. Where the platform reports a
fact — device lock state, checkpoint availability, spend — Tainlock treats that
report as authoritative input to a deterministic decision, and documents the
failure mode when the platform service is absent (see the Apple-dependency
fail-closed map in [THREAT_MODEL.md](THREAT_MODEL.md)).

### 3. Tainlock keeps its trusted computing base free of platform lock-in

The decision *model* ([SPEC.md](SPEC.md) §3–§7) is platform-agnostic — it is
specified without reference to any Apple API, which is what makes it
implementable elsewhere — and the `Tainlock` target has **zero third-party
runtime dependencies** (the package's only dependency, swift-syntax, is a
compile-time macro plugin and never links into a runtime target).

Be precise about the rest, because a reader will check: the core target is
**not** framework-free. Core files import `CryptoKit` unconditionally — the
gate's own path among them: every guarded call binds its decision with
SHA-256 — so the core target does not compile on Linux today. CryptoKit ships
on all four declared platforms (iOS 17+, macOS 14+, visionOS 1+, watchOS 10+),
so "builds everywhere" means everywhere Tainlock *targets*, not Linux. What the
separation does buy is (a) SDK-version churn is confined to the adapter targets
(`TainlockFM`) behind `#if canImport(...)`, so a Foundation Models API change
cannot move the gate, and (b) for the **core target** a port would have to swap
in a crypto shim, not disentangle a policy engine from a framework — a claim
that holds for `Tainlock` only; the detect layer is Apple-shaped beyond crypto
(see the Linux section below).

## Linux / server-side Swift: assessed, deferred

Apple announced at WWDC 2026 that the Foundation Models core will be
open-sourced to run where Swift runs, including Linux servers; as of this
assessment (August 2026) it has not shipped — only FoundationModelsUtilities
has, on Apple platforms plus select Linux distributions. The question of a
Linux port was assessed and settled as **portable in principle, deferred in
fact**:

- **The model ports; the library does not yet.** SPEC.md and the conformance
  vectors are deliberately platform-agnostic — a server-side implementer can
  build against them and demonstrate L1 conformance today without any change
  here. The core target itself does not compile on Linux: core files import
  `CryptoKit` unconditionally, and `RulePackInstaller` relies on Foundation's
  Darwin re-export for its file-descriptor discipline.
- **The crypto seam is solved, on paper.** Core needs exactly SHA-256 and
  Ed25519, both in `swift-crypto` — Apple-maintained, SSWG-graduated, and on
  Apple platforms a zero-cost re-export of CryptoKit. It is the sanctioned
  portability shim, pre-reasoned as a *documented exception* to the
  zero-third-party runtime TCB, **not adopted**: adoption requires amending
  `Scripts/check-dependencies.py` and [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md) in
  the same commit, per the standing dependency rule.
- **The detect layer is Apple-shaped, not just Apple-linked.**
  `SensitiveDataDetector` is built on NSDataDetector, which
  swift-corelibs-foundation does not ship; the audit chain's durability claim
  is keyed to `F_FULLFSYNC`, and Linux's `fsync` is a weaker documented
  guarantee — a port re-scopes a published claim, it does not swap a constant.
  Keychain/Secure Enclave degrade to the already-visible software signing tier.
- **Revisit triggers (conditions, not dates):** Apple's open-source Foundation
  Models core actually ships and runs on Linux, **and** a concrete adopter
  deployment asks for it. Until both hold, no `#if canImport(Darwin)` branches
  are added speculatively; keeping new gratuitous Darwin dependencies out of
  the core is a maintainer commitment with **no automated check today** — a
  rule in `Scripts/check-dependencies.py` could enforce it later, if the
  deferral ends.

## How this survives Apple maturing the platform

The explicit design bet is that Apple's primitives will get **better and more
numerous** over time. Tainlock is positioned to *benefit* from that, not be
displaced by it, because it operates one layer up:

| If Apple ships… | Tainlock's response | Why it stays complementary |
|---|---|---|
| Richer intent risk metadata | Consume it as additional policy floor inputs (stricter-only) | Apple *declares* risk; Tainlock *decides and records* on it deterministically |
| A first-party confirmation/auth flow improvement | Adopt it through the existing `TainlockHost` seam; delete any now-redundant shim | Tainlock never owned the UI; it owns the *decision to require it* |
| Real `Transcript`/`Tool` interception hooks — **this has happened in iOS 27** (`onToolCall`, `historyTransform`; PLATFORM_ASSUMPTIONS.md §12 item 4) | `onToolCall`: shipped as an EXPERIMENTAL adapter (`TainlockProfileHooks.tainlockGatedToolCalls`, P55) that decides each call through the same gate as `GuardedTool`, which stays the stronger seam. `historyTransform`: shipped as an EXPERIMENTAL shaping adapter (`tainlockShapedHistory`), cost stated first; it cannot refuse. The gate itself does not change | The gate is deterministic Swift independent of the seam it is fed from |
| A platform provenance/taint concept | Bridge it in as trusted input; keep Tainlock's worst-in⇒out model as the fail-closed backstop | Platform provenance will be best-effort; a deterministic over-approximation still bounds the laundering it cannot see |
| A platform audit/evidence facility | Anchor Tainlock's hash chain to it; export to it via `TainlockExport` | Tainlock's value is the *tamper-evident chain + policy attribution*, not the storage |

The through-line: **Apple owns platform mechanisms; Tainlock owns the
deterministic policy decision, the cross-cutting provenance, and the evidence.**
Those are library concerns, not OS concerns, and they remain valuable no matter
how good the primitives get. If Apple ever ships an equivalent *deterministic
policy layer*, Tainlock's honest response is to become a thin adapter over it or
to retire the overlapping part — and the four-invariant model in
[SPEC.md](SPEC.md) is written so that a migration like that is describable rather
than a rewrite.

## Deprecation & convergence strategy

Tainlock treats *convergence with the platform* as a first-class, planned outcome,
not a threat:

- **Shims are labelled and disposable.** Any code that exists only to fill a
  current Apple gap (e.g. a compatibility shim for a not-yet-shipped hook) is
  isolated in the adapter targets and documented as such, so it can be deleted in
  a single MINOR release when the platform closes the gap — following the
  deprecation policy in [API_STABILITY.md](API_STABILITY.md) (deprecate → one
  cycle → remove).
- **The core never depends on a shim.** The gate depends on CryptoKit (above)
  but on no *adapter* and no SDK-version-sensitive API, so removing a shim when
  the platform closes a gap can never destabilize it.
- **Overlap is resolved toward the platform.** When an Apple primitive fully
  subsumes a Tainlock convenience, Tainlock deprecates the convenience and
  documents the platform equivalent — it does not compete to keep surface area.
  Smaller surface is the goal (see CONTRIBUTING.md).
- **The standard outlives the adapter.** The portable model and wire format
  ([SPEC.md](SPEC.md)) are versioned independently of both the library and any
  Apple SDK, so a policy authored today remains meaningful even as the Apple
  integration underneath it is rewritten.

## Roadmap

Directional, not dated; ordered roughly by priority. Security correctness and
honest limits gate everything (see CONTRIBUTING.md).

### Now (v0.2 — shipped or in this line of work)

- Deterministic core: taint, capabilities, strictest-wins policy, the gate with
  TOCTOU/staleness-validated `DecisionToken`, reentrancy/parallel safety.
- Detective layer: egress guard, canaries, PII/secret detection, hash-chained
  signed audit log with opt-in durability, anomaly detection, `Assurance`.
- Laundering seams closed: model-session taint, `PersistedTaint`, `MediaBoundary`,
  A2A/MCP `AgentBoundary`.
- Signed, additive-only detection **rule packs**.
- **Versioned, portable policy format** (`PolicyDocument`) with a migrate-or-reject
  contract — the subject of this line of work.
- Governance: `TainlockExport` (OTel GenAI spans, replay), COMPLIANCE mapping,
  the enforced performance budget, and the API-stability enforcement test.

### Next (toward v1.0 — freeze the contract)

- **Freeze the stable API** under full SemVer at `1.0.0` (see
  [API_STABILITY.md](API_STABILITY.md)); the enforcement test is already in place.
- **Promote SPEC.md from draft toward a citable specification**, with published
  cross-implementation conformance test vectors (§9).
- **End-to-end validation of `TainlockFM`** on a real iOS 26 device/simulator as
  the SDK stabilizes; move adapters onto official seams as they ship.
- Broaden the adversarial corpus and continue converting `.knownGap` cases as
  hardening lands (the scorecard is meant to move honestly).

### Later (optional, explicitly outside the core TCB)

- **Policy-interop bridge** (Cedar / OPA-Rego / XACML) as a *separate* build-time
  converter — translate `PolicyDocument` to/from external policy languages for
  organizations standardizing on one. Evaluation stays Tainlock's deterministic
  engine; the bridge is not a runtime authority, and no policy-engine dependency
  enters the core (see COMPLIANCE.md "Future optional work").
- **OTLP forwarding adapter** — a thin transport for the zero-dependency OTLP/JSON
  `TainlockExport` already emits; kept out of the package so the core never links
  a telemetry stack.
- **Additional platform adapters** if a second runtime implements the SPEC —
  proving the model is genuinely platform-agnostic.

### Deferred (decided against *for now*, with the reasoning recorded)

Distinct from the non-goals below: these are things we know how to do and have
chosen not to do yet. Each one names its trigger for revisiting, so deferral
stays a decision rather than a memory.

- **Linux / server-side Swift port.** Assessed and deferred — the reasoning and
  the revisit conditions live in the dedicated
  [Linux section](#linux--server-side-swift-assessed-deferred) above.

- **Reassemble separator-interleaved encodings before peeling** (`REGISTER.md`
  G7, `ASSUMPTIONS.md` A14). `EncodingChain` peels runs of codeish bytes and
  decodes each run independently, so a base64 blob split by a separator that
  itself carries alphabet characters (`\n0x`, `<br>` between 64-character
  chunks) decodes to garbage. The fix is to reassemble candidate runs across
  separators before peeling — the same shape the demo's leak oracle adopted
  once it was found to be reporting real leaks as clean.

  *Deferred because* closing it taxes a CI-budgeted hot-path stage **always-on**
  to narrow a **second-order** gap: the gate still refuses the send (it decides
  on declared capability shape and never reads the payload), the signal is
  **degraded rather than absent** (`sensitiveData` still fires), and the one
  case it touches — an alphabet-bearing separator plus an allowlisted
  destination — already sits behind the published "exfiltration through an
  allowlisted host carrying undetectable content" residual risk. That trade is
  not worth a permanent hot-path cost at the API freeze point. The honest,
  watched, documented limit is the correct disposition for now.

  *Revisit if* an interleaved spelling shows up in a real disclosure; or the
  peeler's stage gains budget headroom that absorbs reassembly; or a marker-gated
  form is found that costs nothing on clean payloads (the same trick that keeps
  the existing decode free when no encoding marker is present).

  *The watch, meanwhile*: `SeparatorInterleavedEncodingTests` pins all four
  facts — the deny, the destination refusal, `canaryLeak` firing on plain base64
  (the positive control, without which the limit expectation could "hold"
  because canary detection broke outright), and its silence on the interleaved
  spelling. An improvement therefore lands as a deliberate change, not a
  surprise.

### Explicit non-goals

- **No second LLM as a classifier in the security path.** Ever. It would violate
  Invariant 1 and reintroduce the exact defeat-by-cleverer-prompt failure the
  project exists to avoid.
- **No "tamper-proof" claim.** The audit chain is tamper-*evident*; that framing
  is a feature, not a limitation to market away.
- **No competing with the OS on device security, UI, or model inference.** Those
  are the platform's; Tainlock layers on them.
- **No growth of the public API "for convenience."** Smaller surface is more
  auditable and more acquirable.

---

*Positioning and roadmap are maintainer intent, not commitments. When Apple's
primitives change materially, this document and the affected adapters are updated
together.*
