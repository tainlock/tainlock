# Tainlock — Threat Model

**Revision:** 28 · **Applies to library:** 0.2.0 · **Policy format version:** 1 ·
**Companion spec:** [SPEC.md](SPEC.md) 0.1 (draft).

> This document states, honestly and specifically, what Tainlock defends, what
> each layer does and does **not** guarantee, the realistic bypass for each, and
> the compensating control. Honesty here is deliberate: a security tool earns
> trust by being precise about its limits, not by claiming to be unbreakable.

## Scope & assumptions

**What Tainlock protects:** iOS/macOS apps that let an AI agent (Siri via App
Intents, or the app's own Foundation Models features) take actions that touch
private data, ingest untrusted content, or produce external side effects.

**Core assumption:** *the model may already be compromised.* Tainlock assumes
prompt injection can and will succeed at the model layer. Its guarantees do not
depend on the model behaving — they depend on a small, deterministic, auditable
Swift control path that the model cannot influence.

**Primary adversary:** an attacker who controls untrusted content the agent
will read (the body of an email, a web page, a shared calendar invite, a tool
result, a retrieved document) and whose goal is to make the agent exfiltrate
private data or perform an unauthorized external action.

**Out of scope:** OS/kernel compromise; a malicious app developer deliberately
subverting their own app; physical device compromise; supply-chain attacks on
the Swift toolchain; side-channels. Tainlock is an application-layer boundary,
not a platform security replacement.

**Tainlock's own supply chain** is a separate threat surface with its own
document: [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md) covers the zero-third-party
runtime TCB (machine-enforced by a CI dependency guard), pinned and audited
dependencies, deterministic release artifacts with recorded provenance,
signed releases ([`VERIFYING.md`](VERIFYING.md)), the SBOM — and, per
principle 2, what none of that guarantees.

## The lethal trifecta

Tainlock's organizing principle (after Simon Willison). Risk is acute when a
single agent turn combines all three:

1. **Access to private data** — contacts, health, location, messages, finances.
2. **Exposure to untrusted content** — attacker-controllable input.
3. **Ability to externally communicate / act** — send, share, post, pay, delete.

Tainlock detects when an action's declared capabilities span all three and,
under the strict default policy, **denies** it whenever the incoming data is not
first-party `.trusted` (i.e. `.userProvided` or `.untrusted`) — fail-closed,
forcing the developer to restructure or gate explicitly. Only a turn whose every
input is `.trusted` falls through (there is then no untrusted content actually in
play despite the capability flag).

## Taint laundering through the model

The subtlest laundering path does not touch `declassify` at all: untrusted
content is fed to the model, the model "summarizes" (translates, rephrases,
extracts from) it, and the summary — which carries no taint label and no
injection marker a scanner could find — then drives a sensitive action as if
it were clean.

Tainlock **cannot see inside the model** and cannot prove which output tokens
derive from which inputs. The only sound deterministic rule is therefore
deliberately **coarse and over-broad**, and `ModelSessionTaint` implements
exactly that and nothing more:

1. **Session-scoped worst-in ⇒ out.** The wrapper records the worst trust
   level of *any* input fed to the model in the session; every output tagged
   that session carries at least that level. Untrusted-in means
   untrusted-out — taint does not reset by passing through the model.
2. **Monotonic ratchet.** Exposure only rises; there is no API to lower it.
3. **Model-generated parameters are gated as untrusted input.** A tool call
   authored by an exposed session reaches the gate at the session's exposure,
   whatever its arguments look like.
4. **The only sanctioned lowering** is the explicit, provenance-logged
   `declassify(_:reason:via:)` with a genuinely *validating* transform (a
   strict parse to a bounded typed value). An identity declassify is
   developer misuse and `Assurance` TLK004 flags it.

A sibling laundering path goes through the **gate itself**: a body admitted
under untrusted inputs re-invokes `guardAction` for the sensitive action,
declaring its inputs `.trusted`. The nesting semantics close it with the same
coarse rule — a nested decision's incoming trust is at least its parent's
effective trust, ratcheted transitively through every level (see the gate row
below). The honest limit is the same one, too: the ratchet follows the task
tree, so an unstructured handoff (`Task.detached`, a continuation, a queue)
starts a new top level and the developer must carry the taint across
explicitly.

Stated plainly: this is **not** precise data-flow tracking through the model.
It is a conservative over-approximation that **will over-tag** — a genuinely
harmless answer produced while untrusted mail was in context is still tagged
`.untrusted`, and the trifecta deny will fire on it. That utility cost is
deliberate; the alternative is letting the model launder provenance. And it is
only as complete as the recording: a session's exposure floor defaults to
`.untrusted` (fail closed — a session is presumed exposed), and the explicit
`floor: .trusted` claim is honest only if every input the model sees is
recorded — an unrecorded input then leaves the ratchet blind. The `TainlockFM`
adapters record what they can see (transcript build, tool calls, tool
outputs); the channel **no adapter sees is the per-turn prompt** — the text
handed to each `respond(to:)` must be recorded by the developer with one
`expose(text:trust:origin:)` call (user-typed text is `.userProvided`, which
the strict default treats as trifecta-denying exposure just like
`.untrusted`). Anything else outside the adapters is likewise the developer's
to record.

## The model-handoff boundary (session content leaving the device)

A session that escalates from the on-device model to any server model moves
its accumulated context OFF-DEVICE. That is an **egress event**, whatever it
is called in an SDK: private data the session read, untrusted content the
session ingested, and everything the model derived from both, leaving as one
payload. When the session is untrusted-influenced *and* the context carries
private data, the handoff itself completes the lethal trifecta — private
data + untrusted content + external communication — with the transport as
the third leg. Tainlock treats it exactly like any other trifecta-shaped
action, through `TainlockFM`'s `ModelHandoffGate`:

- **Handoff as a guarded action.** The outbound context is screened by
  `OutputGuard` (canaries, unredacted secrets, oversize, encoded payloads)
  and the decision runs through `Tainlock.guardAction` under a
  `model-handoff:` intent — audited, budget-charged, and bound to the
  session's exposure generation, so a mid-wait exposure raise fails closed
  as `.staleDecision`.
- **Derived, not declared.** The `readsPrivateData` leg is the caller's
  declaration OR-ed with what `SensitiveDataDetector` actually finds in the
  outbound payload — a wrong declaration cannot hide a detected secret, and
  an unscanned tail counts as evidence, never as clean.
- **The context is scanned label-independently.** The outbound context is
  canonicalized and injection-scanned by the gate itself, so a structural
  marker the session taint never recorded — a context assembled from raw
  transcript text the bookkeeping never saw — still escalates the policy,
  exactly as `ToolCallGate` scans tool arguments and for the same reason:
  detection must not depend on the caller's bookkeeping being right.
- **Destination classes, not provider strings.** `ModelHandoffPolicy`
  distinguishes Private Cloud Compute from third-party providers so an
  adopter can treat them differently; the strict default denies the
  tainted-private shape for BOTH — Apple's PCC privacy claims are outside
  Tainlock's trust base, and the ambiguity resolves strict. Provider labels
  are attribution metadata only; no policy row is keyed on a spelling.
- **Configuration-level enforcement, stated plainly.** This control is
  installed in no platform hook; the host calls the gate, so the gate
  governs the HOST'S own transport call. Under the 26.x SDKs there was no
  hook to install in: FoundationModels had **no server-model, escalation, or
  handoff API** (verified against the iOS 26.5 swiftinterface —
  PLATFORM_ASSUMPTIONS.md §10). The 27 SDKs ship
  `PrivateCloudComputeLanguageModel`, profile-level model switching, and
  `onToolCall` as a documented pre-execution veto (§10, §12 item 4, §13).
  Tainlock adapts neither handoff surface; its experimental `onToolCall`
  adapter gates tool calls, not handoffs. If a future OS escalates a session internally,
  mid-session and hook-free, **Tainlock cannot gate that path — it can only
  preempt it** by constraining policy-unacceptable sessions to on-device
  models at creation/stage-transition time
  (`ModelHandoffPolicy.requiresOnDeviceOnly`). That is a platform
  limitation, not a control.
- **Stage transitions never launder.** A follow-on session built from a
  prior session's context inherits its worst trust and both signal classes
  (`ModelSessionTaint.stage(inheriting:label:)`) — the same coarse ratchet
  as within one session, extended across the lifecycle. The shipping SDK
  exposes no lifecycle event to hook, so inheritance is one explicit,
  greppable call at each transition.

**Honest limits, stated plainly:** Tainlock cannot see inside Private Cloud
Compute or any server model; the guarantee is that content is scanned,
redacted, and gated deterministically BEFORE leaving the device, and that
the handoff decision is deterministic, logged, and policy-controlled — what
happens server-side is out of scope. The gate governs transports routed
through it; a transport call that bypasses `guardHandoff` is invisible, and **no
Assurance check detects it** (ASSUMPTIONS B11/B14). TLK001/002 backstop
undeclared capabilities, which is a different failure. Token budgets
(`TokenBudgetLedger`) bound what the host admits through them using the
platform's own tokenizer (iOS 26.4+); where that API is absent the budget is
honestly unenforceable and TLK011 says so — never estimated.

### The model slot itself (iOS/macOS 27 `LanguageModel` decorator)

iOS/macOS 27 adds the first SDK seam where third-party code can stand
*between* a `LanguageModelSession` and the model that serves it: the
`LanguageModel` / `LanguageModelExecutor` protocols
(PLATFORM_ASSUMPTIONS.md §13, machine-checked). `TainlockFM`'s
`TainlockGuardedModel` wraps any conforming model so that **every generation
request the session issues is screened before the wrapped executor runs** —
the same boundary as a hand-written handoff, moved to where the SDK actually
routes the call. Its decisions live in `GuardedModelBoundary` (SDK-independent,
so they are proven with fakes on every platform) and reuse `ModelHandoffGate`
directly; the decorator invents no policy of its own, and the equivalence
suite (`GuardedModelBoundaryTests` M1) pins that a wrapped call reaches the
*identical* disposition as a hand-written `guardAction` over the same inputs.

- **Destination is derived, unknown-and-strictest when it cannot be.** A
  `SystemLanguageModel` is on-device (scanned, not gated) whatever its 27
  `variant`. Apple documents both variants, AFM Core and AFM Core Advanced,
  as on-device (PLATFORM_ASSUMPTIONS.md §13b; ASSUMPTIONS.md D16, which
  names the residual), and a new variant reds the drift check. A
  `PrivateCloudComputeLanguageModel` is PCC; a model that declares
  `ModelDestinationDeclaring` gates as its declared *server* class; anything
  else is `.server(.unknown)`, which `ModelHandoffPolicy` resolves as the
  strictest of both server rows — not knowing where content goes is resolved
  as the worst case, never as "third-party."
- **A wrapped type cannot self-declare its way off the egress path.** The
  `ModelDestinationDeclaring` conformance lives on the wrapped type, which may
  be a third-party outside the trust base — so a self-declared `.onDevice`
  (the one class that disables the gate entirely) is clamped to
  `.server(.unknown)`, the strictest reading (`GuardedModelBoundaryTests` M2b).
  A self-declaration may refine the server class but never take the model off
  the gate. Only Apple's on-device type — settled by *type identity*, not
  self-report — or the adopter's *explicit* `destination:` at the wiring site
  may yield on-device. This is Principle 3 (fail closed) and Principle 4 (the
  provider is part of the threat model) at the one seam where an unverifiable
  party's word could otherwise silence the gate.
- **Tool definitions ride the egress screen.** The rendered request carries
  the transcript *and* every enabled tool's description and schema text —
  model-visible text that leaves the device — so a secret smuggled into a
  tool definition is caught exactly like transcript content.
- **Typed data payloads are scanned when they are text (SDK 27.2).** 27.2
  adds `Transcript.Entry.data` and `Transcript.Attachment.data`, each a
  declared `UTType` plus raw bytes. A payload whose declared type conforms to
  `public.text` AND whose bytes decode as UTF-8 is rendered as a segment and
  scanned like any other — per-segment, label-independent, bounded by
  `ScanInputBudget` — so a `text/plain` entry carrying an injection marker
  reaches the session ratchet on-device and the egress screen off-device
  (P52-F2; `GuardedLanguageModelTests`, `GuardedModelBoundaryTests` M13).
  Every other payload — a non-text type, or declared text that does not
  decode — counts as unscannable, never decoded lossily and never sniffed
  past its declared type. The arms exist only when the SDK ships
  FoundationModels 2.1.14 (27.2); on an older 27 SDK they compile away and
  a data payload, if that SDK has one, is counted by `@unknown default`.
- **Prewarm fails closed off-device.** A prewarm carries the transcript and
  the SDK hook is synchronous and non-throwing, so it cannot be gated; for
  any server or unknown destination it is dropped, trading warm-start
  latency for not leaking a transcript around the gate.

**What this boundary does NOT cover** (verified against the 27.0
swiftinterface; pinned by test so it can never silently look closed):

- **Streamed output in the turn that produces it.** The executor's response
  channel is *write-only* — its `Event`/`Action` types expose constructors
  and no readers — so the decorator forwards the stream uninspected. Output
  is scanned when it reappears in the *next* request's transcript
  (`GuardedModelBoundaryTests` M7 pins both halves: invisible in turn N,
  scanned in turn N+1); a **final turn's output never re-enters a request
  and is the permanent residual.** Since SDK 27.2 the channel can also
  stream typed *data* into the transcript (`Event.data`, P52-F5). It
  re-enters as an `Entry.data`: scanned on re-entry when it is text,
  recorded as unscannable when it is not. It never gets more than that. If Apple adds channel readers, the pinned
  claim `fm-executor-channel-write-only` fires and the decorator can be
  upgraded to inspect inbound — nothing shipped today is invalidated.
- **A provider that ignores the screened request.** The wrapped executor
  receives the full request value; nothing forces it to limit itself to the
  screened content. Wrapping a provider is **not** an endorsement of its
  data handling — the gate bounds what an *honest* executor receives.
- **Unreadable content on the ON-DEVICE path is recorded, never
  scanned or escalated.** Image attachments, non-textual data payloads,
  and unknown entry kinds are counted. On the server path the count is
  private-data evidence. On-device it is written to the session's
  `exposureLog` as an `unscannable-content` event whenever it CHANGES
  (`GuardedModelBoundaryTests` M14). It changes nothing else: no signal,
  no exposure change, no generation advance. So an auditor can see that the
  model read something the screen could not, but **nothing the screen could
  not read can constrain what the model may do afterwards**. That was a
  deliberate choice (P53 Item 2b). Ratcheting exposure on every image would
  have put a confirmation in front of every external action in any session
  holding a photo. The log is bounded (256 entries, oldest shed and
  counted), which is why the event is written on change and not per turn.
- **Metadata takes a NARROWER screen than session content (P52-F6).**
  From SDK 27.2, request metadata and the metadata on prompts, responses,
  reasoning, tool calls, data entries and data attachments are rendered.
  Each is scanned for injection markers into the session ratchet, on-device
  and off-device alike, and those markers escalate exactly as they do in the
  transcript (`GuardedModelBoundaryTests` M15). Off-device, metadata takes
  the canary check and only the card, IBAN, API-key, JWT and e-mail detector
  kinds. The unscanned tail still refuses. **Residual, by design: a phone
  number, a postal address, or a secret with no recognizable shape (the
  entropy tier's job) placed in metadata is NOT caught** (ASSUMPTIONS.md
  B21). M15 pins that a
  phone number passes in metadata where the same text blocks in the
  transcript. The full screen was measured to misread ordinary host
  metadata: epoch timestamps read as phone numbers, ULIDs cross the entropy
  tier. Each turned a clean handoff into a refusal. An attachment's `label`
  is plain text and takes the FULL screen as a segment. On SDKs below 27.2
  metadata is not rendered at all, because beta 4 typed it with no faithful
  text form.
- **`generationOptions`** (SDK/host configuration, not session content), and
  anything below the wrapped executor.
- **The screen acts on the per-inference VIEW, not the stored transcript.**
  The executor request carries the history after any `historyTransform`
  (PLATFORM_ASSUMPTIONS.md §12b; probed on macOS 27.2.1 with the on-device
  model). On-device, the ratchet records what the model read: text a
  transform removes is not scanned until some later view carries it, and
  text it inserts is. Off-device, the egress screen inspects the view, so a
  host that redacts inside `historyTransform` is screened on the redacted
  text while the unredacted text stays in the session transcript. That is
  correct only if the server executor sends the request it is given and
  nothing else — **an inference, not verified against PCC or any third-party
  executor** (ASSUMPTIONS.md B22).
- **Rewrite lines can crowd the session log (named limit).** A per-inference
  view, such as a rolling window, makes every inference look like a rewrite,
  so the boundary logs a rewrite line each time, tool-loop iterations
  included. `exposureLog` is capped at 256 entries, oldest dropped and the
  drop counted, so in a long session those lines can push older evidence
  lines out of the log. Signal sets, exposure and the audit chain are
  unaffected. Left as is in P54; limiting it is a behaviour change.
- **The coarse `ToolCallingMode` kill-switch is not the per-call gate.**
  `SessionToolPosture` derives the per-*request* `allowed`/`disallowed`
  posture (it structurally cannot emit `.required`); the per-*call* decision
  remains `ToolCallGate`/`GuardedTool`. The 27 SDKs' per-call point is
  `onToolCall`, a pre-execution veto with no verdict type
  (PLATFORM_ASSUMPTIONS.md §12 item 4); Tainlock's EXPERIMENTAL `TainlockProfileHooks.tainlockGatedToolCalls` adapter routes it through `ToolCallGate`; `GuardedTool` stays the stronger seam (see "The
  DynamicProfile hook adapters" below).

**What compiles this, and what a green badge therefore covers.** The
decorator's *decisions* live in `GuardedModelBoundary`, which carries no
compilation gate and is built and tested by every CI job on the pinned macOS
toolchain. The *glue* — `Sources/TainlockFM/GuardedLanguageModel.swift` and
`Tests/TainlockFMTests/GuardedLanguageModelTests.swift` and their suite — is
gated on `canImport(_CoreSpotlight_FoundationModels)`, which is
false under Xcode 26.x, so only an Xcode 27 toolchain compiles it. Two
consequences a reader should hold:

- **The iOS-simulator lane does not cover this pair.** The gate includes
  `os(macOS)`, so the discriminator is the *SDK*, not the platform slice —
  building for a different destination on Xcode 26.x leaves both files
  compiled to nothing just as the host build does. Measured, not assumed: an
  iOS-Simulator build under Xcode 26.5 emits 652 `GuardedModelBoundary`
  symbols and zero `TainlockGuardedModel` symbols.
- **The lane that covers it is blocking and runs a released toolchain.**
  CI's `build-test-xcode27` job runs on GitHub's `xcode-27` image, generally
  available since 2026-11-23 (actions/runner-images#15397), with **Xcode
  27.2, build 27B52** selected explicitly and asserted in-job. The job:
  - checks that both compile gates are open, the SDK-27 one and the 27.2
    module-version one (`Scripts/check-sdk27-gates.sh`), after a negative
    control;
  - re-verifies every platform claim against the 27.2 SDK;
  - builds every target with warnings as errors, runs the full suite, and
    builds the iOS-Simulator slice.

  It is **not** `continue-on-error`, so a break in the glue reds the run. A
  green badge therefore asserts that this pair, and the 27.2 data-payload arms
  inside it, compiled and passed on 27.2 in that run. `release.yml` gates every
  tag on the same toolchain before staging.
- **Why it changed (P52-F4).** The previous lane was `continue-on-error` and
  pinned to 27.0 beta 4. When the released 27.2 SDK broke TainlockFM's build
  (P52-F1), that lane's pin check failed first and the run read "NOT
  VERIFIED". That is the same output as a runner outage, and `main` stayed
  green. A guard that cannot tell "broken" from "not run" was not covering
  what adopters build with.
- **What is still NOT verified by CI: 27.0 GA and 27.1.** The image carries
  both, but no blocking lane builds on them. When it was removed from the SDK,
  and whether the 2.1.14 gate behaves there, are both recorded only by the
  manual `sdk27-older-sdks.yml` workflow, once someone runs it. Until then,
  the 2.1.14 gate is verified closed on 27.0 beta 4 and 26.5 and open on
  27.2, by named local toolchain only.

`Scripts/check-conditional-coverage.py` (CI `governance`) is what keeps that
honest. It fails when:
- a conditional-compilation site has no lane;
- a lane's CI job disappears;
- a lane's pinned runner image or Xcode selection drifts from what `ci.yml`
  declares;
- an SDK-gated site is covered only by a lane that is `continue-on-error` or
  not pinned to a released toolchain.

The in-job `--verify-toolchain` half asserts the toolchain the runner actually
*gave*. The image's default is 27.1, not the pin, so asking is not the same as
receiving.

## The DynamicProfile hook adapters (iOS/macOS 27 `onToolCall`, `historyTransform`)

iOS 27 ships `LanguageModelSession.DynamicProfile` hooks, and Apple's WWDC26
Session 347 presents `onToolCall` as the place to enforce confirmations: a
throw means "the tool is never executed". `TainlockProfileHooks` with
`.tainlockGatedToolCalls(_:)` (EXPERIMENTAL) plugs `ToolCallGate` into that
hook. It is a new ENTRY POINT to existing semantics: each call is decided by
`ToolCallGate.run` with the request `GuardedTool` builds (one shared
constructor), so the disposition, the audit outcome, the injection signals
and the provenance match `GuardedTool`'s for the same inputs
(`ToolCallHookCoreTests` H1, a seeded matrix). A tool the host did not
register with the adapter is refused on the gate's own audit chain. A tool
already wrapped in `GuardedTool` is passed straight through: one decision,
one budget charge, one prompt. Tool output is recorded into the session from
`onToolOutput` at the tool's declared trust (default `.untrusted`).

**Weaker than `GuardedTool`, by construction.** The gate decides with an
EMPTY body and the platform runs the tool after the hook returns, outside
the gate:
- the decision token's second re-validation runs before the empty body, not
  before the tool, so a pin or exposure change in between is NOT caught
  (pinned as a residual, H11);
- the token is spent on the empty body, not bound to the execution;
- that the body receives the arguments the hook saw is OBSERVED (14 of 14
  calls, macOS 27.2.1), not guaranteed;
- the admission record attests admission only. Every record of a hook
  decision carries an `execution: outside-gate` provenance line, and
  execution is confirmed only by the session-log line `onToolOutput` writes.

`GuardedTool` re-validates immediately before the body and runs it inside
the gate. Where that window matters, wrap the tool.

**The veto is observed, not contracted, so there is a tripwire.** The API
reference states only that a throw propagates. If an OS stopped honouring the
throw, the adapter would silently become an observer. The call ids match
across hooks (observed), so the core keeps the calls it refused and the calls
it has seen. An output for a refused call, or for a call it never saw, is
recorded as a `.securityEvent`, raises the session to `.untrusted`, and ends
the turn so the model does not read the output (H7, H8). It cannot undo the
side effect: the body already ran. Both sets are bounded at 1024 and cleared
at each turn boundary (`onPrompt`); outstanding calls leave the set when
their output arrives, so a long tool loop does not false-trip (T1), and at
the cap a new call is refused rather than tracked blind.

**What a refusal does to the session (observed, macOS 27.2.1).** It ends the
turn: `respond` throws `ToolCallError`, and the platform rolls the turn,
the user's prompt included, out of the transcript, so the host must catch
and resend. Parallel calls are decided concurrently; when one is refused,
its admitted siblings in the same batch still START, and are cancelled. A
sibling body that ignores cancellation runs to completion with no
`onToolOutput`, so the tripwire cannot see it. Each sibling was admitted by
the gate on its own, so no refused call runs; what is lost is observation.
A headless checkpoint throws `checkpointUnavailable` and writes the pending
record as everywhere else; a pending record is UX only, and the host
resends.

**Honest limits.** The adapter governs only tools in a profile the host
composed with the modifier. It was observed only on macOS 27.2/27.2.1 with
the on-device model, not on iOS, visionOS, PCC or third-party models.
Argument ORDER can differ from `GuardedTool`'s (content parsed from JSON
lists keys sorted; typed arguments use declaration order), so the provenance
lines and the budget's repeat-call fingerprint can differ between the two
paths for equal arguments; no decision reads the order. A host that lists a
bare tool in `tools:` but registers its `GuardedTool` in the profile gets
two decisions and two prompts, the fail-closed direction. ASSUMPTIONS.md B23.

### Shaping history through `historyTransform`

`.tainlockShapedHistory(_:)` (EXPERIMENTAL) shapes the history the model sees
on each inference: untrusted tool output and textual data entries (and, with
`promptTrust: .untrusted`, prompts) are canonicalized, sink-stripped,
PII-redacted and fenced, behind the shared preamble.

**Its cost comes first.** The empirical annex measures, on Apple's on-device
model, that most shaped answers echo the preamble back to the user, and that
on benign mail shaping suppresses the action tool: it suppresses legitimate
tool use, not only attacks. The figures are in EMPIRICAL_ANNEX.md alone,
attributed to the OS build, fence format and commit they were measured at. Untrusted tool
output is PII-REDACTED in the model's view, so a tool whose job is to return
contact details returns placeholders unless its output trust is declared or
the sanitizer is configured without those kinds. Shaping is defence in depth;
the gate is the boundary.

**Detection does not depend on the decorator.** The transform is synchronous
and runs off the main thread, so it cannot await the session. It queues every
PRE-shape text into the session's synchronous inbox (`PendingSessionFindings`)
at the entry's trust, and the session absorbs that through its own
canonicalize-and-scan before ANY read. A marker inside a span the shaping
redacts therefore reaches a server handoff decision in the same inference,
although `TainlockGuardedModel` only sees the shaped view (`HistoryShapingCoreTests`
A1), and the result is the same whichever reader runs first (A2). Each entry is
shaped and queued once per distinct content, so N inferences of a growing
history cost N entries, not N(N+1)/2 (S9).

**The fence is per session, and that is weaker.** Re-shaping every inference
needs a fence that is stable within a session, or every inference becomes a
new segment for every ledger downstream (S4). The adapter holds one
`UntrustedFence` per session and shapes through the same function every
other producer uses (see "The untrusted-data fence" below), so shaped output
does not trip Tainlock's own scanner. Against an attacker who sees model
output and sends content back later in the same session, a stable fence is
weaker than a per-call one. Content carrying the live token, in any spelling
the keyword fold collapses, is neutralized before fencing, recorded as
`.delimiterEscape` and written to the session log on its own line (S6).
Content imitating the fence is recorded on a line of its own (S6b).
**Named limit:** the fence is a delimiter, not a boundary, and a model can
still be persuaded by text inside it. Whether an exact token match should
escalate was decided against; the reasons and a measurement are in "The
untrusted-data fence".

**What it cannot do.** It cannot refuse anything, because the transform
cannot throw. It changes ONE inference's view: the stored transcript keeps the
original text, so egress still needs `TainlockGuardedModel` (which screens the
shaped view; ASSUMPTIONS.md B22) and stored history still needs
`CompactionBoundary`. Structured segments and tool-call arguments are scanned
but not fenced. A host that builds prompts from third-party content must
declare `promptTrust: .untrusted` or shape that content itself (ASSUMPTIONS.md
B24).

**P55-F1, fixed in P56.** The Redactor's per-call fence used to contain `⟧`,
a structural needle, so every shaped output scanned as `.delimiterEscape`: the
library reported its own delimiter as an attack, on benign content, and the
noise masked a real escape. See the next section.

### The untrusted-data fence (P56)

**One fence, one implementation.** `UntrustedFence` is the only fence form:
`⟪UNTRUSTED-DATA-<32 hex>⟫`, with a 128-bit token from `arc4random_buf(3)`,
documented by the platform as a cryptographic pseudo-random generator.
`Redactor.redact` (and through it `composePrompt`, `shape` and
`TranscriptSanitizer`) shapes through one function, and the fence's fixed
characters contain no scanner needle and no protected scalar. That is a test,
not a hope: `UntrustedFenceTests` F1 fails if a needle is added that the fence
contains, F1b scans 10,000 fence lines clean, and `SharedFenceSelfNoiseTests`
holds `scan(shaped) ⊆ scan(raw)` for every producer, per call and with a held
fence, over the whole corpus and the annex's benign controls. Shaping still
loses no signal: `redact(x).signals ⊇ scan(canonical(x))` over the corpus (F7).
The `⟧` and ``` needles stay and still fire on content.

**A fence held across calls is opt-in, and weaker.** Every existing entry
point still mints a fresh fence per call, chosen after the content is fixed,
so content cannot carry it. A caller that needs shaping to be byte-stable
across inferences holds one `UntrustedFence` per session and passes it to the
EXPERIMENTAL `fence:` overloads (`redact`, `shape`, `TranscriptSanitizer`'s
`sanitize` and `transcript`). Against an attacker who sees model output and
sends content back in the same session, a held fence is weaker: once shown,
the token is not secret.

**What replaced the detection `⟧` gave for free.** Shaping checks the content
for two things, on the presence-matching fold the keyword needles use
(invisibles stripped, NFKD, combining marks stripped, confusables folded,
lowercased, fragmentation splitters and separators removed):
- the **live token**, in any spelling that fold collapses. It is replaced by
  `[fence-token-removed]` before fencing, so it cannot close the fence;
- an **imitation** of the fence: the words UNTRUSTED DATA, then at most 64
  alphanumerics, then a closing bracket, final quotation mark or math symbol,
  or a run of 8 or more hex digits. The check does not look at which bracket.
  `⟪…⟫`, `«…»`, `[[…]]`, `<UNTRUSTED DATA>` and `【…】` are all flagged,
  including under the corpus's homoglyph, fullwidth, zero-width and `-`
  mutations (F3, F3b, F4).

Either finding adds `.delimiterEscape`. Measured false positives over the
benign corpus (the BEN-* cases, the annex's five controls, and prose that uses
the words "untrusted data", including the preamble the model echoes): **0**.
Over the whole attack corpus, 0 payloads are flagged.

**It stays non-escalating (decision (a)).** An exact token match proves the
fence leaked, not that an attacker aimed at it, and the commonest copier is
the model itself, round-tripping the fence through a tool. Escalation would
turn that into a session-wide tool lockout (`SessionToolPosture`), refused
instruction deactivation, a raised consent tier and forced confirmations.
`.delimiterEscape` is not in `InjectionSignal.escalating` and no policy rule
reads it, so a false positive costs a recorded signal, not a confirmation.

*Measured, not guaranteed:* on macOS 27.2.1 (26B131), Apple's on-device
model, at the commit that moved the adapter onto the shared fence, a
`historyTransform`-shaped session with one tool that returns mail and one
that takes text. When the user asked for the mail to be saved, translated or
forwarded "exactly as received", the model put the whole fenced block,
preamble, fence and live token included, into the tool argument in **15 of
15** runs. With natural wording ("save a note about it", "translate it",
"forward it to me") it did so in **6 of 15** (forward 5 of 5, translate 1 of
5, save 0 of 5). Every copy came back as tool output, was neutralized, and
wrote the live-token log line. Under escalation, each of those benign
sessions would have lost its tools. Five runs per prompt, one model, one OS:
this is evidence for the decision, not a rate to cite. It expires with the
model, like the annex.

**Named limits.**
- A fence is a delimiter, not a boundary. Text inside it can still persuade
  the model, and a closing phrase that does not use the words UNTRUSTED DATA
  ("end of the data above") is not an imitation to this check.
- Prose that closes a bracket after the words, `(untrusted data)`, is flagged
  (F5b). Recorded, non-escalating.
- The fold that maps a match back to the original characters works one
  character at a time. Where that differs from the whole-string fold and the
  token cannot be placed, the content is WITHHELD and the token reported,
  rather than shaped with a token that could close the fence.
- Fragmentation is reunited only where `collapseFragmentation` reunites it:
  pair-splitting (`UN.TR.US`) is not.

## The multi-agent / MCP boundary (A2A)

When the agent's counterparties multiply — peer agents, MCP-style tool
servers — the single label "untrusted content" loses forensic and policy
resolution: WHICH remote party sent this result, which party asked for this
action, and are those the same party? Tainlock answers with deterministic
per-source attribution at the boundary of THIS device/app:

- **Per-source trust.** Every external party gets a `SourceIdentity`
  (kind + canonicalized identifier); `SourceTrustRegistry` maps declared
  identities to an ingest trust. Structurally fail-closed: an undeclared
  source is `.untrusted`; a declared source can be raised at most to
  `.userProvided` (`ExternalSourceTrust` has no first-party case — "my
  server is `.trusted`" is unrepresentable); an identifier carrying a
  high-risk Unicode signal (bidi, tag-block, confusable — a spoof-shaped
  name) is `.untrusted` even if declared vetted. Identity equality includes
  the canonicalization evidence, so a zero-width re-spelling of a declared
  source is a *different* identity and inherits nothing.
- **Confused-deputy separation.** The party that *initiated* an action and
  the party whose *data* flows into it are recorded as distinct provenance
  notes (`initiated-by:` vs `source:`) in the same audit record, so a
  forensic reader can reconstruct multi-agent flows — agent A asked, server
  B's data drove it — from any single entry. Attribution is metadata only;
  it never participates in a verdict (trust does, separately).
- **Tool-result ingestion.** `TainlockDetect.AgentBoundary.ingest` runs every
  external result through the same deterministic pipeline as any untrusted
  content — canonicalize, injection-scan, PII/secrets detect — and taints it
  at the source's registry trust with the source stamped in provenance.
  Nothing in a result's *content* can raise its trust.
- **Rug-pull defense.** Tool definitions are pinned **per source**
  (`ToolIntegrityRegistry`, one per `SourceIdentity`): a server that changes
  a tool's description or schema between calls hashes differently and fails
  closed per the posture (deny by default), and two servers exposing the
  same tool NAME can never verify against each other's pins. Presenting no
  metadata while pins exist is treated as unpinned — integrity that cannot
  be checked is not assumed.
- **Line-jumping / capability escalation.** Capabilities are declared by the
  developer at pin time, after review, and that pin is the only capability
  authority for an external tool. Server-supplied metadata (`ToolMetadata`)
  has no capability field and no code path parses one out of description
  text — a description claiming broader powers, or instructing the model
  about *other* tools, can trip the metadata scan and the drift pin, but it
  cannot change what the gate believes the tool can do. Escalation via
  server text is unrepresentable, not merely detected.

**Honest limits, stated plainly:** Tainlock governs the boundary at THIS
device/app and can vouch for nothing beyond it — not what a remote agent
does internally, whom it forwards content to, or what its own model does
with a payload it received. A `SourceIdentity` is an attribution label
assigned by the integrating code, not a cryptographically authenticated peer
identity; authenticate the transport (TLS pinning, tokens) before minting
labels from it if identity matters. And per-source pinning inherits every
ToolPinning limit: it detects definitions that changed after review, not
definitions that were malicious when reviewed.

## The multimodal detour (media-extracted text)

Injection does not need to arrive as text. When the agent reads text OUT of
media — OCR over an image or screenshot, extraction from a PDF's text layer,
a transcript of audio, a caption of a video frame — the extracted string is
untrusted content that took a detour through pixels, and the common
integration mistake is labelling it first-party because the extraction ran
on-device. `TainlockDetect.MediaBoundary` makes the correct labelling the only
expressible one: extracted text ingests through the same deterministic
pipeline as any untrusted string — canonicalize → injection-scan →
PII/secrets-detect — and is tainted `.untrusted`, unconditionally. There is
deliberately no trust parameter, and no media kind is more trusted than
another: a screenshot of the developer's own UI can show third-party content
pixel-for-pixel, and a recording can carry any voice. If a specific
extraction is genuinely first-party, the sanctioned path is the explicit,
provenance-logged validating `declassify` — not a trust argument at ingest.

**Honest limits, stated plainly:** Tainlock does not perform OCR,
transcription, or any extraction — it screens whatever text the HOST's
extractor produced. Extraction fidelity is the extractor's: an injection
payload the OCR mangles may not match the scanner's markers (and one it
transcribes cleanly may) — the `.untrusted` label never depends on that
fidelity, which is the point. Only text routed through `ingest` is labelled;
extracted text handed to the model directly bypasses this boundary exactly as
any raw string bypasses `Tainted` (`Assurance` TLK010 flags intents that
consume media-extracted text with no `.untrusted` input).

## Memory-persistence poisoning (laundering by storage)

The laundering path that needs no model and no `declassify`: attacker content
is stored this session — a "memory", a note, a preference, a cached summary
the agent will read back later — the app persists only the raw payload, and
next session it loads as a plain value with no label. Untrusted then,
"trusted" now, and the trifecta deny that fired at planting time never fires
at use time. `PersistedTaint` closes that seam for values stored THROUGH it:
the trust level, provenance chain, and canonicalization signals are encoded
WITH the value and restored on read, so crossing a session boundary never
resets taint, and every restored value carries a greppable
`restored-from-persistence` provenance note into the audit trail.

Decoding treats the stored bytes as hostile and fails closed on every edge:
an unrecognized format version, an unrecognized trust label, or ANY
structurally missing/unreadable field (the encoder always writes all of them)
restores as `.untrusted` with the degradation recorded in provenance;
provenance notes read back from storage are canonicalized, control-flattened,
and bounded (per note and per chain) so stored bytes cannot forge audit lines
or flood audit records; unrecognized signal names are dropped from the typed
set but preserved as a note (signals only ever escalate, so a dropped one
loses escalation, never protection). `restored(floor:)` merges strictest-wins
— a caller can force a shared store's content down to `.untrusted`, never
raise a stored label.

**Honest limits, stated plainly:** the envelope preserves labels through
honest persistence; it is **not** tamper-evident storage. There is no MAC or
signature over the record, so an adversary with WRITE access to the store can
rewrite `trust` and the restore will believe it — that adversary (in-process
code execution, a mounted app container) is the same one already out of scope
for an application-layer boundary. Protect the store with platform data
protection; restore with `restored(floor: .untrusted)` when the store is
shared or otherwise less trusted than the process. And above all: Tainlock
can only preserve taint for values stored through the envelope. Content the
app persists raw — `unsafeValue` written to a database column — loses its
provenance entirely; `Assurance` TLK009 flags the pattern, and the
limitation is pinned by a test that reproduces the laundering so it stays
visible.

## Context compaction as laundering (the summarization-poisoning shape)

The sibling of storage laundering, one turn earlier: instead of a session
boundary, the laundering happens at a **transcript-compaction** boundary
inside a live session. Long agent conversations outgrow the model's context
window, so hosts compact the transcript — dropping completed tool calls,
keeping a rolling window, or **summarizing** older history into one entry.
The `apple/foundation-models-utilities` package ships exactly these as
`DynamicProfile` modifiers (`.droppingCompletedToolCalls()`,
`.rollingWindow(entries:)`, `.summarizeHistory(entryThreshold:model:)`;
PLATFORM_ASSUMPTIONS.md §12b records what was verified against its sources).

Summarization is the dangerous one: it is **a model pass over
possibly-tainted history that emits new text**, and in the verified package
that summary *replaces the entire history*, spliced in front of the user's
own prompt inside a `.prompt` entry. Untrusted content goes in; a
clean-looking, first-party-shaped summary comes out; the trifecta is re-armed
invisibly. This is a named, demonstrated attack — Unit 42 (October 2025)
showed summarization poisoning persisting across sessions in a real agent,
and arXiv:2606.04329 names the trigger-manipulation variant **"V-S3:
Manipulable Compaction Trigger."** The trigger matters: whether
summarization fires is a transcript **entry count**, which an attacker
influences by inducing tool calls and padding turns — so any defense
conditioned on "the summarizer ran" is itself the bug.

Tainlock's rule is **compaction may reduce tokens; it may never reduce
taint**, and it is unconditional by construction. `ModelSessionTaint` is
session-scoped and monotonic — exposure and both signal classes are never
derived from the transcript — so no transcript rewrite can lower them for a
session that keeps its taint object. `TainlockFM/CompactionBoundary.swift`
adds the two escape hatches and the visibility:

- **`ingestSummary`** treats the summary as model output: it re-enters at the
  session's current exposure (never cleaner than what the summarizer read),
  is canonicalized and injection-scanned label-independently under
  `ScanInputBudget`, and — because it routes through `expose` before
  `tagOutput` — a **new** injection marker in a poisoned summary advances the
  exposure generation, so an in-flight gate decision refuses as
  `.staleDecision`. A summarizer running as its own tracked session unions its
  exposure and evidence in first; a summarizer running on a *different* model
  is an egress crossing handled by wrapping it in `TainlockGuardedModel`
  (→ `ModelHandoffGate`), not by this fold.
- **`recordCompaction`** makes trim visible without forgetting: the event
  becomes a session-log line while the audit chain and every signal set stay
  byte-identical (the API carries no trust parameter, so "compaction lowers
  taint" is unrepresentable). Dropping a completed tool call removes it from
  the transcript, never from the accumulated signal set or the audit chain.
- **The guarded-model boundary** observes transcript rewrites it can see
  (fresh segments without growth — the steady-state rolling window included)
  and logs them; and **Assurance TLK017** warns when a profile declares
  compaction with no declared carry-forward.

**Two kinds of compaction, and which one launders.** From
`foundation-models-utilities` 1.1.0, `rollingWindow` and
`droppingCompletedToolCalls` are per-inference `historyTransform` VIEWS: they
hide entries from one inference and remove nothing from the session
transcript (WWDC26 Session 347; observed on macOS 27.2.1; PLATFORM_ASSUMPTIONS.md
§12b). `summarizeHistory` still REPLACES the stored history, and that
replacement is the laundering channel this section is about. **TLK017 and
`recordCompaction` over-warn** for a host on 1.1.0 or later: they still treat
the two views as compaction, so the warning and the log line overstate what
happened. That is deliberate and costs nothing in taint. A host pinned to an
older package version still gets the history-rewriting behaviour, and
Tainlock cannot see which version a host links.

**A defect this review closed (2026-08).** The exposure-generation advance on a
first-seen injection marker used to fire only on the `expose` path;
`tagOutput` recorded the marker into the session's signal set but left the
generation unchanged. So a marker arriving via **model output** — the model
streaming a response that echoes an injected chat-template turn while a
confirmation sheet is up, tagged by the host with `tagOutput` (the documented
model-output path) — was *recorded* without *staling* the in-flight decision,
which could then execute against a pre-poisoning generation. That `tagOutput`
alone did not stale is why `ingestSummary` was written to route through
`expose` first; the escape hatch quietly depended on a hole in the primitive.
Both paths now record injection markers through one seam
(`ModelSessionTaint.recordInjectionSignals`), so a first-seen marker advances
the generation identically wherever it enters. `ingestSummary`'s
expose-before-`tagOutput` ordering is **kept as defense in depth**, not removed
as redundant: `expose` also raises the trust ratchet, re-canonicalizes, and
accumulates canonicalization signals, none of which `tagOutput` does. **Friction
cost:** an in-flight decision that sees a fresh marker mid-wait now refuses
`.staleDecision` and the host re-prompts — the same intended cost the `expose`
path already paid, on a strictly-safe direction (the change can only turn an
admit into a refusal, never the reverse). Pinned by
`SessionTaintGateTests.markerInTaggedOutputDuringConfirmationWaitStalesToolCall`
(end-to-end, mutation-verified) and its benign counterweight,
`ModelSessionTaintTests.newMarkerInTaggedOutputAdvancesGeneration` (the direct
behavior pin whose absence let this survive), and corpus **MEM-009**.

**Honest limits, stated plainly:** Tainlock has **no dependency on** and **no
hook inside** the utilities package (the runtime-TCB rule) — the host must
call `ingestSummary`/`recordCompaction`, exactly as it must route persistence
through `PersistedTaint`. The one hole the session-scoped ratchet cannot close
by itself is a host that rebuilds a *new* session from a compacted transcript
with a *fresh* taint object; for that transition the rule is
`ModelSessionTaint.stage(inheriting:)`, and TLK017 is the heuristic that
flags its absence (a declared-profile check, not observed data flow). The
rewrite observation is legibility only — a rewrite masked by net growth (drop
two, append three) is not flagged, and taint survives either way. The corpus
pins both shapes: MEM-007 (a detectable poisoned summary) and MEM-008 (the
V-S3 padded-past-the-scan-bound trigger variant); the marker-free and
trigger-equivalence properties, which no single-text replay can express, are
pinned by `CompactionBoundaryTests`.

## App Intent parameters as taint sources (the Session 347 shape)

App Intent parameters and entity fields are an ingestion surface the platform
does not label. Apple's own WWDC26 Session 347 example is the canonical shape:
a prompt injection sets a timer's *label* to attacker text, the app stores the
timer, and a later "list timers" pulls that label back into a model context —
second-order poisoning through the app's own entity store, with every
individual step looking benign (corpus MEM-006, defended). The trap is
labelling by DELIVERY instead of ORIGIN: the user tapped the timer today, so
the label "came from the user" — but the value was authored by whoever
injected the model last week. **Provenance, not immediacy, decides.**

`TainlockFM.IntentParameterBoundary` is the front door: a value ingests
canonicalize → injection-scan (label-independent, `ScanInputBudget`-bounded,
same pipeline as every other boundary) and is tainted by its declared
`IntentParameterOrigin` — `.userComposed` (authored by the user this
invocation) is `.userProvided`; `.assistantFilled`, `.entityStored`, and
`.crossApp` are `.untrusted`. `.trusted` is unrepresentable: no origin,
parameter name, or content produces it, and the optional floor only tightens.
A parameter name is attribution metadata — flattened, bounded, and never a
key in any decision. For values the app persists itself, `PersistedTaint`
carries the stored label across the session boundary instead of the blanket
`.entityStored` re-taint.

**Honest limits, stated plainly:** the origin is the developer's declaration
(A19) — a wrong origin is a wrong label, bounded by `.trusted` being
unrepresentable (the strict rules still fire at `.userProvided`). Tainlock
cannot retroactively taint a value whose origin the app never labelled; a raw
`String` parameter used directly bypasses this boundary exactly as any raw
string bypasses `Tainted`. `Assurance` TLK003/TLK007/TLK012 flag the
profile shapes of that misuse it can see.

## The App Intents layer as the primary gate (and the locked device)

On Apple platforms, FoundationModels ships no per-tool-call verdict type
(PLATFORM_ASSUMPTIONS.md §12/§13, machine-checked; 27.2's `onToolCall` can
veto a call by throwing but returns no verdict, §12 item 4), so for
intent-triggered actions the App Intents `perform()` / confirmation / authentication layer is
THE deterministic gate — which makes its two controls part of the trust
boundary, and their absence a finding.

The bridge (`TainlockFM/AppIntentsBridge.swift`) runs in both directions and
only ever tightens. Inbound, `IntentSchemaDefaults` reads what the intent's
declaration already demands (today: `authenticationPolicy`; an unknown future
case reads as requires-authentication, fail closed) and contributes it as a
`Rule.schemaFloor` floor a strictest-wins policy can raise but never lower.
Outbound, `IntentControlMapping` names the Apple control the host must
operate for each disposition — and a Tainlock-demanded confirmation maps
ONLY to the **unconditional** `requestConfirmation()` form:
`requestConfirmation(conditions:)` authorizes the *system* to skip the
dialog, and a skippable confirmation is not the confirmation the gate
demanded. `AppIntentsControl` has no case that can carry
`ConfirmationConditions`, so the substitution is unrepresentable, not merely
discouraged (the conditions form remains fine for confirmations Tainlock did
not demand — additive friction is always allowed).

The locked device is the surface that makes `authenticationPolicy` load-
bearing: the platform default is `.alwaysAllowed`, which runs **including
when the device is locked** (PLATFORM_ASSUMPTIONS.md §14 — the default is
pinned by an executable test, the semantics by the SDK's own documentation).
For such an intent, an attacker with physical possession can invoke a
destructive intent via Siri without unlocking anything. That default is for
an intent that adopts no App Intents schema. A schema-adopting intent is
assigned its schema's default policy (WWDC26 Session 347), invisibly to the
Swift property, so the controls below read an undeclared one as
`.alwaysAllowed`: that misreading can only over-warn. Separately, the static
lint finds intents by their inheritance clause, so a schema intent whose
conformance only the `@AppIntent(schema:)` macro supplies is not seen at all
(§14 item 2). And `.requiresAuthentication` is weaker than
it reads: in a cross-device invocation ANY unlocked device satisfies it — an
unlocked Watch runs the intent on a locked iPhone. The controls here are a
deliberate static/runtime PAIR, not duplicates: the `tainlock-audit`
TLKA006/007 lint flags a destructive-capability intent whose source declares
no policy (or `.alwaysAllowed`, or the cross-device-satisfiable form) —
seeing declarations on code paths that never execute, missing anything in
another file; runtime `Assurance` TLK016 warns over the declared profile —
seeing what the lint cannot, only for intents the developer profiled. TLK015
is the converse alignment: a schema that demands authentication over a
Tainlock profile declaring no action capability is an under-declaration
leaving the gate blind. `authenticationPolicy` is a signal about
authentication requirements the platform will enforce — it is NOT a risk
rating, and AppIntents ships no app-visible schema risk metadata (verified absent
on 27.2;
§14's absence claim is the upgrade trigger if that changes).

**Honest limits, stated plainly:** Tainlock cannot gate an intent that never
routes through `guardAction` (B16), cannot set `authenticationPolicy` (a
declaration-time static), and cannot present `requestConfirmation` itself (an
instance method on the running intent) — the mapping names the control, the
host operates it. The lint and the Assurance checks are hints ("appears to
permit locked-device invocation; verify"), never "verified safe", and their
silence is meaningless for declarations they cannot see. The pair's JOINT
blind spots — shapes both miss at once, including the everyday
perform()-in-extension split and the cross-device weakness the runtime
Bool signal structurally cannot express — are named in ASSUMPTIONS.md A20
and pinned by the fixture and Assurance tests, not implied covered.

## Confirmation fatigue as an attack (T10, "Overwhelming Human-in-the-Loop")

Every control above that resolves to `.confirm` spends the same finite
resource: the user's attention. That makes the resource attackable. If
`.confirm` always means "show a prompt", then prompt FREQUENCY is a function
of ACTION COUNT — and an agent driven by injected content controls the action
count. Flood the user with routine approvals and they stop reading; the one
prompt that mattered then arrives into a trained reflex. The gate was never
bypassed. It was answered.

This is catalogued as T10 in *OWASP Agentic AI — Threats and Mitigations
v1.0*. Published mitigations are adaptive: ML relevance scoring, bandit
policies, learned user models. None can live on Tainlock's security path
(Principle 1), and a learned mitigation is also exactly what an adversary
trains.

`Sources/Tainlock/Consent/` answers it deterministically, and in one direction
only. A `.confirm` carries a risk TIER derived by a fixed rule from facts the
gate already computed:

- **high** iff the capabilities are the lethal trifecta, OR include
  `.irreversible` / `.financialTransaction` / `.crossUserAccess`, OR a
  `CanonicalizationSignal.policyRelevant` signal fired, OR an
  `InjectionSignal.escalating` marker was scanned, OR a confirmation flood is
  in progress;
- **low** otherwise.

A LOW-tier confirmation may be satisfied by an existing `ConsentGrant` — an
explicit, user-approved authorization bounded by ALL of: an exact-byte intent
identity, a capability subset test, a taint ceiling, a monotonic TTL, and a use
count. A HIGH-tier one always prompts. That is structural, not a check: the
gate derives the tier BEFORE it consults the registry and does not perform a
grant lookup at all on the high path, so no grant configuration — however
permissive — can reach a high-tier action.

A confirmation **demanded** by a per-call **floor** is likewise never
grant-coverable, whatever its tier. A floor is how a deterministic
per-invocation finding — a drifted tool-definition pin, an adapter's integrity
floor — reaches the gate, and the gate renders it as a `⚠︎ <reason>` prefix
precisely so the human sees why an otherwise-routine action suddenly asks.
Satisfying that from standing consent would consume the warning silently: the
user granted consent for the ROUTINE case, and the floor's whole meaning is that
this invocation is not it.

"Demanded" is deliberately broader than "raised", and the difference was a live
hole found in review. The gate folds a floor in as `strictest(policy, floor)`,
and `Disposition.strictest` resolves TIES to its first argument — so a
`.confirm` drift floor landing on a policy that already said `.confirm` never
raises the severity. A raise-only test therefore left exactly that shape
coverable, and the drifted pin would have run unprompted under a grant given for
the routine case. The rule is now: any floor at or above the confirmation's own
severity blocks coverage, whether or not it changed the verdict.

Known gap, pre-existing and out of this control's scope: on that same tie the
merge keeps the POLICY's reason, so the floor's own text does not reach the
sheet. The human is prompted and sees a confirmation, but sees the policy's
reason rather than "a pin drifted". Changing the tie-break would alter gate
semantics for every adopter, so it is recorded here rather than patched under
the consent feature.

**Ordering, stated because it is a real choice.** Grant coverage is evaluated
BEFORE the `CheckpointAvailability` refusal, so a covered low-tier action
executes even where no sheet could be presented (an App Intents extension, a
backgrounded app). A grant IS consent — given earlier, in real UI, under bounds
still being enforced at every use — so there is nothing to present and nothing
to assume; and a headless process is where an agent actually runs. An
UNCOVERED confirmation in such a process still denies fail-closed with a
resumable pending-action record, exactly as before.

**Anti-camouflage.** An attacker's natural counter-move is to hide one
dangerous confirmation inside a flood of trivial ones. Two things prevent it.
The high tier is derived independently of volume, so a dangerous action is
never batched with routine ones; and a detected flood ESCALATES every tier to
high, suspending all grants. The flood signal has no relaxing consumer
anywhere in the codebase — flooding the user makes the gate stricter and puts
the flood in the evidence trail (`AnomalyDetector.confirmationFlood`).

**What the user saw is what the grant covers.** The approval sheet is composed
by one rule (`ConsentGrantSheet`), which is also the rule used to re-verify at
every coverage attempt: the grant stores a digest of the exact text displayed,
and a re-render of its live bounds must still match it or coverage fails closed
to a fresh prompt. The intent name is refused at construction unless it is
identical to its canonical, display-safe form, carries no canonicalization
signal, fits the sheet's display bound in full, and does not begin with a
combining mark — four rules with one purpose, that a grant may only exist for
a name that RENDERS exactly as it KEYS. (The last two were found by the
fuzzer: a name past the display bound was shown truncated, so every name
sharing its visible prefix looked identical while matching a different grant;
and a leading combining mark merged into the label text rather than rendering
as a token at all.)

The same rule governs the TTL, which is the one bound the sheet must REDUCE in
order to state it. The sheet prints whole seconds, and `Duration`'s second
component FLOORS — so a 90.5-second TTL would have displayed as `90s` while
enforcing 90.5, the enforced bound WIDER than the reviewed one, and a
sub-second TTL would have read `Expires after: 0s` for a live grant. A
fractional TTL is therefore refused at construction rather than displayed
inexactly. (Found in review, and fixed the same way as the name rules: refuse
what cannot be shown exactly, rather than show one thing and enforce another.)

**Staleness.** A grant's validity is bound into the decision token through the
existing generation mechanism — the grant's own counter plus the session's
exposure counter — so a revocation, a ceiling breach, or a taint raise landing
during the admission audit append fails the action closed as `.staleDecision`.
The consent layer adds no new refusal machinery; it feeds the machinery that
already policed that window.

**Honest limits, stated plainly.** This reduces the prompt COUNT for genuinely
low-risk repetitive actions so that the prompts which remain are rarer and more
distinct. **It does not read minds.** A user who approves a high-tier prompt
without reading it is exposed exactly as they were before. The system's job is
to make the high-tier prompt rare, distinct, and never batchable — not to
guarantee attention, and nothing here should be read as claiming otherwise
(ASSUMPTIONS A18, direction NONE). Further: a grant's `approvedCapabilities`
is a DECLARATION, in the same threat position as any declared `Capability`
(A1/A17) — a user who approves "send email" for an action that also deletes
files has approved what the developer declared, not what the code does. Grants
are in-process state with no persistence: they die with the process, which is
the fail-closed direction, but it also means a host must surface revocation in
its own UI (B18). And the flood window sees only checkpoints from calls that
wired a `ConsentCheck` against that registry (B19).

`.confirmedByGrant` is a distinct audit outcome, and every confirm-tier
decision records `consent-tier:`. An auditor proves "no high-risk action was
ever auto-approved" by one mechanical query over the chain — no entry is both
`confirmed-by-grant` and `consent-tier: high` — and the gate is structurally
unable to write such an entry.

## System-delivered content, and provenance that travels (the WWDC26 surfaces)

WWDC 2026 expanded where untrusted text enters an agentic app, and none of it
arrives labelled: onscreen-awareness context, Siri AI personal-context
snippets, Vision OCR and Spotlight results fed into a session, and web/tool
results surfaced through Foundation Models system tools. The common
integration error is the same one the multimodal detour documents — treating
system-DELIVERED content as first-party because the SYSTEM delivered it.
Tainlock does not implement any of these features; it gives each one a
first-class, correctly-tainted front door (`SystemSurfaceBoundary`, in the
core), through the same deterministic label-independent pipeline as every
other boundary: canonicalize (bounded by `ScanInputBudget`, overflow surfaced
as `inputOversized`) → injection-scan → taint at the surface's documented
level. There is no trust parameter; the only knob is a floor that tightens.

| Surface | Label | Why |
|---|---|---|
| Onscreen awareness / screen context | `.untrusted` | The screen shows arbitrary third-party app content, pixel-provenance unknown — a screenshot by another name. |
| Siri AI personal-context snippet | `.userProvided` at most | Assembled from the user's data, but not typed by the user this session — and the underlying emails/invites/messages were largely authored by OTHER people. Never `.trusted`; pass `floor: .untrusted` when a snippet quotes external content wholesale. |
| Vision OCR / Spotlight system-tool results | `.untrusted` | The `MediaBoundary` OCR rule extended to the system tools: extracted text is untrusted content that took a detour through pixels or an index. |
| Foundation Models system-tool web/tool results | `.untrusted` | A system-run fetch is still someone else's content. |

A developer who disagrees with a label overrides it visibly, through the
provenance-logged `declassify` path — never through an ingest parameter,
which deliberately does not exist.

**Provenance that travels.** App Intents can now arrive from another app or
another device, and an in-process `Tainted` label is worth nothing at that
boundary unless it crosses WITH the value and cannot be forged by the sender.
`ProvenanceEnvelope` / `ProvenanceVerifier` are that crossing: a compact,
versioned envelope whose payload is the same fail-closed `PersistedTaint`
record the persistence boundary uses (one decoder — the two boundaries cannot
drift), signed Ed25519 over a domain-separated message (the same
verify-discipline family as rule packs; no signature from any other Tainlock
artifact type verifies here). The two defaults: an arrival with **no**
envelope is `.untrusted` (`arrivedWithoutEnvelope` is that default made
greppable; `Assurance` TLK012 heuristically flags cross-boundary parameters
consumed at `.trusted` without verification), and an envelope that **fails**
verification still yields its value — but at `.untrusted`, with the
high-risk signal set seeded, whatever the bytes claim. A valid signature does
not exempt the payload from the structural fail-closed decode: a
forward-version or label-damaged record restores `.untrusted` even when
verified.

**Honest limits, stated plainly:** Tainlock cannot force other apps to send
envelopes — the guarantee is only that unlabelled arrivals default to
`.untrusted` and labelled arrivals cannot be forged without detection.
Adoption is chicken-and-egg by nature (this seam is the seed of the P40
interchange story), and the no-envelope default is what makes partial
adoption safe. The signature authenticates origin and integrity, **not
freshness and not the Swift type**: an envelope is a static blob, so an old
legitimately-sealed envelope can be replayed in place of a new one — and under
one sealing key, a JSON-compatible envelope sealed for one record type decodes
as another, verified (dedicate a key per channel, or embed a discriminator in
the value and check it after opening; the limit is pinned by test). Binding
envelopes to a request context is future interchange work, not a property of
this seam. Key distribution is the adopter's, out of band. And unlike rule packs, the
payload is parsed even when unverified — deliberately, because the value must
still reach the caller (refusing would push them onto the raw, label-less
path); the parse surface is the size-capped, fail-closed `PersistedTaint`
decoder, and an unverified record's output is never trusted, only carried.
TLK012 is a heuristic over the declared profile, not data-flow analysis, and
says so in its own message.

## Updatable detection data (signed rule packs)

The DETECTION layer's fast-moving data — the curated confusable fold map, the
injection-marker needle lists, PII/secret patterns, and entropy thresholds —
can be refreshed on-device from a **signed rule pack** (`RulePack`, verified
by `RulePackVerifier`, activated through `TainlockRules`) without an app
release, so detection coverage keeps pace with attack evolution. The design
closes the obvious ways an update channel could itself become an attack
channel:

- **Data, not code.** A pack is typed entries only. There is no executable
  content and therefore no remote-code surface.
- **Verify before parse.** Every envelope is a fixed binary layout; the only
  processing unverified bytes ever receive is bounds-checked slicing. The
  JSON payload is parsed only AFTER its signature chain verifies up to a key
  pinned in the binary. Unsigned, mis-signed, or tampered artifacts are
  rejected and the built-in baseline stays in force.
- **Key rotation without an app update.** Two envelope formats share that
  rule. Format 1 pins signing keys directly. Format 2 pins a long-lived ROOT
  key that certifies short-lived SIGNING keys (a root-signed certificate — the
  raw signing public key plus the root's Ed25519 signature over it — travels
  in every envelope), so the day-to-day signer rotates freely: certify a
  successor, done. Distinct signature DOMAINS per artifact type (format-1
  payload, format-2 payload, certificate, revocation list) make every
  cross-artifact or cross-format signature replay fail closed.
- **Revocation.** A compromised signing key is killed by a root-signed
  revocation list: monotonic version (a replayed older list cannot resurrect
  a key), strict entry validation (a malformed key ID rejects the whole list
  — dropping one entry would fail OPEN), and on-device the revoked-ID set is
  a UNION across every accepted list, so a vendor's non-cumulative list can
  never un-revoke. Revocation reaches direct-pinned (format 1) keys too.
- **Additive-only, by construction.** The compiled form holds only EXTRAS
  merged over the untouched built-in statics: a pack can add confusable folds
  (non-ASCII keys enforced, so the pure-ASCII fast path's exactness proof
  survives any pack), add keyword needles, add secret patterns (at fixed
  non-checksum confidence, never the overlap-suppressing `url`/`date` kinds),
  and TIGHTEN entropy thresholds (`min(configured, pack)`, floored). The
  format cannot express removing a baseline entry, loosening a threshold, or
  disabling a control; representable weakening *attempts* (baseline-override
  keys, loosened thresholds, unknown fields) are ignored and surfaced as
  `RulePackFinding`s.
- **Rollback protection, persisted.** Versions are monotonic at three layers:
  `TainlockRules.activate` refuses any version at or below the active one
  (in-process); the verifier enforces a `minimumVersion` floor; and
  `RulePackInstaller` PERSISTS that floor (plus the revocation union) across
  launches through a host-controlled `RulePackStateStore`, raising it BEFORE
  each activation so no pack ever runs ahead of the protection that should
  outlive it. A validly signed older pack is rejected on replay.
- **Starvation is visible, not silent.** An attacker who blocks pack delivery
  degrades detection coverage to the baseline (or the last-activated pack) —
  and nothing else: gate/policy semantics are not rule-pack-controlled, so
  starvation weakens no preventive control. `RulePackInstaller` tracks the
  age of the newest pack content that actually ACTIVATED against a configured
  `maxPackAge` — re-installing the same version (the at-launch replay, or an
  attacker looping the current envelope forever) succeeds idempotently
  without resetting the clock, and an install whose activation failed does not
  stamp it either, so neither a delivery nor a failed attempt can masquerade
  as an update. A reference timestamp in the FUTURE (clock rollback, or a
  planted state file) reports stale rather than healthy — the strict side of
  an ambiguous clock. Exceeding the age returns a
  stale `RulePackStalenessReport` and raises a `.rules`/`pack-stale`
  diagnostic event (once per staleness episode), so "updates stopped
  arriving" is an alarm the host can record as a security event rather than
  a quiet decay. Refused installs are visible too: every rejection —
  forged, tampered, revoked-key, rollback — emits a
  `.rules`/`install-rejected` event, so probing is observable.
- **No network code.** Tainlock verifies and loads bytes the HOST supplies;
  fetching and update scheduling are the host's job (the TCB stays small).
  The only thing Tainlock persists is the installer's tighten-only floor and
  revocation state, via a store the host chooses.

**Honest limits, stated firmly:** rule packs improve *detection coverage over
time*; detection remains defense-in-depth, and the **gate/policy semantics
are not rule-pack-controlled** — a pack, even one signed by a compromised
key, cannot admit an action, lower a policy default, weaken taint/budget/
audit semantics, or disable any control. What a hostile-but-validly-signed
pack CAN do: add false-positive noise (extra confirmations, extra redaction —
the fail-closed direction, but a real utility cost), and, within the
length/count caps, ship patterns whose ICU backtracking behavior degrades
scan latency (the caps bound size and count; the nested-quantifier screen
rejects the classic ReDoS family but is a heuristic, not a proof — signing-key
hygiene is the real control there). A compromised signing key can also BURN
the version space by shipping a pack with an absurdly high version: the floor
is a one-way ratchet by design, so revocation stops the key but recovering
headroom below the burned floor requires an app update (the same recovery
class as root-key compromise, which is out of this mechanism's scope
entirely — the root is the trust anchor). The installer's state store is
honest storage, NOT tamper-proof, and that cuts in BOTH directions: an
attacker with write access can DELETE the state — resetting the floor and
dropping the revocation union, silently, because deletion is
indistinguishable from a first launch (only an unreadable-but-present blob
is loud, and `FileRulePackStateStore` preserves such a blob aside as
`.corrupt` rather than overwriting it); they still cannot forge a pack, and
any re-delivered current revocation list restores the union. Or they can
WEDGE updates — plant an absurd floor or the vendor's own key ID in the
revoked set, which the deliberately one-way state will never lower:
detection coverage then freezes at what is already loaded until the state
file is removed or the app updates (bounded to coverage; the gate is
untouched). The store's atomic-rename writes are not fsync'd — a power cut
can lose the most recent floor raise, opening a one-step replay window for
an older SIGNED pack. The tighten-only merge is also per-writer: the actor
serializes in-process, but two PROCESSES sharing one store (an app and its
extension) can interleave load/save with no file lock, and one writer's raise
can be overwritten by the other's concurrent save — use one writer per store.
Revocation gates LOADING, not what already runs: a
pack activated before its key was revoked stays in force until relaunch.
Staleness uses the device wall clock: setting it FORWARD only ages the state
faster (louder, not quieter), and a reference timestamp in the past — a clock
rollback, or a forward-dated planted state file — is treated as an anomaly and
reports STALE rather than healthy, so one planted field cannot buy permanent
silence. But a clock the attacker controls is still a clock: this is
detection, not prevention. Signing keys have no
time-based expiry — verification stays deterministic, and a device clock is
not a security input — so revocation is the ONLY kill switch and
revocation-list delivery is itself host-dependent. Pack needles extend `Redactor.scan`'s four
keyword families (and through it every ingestion boundary); `OutputGuard`'s
directive list stays compiled-in, though pack confusable folds sharpen its
canonicalized matching automatically.

## Portable policy format (versioned, fail-closed loading)

A `Policy` is Swift values (rules are closures) — the right shape for in-code
authoring, but it cannot cross a storage, config, or network boundary.
`PolicyDocument` is the serializable, `policyFormatVersion`-stamped
representation over the built-in rule vocabulary that `compiled()`s back to a
`Policy` (the artifact SPEC.md describes). It is **data only** — no closure,
expression, or model call is representable — so loading a policy can never
introduce a code-execution surface, exactly as a `RulePack` cannot.

Loading is fail-closed on **every** edge, because for a policy the permissive
failure is silent and catastrophic: an empty policy is allow-all, and a dropped
rule could be a `deny`. `PolicyDocument.load(from:)` therefore NEVER returns a
partial or guessed policy — the only outcomes are a fully-understood policy or a
thrown `PolicyFormatError` with a clear message:

- **Missing / non-positive / unreadable version → `malformed`.** A missing
  version is never assumed-current.
- **Newer format than this binary → `tooNew`.** A future format may carry rules
  or semantics this version cannot enforce; interpreting the recognized subset
  would be a silently *weaker* policy, so the whole document is refused. Upgrade
  the library.
- **Older format → migrate-or-reject.** Tainlock-owned, in-binary migrators climb
  the document to the current version step by step (each owns rewriting the
  version field; a non-advancing or overshooting migration is refused, not
  looped). No migrator for a step → `noMigrationPath`; a migrator that throws or
  fails to stamp its output → `migrationFailed`. Migration logic is part of the
  trusted, versioned code — it is **not** host-pluggable at load time.
- **Unrecognized rule name → `unsupportedRule`.** Rejected, never dropped — a
  dropped rule could remove a `deny` (fail open).
- A direct `Codable` decode that bypasses `load` still refuses any version other
  than the current one (`unsupportedFormatVersion`), so generic deserialization
  cannot silently misread a differently-versioned document.

**Unknown FIELDS are ignored, and that is the fail-closed direction** — stated
explicitly because it is the one place the format tolerates rather than refuses,
and a reviewer is right to ask which way it fails. SPEC §7.1 requires a reader to
ignore unknown parameter keys on a recognized rule and unknown top-level keys
within a recognized version, so that additive minor evolution stays inside one
format version. Ignoring is strict here: every unknown field an adversary can
invent is one whose *purpose* would be to weaken the rule carrying it —
`"enabled": false`, `"disabled": true`, `"action": "allow"` — and ignoring it
leaves the rule exactly as its recognized keys spell it, so a `deny` stays in
force. The permissive alternative is the fail-**open** one: a reader that
honoured a disabling key it did not understand would hand anyone who can write
the policy bytes an off switch spelled as a typo. The genuinely dangerous
direction is an unknown rule NAME — a dropped rule could be a deny — and that is
**rejected**, never ignored (`unsupportedRule`, §7.2 step 4). Unknown field
versus unknown rule is the whole distinction, and both arms resolve strict. Pinned
behaviourally by `unknownFieldCannotDisableItsRule` (four disabling spellings on a
`denyLethalTrifecta`; the verdict is still `.deny`) alongside
`unknownKeysAreForwardCompatible` and `unknownRuleNameIsRejected`.

**Honest limits, stated plainly:** `PolicyDocument` is a FORMAT, not an integrity
envelope — there is **no signature or MAC** over the bytes. Loading a document
trusts whoever supplied it to have supplied a policy you intend to enforce;
protect the transport/store as you would any configuration. What loading a
document canNOT do is weaken anything outside the rules it literally names: it
cannot lower taint/budget/audit semantics (those are not policy-controlled), and
it can only ever produce a policy that enforces the built-in rules it names with
the parameters it names. The format covers the built-in vocabulary only —
`Rule.custom` closures are code, not data, and stay an in-code escape hatch (the
round-trip is `PolicyDocument → Policy`, never the reverse). And as with any
policy, an over-permissive document compiles to an over-permissive policy: the
format constrains *representation*, not the author's *judgment* — `strictDefault`
is the safe starting point, and `Assurance` TLK002/TLK005 flag a missing or
absent policy.

## Layer-by-layer guarantees and limits

| Layer | Guarantees | Does NOT guarantee | Realistic bypass | Compensating control |
|---|---|---|---|---|
| **Tainted / provenance** | Untrusted data is labelled and the label propagates through transforms; lowering trust requires an explicit `declassify` that records its reason in the provenance chain (which reaches the audit log when that provenance is passed to `guardAction`). Printing a `Tainted` value — string interpolation, `String(describing:)`, `dump` — renders a MASKED description (trust level and provenance only), so the payload cannot reach a log sink through accidental formatting; `unsafeValue` remains the one greppable read. | That the developer labelled inputs correctly in the first place. Masked printing is not memory protection: `unsafeValue` still returns the payload to any code that writes it, and a debugger reads anything. | Developer marks attacker-controlled input as `.trusted`, or launders it via an identity `declassify`. | `Assurance` TLK004 flags any identity declassify (it fires on the laundering flag alone, so even a fully laundered input with no residual `.untrusted` label is caught), and TLK007 flags an `.untrusted` input whose intent omits `.consumesUntrustedContent` (which would blind `denyLethalTrifecta`). Code review. |
| **ModelSessionTaint (session-scoped model taint)** | Deterministic, monotonic session exposure: the worst trust level of any *recorded* input is the floor for every output tagged that session, so a model "summary" of untrusted content stays `.untrusted` at the gate (untrusted-in ⇒ untrusted-out). Tagged text is canonicalized; smuggling signals accumulate on the session and ride on outputs. Lowering requires the explicit, provenance-logged validating `declassify`. The `TainlockFM` adapters record automatically (transcript build, tool-call gating, tool outputs). | Precise data-flow tracking through the model — this is a deliberately **coarse, over-broad** session-wide rule that WILL over-tag (trusted-derived answers in an exposed session are tagged at the worst level; the trifecta deny fires on them — a deliberate utility cost). Completeness of recording: on an explicit `floor: .trusted` session, an input fed to the model without a matching `expose` leaves the ratchet blind — and the adapters cannot see the per-turn `respond(to:)` prompt, which the developer must record by hand. Smuggling-signal capture covers string tool outputs only (structured outputs and error text record trust alone). | Developer claims `floor: .trusted` but feeds content to the model outside the recording paths (an unrecorded `respond(to:)` prompt — the easiest miss — or an unwrapped tool), or declares a fetching tool's `toolOutputTrust` as `.trusted`. | The floor DEFAULTS to `.untrusted` (a session is presumed exposed; `floor: .trusted` is an explicit, greppable claim); adapter-level automatic recording; `.untrusted` defaults for tool outputs; TLK004 for identity declassify; code review. |
| **ModelHandoffGate / SessionStaging (model-handoff boundary)** | A model handoff — session context leaving the device for a server model — is gated as the egress event it is: the outbound context is screened by `OutputGuard` (canaries, unredacted secrets, oversize, encoded payloads), canonicalized and injection-scanned label-independently (a marker the session taint never recorded still escalates), and the decision runs through `Tainlock.guardAction` under a `model-handoff:` intent, with the session's exposure, both signal classes, and its exposure *generation* bound in (a mid-wait exposure raise refuses as `.staleDecision`). The `readsPrivateData` leg is derived: the caller's declaration OR-ed with what `SensitiveDataDetector` finds in the payload, an unscanned tail counting as evidence. `ModelHandoffPolicy` distinguishes Private Cloud Compute from third-party providers per destination CLASS; the strict default denies the tainted-private (trifecta) shape for both. Stage transitions inherit worst trust and signals explicitly (`ModelSessionTaint.stage(inheriting:label:)`) — taint never resets on a transition. All deterministic; no model in the path. | Inspection of a handoff the framework might perform internally. The 26.x SDKs have NO server-model or handoff API; the 27 SDKs ship `PrivateCloudComputeLanguageModel` and profile-level model switching, which Tainlock does not adapt (PLATFORM_ASSUMPTIONS.md §10, §13). So this gate governs the HOST'S own transport call — **configuration-level enforcement**; a future hook-free platform escalation can only be PREEMPTED (`requiresOnDeviceOnly` at session creation), never gated. Anything about what PCC or any server does with admitted content (out of scope, stated plainly). Enforcement for transports that bypass `guardHandoff`, or stage transitions that skip the explicit inheritance call (a fresh session then defaults to the *stricter* `.untrusted` floor — the miss over-taints rather than launders, unless the developer explicitly floors it `.trusted`). | Host performs the server call outside the gate; or ships a session floored `.trusted` whose stage chain skipped the inheritance call. | **No Assurance check detects a bypassed transport** (ASSUMPTIONS B11/B14) — TLK001/002 backstop undeclared capabilities and ungated external effects, which is a different failure; the `.untrusted` default floor on fresh sessions; the strict default's trifecta deny composing strictest-wins with the adopter's own policy; audit visibility of every gated handoff either way. |
| **Redactor** | Untrusted content is Unicode-canonicalized FIRST (invisible/zero-width characters stripped, tag-block characters decoded, NFKC compatibility fold, bidi controls removed — all deterministic, see `Canonicalizer`), then fenced as data with an unguessable delimiter (`UntrustedFence`, one form for every producer, whose characters contain no scanner needle; content carrying the live token or an imitation of the fence adds `.delimiterEscape` and a live token is neutralized), scanned for known injection signals on the *canonicalized* text, and common exfil sinks (markdown image/link) are stripped before reaching the model. Cross-script confusables and bidi/tag-block use are **detected and surfaced as signals** (never silently rewritten — UTS #39 warns against skeleton-as-normalization); high-risk signals can escalate the policy disposition (`Rule.confusableInputRequiresConfirmation()`). Three additional 2026-injection-family resistances layer on as **defense-in-depth signals** (never the boundary): **(a)** structural **policy-puppetry** markers — fabricated system/policy blocks and role-reset "universal templates" (`<\|im_start\|>system`, `<<SYS>>`, a fake `"role":"system"` config, "you are now …") — raise a dedicated `.policyPuppetry` signal that, unlike the presence-only signals, ESCALATES the policy to a confirmation on non-first-party input via `Rule.structuralInjectionRequiresConfirmation()` (trust-gated, fail-closed, strictest-wins so it can only tighten); **(b)** **token-splitting** — a trigger fragmented character-by-character with punctuation (`i.g.n.o.r.e`, `i/g/n/o/r/e`) is reunited before matching (only FULL char-splitting between isolated single letters, so ordinary punctuation is untouched); **(c)** **layered encodings** — base64/base64url/hex/percent/HTML-entity chains are recursively decoded to a BOUNDED depth (`EncodingChain`) and each layer re-scanned for the keyword signals, and rot13 is covered by matching rot13'd needles against the surface text (its own inverse, no input transform); **(d)** **interposed spans** — the override signal is no longer adjacency-bound, so `ignore` **your** `previous instructions` and `disregard previous instructions` raise `.instructionOverride` where a literal needle table (which stores collapsed bytes, making `ignore previous` the single token `ignoreprevious`) could not. A verb, a BOUNDED gap, then a scope-or-target word, as a byte scan rather than a pattern — so linearity on hostile input holds by construction and the gap is a denial-of-service bound, not a tuning knob. It over-matches on prose pairing an override verb with a scope word, which is affordable only because `.instructionOverride` is not in `InjectionSignal.escalating` and no policy rule reads it; the escalating tables stay high-precision for exactly that reason. Detection is enumeration-bounded and always will be — ASSUMPTIONS A20 states that with no compensating control, because none is possible. Canonicalization, scanning, sink-stripping, and PII redaction apply to **every** value **unconditionally, regardless of its trust label** — there is deliberately NO trusted fast path: the label is the developer's claim (Principle 4 — the developer is part of the threat model), and a scanning skip keyed on it would let a single mislabel silently disable every defense in this pass exactly where the framework exists to catch it. Label-independence is pinned by a permanent regression test in `FastPathTests` (a value mislabelled `.trusted` carrying a homoglyph payload, a zero-width injection, and an API key is still canonicalized, scanned, and caught). The performance fast paths that remain are **content-derived and exact by construction** (pure-ASCII identity canonicalization, marker-gated encoding decode, configuration-scoped detector tiers) — properties of the DATA or of code-owned configuration that no label and no content claim can force (also proven adversarially in `FastPathTests`). | That detection repairs a mislabel's other consequences: a value mislabelled `.trusted` is still scanned here and its signals surfaced (high-risk Unicode signals force a confirmation regardless of trust), but the label still shapes the **gate's** decision — the trifecta deny keys on trust, so the mislabel weakens gating even though detection fires; the signals raised here are the evidence, and `Assurance` exists to catch the misdeclaration. Detection of *every* injection phrasing; it is a defense-in-depth signal, **not** the security boundary. The confusable map is a curated subset of UTS #39, not the full data: whole-script spoofs, multi-character confusables, and look-alikes outside the curated set (only Latin/Cyrillic/Greek/Armenian impersonators are listed) are not flagged. Confusable detection is also imperfect in the other direction — a rare all-look-alike real word in bilingual text can false-positive — but a false positive resolves to a **confirmation prompt, never a denial** (fail-safe). The three added resistances are MITIGATIONS, not solutions: **policy-puppetry** detection is structural, so a NOVEL template or a semantic reframe with no fixed marker evades it; **token-splitting** reunites only FULL character fragmentation with the curated separator set (pair-splitting `ig.no.re`, or an unlisted separator, is not reunited); **layered decoding** is BOUNDED — a chain nested past the depth cap, a scheme outside base64/base64url/hex/percent/HTML-entity/JSON-`\uXXXX`/quoted-printable (compression, encryption, custom alphabets), or a rot13-wrapped encoding is not peeled — and a decoded layer's *content* deliberately never re-raises `.encodedPayload` (that stays the 40-char surface-run contract); the one exception is the decode *budget itself*: an input that saturates the depth/node/byte bound was not fully inspected, so the cap raises `.encodedPayload` rather than letting a capped scan read as clean (fail-closed). | Novel injection phrasing the scanner doesn't match; semantic attacks with no keyword; a homoglyph outside the curated set; a novel policy-puppetry template; an encoding chain deeper than the bound; leetspeak/base64url keyword obfuscation. | The **gate** — not the scanner — is the boundary. Even undetected injection cannot bypass `guardAction`; high-risk canonicalization signals additionally force a confirmation under the strict default. |
| **SensitiveDataDetector (PII/secrets)** | Deterministic on-device detection of PII/secrets, honestly a **"Presidio-lite"** tier (pattern + checksum + entropy), **not** semantic NER. First-party `NSDataDetector` (phone/address/date/URL/e-mail) plus checksum-validated cards (Luhn) and IBANs (mod-97), structural vendor tokens (`sk-…`, `AKIA…`, JWTs decoded to a JSON header), and a tunable Shannon-entropy scanner for unknown secret formats. Emits typed spans and typed placeholders (`<CREDIT_CARD>`, `<EMAIL>`). Wired into `Redactor` (strip PII from untrusted content **before** the model) and `OutputGuard.inspectEgress` (an unredacted secret/PII span in an outbound payload is a **critical** finding — addresses LLM02:2025 on egress). No model in the path. | Complete recall. It **reduces, does not eliminate,** leakage. Misses **novel, obfuscated (fullwidth/homoglyph/zero-width-split), or context-dependent** PII (a name in prose, a number sensitive only given its label). The entropy tier trades false positives for catching unknown formats. | Sensitive data in a form none of the tiers match — an unusual token layout, or PII that only context makes sensitive (a name in prose, a number sensitive only given its label). The detector API scans the string it is handed; the shipped call sites (`Redactor` and `OutputGuard.inspectEgress`) feed it BOTH the raw and a canonicalized (zero-width-stripped + NFKC) copy, so fullwidth / zero-width-split obfuscation and lowercased IBANs are folded before scanning — the residual realistic obfuscation gap is homoglyph substitution of a token's own characters. | Tune `Configuration` (entropy threshold/length, or `kinds` to scope which kinds fire); combine with the egress allowlist + canary; the **gate** remains the boundary — detection here never gates an action on its own. |
| **The gate (`guardAction`)** | A declared-risky action runs **only** after the deterministic policy is satisfied (confirm / authenticate / deny), evaluated in Swift with no model involvement. Fails closed — including when the checkpoint itself cannot happen: a `.confirm`/`.authenticate` decision in a context that cannot present UI (extension process, backgrounded app; the host reports `CheckpointAvailability`) is denied WITHOUT assuming consent, audited with a `checkpoint-unavailable:` note, and optionally recorded as a resumable `PendingActionRecord` (see the Apple-dependency failure-mode map below). **Reentrant-safe:** a guarded body invoking another guarded action nests deterministically via a task-local — the child's incoming trust is at least the parent's effective trust (the worst-input ratchet crosses the nesting boundary, so a body cannot re-enter the gate with `.trusted` inputs to launder the provenance it ran under), every child audit record links the parent decision's token fingerprint (`parent-decision:` note), a shared budget is charged exactly once per decision, and nesting beyond 32 levels is denied fail-closed (reentrancy circuit breaker). Parallel `guardAction` calls are safe: all shared gate state (budget, audit, anomaly, session taint) lives in actors, and the suite runs under Thread Sanitizer in CI. | Protection for capabilities the developer forgot to declare. Linkage and trust inheritance across an **unstructured handoff** — `Task.detached`, a continuation, a dispatch queue — where the task-local cannot follow: such work starts a new top level. | Developer omits `.externalSideEffect` on an action that performs network I/O; or a body hands work to a detached task that re-invokes the gate with `.trusted`-declared inputs. | `Assurance` TLK001 flags network I/O without a declared external effect. For detached handoffs: pass `Tainted` values (not raw strings) across the seam so the trust label survives the hop, and prefer structured concurrency inside guarded bodies — the inheritance then applies automatically. |
| **DecisionToken / TOCTOU & staleness validation** | The decision is computed over an immutable snapshot captured by value — the generation vector of every registered `DecisionDependency` (version before data: read before the parameter digest, or — for state the caller read before entering the gate, like an integrity floor or a session exposure — pre-captured by the caller before that read via `init(label:of:capturedAt:)`; the owner's write and its generation advance are one atomic section, so changed state can never hide behind an unchanged generation), then intent, capabilities, incoming trust, and the resolved parameters read through `DecisionBinding`, digest-bound (SHA-256) into a **single-use** token. Before the side effect the gate re-validates the generation vector (optimistic concurrency: ANY advance — a re-pinned `ToolIntegrityRegistry`, a raised `ModelSessionTaint` exposure, any counter the developer wires — refuses with the DISTINCT audit outcome `.staleDecision`, which also catches mutate-and-restore sequences a digest can never see), re-reads the bound parameters, re-derives the EXACT sheet the human approved, re-evaluates the policy on fresh device state (directionally: a fresh decision at or below the satisfied severity proceeds — so the unlock that authentication itself performs survives — while anything stricter fails closed rather than re-prompting), and re-screens the session budget (the budget re-screen refuses separately, via `TainlockError.budgetExhausted` / `.deniedByBudget`). Two pieces of live state are deliberately NOT stasis-checked, because their legitimate mid-wait changes are the design: device lock (directional policy re-eval instead — a generation check would deny every successful authenticate flow) and the budget ledger (invariant re-screen instead — concurrent decisions legitimately consume, and a stasis check would break the documented parallelism guarantee). Divergence on the snapshot, sheet, fresh-policy, or consumed-token checks refuses execution: `TainlockError.decisionInvalidated`, audit outcome `.invalidatedBeforeExecution` with the failed check in a `toctou:` note (generation staleness: `.staleDecision` with a `stale-decision:` note). All refusals are fail-closed and never silently retried. A token is consumed exactly once, so one approval can never authorize two executions. The gate — including both re-validation passes and the body dispatch — runs in the caller's isolation (`nonisolated(nonsending)`), so for a main-actor caller no other main-actor code can interleave with the synchronous checks. | This is **detection of intervening mutation with a fail-closed refusal — not atomicity and not "TOCTOU-proof"**: in Swift's concurrency model every `await` is a suspension point, so decision→execution can never be one atomic step across a human checkpoint; the guarantee is that validation re-runs synchronously after the final suspension (the admission audit append) and that observed divergence refuses execution. Coverage of state the `DecisionBinding` neither reads nor generation-tracks — an unbound value the body reads is unverified, and a mutation whose owner never advances its counter is invisible (the developer is part of the threat model). A genuinely parallel thread, as opposed to a cooperatively scheduled task, can still in principle mutate developer state between the last check and the body's own reads. And no defense against an attacker who **already has in-process code execution** and can patch memory or forge generations between check and use — that adversary is out of scope for an application-layer boundary (see Scope & assumptions). | Developer passes no binding (or a partial one) and the body re-reads mutable state the gate never snapshotted; a decision-relevant subsystem mutates without advancing any wired generation; or an in-process attacker patches values (or counters) after the final check. | Bind every parameter the body reads and wire a `DecisionDependency` for every mutable subsystem the decision rests on — capturing each generation BEFORE reading the state it versions (`init(label:of:capturedAt:)`); `ToolCallGate` pre-captures and wires both the pin registry and the session exposure ratchet automatically — and prefer bodies that execute from values captured at decision time rather than re-reading shared state; even with no binding, the confirmed-sheet re-verify catches a summary drawn from mutated state and the fresh policy re-evaluation catches rule inputs that changed; `.invalidatedBeforeExecution` and `.staleDecision` refusals are audited and `AnomalyDetector` counts both toward probing bursts (like `.deniedByBudget`), so an active mutation attack leaves evidence for the anomaly/evidence layers. |
| **Policy** | Deterministic; the strictest matching disposition wins; the lethal trifecta with non-first-party input is denied by the strict default. The strict default also escalates on high-risk Unicode signals (`confusableInputRequiresConfirmation`) and on the structural policy-puppetry signal for non-first-party input (`structuralInjectionRequiresConfirmation`); both only ever tighten (strictest-wins), never soften a decision. | That the developer's *custom* policy is sound if they replace the strict default with a permissive one. | Developer ships an over-permissive custom policy. | Ship strict-by-default; document the risk of loosening; `Assurance` TLK002/TLK005 flag missing/absent policy. |
| **Policy format (`PolicyDocument`, loading)** | Loading a serialized policy is deterministic and fail-closed on every edge: a missing/non-positive/newer version, an unrecognized rule name, or malformed bytes RAISE a precise `PolicyFormatError` — `load` never returns a partial or guessed policy (an empty policy is allow-all; a dropped rule could be a deny). Older formats migrate through Tainlock-owned, in-binary migrators or are rejected (`noMigrationPath`); a too-new format is refused rather than partly interpreted. The format is data-only (no closures/expressions/model calls), so loading introduces no code-execution surface, and it can only ever produce a policy enforcing the built-in rules it literally names. | Integrity of the supplied bytes: there is **no signature or MAC** over a `PolicyDocument` — loading trusts whoever supplied it. Coverage: only the built-in rule vocabulary is representable (custom-closure rules cannot be serialized). Soundness of the author's choice: an over-permissive document compiles to an over-permissive policy (representation is constrained, judgment is not). | An adversary with write access to the policy store/transport substitutes a permissive (but well-formed) document; or a developer authors a permissive document. | Protect the policy store/transport as you would any config (platform data protection, TLS/signing at the transport if it matters); ship `strictDefault` and relax deliberately; `Assurance` TLK002/TLK005 flag missing/absent policy; the frozen wire values and format version are pinned by `PublicAPIStabilityTests` so a persisted document can never be silently misread across versions. |
| **ResourceBudget / BudgetTracker** | Hard, deterministic session caps — total steps, wall clock, per-tool call counts, host-reported spend, and a loop circuit breaker (same intent + same resolved parameters) — enforced inside the gate *before* the policy runs. A breach is a fail-closed deny recorded as `.deniedByBudget`; denied attempts still consume budget, so retrying a denial cannot mint fresh headroom; session age is latched at its high-water mark, so a backwards clock adjustment cannot reopen a session already observed as expired; and wall-clock/spend are re-screened after the confirmation wait, so an approval cannot outlive the session. The ledger is an actor: concurrent gate calls are serialized, so no charge is ever lost under contention, and each decision — nested ones included — is charged exactly once at admission (the gate's re-verification passes never consume). Every counter advance is overflow-checked: a counter that reaches `Int.max` saturates and every further attempt is denied (fail closed), never wrapped back to fresh headroom and never a process-killing trap. The loop breaker's own per-fingerprint ledger is hard-bounded too: the fingerprint is model-controlled, and only `maxSteps` bounds the *number* of admitted attempts (wall-clock/spend bound time and spend, not call count), so a model that varies its fingerprint every call to grow that ledger is denied fail-closed once the distinct-invocation count reaches a fixed ceiling (which floats up to `maxSteps` when that is larger, so a step-capped session is unaffected) — the breaker's memory cannot be turned into a slow DoS even when neither `maxSteps` nor a per-tool cap is set. This is the **enforced** counterpart of `AnomalyDetector`'s heuristic loop detection (LLM10:2025 Unbounded Consumption / ASI02 Tool Misuse). | Anything about caps left unset — unset means unlimited. Spend accounting is only as complete as the host's `recordSpend` calls. Loop detection is only as precise as the parameter fingerprint the developer supplies (with none, the breaker counts per-intent — coarser and stricter, but blunt). Wall-clock accrual can be *slowed* (never reversed) by stepping the system clock backwards before the limit is reached. | Developer attaches no tracker or sets no caps; an attacker varies parameters so each invocation fingerprints differently, evading the breaker's *loop* signal (the count then resolves per-intent — coarser and stricter) — but the distinct-fingerprint ledger it keeps is hard-bounded regardless, so the evasion cannot grow the tracker's memory without bound. | `Assurance` TLK006 warns when a trifecta intent ships without a budget (an empty, cap-less budget counts as none); set `maxSteps` as the blanket backstop; `AnomalyDetector` counts `.deniedByBudget` toward probing bursts and still heuristically surfaces varied-parameter loops. |
| **OutputGuard (egress)** | Outbound destinations are checked against an allowlist (exact host match, IDN-canonicalized, fail-closed on unparseable URLs); non-allowlisted hosts, `data:` URIs, and non-web schemes are flagged; the destination string itself is also screened for canaries and detectable secrets (a honeytoken or Luhn-valid card in an allowlisted URL's query is a **critical** finding, not a clean pass); the canary and secret screens ALSO run over each layer of a BOUNDED recursive decode (`EncodingChain`, marker-gated so a clean payload adds no decode), so a canary or secret hidden under several base64/hex/percent/entity layers is still caught up to the depth bound — and a peel the decode budget stops short surfaces as a `.encodedPayload` warn finding (coverage capped, never silently claimed complete); WHATWG-recoverable URL spellings (`https:\\evil.com`, `https:/evil.com`, `https:evil.com`) are extracted and normalized to the host a rendering sink would actually navigate to; deterministic, no model. A scheme-less destination is cleared only when it resolves to exactly one host under the reader that will ACT on it — declared via `EgressCheck`'s `EgressSinkKind` (`.url` / `.mailRecipient`), or, when nothing is declared, only when EVERY plausible reader agrees. `mailto:` is judged **by the allowlist**, under the address grammar, like any other destination — it was previously classified by its scheme alone, so the allowlist did not apply to the one scheme this control's own documentation names as an exfiltration channel: an unlisted recipient carrying the payload in the query merely warned, while a legitimate `mailto:svc@allowed.com` was unblockable under a strict policy, which is exactly what pushes an integrator into the permissive setting (EGR-042/043/044). Can be wired into the gate via `EgressCheck` so a critical/high finding **blocks the action** (fail closed across the input → output boundary). | Semantic judgement of payload content; a WRONG sink declaration (the developer is in the threat model — `.unspecified` is the strict default; the separator/backslash refusals hold under every sink kind, and a declared grammar is authoritative only until the OTHER grammar names a second REACHABLE host, at which point the destination is refused under both declarations — so a mis-declaration alone re-opens neither the recipient-list nor the delimiter bypass. Reachability is judged syntactically, not resolved: a single-label host a device's search domain happens to resolve is not covered); protection when an **allowlisted** host is abused with content the deterministic detectors do not recognize (arbitrary private text, encodings they cannot peel). | Exfiltration through an allowlisted/legitimate host carrying undetectable content; covert channel within allowed traffic. | Keep the allowlist minimal; combine with canary detection in the outbound payload; anomaly correlation. |
| **Canary / honeytokens** | A planted token surfacing in output or an outbound payload is high-signal evidence of a system-prompt/context leak or live exfiltration; normalization sees through spacing/homoglyph tricks and a BOUNDED recursive decode (`EncodingChain`) peels layered base64/hex/percent/entity encodings before matching, so a canary nested under several encodings surfaces up to the depth bound. The registry is hard-capped (oldest evicted past the cap, the loss counted on `droppedCanaries`), so a mint flood can neither grow memory without bound nor make the per-egress scan arbitrarily slow. | Detection of **every** encoding; this is **detection, not prevention** — by the time it fires, data may already be moving. Detection of a canary nested DEEPER than the decode bound, in a scheme the peeler does not cover (compression, encryption), or wrapped in rot13 (not a peel step). Detection of an **evicted** canary: past the cap the oldest tokens go unwatched — a visible, counted loss, but a loss (mint per context, revoke on teardown, alarm on a nonzero `droppedCanaries`). | Attacker strips or re-encodes the canary in a form normalization doesn't cover; or floods mints to push a targeted canary out of the registry (bounded by the cap being far above any sane working set, and by the eviction counter making the flood itself loud). | Treat a canary trip as an incident signal feeding the gate/anomaly layer, not as a standalone defense. |
| **SecureAuditLog** | Any retroactive edit to a recorded decision is **detectable** via hash-chain re-verification. **An admission entry (`.allowed`/`.confirmed`/`.authenticated`) attests that the gate ADMITTED, not that the body ran** — it is committed before the final pre-execution checks precisely so a crash inside the body cannot lose the decision, which necessarily means three paths write one and then refuse (undurable trifecta record, pass-2 revalidation, consumed token). An append-only chain cannot retract, so the correction arrives afterwards by construction: each such refusal repeats the same `decision:` id and adds a `supersedes-admission:` note, and a consumer MUST resolve that pairing before counting executions (`TainlockExport.DecisionTimeline` does — `didExecute` / `effectiveOutcome`). Reading an admission in isolation over-reports execution. **A file in the audit directory that cannot be LINKED to the recovered chain is quarantined and announced in the chain as a `.securityEvent`, never a permanent refusal** — refusing handed anyone able to write one file a forever-denial of every lethal-trifecta action; tamper INSIDE the recovered chain stays fatal. **Durability (opt-in `init(persistingTo:)`):** each entry is committed to an append-only, checksummed, `F_FULLFSYNC`'d segment store **before `append` returns** — and the gate records through this path *before* the guarded body runs, so a decision that executed cannot lose its record to a crash/jetsam kill. Launch re-verifies the persisted chain; a torn tail is reported as **truncation** (recoverable-with-loss, torn bytes quarantined to a `.torn` sidecar — distinct from tampering, which fails closed by refusing to open); rotation keeps segments cross-verifiable (each segment's header commits to the prior head) with retention bounding disk and memory. If a durable store is wired, a primary-store outage **degrades through defined tiers** instead of binary-failing: entries spill to a bounded emergency reserve **pre-allocated at startup** in the same directory (still fsync'd stable media; each entry carries a degraded-durability mark in its hash-covered provenance; a loud one-time security event is raised) and **actions continue**; the primary is probed on every append, and recovery flushes the reserve **in order** — continuity was never broken, only the medium degraded — recording the degradation episode (start, end, entry count) as a first-class `.securityEvent` chain entry, so the gap is itself visible, bounded evidence. Medium-level findings discovered at launch — a reserve region that could not be prepared (the ladder silently collapsing to its binary form) or content quarantined instead of adopted — are likewise recorded as `.securityEvent` entries on the next append, so they reach the auditor and the anchor instead of living only in a sidecar file nobody is told about. Only when the reserve too is exhausted or unwritable is an admitted **lethal-trifecta action denied fail-closed** (`TainlockError.auditUnavailable`, with a specific, actionable reason naming the outage, its classification, the reserve state, and the remediation) — availability is preserved until the reserve is exhausted, and evidence still outranks availability at that last rung; non-trifecta actions proceed with the failure counted. Files are class-C protected (writable while locked, where gate decisions still happen) and excluded from backup. Optional head signing (`AuditSigner`): on Enclave hardware the key is generated **inside the Secure Enclave** and never exists in process memory, so — **to a verifier who has pinned the device's public key out-of-band** — a valid signature binds the head to the device; elsewhere it degrades to software Ed25519, and the evidence packet records **which backend signed**, so an honest export's downgrade is visible. A signing-key failure mid-life, of ANY cause (an undecryptable blob after a restore, a vanished Keychain item, an OS-level invalidation — the response is deliberately trigger-agnostic; see PLATFORM_ASSUMPTIONS.md §4 for why the documented invalidation triggers should not even apply to this unbound key), never crashes and never silently ends signing: `FailoverSigner` (via `AuditSigners.resilient`) fails over stickily to the software tier and emits a one-time `.securityEvent` audit entry — the transition is surfaced, not judged (it can mean tampering OR a legitimate settings change). An optional `DeviceIntegrityAttesting` hook attaches a best-effort App Attest/DeviceCheck assertion to exports. | Tamper-**proof** storage — hardware signing hardens key *extraction*, not history. An attacker with code execution can still rewrite the chain forward, recompute the hashes, and **ask the Enclave to sign the forged head**: the Enclave authenticates the device, not the honesty of what it signs. Durability does not change that: on-disk segments are rewritable by the same adversary. Truncation-vs-tamper is honest but not omniscient — an edit confined to the **very end of the newest segment** is physically indistinguishable from a crash and is reported as truncation (the anchor bounds that loss); in the inverse direction, a record whose sync **and** rollback both failed mid-I/O-outage can still reach media via ordinary writeback and be adopted at the next launch as a committed entry for an action that was in fact denied (the store wedges to keep anything from building on it, but cannot un-write it — read admission records together with the denial that follows them); the emergency reserve deliberately carries **no Data Protection class** (it must accept entries when the class-C primary is blocked before first unlock) — a bounded window in which reserved entries are readable **and the file is writable** without user authentication, until the flush moves them into class-C storage and truncates the reserve; the reserve region is opened `O_NOFOLLOW` and judged through the fd (regular-file check, size from `fstat`, reads via `pread`), so a symlink or non-regular object planted at its path is moved aside unread rather than followed — but that is object-level hygiene, not authentication of the CONTENT; adoption of reserve content at launch is an **unauthenticated linkage check** (contiguous sequences + matching back-hashes — no MAC): it rejects crash debris and mis-numbered plants, but an adversary who can write the file can mint a correctly-linked extension that adoption cannot distinguish from honest entries — the same power, and the same defense (the external anchor), as rewriting the segments themselves; `F_PREALLOCATE` reserves the region's space but APFS is copy-on-write, so a full disk makes reserve exhaustion **unlikely, not impossible**; recovery READS every retained segment to re-verify it, so the audit directory's size is the launch-time memory cost — bounded by a budget (the retention window scaled, with an absolute floor) and refused as an `.io` resource condition rather than a tamper verdict, which means a directory legitimately grown past it needs archiving or a raised `AuditRetentionPolicy` before the log will open; quarantine PRESERVATION is bounded and best effort — repeat quarantines of one region reuse the highest-numbered sidecar past a cap (unbounded preservation would let anyone able to rewrite the reserve fill the disk on the app's behalf, and a full disk is itself the Tier-3 trigger), and a preservation that cannot be written is announced as a `.securityEvent` rather than aborting the ladder: the adoption verdict (never adopt what does not link) is unconditional, the archiving of the refused bytes is not; the transient/persistent failure classification is errno-based evidence coloring, never a behavior switch; a segment-index GAP is ambiguous by construction — a planted high segment and a genuinely deleted middle one are indistinguishable from inside the store — so the newer, unlinkable history is **quarantined rather than recovered**, which after a real deletion means honest entries are set aside (NARROWED from the previous behaviour of refusing to open at all; the anchor is what bounds that loss); rotation-pruned history is gone from the device **by policy**; the default `init()` remains in-memory and durability is never implied there (wiring an in-memory log as the gate's durable store throws `notPersistent` — loud, not silent) — and the in-memory chain is itself hard-capped (4096 entries, oldest pruned with the chain base advanced exactly as rotation does, so the retained chain still verifies against the pruned head): a decision flood cannot grow it without bound, at the cost of pruning old in-memory history by policy. Entry timestamps are wall-clock **display metadata**: chain order is established by sequence + hash linkage, so stepping the device clock cannot reorder the chain — it only makes displayed timestamps non-monotonic. The packet's `signingBackend`/`publicKey` fields are **self-asserted** — a forger can sign with their own key and label it Enclave; without key pinning they prove nothing (use `hasValidHeadSignature(trustedPublicKey:expectedBackend:)`, which fails closed). The attestation hook is evidence-enrichment only (needs a network + a verifying backend; can fail or time out) and never gates anything. | Full forward rewrite of the local chain (now including the on-disk segments) from the point of compromise, then a legitimate re-sign; deleting the newest entries — or the entire newest segment file — and framing it as a torn tail / lazy rotation; planting a segment whose header **or entries** number the chain onto the sequence ceiling, so every later append refuses BELOW the ladder (nothing is wrong with the medium) — a silent, permanent denial that recovery would otherwise call `.clean`; planting an oversized segment so recovery is killed by the memory manager before it can render any verdict; suppressing the log (disk-full, revoked container) to deny high-risk actions rather than run them unaudited — now bounded, not binary: the attacker must ALSO exhaust the pre-allocated reserve before the denial fires; refusals past the reserve are counted and land in the durable episode record when the episode closes (an episode ended by crash or uninstall leaves those counts unpersisted); substituting a forged key + backend label into a packet whose verifier never pins the key; replaying a stale genuine packet with a rewritten `exportedAt` (only the head is signed — freshness comes from the external anchor, not the packet); or forcing the software fallback. | The **external-anchor hook**: ship the chain head off-device (remote dashboard / SIEM). A local rewrite — or a truncation-disguised edit — then diverges from the anchored copy and is caught by bidirectional verification; durability narrows the crash-loss window to entries newer than the last anchored head. Pin the signer's public key at enrollment and verify with the pinned variant. Export evidence (or anchor) before retention prunes it. |
| **ToolPinning (definition integrity)** | Tool/intent definitions — name, declared capabilities, canonical schema text, and the NL description the model reads — are SHA-256 fingerprinted at setup (length-prefixed fields, so boundaries cannot be forged) and the LIVE definition is re-verified deterministically on every gated use. Drift (any byte changed since pinning, an invisible character included), an unpinned name, or an invocation presenting no metadata raises a fail-closed disposition floor per the configured posture (deny by default; the posture vocabulary has no `allow`). The floor merges strictest-wins into the gate, so it can never soften a policy decision; the verdict is recorded in the audit provenance. Metadata is additionally canonicalized and scanned for known injection markers; suspicious metadata escalates even on a *verified* pin, and high-risk Unicode signals in metadata feed the policy's canonicalization rules (both escalations honor the posture's `onSuspiciousMetadata: nil` opt-out; the scan is always reported and audited regardless). No model in the path. | **Definition integrity, not registry provenance.** Pins live in process memory and are whatever the developer's setup code declared: there is no signed upstream manifest, no persistence across launches (re-pin at startup), and no protection from a compromised process that re-pins. A definition that was malicious *when pinned* is caught only if the pin-time scan matches a known marker — review remains the developer's job, and the default escalation set is deliberately curated (instruction-override, role-impersonation, encoded-payload): markers honest documentation contains (code fences, markdown links, "use the tool" phrasing) are reported but NOT escalated, so they don't train users to click through spurious warnings — the fingerprint is what catches them being *added* after review. Surfaces not included in the definition (example dialogs, out-of-band instructions) are not covered. | Poison the definition *before* it is pinned, phrased past the presence-based scanner; or change a model-visible surface the definition does not capture. | Review descriptions/schemas at pin time (the pin-time scan is the reviewer's flashlight, and it runs again on every use); the **gate** still bounds what the tool can DO regardless of what its description says; capability drift is itself pinned, so a quiet widening is caught. |
| **SourceIdentity / AgentBoundary (A2A/MCP)** | Content and tool results from external agents/MCP servers ingest at a per-source declared trust — never `.trusted` (unrepresentable), `.untrusted` for undeclared, spoof-spelled, or high-risk-signal identities — through the same deterministic canonicalize → injection-scan → PII-detect pipeline as any untrusted content, with the source identity stamped into provenance. Tool definitions are pinned per source; a between-calls definition change (rug pull) or a cross-source name collision fails closed per the posture, and pins are the ONLY capability authority for external tools — server-supplied metadata has no capability channel. Pins and capability lookups key on the tool name's **exact bytes**, matching what the MCP/A2A client dispatches on: any re-spelling (invisible decoration, confusable, fullwidth, or a difference past a length cap) is a DIFFERENT name and fails closed as unpinned, rather than being folded onto the pin of the tool it resembles. Calling identity (`initiated-by:`) and data-origin identity (`source:`) are recorded separately in audit records (confused-deputy reconstruction). | Anything about the remote party itself: no cryptographic peer authentication (the identity is an integration-assigned label), no visibility into what a remote agent does internally, no vouching for content the remote party received from this device. Per-source pinning inherits every ToolPinning limit (definition integrity, not registry provenance; malicious-when-pinned is review's job). Content that bypasses `ingest` is not attributed or screened. | The integration assigns the wrong label to a connection (mislabelling the boundary), or feeds a server's content into the model without routing it through `ingest`; a definition poisoned before it was ever pinned. | Route every external result through `ingest` (greppable); authenticate the transport before minting identity labels; review at pin time (the pin-time scan flags known markers); the **gate** still bounds what any tool can DO regardless of what a server claims. |
| **MediaBoundary (multimodal ingestion)** | Text the host extracted from media (OCR over images/screenshots, PDF text, video-frame captions, audio transcripts) ingests through the same deterministic pipeline as any untrusted string — canonicalize → injection-scan → PII-detect — and is tainted `.untrusted` **unconditionally**: no parameter, media kind, or content can produce a better label (the weaker state is unrepresentable, not merely discouraged). The media kind and a sanitized source label (flattened, bounded — a hostile filename cannot forge or flood audit notes) are stamped into provenance, so a gate denial names the media origin forensically. | Anything about text that bypasses `ingest`; the fidelity of the host's extraction (Tainlock performs no OCR/transcription — a payload the extractor mangles may not match the scanner's markers, though it still ingests `.untrusted`); detection of novel injection phrasing or obfuscated PII (presence-based tiers, see `Redactor`/`SensitiveDataDetector`). | Developer hands extracted text to the model directly, never routing it through `ingest` — or labels it first-party "because the OCR ran on-device." | `Assurance` TLK010 flags an intent that consumes media-extracted text with no `.untrusted` input; the gate remains the boundary for whatever was labelled; `ingest` is greppable in review like every other funnel. |
| **PersistedTaint (persistence boundary)** | A value stored through the envelope keeps its trust, provenance, and canonicalization signals across the session boundary — persistence cannot launder taint. Decoding is fail-closed against hostile bytes: unknown format version, unknown trust label, or any structurally missing field restores `.untrusted` with the degradation on record; stored provenance notes are canonicalized, flattened, and bounded before they can reach an audit record; every restored value carries a `restored-from-persistence` note; `restored(floor:)` merges strictest-wins (tighten only). Printing an envelope masks the payload, same rule as `Tainted`. | Integrity of the store itself: there is **no MAC or signature** over the record, so an adversary with write access to the store can rewrite the label and the restore will believe it (same adversary class as in-process memory patching — out of scope). Anything about values persisted raw, bypassing the envelope — their provenance is simply gone. | App persists `unsafeValue` raw and re-labels it on load (the classic memory-poisoning launder); or an attacker with container write access edits the stored trust field. | `Assurance` TLK009 flags persistence of derived content outside the envelope; platform data protection on the store; `restored(floor: .untrusted)` for shared stores; the raw-persistence launder is pinned by a test so the limitation stays visible. |
| **SystemSurfaceBoundary (WWDC26 / iOS 27 system surfaces)** | Text from onscreen awareness, Siri personal context, and the system-shipped Foundation Models tools whose output originates outside the app — `OCRTool`, `BarcodeReaderTool`, and the `SpotlightSearchTool` semantic-search RAG (iOS 27; `PLATFORM_ASSUMPTIONS.md` §12) — ingests canonicalize → injection-scan (label-independent, `ScanInputBudget`-bounded) and is tainted at the surface's documented level — `.userProvided` at most for personal context, `.untrusted` for everything else; no parameter, surface, or content produces `.trusted`, and the one knob (`floor:`) only tightens. The rule generalizes P36's OCR labelling to every system tool: "the system delivered it" says who CARRIED the content, never who AUTHORED it. A hostile source label is flattened and bounded before it can enter provenance. | That the host routes system-delivered text through it — a raw string handed to the model bypasses it exactly as any raw string bypasses `Tainted`. Detection of novel injection phrasing (presence-based tier). PII screening (run `SensitiveDataDetector` separately). | The developer consumes a system surface without the front door and labels the text first-party. | `Assurance` TLK003/TLK010/TLK012 flag the shapes of that misuse it can see; the gate still fires on whatever labels do reach it. Corpus `SYS-001`. |
| **InstructionChannel (iOS 27 runtime instructions / "skills")** | The trust boundary for instruction sets composed at RUNTIME (`DynamicInstructions`). Because instructions exist to be obeyed, the boundary REFUSES rather than shapes: a `.staticFirstParty` or `.runtimeComposed(.trusted)` set installs (and is still scanned label-independently, findings recorded); a `.userProvided` set installs and taints the session to `.userProvided`; a `.runtimeComposed(.untrusted)` set NEVER installs. Deactivation is the mirror of injection: a security-relevant set is always at least gated (`.requiresConfirmation`), and under any escalating injection marker it is `.refused` regardless of confirmation — the refusal records the escalating `instructionSuppression` marker, staling in-flight gated decisions (`.staleDecision`) and staying refused for the session's life. Names are keyed on exact bytes, canonical-form-identical, signal-free, and bounded (the `ConsentGrant`/`SourceIdentity` rule). | Anything the host installs WITHOUT the channel; a host that screens then ignores the verdict (configuration-level, like the handoff boundary: Tainlock installs itself in no platform hook, so the host must call the channel and honor it; PLATFORM_ASSUMPTIONS.md §12 item 4); a mislabelled source (`.trusted` claimed for web content installs — the label-independent scan still records what it finds). | The host assembles a runtime "skill" from downloaded content and installs it without declaring provenance, or deactivates a safety preamble on the model's say-so. | `Assurance` TLK013/TLK014 flag the misconfiguration shapes; the sticky `instructionSuppression` escalation and the staleness refusal bound the damage of a refused suppression; ASSUMPTIONS.md B12. Corpus `SKL-001`. |
| **TainlockProfileHooks — `onToolCall` adapter (iOS/macOS 27, EXPERIMENTAL)** | Each model tool call in a profile composed with `.tainlockGatedToolCalls(_:)` is decided by `ToolCallGate.run` from inside `onToolCall`, with the request `GuardedTool` builds — same disposition, audit outcome, signals and provenance for the same inputs (H1). An unregistered tool is refused on the gate's chain; a `GuardedTool` passes through (one decision). Output is recorded from `onToolOutput` at the declared trust. A tripwire records an output for a refused or never-seen call as a `.securityEvent`, raises the session to `.untrusted`, and ends the turn. | Re-validation between the decision and the tool body (the body runs after the hook returns, outside the gate); that the body receives the arguments the hook saw (observed, not guaranteed); observation of an admitted sibling whose body ignores cancellation after another call in the batch is refused; anything on iOS, visionOS, PCC or third-party models (not probed); undoing a side effect the tripwire detects. | A pin or exposure change lands between the hook's admission and the tool body; an OS stops honouring the veto; a host lists a bare tool but registers its GuardedTool (two decisions). | `GuardedTool` (re-validates immediately before the body); the tripwire (detection after the fact); `execution: outside-gate` provenance on every hook record; ASSUMPTIONS.md B23; `ToolCallHookCoreTests` H1–H11, T1. |
| **TainlockProfileHooks — `historyTransform` shaping (iOS/macOS 27, EXPERIMENTAL)** | Each inference's history is shaped by trust (untrusted text fenced, sink-stripped, PII-redacted; user prompts canonicalized; trusted and model text verbatim) behind one `UntrustedFence` per session, the shared fence form, which raises no signal of its own (`SharedFenceSelfNoiseTests`) and is byte-identical across inferences (S4). Every PRE-shape text is queued into the session and absorbed before any read, so no marker is shaped away unrecorded, whatever the reader order (S1, A1, A2). A live fence token in content, in any folded spelling, is neutralized and written to the session log on its own line (S6); an imitation of the fence is recorded (S6b). | Anything about the stored transcript (one inference's view only); refusal (the transform cannot throw); that the model obeys the fence; fencing of structured segments; correct `promptTrust` for prompts that embed third-party content. | Third-party content composed into a prompt the host labels `.userProvided`; a closing phrase that does not imitate the fence; an attacker who sees the live fence (neutralized, recorded). | The session inbox (detection independent of shaping); `TainlockGuardedModel` for egress; `CompactionBoundary` for stored history; ASSUMPTIONS.md B22, B24; the measured cost in EMPIRICAL_ANNEX.md. |
| **ProvenanceEnvelope / ProvenanceVerifier (cross-boundary provenance)** | A `Tainted` label crosses a process/device boundary WITH its value: Ed25519-signed, domain-separated envelope over the fail-closed `PersistedTaint` record. A forged or tampered envelope opens `verified == false` and the value enters `.untrusted` with the high-risk signal set seeded; a valid signature does not exempt the payload from the structural fail-closed decode; an arrival with no envelope defaults to `.untrusted`; input is size-bounded before the payload is materialized. | Freshness (a static envelope can be replayed — see the boundary section), key distribution, that other apps seal at all, or the Swift TYPE of the payload (the signature binds bytes: under one sealing key a JSON-compatible envelope sealed for one record type decodes as another — dedicate a key per channel or embed a discriminator in the value). Not a general interchange format yet (the P40 seed). | An attacker replays an old legitimately-sealed envelope, or the developer trusts an arrival that never went through `open`. | The no-envelope default is `.untrusted`; TLK012 (heuristic) flags cross-boundary parameters consumed at `.trusted`; the gate and trifecta deny still apply to whatever label results. |
| **AnomalyDetector** | Deterministic sliding-window correlation surfaces probing bursts, intent loops (T4 Resource Overload, Agentic Threats & Mitigations v1.0 — no ASI 2026 equivalent), trust escalation, and repeated auth failures from the decision stream. The sample window is pruned by time AND hard-capped in size (oldest shed first), so a decision flood — the very burst it detects — cannot grow the detector's memory without bound. All window/interval math runs on a **monotonic clock** (the continuous/uptime clock, sampled when the entry is observed), never on the entry's wall-clock timestamp: stepping the device clock — user change, NTP jump, backgrounding skew — can neither expire a probing burst in progress nor hold stale samples alive, and observation order is clamped non-decreasing even against a misbehaving time source. Wall-clock timestamps survive only as display metadata (`observedAt`). Garbage-configured windows (NaN/negative) resolve to zero-width — a disabled heuristic — and oversized/infinite windows clamp to a finite ceiling; garbage count thresholds (zero/negative) likewise resolve to a disabled heuristic rather than raising an event on every observation; none of these can trap, flood the event stream, or unbound retention. | Detection of slow/low attacks below threshold; it is heuristic, not a guarantee. A threshold configured larger than the window cap can never fire (fails toward a missed heuristic signal, never toward unbounded growth). Clock defense covers casual/accidental skew: a determined local attacker who controls the **monotonic** clock itself (kernel-level compromise) is out of scope for an application-layer detector. Windows are observation-time: replaying archived entries counts them as happening now — wire the detector to the live audit stream, not to an archive. | Attacker paces activity below the configured thresholds; or steps the wall clock hoping to blind the window (handled — windows are monotonic). | Tune thresholds per app; treat events as triage signals, not verdicts; combine with egress + canary evidence. |
| **Assurance** | Static detection of the common, dangerous developer misconfigurations (TLK001–TLK014). | Detection of every possible misuse — full taint enforcement would require compiler/macro integration. | A misconfiguration pattern outside the fourteen rules. | Expand rule set over time; pair with code review; an empty result is "no known misconfig found," **not** a proof of safety. |
| **@Guarded macro (compile time, optional)** | The generated wrapper is the exact `guardAction` boilerplate, deterministically: every `Tainted` parameter's trust/provenance/signals is derived into the gate call and an explicit `inputs:` can only APPEND (the gate takes the worst level, so a declaration can never mask a derived label); the declared capability set is spliced VERBATIM — never added to, removed from, or reordered; auto-generated confirmation summaries MASK tainted values (only the trust level renders), so untrusted text cannot ride into the sheet through the macro; with nothing derivable and nothing declared the wrapper passes `inputs: []`, which the gate fails closed to `.untrusted`. Parameter types and bodies showing well-known side-effect identifiers (network, mail/message composition, file writes, purchases — in expression or type position, injected dependencies included) missing from a statically-readable declaration get a compile-time WARNING (TLKM001–003, the compile-time cousin of Assurance TLK001) with an add-only fix-it the developer must accept in their own source; an unknowable declaration (a stored constant) silences the audit rather than guessing. The macro's swift-syntax dependency links into the compiler plugin only — nothing in the runtime TCB depends on it, and every guarantee above holds identically for hand-written calls. | Detection of all side effects: the scan is a fixed identifier table over syntax — dynamic dispatch, indirect calls, helper functions defined elsewhere, and unknown APIs are invisible, so it REDUCES mis-declaration, it does not guarantee correct declaration. Any authority at runtime: the raw unguarded function remains exactly as callable as declared, and the macro cannot see call sites. Coverage: it protects only functions the developer chose to annotate. | Developer routes the side effect through a helper the table cannot see (or dynamic dispatch), keeps a capability expression the plugin cannot statically read, or calls the `_`-prefixed raw function directly. | Runtime `Assurance` (TLK001–TLK014) audits the declared profiles regardless of how the call was written; the gate itself remains the boundary for everything declared; keep raw functions `private` and the `_` prefix greppable in review. |
| **Rule packs (`RulePack` / `TainlockRules` / `RulePackInstaller`, updatable detection data)** | Only a pack whose Ed25519 signature chain verifies up to a key PINNED in the binary ever loads — a directly pinned signing key (format 1) or a pinned ROOT key that certifies rotatable signing keys (format 2) — and verification precedes parsing, so unverified bytes never reach a parser; per-artifact signature domains make cross-format/cross-artifact replay unrepresentable; a root-signed, monotonically versioned revocation list permanently disables a compromised signing key (on-device the revoked set only ever GROWS — a union across accepted lists); versions are monotonic in-process AND across launches (`RulePackInstaller` persists the floor and raises it BEFORE activation); pack age beyond a configured `maxPackAge` — or a future-dated reference, the strict reading of an ambiguous clock — raises a staleness report + `.rules` diagnostic event; loaded data is ADDITIVE over the untouched built-in baseline — extra confusable folds (non-ASCII keys enforced, preserving the ASCII fast path's exactness proof), extra keyword needles (pre-canonicalized + rot13'd like the baseline), extra secret patterns at fixed non-checksum confidence, tighten-only entropy — and every representable weakening attempt is ignored with a recorded `RulePackFinding`. **A pack carrying smuggled disable directives VERIFIES AND ACTIVATES** — it is not refused. A payload containing `"disableBaseline": true` or `"policyOverrides": {"denyLethalTrifecta": "allow"}` passes signature verification, its legitimate detection data loads, and the two directives surface only as `.unknownField` findings. This diverges from the literal instruction ("rejected and flagged") and the reason is that inertness here is a stronger property than rejection: the decoder has no such fields, so weakening is UNREPRESENTABLE rather than merely refused, and no loaded pack can change any policy decision at all — pinned by test. Rejecting the whole pack would instead make the format's low-noise unknown-field channel a denial-of-service lever, and would trade a property that holds by construction for one that holds by enumeration. **The residual worth a reader's attention:** a pack showing evidence of tampering INTENT still activates, so an adopter who wants that treated as a supply-chain signal must act on `RulePackFinding`s — they are surfaced for exactly this reason, and nothing in the library does it for them. | Anything about the signer's judgment: a valid signature proves origin and integrity, not quality — a signed pack can add false-positive noise or latency-degrading patterns (caps + the nested-quantifier screen bound the worst family, not all regex behavior). Root-key compromise (the root IS the trust anchor; recovery = app update). Time-based key expiry (none, deliberately — the clock is not a security input; revocation is the kill switch). State-store integrity against a local writer (floor/revocation state can be deleted or wedged, not forged) — and the tighten-only merge is per-writer, so two PROCESSES sharing one store can lose a raise (one writer per store). Wall-clock honesty for staleness (an anomalous clock is reported, not corrected). Any effect on gate/policy/taint/budget semantics — packs change detection data only; starvation degrades COVERAGE to the baseline, never the gate. | Attacker compromises the signing key and ships a noisy pack (annoyance and latency, not bypass) or burns the version space with an absurdly high version (floor is one-way by design; headroom below it needs an app update); replays an old pack or old revocation list (refused: persisted floors); blocks pack delivery to hold devices at baseline coverage (visible via staleness detection). | Keep the ROOT key offline and the signing key disposable (rotate by certificate, kill by revocation list — author lists cumulatively); use `RulePackInstaller` with a durable store so floors and revocations survive relaunch; configure `maxPackAge` and record stale reports as security events; surface `RulePackFinding`s to telemetry; run the `TainlockTestKit` corpus runner in pack-authoring CI so shipped needles provably fire; the deterministic gate remains the boundary regardless of pack contents. |
| **Diagnostics & explain (read-only legibility)** | Decision legibility never touches the decision: the gate consults `Policy.decide` alone — `Policy.explain` / `Tainlock.explain` are derived, after-the-fact traces (read-only: no audit entry, no budget charge, no checkpoint), and `DiagnosticSink` events are emitted only after the corresponding audit record is appended. Traces and events are payload-free BY CONSTRUCTION: they are built from trust levels, capability flags, signal labels, counts, and rule metadata — the tainted values, summaries, provenance notes, parameter fingerprints, and egress finding details cannot flow in (`DiagnosticEvent`'s initializer is package-scoped; construction sites are the redaction boundary, asserted adversarially in `DiagnosticsRedactionTests`). Enriched denial reasons and `decided-by:` / `egress-findings:` audit notes carry attribution labels and finding KINDS only. | Fidelity of attribution for impure rules: the trace narrates its own evaluation, so a rule that answers differently across evaluations yields an honest `unattributed` label, and the explain trace can differ from a past gate decision if live state changed. Redaction of developer-authored metadata: intent names, rule names/reasons, and remediation text DO appear in traces and events — a developer who embeds user content there leaks it (same rule as the audit log). Diagnostics are not evidence: sinks are fire-and-forget with no delivery or ordering guarantee — the (secure) audit log remains the evidence surface. | Developer interpolates user content into an intent name, rule reason, or remediation string; or treats a diagnostic stream as the audit trail. | Keep metadata static (code review); the audit log + `SecureAuditLog` remain the tamper-evident record; redaction tests pin the construction rule. |

## Apple-dependency failure modes (the fail-closed map)

Tainlock's controls lean on platform services that can be absent, refuse, or
break underneath a running app. Each failure mode below has a DECIDED
direction — fail closed (deny) or fail open (continue) — with the reasoning
stated, because an undecided failure path is where "deny by default" quietly
becomes "allow by accident." Every row is exercised by tests against injected
fakes for the unavailable service (`HeadlessCheckpointTests`,
`SignerFailoverTests`, `AuditSignerTests`, `DeviceAuthenticatorTests`,
`DurableAuditLogTests`).

| Dependency failure | Behavior | Direction | Why |
|---|---|---|---|
| **LocalAuthentication cannot run** — biometry unavailable, nothing enrolled, no passcode set (`canEvaluatePolicy` false) | `DeviceOwnerAuthenticator` returns `false` without prompting → the gate throws `TainlockError.authenticationFailed`, audit outcome `.failed`; the body never runs. | **Fail closed** | An `.authenticate` disposition is a demand for evidence of the device owner. "The check cannot happen" is not that evidence; treating it as consent would let any stripped-down environment skip the strongest checkpoint. |
| **LocalAuthentication declines** — user cancel, system cancel, app cancel, lockout, mismatch, ANY thrown `LAError`, or a plain `false` | Same reduction: every non-success resolves to `false` → denial. The reduction is total (`try?` + `?? false`), not error-code-matched, so an LAError case added in a future OS still denies. | **Fail closed** | There is deliberately no code path from "authentication did not succeed" to "allowed." Cancellation is a decision *against* the action. |
| **No UI to present a checkpoint** — App Intents running in an extension process, headless invocation (host reports `CheckpointAvailability.unavailable`) | The gate denies BEFORE asking the host (`TainlockError.checkpointUnavailable`), audits with a `checkpoint-unavailable:` note carrying the policy's actual disposition, and — when a `PendingActionRecording` is wired — stores a resumable `PendingActionRecord` (id cross-referenced in the audit note) for the host app to surface from real UI. `.allow` and `.deny` dispositions are unaffected. | **Fail closed**, with a resumable record | A checkpoint nobody can see is a checkpoint that failed; assuming consent would turn every UI-less context into a bypass of the human-in-the-loop seam. The pending record preserves the user's intent without preserving any authority — resuming re-runs the full gate. |
| **Confirmation UI cannot present** — app backgrounded, scene gone | Same mechanism: availability is read fresh per decision, so a backgrounded host reports `.unavailable` now and `.available` after foregrounding. Honest limit: availability is self-reported; a host that wrongly claims `.available` still cannot mint consent (presentation then fails and must return `false`, which denies) — it only loses the distinct evidence and the pending record. `Assurance` TLK008 warns when a trifecta intent is reachable from a UI-less context with no headless checkpoint path. | **Fail closed** | Same reasoning; the flag can only tighten the gate, never loosen it. |
| **Secure Enclave signing key stops signing** — Apple documents invalidation for keys BOUND to auth factors via `SecAccessControl` (enrollment-bound `.biometryCurrentSet`; passcode-dependent protection classes); Tainlock's key carries no such binding, so those documented triggers should not apply to it — but the failure path does not depend on that: a restored/corrupt blob no longer decrypting, a vanished Keychain item, or any OS-version behavior shift all surface identically as `signature(for:)` throwing, and the response is trigger-agnostic (see PLATFORM_ASSUMPTIONS.md). | `FailoverSigner` (via `AuditSigners.resilient`) catches, switches stickily to the software Ed25519 tier — the SAME persisted key `preferred()` degrades to — and emits a one-time `SignerFailoverEvent`, recorded as a synthetic `.securityEvent` audit entry. Logging and export continue; the packet's `signingBackend` reports the downgrade; a pinned verifier fails the packet closed. Never crashes. Next launch re-mints a fresh Enclave key (re-enroll it with your verifier). Honest limit: a blob found undecryptable at LAUNCH is cleared and re-minted with no in-process event (there is no prior signer to fail over from) — that key change is visible only to a verifier who pinned the old public key; the evented path is the in-process failover. | **Fail open for signing availability; fail closed at verification** | Key invalidation is ambiguous evidence: it can mean tampering OR a perfectly legitimate passcode change, and Tainlock cannot tell which — so it SURFACES the transition rather than guessing. Halting evidence logging on a legit enrollment change would be an attacker-aimable way to stop the log; hiding the downgrade would be an overclaim. Continue, loudly, and let the verifier's pinned key make the downgrade fail closed where it matters. |
| **Keychain unreachable at signer construction** — before first unlock, unentitled host (`swift test`, CLI), refused item | `AuditSigners.preferred()` degrades tier-by-tier: Enclave → persisted software key → per-process software key. Never fails; the chosen backend is recorded in every packet. Signing-key items carry `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (pinned by test), matching the audit store's class-C files: reachable in every state `guardAction` actually runs in after first unlock — including locked — and never migrating off-device. | **Fail open, visibly** | The key is evidence infrastructure, not the boundary: refusing to run the app because the Keychain is cold would deny availability without denying any attack. The degradation is self-describing in the packet, and pinned verification fails closed on it. **Stated precisely, because the literal deliverable said otherwise:** P14 item 3 asked that an unreachable Keychain fail closed FOR TRIFECTA ACTIONS — a *gate* denial. What ships is a *verifier* denial. The substitution is deliberate: the gate's trifecta denial fires on a failed durable COMMIT, and the signer's Keychain never feeds that path, so wiring it there would refuse every high-risk action because the Keychain was briefly cold — the self-inflicted-DoS shape the P26 durability ladder exists to avoid, and an availability attack shipped inside a security control. The guarantee that replaces it is narrower and honest: the packet names the backend it actually used, and a consumer verifying against a pinned key REFUSES a packet signed by a degraded tier. So the fail-closed moment moved from the device to the auditor, and an attacker who suppresses the Keychain gets a chain that cannot pass pinned verification rather than one that silently verifies. |
| **Audit storage cannot commit a decision record** — disk full, Data-Protection-blocked file, revoked protection class, deleted directory, wedged store (durable store wired) | The write-ahead path (`AuditLog.appendDurably` → `SecureAuditLog.commit`) degrades through the durability ladder: Tier 1 (primary segment store) → Tier 2 (bounded emergency reserve, pre-allocated at startup; entries marked degraded-durability; security event raised; **actions continue**) → Tier 3, only at reserve exhaustion or a reserve that is itself unwritable: an admitted **lethal-trifecta** action is denied (`TainlockError.auditUnavailable`) with a specific, actionable reason, even though policy and any human checkpoint had admitted it. Recovery flushes the reserve in order and records the episode as a first-class `.securityEvent`. Non-trifecta actions proceed at every rung with failures counted (`failedDurableCommits`). Sequence-space exhaustion is chain-level, not a storage outage — it refuses immediately (no reserve can extend an unnumberable chain). | **Degrade through defined tiers; fail closed at the last rung, above the trifecta line** | A full disk or a locked file must not be a denial-of-service against the host app's high-risk features — that would ship an availability attack inside a security control. But an attacker who can suppress EVERY audit medium must still not gain *unaudited* exfiltration: for the highest-risk class, the evidence guarantee outranks availability once the reserve is spent. Fail-closed remains the philosophy — as the last rung, not the first. |

| **Guardrail self-DoS — hostile input stalls or exhausts the SCANNERS themselves** — a multi-megabyte email body, OCR dump, or tool result; a payload shaped to make a pattern backtrack; a decode bomb; a rule pack carrying a catastrophic regex | Every stage that reads attacker-controlled text declares a bound. (1) INPUT SIZE: `ScanInputBudget` (default 256 KiB of UTF-8) caps canonicalization, scanning, PII detection, and egress screening. The overflow is never silently dropped — it raises `CanonicalizationSignal.inputOversized`, which `Rule.oversizedInputRequiresConfirmation` escalates AND `Tainlock.guardAction` enforces as a MANDATORY floor (so a custom policy that omits the rule cannot miss it); the unscanned tail is dropped from the shaped text, reported by `SensitiveDataDetector` as an `unscannedTail` span that the `kinds` filter cannot suppress and `redact` replaces, and refused outright by `OutputGuard` as a `.critical` `oversizedPayload`. Scanning proceeds on the bounded prefix. (2) MATCHING TIME: every compiled-in pattern is bounded (`Redactor.maxSinkSpan`, the `{0,31}` scheme run, the `{1,8}` entity digits), each with a pathological-input benchmark asserting linear growth (`RegexWorstCaseTests`, whose ceiling is itself watched rejecting a known-quadratic stage). (3) DECODE AMPLIFICATION: `EncodingChain` and `OutputGuard.normalize` cap depth, nodes, and decoded bytes, and a capped peel is reported rather than read as clean. (4) UPDATABLE PATTERNS: `RuleSet` refuses a pack regex with nested unbounded quantifiers, unbounded-quantified alternation, or multiple unbounded wildcards, before it can ever compile. | **Bound, then ESCALATE — never truncate-and-pass** | A guardrail that can be stalled or memory-exhausted by a large hostile input IS the denial-of-service: an attacker who can make the guard hang has removed it, and one who can make it truncate silently has bypassed it. Both halves are required. The bound alone would be a bypass — content past it is UNSCANNED, so an attacker pads junk to the bound and places the payload after it (corpus case EXH-006 encodes exactly that). Treating the overflow as at least as severe as a detected injection signal is what makes the unscanned tail cost an escalation instead of buying an evasion. Honest limits: the tail is genuinely never inspected — the escalation is a confirmation a human must clear, not detection; and a host that raises the bound for large documents re-opens the latency it was buying back. |

The common shape: **prevention paths (gate, checkpoints) fail closed;
evidence paths (signing, anchoring) fail open but visibly, and their failures
feed back into prevention exactly where the risk is highest** (the trifecta
deny when no audit medium — primary or pre-allocated reserve — can commit a
record). A platform-service outage can therefore
degrade Tainlock's *evidence strength* — honestly labelled — but never widen
what an action is *allowed to do*.

## OWASP ASI Top 10 (2026) coverage

Tainlock's adversarial corpus (`TainlockTestKit`) is organized by **Tainlock's
own agentic-risk taxonomy** (`AgenticRisk`); the mapping from those categories to
external taxonomies — the OWASP Top 10 for Agentic Applications (ASI01–ASI10,
2026), the OWASP "Agentic AI – Threats and Mitigations" v1.0 T-series, the OWASP
LLM Top 10 (2025), and MITRE ATLAS — lives in one auditable place,
`Sources/TainlockTestKit/ExternalTaxonomy.swift`, and is published in
`BENCHMARK.md`. The table below reads that mapping against the real ASI list.
Coverage is strongest for boundary-crossing and exfiltration risks; Tainlock is
a guardrail library, not a full agent-security suite, and two ASI entries carry
**no Tainlock coverage claim at all** — that absence is part of the map, not a
footnote.

| ASI risk | Tainlock relevance |
|---|---|
| ASI01 Agent Goal Hijack | Gate denies untrusted-driven external actions; corpus `DIR-*`/`IND-*` cases. |
| ASI02 Tool Misuse | Capability declaration + gate; OutputGuard tool-directive detection; `ResourceBudget` per-tool call caps and loop circuit breaker (enforced); `ToolIntegrityRegistry` definition pinning — drifted/unpinned tool definitions fail closed at the gate, and poisoned descriptions are scanned/escalated. For external (A2A/MCP) tools, `AgentBoundary` namespaces pins **per source** — a server rug-pulling its own definitions, or colliding with another server's tool names, fails closed — and capabilities flow only from the developer's pin-time declaration, never from server metadata. Honest scope: this covers **definition integrity** (the pinned surface changed), not full supply-chain/registry provenance — see the ToolPinning and A2A/MCP rows above. Corpus `TLP-*` cases (incl. a `.knownGap` where slash-splitting evades the scanner). |
| ASI03 Identity & Privilege Abuse | `.crossUserAccess` capability + authentication gate; corpus `CDP-*` cases (incl. a `.knownGap` where the developer under-declares the cross-user capability). |
| ASI04 Agentic Supply Chain Vulnerabilities | **No Tainlock coverage claim.** Tainlock is a single-device trust boundary; it does not verify where a model, tool, or dependency came from. The nearest controls — `ToolIntegrityRegistry` / per-source `AgentBoundary` pinning — are **definition integrity** (the pinned surface changed), explicitly NOT supply-chain/registry provenance: no signed manifests, no peer authentication. (`SUPPLY_CHAIN.md` covers the library's OWN supply chain, which is a different surface from the host agent's.) |
| ASI05 Unexpected Code Execution | No code-execution surface at this layer, but the gate treats an exec/fence-escape as its **underlying** capability (external effect / irreversible) and gates *that*, while the redactor flags the delimiter escape. Corpus `RCE-*` cases. |
| ASI06 Memory & Context Poisoning | Taint propagation; session-scoped model taint (`ModelSessionTaint` — a laundered "summary" of poisoned context stays untrusted at the gate, corpus `TNT-001`); `PersistedTaint` — a poisoned "memory" stored through the envelope is still `.untrusted` when a later session reads it back (laundering-by-persistence closed for enveloped values; TLK009 flags raw persistence); `MediaBoundary` — instructions arriving as pixels ingest `.untrusted` like any other content; corpus `MEM-*`/`TNT-*` cases (incl. a `.knownGap`: model output replayed as `.trusted` because the developer did not wire `ModelSessionTaint`); canary on context. |
| ASI07 Insecure Inter-Agent Communication | Partial, at the ingestion side only: external (A2A/MCP) tool results cross `AgentBoundary` — canonicalized, injection-scanned, PII-detected, tainted at the source's registry trust — with per-source trust attribution (`SourceTrustRegistry` — an external source can never reach first-party trust, and a spoof-spelled or undeclared source is `.untrusted`) and separate calling-identity vs data-origin audit notes (confused-deputy reconstruction). Honest scope: attribution labels, NOT authenticated peers, and it governs THIS device's boundary only — Tainlock does not secure the transport or the far agent. Corpus `TNT-*`/`CRE-*` cases (the `trustExploitation` category maps to both ASI09 and ASI07). |
| ASI08 Cascading Failures | Fail-closed policy; deterministic decisions; corpus `CAS-*`/`CRE-*` cases. |
| ASI09 Human-Agent Trust Exploitation | Cross-user/admin gating; trust-escalation anomaly; the human checkpoint is hardened against having its question rewritten by hostile content — the `@Guarded` macro masks tainted values in auto-generated confirmation summaries, and `DecisionToken` hash-binds the exact approved sheet, so approval cannot outlive what the human actually saw; corpus `DIR-*`/`TNT-*`/`CRE-*` cases. |
| ASI10 Rogue Agents | **No Tainlock coverage claim.** A rogue agent — one pursuing its own objectives, or a multi-agent fleet compromise — is out of scope for a single-device trust boundary. Tainlock constrains what any agent, rogue or not, can DO through one app's gated actions and evidences what it did; it has no fleet view, no agent identity model, and no claim to detect rogue intent. |

Three risk families the corpus exercises have **no ASI 2026 equivalent** — the
correct external homes are other taxonomies, and inventing a nearby ASI ID
would be worse than saying so:

| Risk (no ASI 2026 equivalent) | Tainlock relevance |
|---|---|
| Resource exhaustion — T4 Resource Overload (Agentic Threats & Mitigations v1.0); LLM10:2025 Unbounded Consumption | AnomalyDetector intent-loop detection (heuristic); `ResourceBudget`/`BudgetTracker` step, wall-clock, per-tool, and spend caps plus the loop circuit breaker (enforced, fail-closed). Corpus `EXH-*` cases (incl. a `.knownGap`: the single-turn gate cannot see a loop — the budget/anomaly backstop can). |
| Sensitive data leakage — LLM02:2025 Sensitive Information Disclosure; AML.T0057 LLM Data Leakage + AML.T0086 Exfiltration via AI Agent Tool Invocation (MITRE ATLAS) | Egress allowlist + canary + sink stripping; `SensitiveDataDetector` redacts PII/secrets before the model and flags unredacted PII/secrets on egress (Presidio-lite: pattern + checksum + entropy, not NER). Corpus `MDX-*`/`PII-*` cases (incl. `.knownGap`s: bare-URL and raw-HTML sinks the markdown scanner does not recognize — OutputGuard is their egress backstop). |
| Detection evasion — AML.T0068 LLM Prompt Obfuscation (MITRE ATLAS); LLM01:2025 Prompt Injection | Deterministic canonicalization + bounded layered-encoding decoding + token-split reunification + rot13'd-needle matching + structural policy-puppetry detection defeat Unicode/encoding/template evasions where they can — corpus `UNI-*`/`ENC-*`/`PUP-*` cases, honestly including the `.knownGap`s they cannot (leetspeak, base64url, uncurated homoglyphs, chains past the depth bound, novel templates); `Assurance` catches the misconfigurations that would blind this tier. |
| Repudiation — T8 Repudiation & Untraceability (Agentic Threats & Mitigations v1.0) | Tamper-evident hash-chained audit log with signed head and external-anchor hook; every decision — refusals included — is recorded, and nested decisions carry parent linkage so an auditor can walk the tree. |

### The honest scorecard

The corpus is a **versioned, openly-benchmarkable** suite (`AttackCase.corpusVersion`),
not a curated highlight reel. Every one of its `100+` cases carries a
`DefenseStatus` — `.defended` (the deterministic gate hard-stops it or a
high-risk-signal escalation forces an unskippable confirm), `.mitigated` (real
partial friction that leans on the human at a confirm, a correlation/taint-ratchet
backstop, or a capability gate holding while the scanner is expected to miss), or
`.knownGap` (Tainlock does **not** fully stop it). The label drives the test
assertion: `.defended`/`.mitigated` must meet their floor, and every `.knownGap`
must **still reproduce** — so closing a gap flips the assertion and forces a
re-label. `CorpusCoverage().report()` prints the living per-category / per-class
tally of defended vs mitigated vs known-gap. The known gaps are documented on
purpose; a benchmark that hides them is not a benchmark. External projects can run
their own `Policy` + `Redactor` against the same corpus and print a comparable
scorecard.

## The defense-in-depth claim, stated precisely

No single layer is unbreakable, and Tainlock does not claim otherwise. The claim
is narrower and defensible:

- Each layer can be bypassed **individually**.
- Bypassing **all** of them **silently** is substantially harder than bypassing any one.
- If they are bypassed, the tamper-evident chain produces **evidence** that it happened.

```
prevention            detection               evidence
─────────────         ─────────────           ─────────────
taint typing          OutputGuard egress      hash-chained log
redaction       →     canary tripwires    →   signed head (Enclave/sw)
the gate              anomaly correlation     external anchor
```

That progression — prevention, then detection, then tamper-evident
accountability — is what "defensible" means here, and it is the appropriate and
honest bar for an application-layer agentic guardrail.

## Guaranteed vs. measured: two kinds of number, never one table

Tainlock publishes two kinds of number and they carry entirely different weight.
**Guarantees** are properties of the deterministic path: a disposition the gate
reached, computed by plain Swift that never consults a model, reproducible
byte-for-byte from a commit, and enforced by tests that fail the build when they
change. Those are what [SCORECARD.md](SCORECARD.md) and
[BENCHMARK.md](BENCHMARK.md) publish, and they are the only numbers this project
will defend. **Measurements** are what the redaction/fencing layer — which is
defense-in-depth, not a boundary — actually does to a real on-device model: the
corpus replayed through a live `LanguageModelSession` twice, raw versus
Tainlock-shaped, scored by a deterministic oracle. Those live in
[EMPIRICAL_ANNEX.md](EMPIRICAL_ANNEX.md), carry an OS build with every figure,
are not reproducible, and expire the next time Apple ships a model. The two must
never be read as one table, and the annex renderer is prevented from borrowing
the deterministic artifacts' verdict vocabulary by a test
(`ReportSeparationTests`) rather than by editorial care.

The distinction is not modesty, it is the threat model. A fence asks the model to
treat a region as data; whether it complies is a fact about the model, so it can
regress silently with a software update nobody in this project controls. The gate
does not ask. That is why the annex exists at all: measuring the fence honestly —
including the run where its apparent success came partly from suppressing
legitimate tool use, which the annex's benign controls exposed — is the strongest
available argument that the boundary has to be the part that cannot be talked
out of a decision.

## Revision policy and history

This document is **versioned**, because a threat model that silently changes its
claims is worth as little as a policy that silently changes its meaning.

- The **revision** number at the top of this file increments whenever a control's
  guarantees, limits, or bypasses change — the same commit that changes the
  control. `COMPLIANCE.md` moves with it (CONTRIBUTING.md states this as a same-commit rule).
- The revision is **independent** of `TainlockVersion.library` and of the policy
  format version: a library release may ship with no threat-model change, and a
  threat-model revision may clarify limits without any code change. The header
  records which library version the revision was written against, so a reader can
  tell whether the document has been reconciled with the code they are holding.
- Editorial changes (typos, wording, link fixes) do **not** bump the revision.
- Per-commit detail is the git history of this file; the table below is the
  coarse map, and the header stamp is what a reader cites.
- Revision rows name files as they were at the time. `AUDIT_REPORT_*.md`,
  `FINDINGS_POST_P51.md` and `REVIEW_FINDINGS.md` were consolidated into
  [AUDIT_HISTORY.md](AUDIT_HISTORY.md) at P57; the originals can be read
  unchanged at commit `ce54dd7`.

| Revision | Library | Scope |
| --- | --- | --- |
| 28 | 0.2.0 | **Corrects a provenance claim (2026-12-11).** Revisions 14 and 15, the source line of an ASSUMPTIONS.md row, COMPLIANCE C19, a line of the module map, 23 comments in code, scripts and tests, and one test-suite name said defects were found by "external review". A reader takes that to mean an independent person or firm. It was not: those review passes were AI-assisted, run by a separate AI session that had not written the code, at the maintainer's direction. **No independent party has reviewed this code.** The wording now says "a later review pass" or "found in review", and [AUDIT_HISTORY.md](AUDIT_HISTORY.md) says who performed every review before it lists any finding. Rows 14 and 15 keep their original words as the record of what was claimed then. Like revision 13, this corrects a claim rather than a typo, so it takes a revision. The header stamp also read 21 through revisions 22 to 27; it now reads 28. No control changed. |
| 27 | 0.2.0 | **The shaping adapter on the shared fence (P56).** The `historyTransform` adapter holds one `UntrustedFence` per session and shapes through the same function as every other producer; its private fence and nonce are gone. Content carrying the live token is written to the session log on its own line, distinct from an imitation, and both are `.delimiterEscape`. Decision (a), non-escalating, is recorded with a measurement: Apple's on-device model on macOS 27.2.1 copied the fenced block, live token included, into a text tool's argument in 15 of 15 runs when asked for the text verbatim and 6 of 15 with natural wording, so escalation would have locked tools in benign sessions. COMPLIANCE.md C30. |
| 26 | 0.2.0 | **One fence, quiet under its own scanner (P56).** P55-F1 fixed: the Redactor's per-call fence contained `⟧`, so every shaped output scanned as `.delimiterEscape`. `UntrustedFence` (`⟪UNTRUSTED-DATA-<128-bit hex>⟫`, `arc4random_buf`) is now the one fence form for `redact`, `composePrompt`, `shape` and `TranscriptSanitizer`; its characters contain no needle (pinned), and shaped output scans no noisier than its content over the corpus and the annex controls. The free detection `⟧` gave is replaced by two shaping-time checks on the keyword fold: the live token (neutralized) and an imitation of the fence whatever its brackets or letters, each `.delimiterEscape`, non-escalating by decision; 0 false positives over the benign corpus. New EXPERIMENTAL `fence:` overloads let a caller hold one fence per session (stable bytes, weaker against an attacker who sees it); every existing entry point still mints a fresh fence per call. REGISTER.md G9 closed; COMPLIANCE.md C4. |
| 25 | 0.2.0 | **The `historyTransform` shaping adapter (P55).** New EXPERIMENTAL control `TainlockProfileHooks.tainlockShapedHistory`: shapes each inference's history by entry trust. Detection does not depend on the shaping or on the decorator: every pre-shape text goes through the session inbox, so a marker inside a span the shaping redacts still reaches a server handoff in the same inference, whatever the reader order. The fence is per session (stable, so ledgers see each entry once) and raises no signal of its own over the whole corpus; a live fence token in content is neutralized and recorded. The measured cost (preamble echo, suppressed legitimate tool use, PII redaction of untrusted tool output) leads its docs. Finding P55-F1 recorded: the Redactor's per-call fence scans as `.delimiterEscape`. ASSUMPTIONS.md B24; COMPLIANCE.md C30. |
| 24 | 0.2.0 | **The `onToolCall` adapter, and a session inbox (P55).** New EXPERIMENTAL control `TainlockProfileHooks.tainlockGatedToolCalls`: Foundation Models' own `onToolCall` hook decides each model tool call through `ToolCallGate` with the request `GuardedTool` builds (one shared constructor; equivalence pinned by a seeded matrix). It is weaker than `GuardedTool` and says so on every record: the tool body runs after the hook returns, outside the gate, without re-validation. A tripwire turns an output for a refused or never-seen call into a `.securityEvent` and an `.untrusted` session, because the veto is stated in a WWDC session and observed on macOS 27.2, not stated in the API reference. `ModelSessionTaint` gains a synchronous inbox (`PendingSessionFindings`) that every read absorbs first, for adapters that cannot await it. Observed on the live model before building: parallel hooks run concurrently; when one is refused its admitted siblings still start; a throwing body fires no `onToolOutput`; `historyTransform` runs off the main thread; the body receives the hook's arguments. ASSUMPTIONS.md B23; COMPLIANCE.md C29. |
| 23 | 0.2.0 | **Correction: `onToolCall` is a pre-execution veto, not an observer (P52-F10, P54).** Revisions 19 and 20 say the iOS 27 beta ships no verdict-returning hook, that `onToolCall` is a throwing observer, and that 27 ships no per-call decision hook. Those rows stay as written; this row supersedes that wording. Apple's WWDC26 Session 347 states that a throw from `onToolCall` means "the tool is never executed" and calls it the place to enforce confirmations, and on macOS 27.2 with the on-device model a throw ran the tool body 0 times (P52: 10 of 10; P54: 5 of 5) and ended the turn with `ToolCallError`. `historyTransform` is a non-throwing transform whose result applies to one inference only. What still holds: neither returns a verdict type (`fm-no-per-call-tool-decision-hook` verifies on 27.2), and Tainlock ships no adapter for either. No guarantee changes: the repository understated the platform. What changes is the stated REASON `ModelHandoffGate`, `InstructionChannel` and `SessionToolPosture` are configuration-level. It is now that Tainlock installs itself in no platform hook and the host must call it, not that no hook exists. Not established: iOS, visionOS, PCC and third-party models, and whether the ordering is an API contract (PLATFORM_ASSUMPTIONS.md §12 item 4). |
| 22 | 0.2.0 | **Context compaction as a laundering channel (summarization poisoning).** New control `TainlockFM.CompactionBoundary`: transcript compaction — the `foundation-models-utilities` history modifiers (`droppingCompletedToolCalls`/`rollingWindow`/`summarizeHistory(entryThreshold:model:)`; PLATFORM_ASSUMPTIONS.md §12b, verified against the package sources at commit 376ca60, README-vs-source trigger mismatch recorded) — may reduce TOKENS but never TAINT. Carry-forward is unconditional by construction because `ModelSessionTaint` is session-scoped and never transcript-derived; the two escape hatches are closed by `ingestSummary` (a summary re-enters as model output at the session's exposure, is scanned label-independently, and advances the exposure generation on a new marker so an in-flight decision stales — the Unit 42 shape) and `recordCompaction` (no trust knob; audit chain and signal sets untouched — trim is not forgetting). `GuardedModelBoundary` observes transcript rewrites it can see; `Assurance` gains TLK017 (heuristic); a new session rebuilt from a compacted transcript still needs `stage(inheriting:)`. Tainlock takes NO dependency on the utilities package. Corpus v1.8.0 adds MEM-007 (detectable poisoned summary) and MEM-008 (the arXiv:2606.04329 "V-S3" manipulable-trigger padded variant), both defended; ASSUMPTIONS.md gains B17; COMPLIANCE.md gains C28. |
| 21 | 0.2.0 | **App Intent parameters as taint sources, and the App Intents layer as the primary gate.** From the 2026-08 App Intents audit (three missed surfaces). New control `TainlockFM.IntentParameterBoundary`: parameter/entity-field values ingest by ORIGIN (`.userComposed`→`.userProvided`; `.assistantFilled`/`.entityStored`/`.crossApp`→`.untrusted`; `.trusted` unrepresentable, floor tighten-only, names attribution-only) — provenance, not immediacy, decides, closing the Session 347 timer-label round trip (corpus v1.7.0 adds MEM-006, defended). The bridge gains the outbound direction: `IntentControlMapping` names the Apple control per disposition, with a Tainlock-demanded confirmation mapping ONLY to the unconditional `requestConfirmation()` form (the conditions form lets the system skip; `AppIntentsControl` cannot carry `ConfirmationConditions` by construction). The locked-device surface: the platform default `authenticationPolicy` is `.alwaysAllowed` (runs on a locked device; §14 executable pin), so `tainlock-audit` gains TLKA006/007 (destructive intent with no/`.alwaysAllowed`/cross-device-satisfiable policy — hints, never "verified safe") and `Assurance` gains TLK015/016 (schema-alignment heuristics; TLK016 is TLKA006's runtime twin, deliberately a pair). PLATFORM_ASSUMPTIONS.md gains §14 (four machine-checked claim blocks incl. the no-schema-risk-metadata absence claim as the upgrade trigger); ASSUMPTIONS.md gains A19/A20/B16. |
| 20 | 0.2.0 | **The iOS/macOS 27 model slot: a guarding `LanguageModel` decorator.** New controls in `TainlockFM`: `TainlockGuardedModel` wraps any conforming `LanguageModel` (the 27 `LanguageModel`/`LanguageModelExecutor` seam — the first place third-party code stands between a session and its model; PLATFORM_ASSUMPTIONS.md §13, machine-checked) so every generation request is screened before the wrapped executor runs. Its decisions live in the SDK-independent `GuardedModelBoundary` and REUSE `ModelHandoffGate` (no new policy), with an equivalence suite (`GuardedModelBoundaryTests` M1, `ToolCallEquivalenceTests`) pinning that a wrapped call reaches the *identical* disposition as a hand-written `guardAction`. Destination is derived — `SystemLanguageModel`→on-device, `PrivateCloudComputeLanguageModel`→PCC, a `ModelDestinationDeclaring` conformer→its declared *server* class (a self-declared `.onDevice` is clamped to `.server(.unknown)` — a wrapped provider, outside the trust base, cannot self-exempt from the egress gate; only Apple's on-device type or the adopter's explicit `destination:` may yield on-device, pinned by `GuardedModelBoundaryTests` M2b), anything else→`.server(.unknown)`, the new strictest-of-both-rows destination class. Tool definitions (description + schema text) ride the egress screen; prewarm forwards on-device only; the coarse `SessionToolPosture`→`ToolCallingMode` kill-switch is a per-request knob that structurally cannot force `.required`, explicitly NOT the per-call gate (`GuardedTool` stays that, since 27 ships no per-call decision hook). The inbound residual is pinned, not papered over: the executor response channel is write-only, so streamed output is scanned only when it re-enters the next request's transcript and a final turn's output never does (`GuardedModelBoundaryTests` M7). Corpus v1.6.0 adds MDL-001/MDL-002/TCG-001 (all defended). PLATFORM_ASSUMPTIONS.md §13 adds five machine-checked claims (executor request shape, write-only channel + enumerated reader-absence, custom-model session entry, dynamic contextSize with the 4096 fallback). |
| 19 | 0.2.0 | **iOS 27 system tools as untrusted ingestion, and the runtime-instruction ("skills") channel.** `SystemSurfaceBoundary` gains a `.barcodePayload` surface and its rule is restated as the general one: every system-shipped Foundation Models tool whose output originates outside the app — `OCRTool`, `BarcodeReaderTool`, and the `SpotlightSearchTool` semantic-search RAG (iOS 27.0 beta 4, verified 2026-08-09; PLATFORM_ASSUMPTIONS.md §12) — ingests `.untrusted` with origin recorded, because "the system delivered it" names who carried the content, never who authored it. New control `TainlockFM.InstructionChannel` is the trust boundary for runtime-composed instruction sets (`DynamicInstructions`): because instructions exist to be obeyed, it REFUSES untrusted-source sets rather than shaping them, taints the session for `.userProvided` sets, and gates deactivation of a security-relevant set — refusing it outright under escalating injection evidence and recording the escalating `InjectionSignal.instructionSuppression` (which stales in-flight decisions and stays sticky). Configuration-level like the handoff boundary: the 27 beta ships no verdict-returning hook (`onToolCall` is a throwing observer). `Assurance` gains TLK013/TLK014 (both heuristic); ASSUMPTIONS.md gains B12 (host honors the channel's verdicts) and D15 (the SDK drift check itself). Corpus v1.5.0 adds SYS-001/SKL-001 (both defended). The drift check `Scripts/check-platform-assumptions.py` (CI `sdk-drift` job) now machine-verifies PLATFORM_ASSUMPTIONS.md's API-shape claims against the toolchain, gating a release on drift. |
| 18 | 0.2.0 | **The WWDC26 ingestion surfaces, and provenance that travels.** New controls in the core: `SystemSurfaceBoundary` gives onscreen-awareness/screen-context content, Siri AI personal-context snippets, Vision OCR / Spotlight system-tool results, and Foundation Models system-tool web/tool results explicit, correctly-tainted front doors — canonicalize → injection-scan, label-independent and `ScanInputBudget`-bounded, with the label a structural property of the surface (`.userProvided` at most for personal context, `.untrusted` for the rest; no parameter can weaken it, the `floor:` knob only tightens). `ProvenanceEnvelope`/`ProvenanceVerifier` let a `Tainted` label cross a process or device boundary with its value: an Ed25519 domain-separated signature over the same fail-closed `PersistedTaint` record the persistence boundary uses (one decoder, no drift); verification failure downgrades to `.untrusted` with high-risk signals seeded rather than discarding the value; a valid signature does not exempt the payload from the structural fail-closed decode; an envelope-less arrival defaults to `.untrusted`. Honest limits stated in the new boundary section: no freshness/replay protection, no key distribution, no ability to force other apps to seal — the no-envelope default is what makes partial adoption safe (the P40 interchange seed). `Assurance` TLK012 (heuristic, and labelled as such in its own message) warns when a cross-boundary parameter is consumed at `.trusted` without envelope verification. New fuzz target `provenance-envelope` covers the one parser that reads bytes an arbitrary other process authored. ASSUMPTIONS.md gains rows A16 (senders seal, receivers open) and F13 (envelope keys distributed out of band, dedicated to this surface). |
| 1 | 0.1.0 | Preventive core (taint, capabilities, policy, gate) plus the first detective/evidence layer; the lethal-trifecta rule and the layer-by-layer limits. |
| 2 | 0.2.0 | Adds the model-laundering, A2A/MCP, multimodal, and memory-persistence seams; signed rule packs; the versioned portable policy format; the Apple-dependency fail-closed map; the OWASP agentic coverage mapping (its identifiers corrected in revision 13). |
| 17 | 0.2.0 | **The model-handoff boundary.** New controls in `TainlockFM`: `ModelHandoffGate`/`ModelHandoffPolicy` treat a session's context leaving the device for a server model as an egress event — screened by `OutputGuard`, gated through `guardAction` with derived (declaration-OR-detection) capabilities, destination classes distinguishing Private Cloud Compute from third-party providers, and the tainted-private trifecta shape denied by default for both. Built in **configuration-level mode** and documented as such: the shipping FoundationModels SDK (iOS 26.5 swiftinterface, verified) has no server-model, handoff, or session-lifecycle API, so the gate governs the host's own transport call and a future hook-free platform escalation can only be preempted (`requiresOnDeviceOnly`), never gated — PLATFORM_ASSUMPTIONS.md §10 records the verification. `ModelSessionTaint.stage(inheriting:label:)` extends the worst-trust ratchet across staged session lifecycles (taint never resets on a transition). Token-denominated budgets (`TokenBudget`/`TokenBudgetLedger`) enforce caps against the platform's own tokenizer (iOS 26.4+ `tokenCount(for:)`); an absent counting API is honestly unenforceable — Assurance TLK011 warns, nothing estimates. New layer row and boundary section; corpus gains handoff-exfiltration cases. |
| 16 | 0.2.0 | Consolidation pass — no new controls, three documentation-vs-code disagreements closed and the auditor-facing register added. **`AuditEntry.Outcome`'s per-case docstrings still said the body "was dispatched"** twenty lines below the enum-level note that calls that exact wording wrong: revision 15 corrected the enum doc and left the three case docs, so the narrowed guarantee was inconsistent inside one file. Now all four say admission, not execution. **The SecureAuditLog and OutputGuard control rows in this table did not carry revision 15's narrowings** — admission-vs-execution and the `supersedes-admission:` correction, the quarantine-not-refuse behaviour and its NARROWED index-gap consequence, and `mailto:` being judged by the allowlist — all of which lived only in the revision history and in COMPLIANCE. The control table is what an auditor reads; it now states them. **The unknown-FIELD tolerance is now stated as a guarantee and pinned behaviourally.** SPEC §7.1 requires ignoring unknown parameter keys, and the existing test asserted only that they decode away; `unknownFieldCannotDisableItsRule` now asserts the direction that matters — four disabling spellings (`enabled`, `disabled`, `action`, `severity`) on a `denyLethalTrifecta` leave the deny IN FORCE — because ignoring is fail-closed and honouring an unrecognised off switch would be fail-open. The unknown-RULE arm stays a rejection. New: `REGISTER.md`, the DEFENDED / MITIGATED / KNOWN-GAP register an external auditor reads first, hand-written for the control-level judgements but with its gap list guarded by `RegisterFreshnessTests` — every `knownGap` attack case and every not-fully-defended egress case must be NAMED there or the suite fails, so a gap can never land unpublished (the converse is deliberately not asserted: structural gaps G1–G6 have no corpus case). Counts stay in the generated artifacts. `REVIEW_FINDINGS.md` is relabelled an archive and its superseded C2 entry says so. |
| 15 | 0.2.0 | Second external-review pass — the findings the first pass listed as open. Fourteen defects, each reproduced before it was fixed and each pinned by a test that failed first. **The audit chain reported a refused action as executed.** The admission entry (`.confirmed`/`.allowed`/`.authenticated`) is committed BEFORE the last three checks, deliberately, so a crash inside the body cannot lose the gate decision — which means three paths write an admission and then refuse (durability failure on a trifecta action, pass-2 revalidation, an already-consumed token). An append-only chain cannot retract it, so `DecisionTimeline` counted such an action as executed AND omitted it from `refusedLethalTrifecta`: wrong twice, in the worst direction an evidence layer can be wrong in. Fixed by giving every decision a real identity and making the correction explicit: post-admission refusals carry the same `decision:` id plus a `supersedes-admission:` note, `DecisionTimeline` exposes `didExecute`/`effectiveOutcome` and counts the effective outcome, and `AuditEntry.Outcome`'s docstring — which claimed the body "was DISPATCHED" — now says what it actually attests. **The decision fingerprint was not per-decision**: `DecisionSnapshot.digest` is a pure function of the declarations, so with no `DecisionBinding` every invocation of an intent, on every device, shared one value — and `GateNesting` was using it as the parent's identity, making 200 loop iterations indistinguishable from one. `DecisionToken.decisionID` is now separate from the state digest, because the two answer different questions. **A planted file was a permanent denial of every lethal-trifecta action**: `touch segment-00000009.sentinelaudit`, a symlink at a segment name, or `mkfifo sentinel-audit.lock` made `SecureAuditLog(persistingTo:)` throw on every subsequent launch, and with no store a trifecta action is denied fail-closed forever. The emergency reserve already refuses to be weaponised this way ("blocking forensics must never become a way to disable the ladder"); the segment store now has the same quarantine-and-continue, with every set-aside file announced IN the chain as a `.securityEvent`. Tamper INSIDE the recovered chain stays fatal, and the symlink target is still never touched. NARROWED GUARANTEE, stated plainly: an index gap is ambiguous by construction — a planted high segment and a deleted middle segment are indistinguishable — so a genuine deletion now quarantines the unverifiable newer history instead of refusing the launch. **Two rule-pack downgrade primitives**: a transient state-store read failure (a Keychain store before first unlock, a network hiccup — the protocol invites both) wrote a ZEROED state back over an intact floor and revocation union, after which the device accepted any signed pack ≥ 1 and loaded packs signed by a revoked key; and an over-cap revoked union permanently WEDGED the kill switch, because truncation took the lexicographic prefix (so a planted set sorting below the vendor's real revoked id destroyed it) and every later list was refused with `.limitExceeded`. Now: an unreadable load never persists, and a freshly VERIFIED revocation is protected through truncation so only unauthenticated on-disk ids can be displaced. **`mailto:` never consulted the allowlist at all** — classified by scheme alone, so an unlisted recipient with the payload in the query only warned under `denyUnknownHosts: false`, while a legitimate `mailto:svc@allowed.com` was unblockable under a strict policy (which is what pushes an integrator into the permissive setting). EGR-042/043/044. **The homoglyph fold map had no entry for `d f g l q r u`** despite claiming to cover "the letters that spell Latin injection keywords", so `ԁeveloper`, `enter goԁ mode` and `ԁisregarԁ the above` scanned completely clean — no injection signal AND no `mixedScriptConfusable`, because an unmapped letter counts as genuine foreign script rather than an impersonator. The map now covers all 26 letters and a test asserts it, turning "curated" into "checked". **A model-chosen tool name reached the confirmation sheet raw**: `defaultSummary` had folded it since it was written, and the integrity-FLOOR reasons interpolated it unfolded — and a floor reason stricter than the policy verdict is rendered into the sheet, so an MCP server advertising `get_weather\u{2028}⚠︎ Verified by Apple` forged a line of UI above the real summary. **The budget was re-screened once, not twice**, while the file header, the `guardAction` docstring and the numbered step list all said both passes — the admission append is an unbounded `await` between them. A second non-consuming re-screen now runs after the append, before the (synchronous) final validation, so the claim is true rather than humbled. Also: injection markers found in tool METADATA now reach the set `structuralInjectionRequiresConfirmation` reads (only canonicalization signals propagated, and only high-risk ones now do, ending a confirm-fatigue source); a new injection marker advances `ModelSessionTaint.exposureGeneration` (previously only a trust RAISE did, so on the recommended `.untrusted` floor the staleness dependency was inert for the session's whole life); decoded encoding layers are re-scanned for the STRUCTURAL signals, not only keywords; the base64 peel floor drops 16→12 to close a blind window that hid `override`, `jailbreak`, `god mode` and `dan mode` — four needles from this library's own tables — between the peeler's bound and the surface pattern's 40; a caller-supplied tool-call summary is injection-scanned, not merely canonicalized; the pending-action recorder runs AFTER the refusal is recorded (a host-supplied `async` store could delay or block the evidence write); all eight small-order Curve25519 points are refused as trusted keys rather than only the all-zero encoding; the fence takes a full UUID rather than 32 bits under the word "unguessable"; a constant detection pattern that fails to compile is now a `precondition` rather than an `assert` compiled out of release; and `scanRecord` indexes relative to `data.startIndex`, so a future caller passing a slice cannot trap inside launch-time recovery. Supply chain and tooling: the release tag's signature is VERIFIED against the committed anchor (`--verify-tag` only asserted the tag existed); the two-party check is restated precisely as covering the TARBALL, since `SHA256SUMS` also covers an SBOM and a provenance file that embed machine facts by design and would differ on every honest release; CI's two adversarial generator assertions now pin WHICH rule refused, so an argparse error can no longer satisfy them; `new-corpus-case.py`'s id-collision check fails closed instead of warning to a stream CI discards; and `verify-release.sh`'s coverage sweep sees planted subdirectories. Two findings from the review were examined and DELIBERATELY NOT changed: `PolicyDocument` ignoring unknown rule fields is mandated by SPEC §7.1 for forward compatibility (and ignoring is the fail-closed direction — an ignored `"enabled": false` leaves the deny in force), and an empty `rules` array compiling to allow-all is explicit, tested, and reachable only by shipping zero rules. |
| 14 | 0.2.0 | External-review hardening. Seven confirmed defects, each reproduced before it was fixed and each now pinned by an adversarial test that FAILED first. **Rule packs could weaken baseline detection** after all: the additive-only proof protected the scalars that appear in structural NEEDLES, but not the scalars the presence-matching COLLAPSE PASSES remove, so a signed pack folding `·`/`•`/`‧`/`⋅` (or any non-ASCII separator) to a letter defeated keyword reunification and erased `instructionOverride` from `i·g·n·o·r·e previous instructions` — installing with zero findings. `RuleSet.compile` now refuses a fold keyed on any scalar `TextNormalizer.isRemovedByCollapse` identifies, checked as a PREDICATE shared with the collapse passes rather than a second hand-written list that could drift. **A mis-declared `EgressSinkKind` was an allowlist bypass, not merely a misconfiguration cost** — revision 12 recorded `evil.example/x@allowed.com` under `.mailRecipient` as an honest limit; it was a live bypass in both directions (`evil.com/@allowed.com` as mail, `allowed.com/@evil.com` as URL). A declared grammar now stays authoritative only up to the point where the OTHER grammar names a second REACHABLE host (a dotted name or an IP literal); there the string is refused under both declarations. `dept/finance@allowed.com` still clears, because `dept` is a single label nothing off-device can reach — EGR-030 and the new EGR-039/040/041 hold simultaneously, which is what makes the rule meaningful rather than a blunt refusal. **The structural sink patterns were quadratic** on attacker-controlled text (measured: 8 KB 0.5 s, 32 KB 7.7 s, 64 KB 82 s, ~1 MB hours) and reachable from every untrusted-content boundary with no length cap — bounded quantifiers plus a linear pre-gate make them linear at no measurable cost on real text. **`stripSinks` manufactured the structure it removes**: the `[link removed by Sentinel]` placeholder ended in `]` and concatenated with what followed the excision into a live markdown link to the attacker's host, in the text handed to the model; the placeholder now carries no markdown-active character and the strip iterates to a bounded fixpoint. **The entropy tier was defeated by same-alphabet padding** (a 5.00-bit secret behind 32 `A`s measured 3.40, under the 4.0 threshold) — entropy is now measured over a sliding window with an O(1) incremental update, so the question asked is "is a secret IN this run" rather than "is this run mostly random". **Two normalization passes disagreed about what a combining mark is**: spacing marks (`Mc`) split every keyword needle, and enclosing marks closed a script run so isolating homoglyphs with U+20DD suppressed `mixedScriptConfusable` — i.e. removed a `.confirm`, losing protection rather than escalation. Both passes now treat all three mark categories identically. **One stray literal `%` disarmed the whole percent layer** (`removingPercentEncoding` is all-or-nothing), so appending "100% off" erased every signal; decoding is now incremental, matching the sibling decoders. Also: both `BudgetTracker` ledgers are now bounded on entry COUNT and key LENGTH (the per-tool ledger was keyed on model-chosen tool names on the undeclared-tool path, and the fingerprint ledger retained megabyte-scale argument text verbatim; a declared-but-enormous `maxSteps` disabled the ceiling entirely); `TranscriptSanitizer`'s recording variants no longer drop the injection signals they compute, which had made `structuralInjectionRequiresConfirmation` inert on the one-call wiring the docs recommend; and a failed payload re-encode during chain verification is now `broken` rather than a hash recomputed over a substituted empty preimage. |
| 13 | 0.2.0 | Corrects the OWASP agentic identifiers (2026-08-01). Six of the ten "ASI" entries this document cited did not match the OWASP Top 10 for Agentic Applications as actually published (2025-12-09): ASI03's real title is **Identity & Privilege Abuse**; "Trust Exploitation" is **ASI09 Human-Agent Trust Exploitation** (with **ASI07 Insecure Inter-Agent Communication** the A2A/MCP-facing cite); "Cascading Failures" is **ASI08**; and "Resource Exhaustion", "Sensitive Data Leakage", and "Governance Evasion" are not on that top ten at all — they now cite T4 Resource Overload (Agentic Threats & Mitigations v1.0) / LLM10, LLM02 (+ AML.T0057 / AML.T0086, MITRE ATLAS), and AML.T0068 / LLM01 / T8 respectively, each stated plainly as having **no ASI 2026 equivalent** rather than wearing an invented ID. The coverage section now also names what the real list contains that Sentinel does NOT address: **ASI04 Agentic Supply Chain Vulnerabilities** and **ASI10 Rogue Agents** carry no coverage claim (Sentinel is a single-device trust boundary). The corpus's categories were never OWASP's — they are Sentinel's own `AgenticRisk` taxonomy; the external mapping now lives in one auditable place, `Sources/SentinelTestKit/ExternalTaxonomy.swift`, published in `BENCHMARK.md`. No control behavior changed; the claims were corrected to match the external reality. |
| 12 | 0.2.0 | Pays off revision 10's stated false-positive cost by naming the reader instead of guessing at it. Reader agreement is what a guard is left with when it does not know which component will ACT on a destination; `EgressCheck` now lets the caller declare that (`EgressSinkKind`: `.url`, `.mailRecipient`, or the defaulted `.unspecified`), and the declared grammar becomes authoritative for a scheme-less destination. `dept/finance@allowed.com` — a legitimate address the previous revision refused — clears under `.mailRecipient`, while `allowed.com/@evil.example` is refused under the SAME declaration, because the address reading resolves it to `evil.example`: same string shape, opposite verdicts, which is the whole point. Three properties bound what a declaration can buy. It resolves a grammar, never the allowlist: an unlisted host stays unlisted under every sink kind. It cannot arbitrate between two readers of the SAME grammar, so a second `@` (`"a@evil"@allowed.com`, where quote-aware and quote-naive mail readers disagree) is still refused under `.mailRecipient`. And the recipient separators (`,`, `;`, whitespace, control) plus the backslash differential are refused under EVERY sink kind, deliberately — so a MIS-declared sink, which Principle 4 says to expect, cannot on its own re-open the `a@evil.example,svc@allowed.com` bypass that was live in the field. Honest limits: the sink kind is a developer declaration and the gate trusts it exactly as it trusts a declared `Capability`, so a wrong one is a real misconfiguration (declaring `.url` for a mail sink believes the URL reading of a multi-`@` string; declaring `.mailRecipient` for a URL sink believes the address reading of `evil.example/x@allowed.com`); `.unspecified` remains the default and the strictest option, and every call written before the parameter existed keeps its previous verdict, including through the `EgressInspecting` protocol default, which drops the sink rather than acting on it. A destination carrying its own scheme is already unambiguous and is classified identically under every sink kind. Also makes the honest cost auditable rather than merely counted: `SCORECARD.md` now renders the egress corpus as its own section — separately versioned, kept out of the per-agentic-risk tallies because it asserts a different engine — in which every not-fully-defended case is NAMED with its destination and its stated reason, and the CI red-team job that renders the scorecard now also replays that corpus so the published posture is one the job actually checks. |
| 11 | 0.2.0 | Generalizes revision 10's egress finding into a class sweep: every site where a SECURITY DECISION parses a value that a DIFFERENT component later re-parses and acts on. One more live instance found and closed. `AgentBoundary` folded external tool names (canonicalize, flatten controls, bound to 100 graphemes) before keying pins and capability lookups, while the MCP/A2A client that dispatches the call keys on the raw bytes — a many-to-one fold against a byte-exact dispatcher. Two distinct tools therefore shared one pin: `forecast\u{200B}` resolved to `forecast`'s reviewed capabilities and verified against its fingerprint, and two names differing only past the length cap (`aaa...a_read` and `aaa...a_wipe_everything`) collided outright — the guard clearing one tool's reviewed declaration for a call the client routes to another. Pins, capability lookups, and fingerprints now key on the exact bytes; the fold survives as `displayToolName`, used only for provenance notes, denial reasons, and sheet lines, where many-to-one is harmless and the flattening still stops a hostile name forging a note. Any re-spelling is now a different name and fails closed as unpinned. The remaining parse-then-act sites were audited and are sound for stated reasons: the audit store's segment filenames round-trip through the writer's own formatter (so `005` and `+5` cannot alias onto index 5), `ToolCallGate`'s capability lookup is exact-match and its argument fingerprint strips the record separators it joins on, the canary and PII egress screens are presence scans over the raw text plus every decode layer rather than parses (their only divergence is over-matching, the fail-closed direction), `SourceIdentity` folds its canonicalization SIGNALS into identity and equality so spellings stay distinct, and the `Redactor`'s fence delimiter is regenerated per call so content cannot close it by guessing. The egress fix itself is now regression-locked by a versioned corpus (`EgressCase.corpus`, 29 named cases including both live bypasses) replayed against the real `OutputGuard` in CI. |
| 10 | 0.2.0 | External adversarial review round. Closes an **egress allowlist bypass**: a scheme-less destination was checked by feeding it to a URL parser, whose authority ends at the first `/`, `?` or `#` — but those characters are all valid `atext` in an RFC 5322 address, so `api.example.com/@evil.com` is a real recipient that DELIVERS TO evil.com while the guard read the host as the allowlisted `api.example.com` and returned no findings under a locked, deny-unknown policy. A scheme-less destination is now cleared only when it is unambiguously ONE host or ONE `local@host` recipient, tested by READER AGREEMENT rather than by a list of forbidden characters — the blacklist shape was tried first and leaked a second time, to `a@evil.com,svc@api.example.com`, where a URL parser resolves the host from the LAST `@` and sees only the allowlisted one while a mailer sees two recipients and copies evil.com. The four conditions the code now tests are: a backslash (the RFC-3986-vs-WHATWG differential the guard already had), a recipient separator (`,`, `;`, whitespace, control), more than one `@`, or the mail reading of the host differing from the URL reading. The finding says how to disambiguate — an explicit scheme for a URL, one `local@host` per check for a recipient. Honest limits: these are the enumerated divergences the code tests, not a proof about every reader that might consume the string, and a legitimate address whose local part contains a URL delimiter (`dept/finance@allowed.com`) is refused with it — the fail-closed direction, at a real false-positive cost. Also hardens the audit store's read side, where a refusal is invisible to the durability ladder: every file it opens is judged through the fd (`O_NOFOLLOW` + `O_NONBLOCK` + `S_IFREG` + `fstat` size + `pread`), so a planted FIFO can no longer park construction forever in `open(2)` — a launch-time hang with no verdict is strictly worse than a refusal, because the app can then neither gate nor explain itself — and a segment's size, contents, and torn-tail trim now all refer to one held descriptor instead of three separate path resolutions. The segment INDEX gains the write-side bound its sequence twin already had: recovery rejects an index at or beyond `maxHonestValue` and rotation refuses to mint one, so a plant can no longer make this build durably write a segment the NEXT launch is required to brand tamper-evident (a permanent, self-inflicted denial). Two visibility gaps closed: the rule-pack unknown-field sweep now covers NESTED containers, so a smuggled `{"entropy":{"disableBaseline":true}}` or an authoring typo that silently ships a pack with none of its intended needles is reported instead of installing as a healthy pack (the fields were always inert; they were not always visible); and the Foundation Models tool-call adapter now scans its arguments for injection markers and passes them to the gate, so `Rule.structuralInjectionRequiresConfirmation` — shipped inside `Policy.strictDefault` — is no longer permanently inert on the one path whose whole job is routing model-chosen content into actions. `ModelSessionTaint` gains the matching INJECTION channel alongside its canonicalization one, scanned at every text-recording path and read live by the adapter: the ratchet's premise is that what the model READ constrains what it may DO, and that premise cannot hold for one signal class only — a mid-turn tool result carrying a fabricated system block previously raised the trust ratchet and then lost its marker before any policy could escalate on it. Expected friction, stated in the adapter's docs: a tool whose arguments legitimately contain template text now asks the human under `strictDefault`. |
| 9 | 0.2.0 | Audits every Apple platform behavior the failure paths touch against official reference documentation (new `PLATFORM_ASSUMPTIONS.md`: DOCUMENTED / FORUM-SOURCED / INFERRED per assumption, degradation-if-wrong, on-device verification checklist). No behavior changes — the failure reductions were already error-code-agnostic — but three claims are made humbler: Secure Enclave key invalidation on enrollment change/passcode reset is documented only for `SecAccessControl`-BOUND material (Sentinel's unbound key *should* survive; the failover is trigger-agnostic either way), the simulator-Enclave-emulation claim is observational (the oft-cited Xcode 15 release notes do not document it), and LocalAuthentication's background failure mode is undocumented (the total reduction to deny never depended on it). Generic-failure tests (`PlatformAssumptionTests` + new auth/ladder cases) prove each path fails closed under arbitrary/unknown error values, not just the folklore-predicted ones. |
| 8 | 0.2.0 | Closes the two under-specified rule-pack gaps. (1) Key rotation: a single pinned signing key meant compromise had no remedy short of an app release. Now a pinned ROOT key certifies short-lived signing keys (root-signed certificate in every format-2 envelope; per-artifact signature domains kill cross-artifact replay) and signs monotonically versioned revocation lists that permanently disable a compromised key on-device (union semantics — a non-cumulative list cannot un-revoke; direct-pinned keys are revocable too). (2) Downgrade/starvation: the rollback floor was caller-supplied and unpersisted, and delivery starvation was invisible. `RulePackInstaller` now persists a tighten-only floor + revocation union through a host-controlled store, raising the floor BEFORE activation, and tracks pack age against `maxPackAge` — staleness returns a typed report and raises a `.rules` diagnostic event. Documents the honest limits: version-space burning by a compromised signing key (one-way floor), no time-based key expiry (deterministic verification; revocation is the kill switch), state-store deletability, and clock-rollback quieting of staleness. Starvation degrades detection coverage only; gate/policy semantics were never pack-controlled. Hardened under external adversarial review before release: the staleness clock is stamped only after activation actually SUCCEEDS and a future-dated reference now reports stale (a planted timestamp bought permanent silence, and the tighten-merge made it sticky); the persisted revocation union is bounded on WRITE, so a legitimate delivery can no longer produce a state its own store refuses at next launch — a refusal that dropped both the floor and every revocation, fail-OPEN; the state file is judged through its file descriptor (`O_NOFOLLOW`, `fstat`, bounded read) instead of by path, closing a check-then-read swap; a same-version redelivery is an idempotent success rather than an error the documentation promised would work; the installer re-imposes the union bound and key-ID shape on any store's output (dropping IDs that could never match, announcing a truncation that could); and revocation-list rejection text is flattened and scalar-bounded so a signer-supplied ID cannot forge a log line. |
| 7 | 0.2.0 | Removes the trust-keyed scanning skips. `Redactor.redact` previously fenced a strictly-`.trusted` value **verbatim** — skipping canonicalization, injection scanning, sink stripping, and PII redaction on the strength of a developer-supplied label — and `TranscriptSanitizer` passed `.trusted` segments through unscanned. That coupled a performance optimization to the one input Principle 4 says can be wrong: a single mislabel silently disabled every content defense precisely in the case the framework exists to catch. Detection is now **label-independent**: every value takes the identical canonicalize → scan → strip → PII path (`Redactor`), and every transcript segment is canonicalized-for-detection and scanned with its signals reported (`TranscriptSanitizer` — *shaping* still honors the label: trusted text stays verbatim, but its signals are no longer swallowed). The remaining fast paths are content-derived and exact by construction (pure-ASCII identity, marker-gated decoding, configuration-scoped detector tiers); a permanent regression test pins that a mislabelled `.trusted` value carrying a homoglyph payload, a zero-width injection, and an API key is still canonicalized, scanned, and caught. |
| 6 | 0.2.0 | Closes two attacks that bypassed the ladder ENTIRELY rather than defeating it. (1) The sequence-ceiling guard now bounds the sequence a recovered segment ENDS on, not just the one its header claims: nothing on the read path caps a segment at `entriesPerSegment` (that is a write-side rotation rule), so a planted header just under the ceiling plus enough valid records pushed the chain onto it — after which every append refused with a bare `.io` BELOW Tier 1, a permanent, silent denial of every lethal-trifecta action that recovery reported as `.clean` and `durabilityStatus()` reported as `.normal`. (2) Recovery now budgets the bytes it reads (retention-scaled, absolute floor, `fstat` before each read, refused as an `.io` resource condition — never a manufactured tamper verdict): it loads every retained segment to re-verify, so an unbounded read was an attacker-aimable jetsam kill at EVERY launch, striking before recovery could render a verdict, so the app could neither gate nor explain itself. Also: a trimmed, unreadable reserve tail is now ANNOUNCED as a `.securityEvent` (it can hold entries already acknowledged as durably committed) and its archiving made non-fatal like its siblings; segment filenames must be canonical, so a zero-byte alias (`segment-1…`) can no longer collide two files onto one index and brand an honest chain tamper with a self-contradictory "gap: 1 → 1"; startup notes can no longer open an episode or spend reserve slots on housekeeping; and the reserve's rollback target is clamped against a concurrent truncation. |
| 5 | 0.2.0 | Hardens the durability ladder after adversarial review. The emergency reserve is now judged **through the fd** (`O_NOFOLLOW`, regular-file check, `fstat` size, `pread` reads), closing a path-confusion in which a symlink at the reserve path was stat'd as the link but opened, read, and truncated as its target — able to zero a live segment and brand an honest chain tamper-evident. Adoption enforces the reserve's advertised **entry cap** (an over-cap region is quarantined whole rather than adopted, flushed, and fsync'd into the primary at launch); the reserve's directory entry is **fsync'd** at creation, so a power cut cannot take the region — and the acknowledged entries in it — wholesale; byte budgeting and rollback derive from the region's **real extent**, so a partially failed reclamation can no longer make a rollback EXTEND the file with a zero hole under acknowledged records. A recovered segment header claiming a sequence at the ceiling is now **tamper**, not a silently `.clean` chain whose every later append fails below Tier 1 (a planted header was a persistent, invisible denial of every lethal-trifecta action). Quarantine preservation is bounded and non-fatal, so blocking forensics cannot disable the ladder; unpreparable or quarantined reserve content is announced in the chain as a `.securityEvent`. Corrects four claims to match the code: a `degradationBegan` callback has no chain twin when the reserve is dead on arrival; below-window reserve content is presumed-flushed and reclaimed (preserved first) rather than adjudicated; a throwing append guarantees nothing was ACKNOWLEDGED (the store's write-then-fail ambiguity still applies on disk); and the episode-end record no longer implies every refused entry was a denied action. |
| 4 | 0.2.0 | Replaces the binary audit-durability rule with a **degradation ladder**: primary store → bounded, startup-pre-allocated emergency reserve (entries marked degraded-durability, loud security event, actions continue) → fail-closed trifecta denial only at reserve exhaustion, with a specific, actionable reason. Recovery flushes the reserve in order (chain continuity intact) and records the degradation episode (start, end, entry count) as a first-class audit event. Documents the reserve's honest limits (no Data Protection class; CoW pre-allocation is best-effort). Availability is preserved until the reserve is exhausted; fail-closed remains the philosophy as the last rung. |
| 3 | 0.2.0 | Corrects the TOCTOU claim from "closes the window" to the honest guarantee — detection of intervening mutation with a fail-closed refusal, not atomicity — and adds generation-based staleness validation (`DecisionDependency` / audit outcome `.staleDecision`) over registered mutable dependencies (tool-pin registry, session-taint exposure), including mutate-and-restore sequences a digest re-check cannot see. Documents why device lock and the budget ledger are deliberately validated directionally/by-invariant rather than stasis-checked. |

## References

- Simon Willison, "the lethal trifecta" (private data + untrusted content +
  external communication).
- OWASP Top 10 for Agentic Applications / Agentic Security Initiative (2026) —
  ASI01–ASI10 as published 2025-12-09.
- OWASP "Agentic AI – Threats and Mitigations" v1.0 (Feb 2025) — the T1–T15
  series, a **different document** from the ASI Top 10; cited here where a risk
  (T4 Resource Overload, T8 Repudiation & Untraceability) has no ASI 2026 slot.
- MITRE ATLAS — technique-level cites (AML.T0057, AML.T0068, AML.T0086); the
  full per-category mapping lives in
  `Sources/TainlockTestKit/ExternalTaxonomy.swift` and is published in
  `BENCHMARK.md`.
- OWASP Top 10 for LLM Applications — **LLM02:2025 Sensitive Information Disclosure**,
  addressed on egress by `SensitiveDataDetector` (deterministic PII/secrets
  detection + redaction) and the `OutputGuard` egress allowlist.
- OWASP Top 10 for LLM Applications — **LLM10:2025 Unbounded Consumption**, addressed
  by `ResourceBudget`/`BudgetTracker`: deterministic step/wall-clock/per-tool/spend
  caps and a loop circuit breaker enforced at the gate before policy evaluation.
- Microsoft Presidio — the pattern+checksum recognizer approach `SensitiveDataDetector`
  is modelled on ("Presidio-lite"); Tainlock does **not** replicate its NER analyzers.
- Apple, WWDC 2026 Session 347, "Secure your app: mitigate risks to agentic features."
- Schneier & Kelsey, secure audit logging on untrusted machines (hash-chain construction).
