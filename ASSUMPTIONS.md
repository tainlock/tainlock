# Security assumptions ledger

Every guarantee in Tainlock rests on things being true that Tainlock itself does
not verify. This file states them — all of them we know of — so that an auditor
can decide whether our guarantees are worth anything **in their deployment**
rather than in ours.

Read this before [`THREAT_MODEL.md`](THREAT_MODEL.md). The threat model says
what each control does; this says what has to hold for that to matter.

> **Ledger version 1.2 · corresponds to THREAT_MODEL.md rev 18.**
> When a control's assumptions change, this file changes in the same commit as
> THREAT_MODEL.md and COMPLIANCE.md. That rule is in [CONTRIBUTING.md](CONTRIBUTING.md#same-commit-rules).

## How to read an entry

Each assumption is phrased as something that **could be false**. Then:

- **If false** — the concrete degradation, naming the control that loses its
  guarantee.
- **Direction** — what a violation costs. This is the column to read first:
  - **OPEN** — an action can get through that should not have. This is the only
    direction that produces a bypass, and every OPEN row is a place where
    someone outside Tainlock is holding the boundary.
  - **CLOSED** — the failure costs availability or friction; nothing is
    admitted. Principle 3 in practice.
  - **DETECTION** — visibility is lost; no preventive control changes.
  - **NONE** — the guarantee simply never attaches (a control that was never
    wired), rather than failing in either direction.
- **Compensating control** — what catches it, named concretely, or the honest
  admission that nothing does.
- **Source** — where in this repository the claim is grounded.

**Try to falsify these.** `swift run TainlockBreakMe` is a runnable harness for
exactly that, and several of its shipped scenarios stress a named row here
(`BM-011` is A2, `BM-012` is A1). See [BREAKING.md](BREAKING.md).

---

## The one assumption that is inverted

Every other security library assumes the model behaves. Tainlock assumes the
opposite, and the whole architecture follows from it.

#### X1 — The model may be fully compromised, and no guarantee depends on its behavior

> The deterministic security path contains no model inference. Policy evaluation,
> redaction, taint propagation, output guarding, and gating are plain Swift.

**If false** — i.e. if a model call ever entered a security decision — the entire
value proposition collapses: an injected model would be able to argue its way
past the gate, and the gate's verdict would inherit the model's attack surface.

**Direction** — OPEN, catastrophically. This is the assumption the project exists
to make true.

**Compensating control** — principle 1 is a review invariant, not a runtime
check: no code path in `Sources/Tainlock` or `Sources/TainlockDetect` calls a
model. The data-only formats (`RulePack`, `PolicyDocument`) make "smuggle code
through a data channel" unrepresentable rather than merely discouraged. The
break-me harness pins a **fully turned** model (`CompromisedModel`) and asserts
the gate still holds.

**Source** — `THREAT_MODEL.md`: "Core assumption: the model may already be
compromised."; `ARCHITECTURE.md` principle 1.

---

## Summary

| # | Assumption | If false | Compensated by |
|---|---|:--:|---|
| **A. Developer / integrator** ||||
| A1 | Capabilities are declared completely and truthfully | OPEN | `Assurance` TLK001/007, `@Guarded` lint (both best-effort) |
| A2 | Trust labels are assigned correctly | OPEN | label-independent scanning; signal-forced escalation |
| A3 | No `declassify` is an identity transform | OPEN | `Assurance` TLK004 |
| A4 | Every model input is recorded on the session ratchet | OPEN | `.untrusted` default floor; `TainlockFM` adapters |
| A5 | A custom policy is sound (or `strictDefault` is kept) | OPEN | `Policy.strictDefault`; TLK002/005 |
| A6 | Scanned injection signals are wired through to the gate | OPEN | `ToolCallGate` wires them; trifecta deny still holds |
| A7 | `DecisionBinding` binds what the body reads | OPEN | `ToolCallGate` auto-wiring; re-verified sheet |
| A8 | Budget caps are set and spend is reported | OPEN | TLK006; `AnomalyDetector`; bounded fingerprint ledger |
| A9 | Taint is carried across unstructured concurrency seams | OPEN | none — pass `Tainted`, not `String` |
| A10 | All external content goes through the ingestion funnels | OPEN | TLK009/TLK010 |
| A11 | The declared `EgressSinkKind` matches the acting reader | OPEN (bounded) | `.unspecified` default; separators refuse under every sink |
| A12 | Tool definitions were benign when they were pinned | OPEN | pin-time metadata scan; the gate still bounds what a tool can do |
| A13 | Developer-authored metadata carries no user content | OPEN | none — code review |
| A14 | An encoded payload arrives as contiguous runs the peeler can decode | OPEN (detection only) | the gate reads no payload; allowlist refuses on destination |
| A15 | The scan input budget is larger than the content a host legitimately ingests | OPEN (bounded) | oversized input escalates like a detected injection signal; the tail is dropped, not passed |
| A16 | Cross-boundary senders seal, and receivers open through the verifier | NONE | the no-envelope default is `.untrusted`; TLK012 (heuristic) flags the misuse shape |
| A17 | A `ConsentGrantScope`'s declared capabilities are the capabilities the covered action really has | OPEN | subset test at every use; the tier rule is computed from the ACTION's declaration, not the grant's; A1 applies unchanged |
| A18 | The user reads a high-tier confirmation sheet before approving it | **NONE** | none, and none is possible. The consent layer makes the high-tier prompt RARE, DISTINCT and NEVER BATCHABLE; it cannot make anyone read. This is the honest limit of P42 and is stated wherever the feature is described |
| A19 | App Intent parameter values are labelled at their true ORIGIN | OPEN | `.trusted` is unrepresentable at `IntentParameterBoundary` (the worst wrong label is `.userProvided`, which the strict rules still gate); TLK003/TLK007/TLK012 flag the misuse shapes visible in a profile. A value never routed through the boundary has no label at all — Tainlock cannot retroactively taint it |
| A20 | The injection needle tables and the bounded-gap matcher cover the spellings an attacker will actually use | OPEN (detection only) | **none — detection is enumeration-bounded and always will be**; the gate keys on declared capabilities and trust, never on recognising a payload, so an unrecognised spelling costs a signal, not a verdict |
| A20 | Destructive intents declare a local-authentication requirement | DETECTION | `authenticationPolicy` is a declaration-time static Tainlock cannot attach — the TLKA006/007 lint flags its absence (the platform default runs on a locked device), TLK016 warns at runtime, and `Rule.schemaFloor` enforces a declared requirement in the gate; none of these can create the declaration |
| **B. Host application** ||||
| B1 | `CheckpointAvailability` is reported honestly | CLOSED | anything but `true` is a decline |
| B2 | The confirmation seam never maps an error to `true` | OPEN | none — the one host bug Tainlock cannot see |
| B3 | Media extraction is faithful | DETECTION | unconditional `.untrusted` taint |
| B4 | The host supplies rule-pack bytes and schedules updates | DETECTION | `maxPackAge` staleness reporting |
| B5 | The rule-pack state store survives and has one writer | OPEN | signatures still unforgeable; re-delivery restores the union |
| B6 | The durable audit store is actually wired | NONE | an in-memory log refuses the role loudly |
| B7 | `AnomalyDetector` sees the live stream, not an archive | DETECTION | none — a wiring contract |
| B8 | The `PolicyDocument` store is protected by the host | OPEN | fail-closed loading; frozen wire values |
| B9 | Diagnostic sinks are observability, not evidence | DETECTION | `SecureAuditLog` is the evidence surface |
| B10 | A custom `DurableAuditing` store reports degradation honestly | OPEN | `SecureAuditLog` implements it; a dishonest store still cannot fake a successful commit |
| B11 | Every model handoff is routed through `guardHandoff` | OPEN | **none detects a bypassed transport**; `requiresOnDeviceOnly` preemption at session creation. TLK001/002 backstop undeclared capabilities — a different failure |
| B12 | Runtime instruction sets are screened, and the host honors the channel's verdicts | OPEN | TLK013/TLK014 (both heuristic); the escalating `instructionSuppression` marker stales in-flight decisions and stays sticky. **None of these see a host that screens and then disregards the verdict**, or one that never asks |
| B14 | The host routes its model through the `TainlockGuardedModel` decorator | OPEN | none beyond docs; a bare-model session has no boundary (B11's instance at the executor seam), and no "bare model used" heuristic is proposed |
| B15 | A wrapped provider honors the request and its declared destination | OPEN | fail-closed default: an underivable destination is `.server(.unknown)`, strictest of both rows; a wrapped type's self-declared `.onDevice` is clamped to it (cannot self-exempt from the gate — M2b); only the adopter's own explicit wrong declaration under-gates (A1/A2). A dishonest executor's own behavior is out of scope |
| B16 | Every App Intent action is routed through `guardAction`, and the host operates the control the gate demands | OPEN | TLKA005 flags an unguarded `perform()` it can see; TLK002 flags a declared side effect with no policy; `IntentControlMapping` names the required control (a Tainlock-demanded confirmation maps only to the UNCONDITIONAL `requestConfirmation` form). An intent that never routes through the gate has no boundary at all — B11's class at the App Intents seam |
| B17 | A host that compacts session history preserves taint across the compaction | DETECTION | one `ModelSessionTaint` across every transform is monotonic by construction; `ingestSummary` re-enters a summary at the session's exposure and stales in-flight decisions on a new marker; `recordCompaction` carries no trust knob; TLK017 flags a compacting profile with no declared carry-forward; a NEW session rebuilt from a compacted transcript needs `stage(inheriting:)` (the one hole the ratchet cannot close alone) |
| B18 | A host that mints consent grants surfaces revocation in its own UI | OPEN | `ConsentGrantRegistry.revokeAll()` exists for the host to call and voiding stales bound decisions; grants die with the process (no persistence) and every TTL/use cap bounds the damage of one the user forgot. **None of these put a revocation control in front of the user** — only the host can |
| B19 | The consent flood window sees the prompts the user actually experienced | OPEN (bounded) | it counts checkpoints from `guardAction` calls wiring a `ConsentCheck` against THAT registry; prompts on other paths or other registries are invisible to it. `AnomalyDetector.confirmationFlood` watches the whole audit stream as the evidence-side twin |
| B20 | A `TainlockHost` implementation never traps or blocks in a member the gate calls | OPEN | **none — nothing enforces it and no runtime probe is possible**; the contract is documented on the protocol, and static rule TLKA008 is proposed, not built |
| B21 | Hosts keep contact PII and shapeless secrets out of model request/entry metadata | OPEN | metadata (27.2) is injection-scanned and egress-screened for canaries and card/IBAN/API-key/JWT/e-mail — **not** phone numbers, postal addresses, or the entropy tier, because those misread ordinary ids and timestamps. A phone number or an unknown-format secret placed in metadata leaves unflagged (P52-F6; pinned by M15) |
| B22 | A server-side model executor sends the request it is given — the per-inference view the decorator screened, and nothing else | OPEN | **none in-process** — Tainlock cannot see below the wrapped executor. Observed only on-device: the executor request carries the `historyTransform` view, and the egress screen inspects that view. No PCC or third-party run was made (P54) |
| B23 | A throw in `onToolCall` stops that tool's body from running | DETECTION | the adapter's tripwire: an output for a refused or never-seen call is a `.securityEvent`, raises the session to `.untrusted` and ends the turn — after the body ran. `GuardedTool` does not rely on the veto (its body runs inside the gate). Stated in WWDC26 Session 347, observed on macOS 27.2/27.2.1 (on-device model), not in the API reference (P55) |
| B24 | A host using the shaping adapter labels prompts that embed third-party content `promptTrust: .untrusted` (or shapes that content itself) | OPEN | detection is label-independent — a marker in a mislabelled prompt is still scanned and recorded; only the FENCING is lost. **none** catches the mislabel itself (P55) |
| **C. Adversary model** ||||
| C1 | The attacker has no in-process code execution | OPEN | none in-process; the external anchor detects after the fact |
| C2 | No OS/kernel, physical, toolchain, or side-channel compromise | OPEN | none — out of scope |
| C3 | The developer is mistaken, not malicious | OPEN | `Assurance` targets mistakes only |
| C4 | Container/filesystem write access is largely out of scope | OPEN | platform data protection; `restored(floor:)`; the anchor |
| C5 | The audit reserve region IS attacker-writable (accepted) | OPEN (bounded) | fd-judging, caps, quarantine, the anchor |
| C6 | Suppressing audit media buys denial, never unaudited action | CLOSED | the degradation ladder |
| C7 | Tail- and head-shaped chain edits are accepted as ambiguous | OPEN (head) | anchor bounds the tail; **nothing bounds the head** |
| C8 | The attacker may control the wall clock; the monotonic clock is honest | DETECTION | strict-side reading of ambiguous clocks |
| C9 | A compromised pack signing key buys noise, not semantics | DETECTION | weakening is unrepresentable; revocation |
| C10 | Genuinely parallel mutation between check and body is possible | OPEN | bind values; caller-isolation execution |
| **D. OS / hardware / framework** ||||
| D1 | `LAContext` fails rather than silently succeeding | CLOSED | no error-code branch anywhere |
| D2 | Confirmation UI never silently confirms | CLOSED | the `Bool` seam; `CheckpointAvailability` |
| D3 | An unbound Enclave key survives re-enrollment | CLOSED | trigger-agnostic `FailoverSigner` |
| D4 | Keychain `AfterFirstUnlockThisDeviceOnly` behaves as documented | CLOSED | honest backend labelling; pinned verification |
| D5 | Data Protection class C behaves as documented | CLOSED | unknown-errno ladder tests |
| D6 | `F_FULLFSYNC` reaches stable media | DETECTION | unknown errnos fail loudly |
| D7 | `O_NOFOLLOW` refuses symlinks | OPEN | none — a hard syscall dependency |
| D8 | `F_PREALLOCATE` reservation holds | CLOSED | recorded as evidence, not a guarantee |
| D9 | The simulator may lie about Enclave availability | CLOSED | compile-time exclusion |
| D10 | `canEvaluatePolicy` does not imply `evaluatePolicy` | CLOSED | fresh context per request |
| D11 | `NSDataDetector` recognizes its tiers | DETECTION | Tainlock-owned checksum/entropy tiers |
| D12 | `GenerationSchema` JSON is byte-stable within an OS release | CLOSED | fail-closed drift; re-pin after an OS update |
| D13 | The shipping FM/App Intents seams are `Transcript` and `Tool` | CLOSED | compile-time failure, never silent |
| D14 | `tokenCount(for:)` is the model's own tokenizer, deterministic per device + asset version | DETECTION | enforced against the returned count; a throw denies; TLK011 when absent |
| D16 | Every `SystemLanguageModel` variant runs on-device | OPEN (documented) | Apple documents both variants (AFM Core, AFM Core Advanced) as on-device; the variant set is pinned by two drift claims, so a NEW variant goes red; an adopter can pass a stricter explicit `destination:`. A changed location for an EXISTING variant, with no interface change, is detected by nothing |
| **E. Cryptographic** ||||
| E1 | SHA-256 is collision-resistant | OPEN | none — hard dependency |
| E2 | Ed25519 is unforgeable | OPEN | none — hard dependency |
| E3 | Enclave P-256 binds a key to a device, and only that | — | pinned verification is what makes it mean anything |
| E4 | Several envelopes deliberately carry no MAC | OPEN | platform data protection; tighten-only restores |
| E5 | The platform RNG is unpredictable | OPEN | none — hard dependency |
| **F. Operational** ||||
| F1 | The adopter operates an external anchor | OPEN | none on-device |
| F2 | Evidence is exported before retention prunes it | DETECTION | configurable retention |
| F3 | Verifiers pin the signing key out of band | OPEN | the pinned variant exists and fails closed |
| F4 | The pack root key stays offline; revocation is delivered | DETECTION | union semantics; certificate rotation |
| F5 | Someone actually watches the alarms | DETECTION | chain-recorded `.securityEvent`s |
| F6 | One writer per audit directory and per pack state store | OPEN (packs) | audit enforces `flock`; **packs do not** |
| F7 | The audit directory is managed against the recovery budget | CLOSED | typed refusal with a documented remedy |
| F8 | Tool pins are re-established at launch | CLOSED | unpinned fails closed |
| F9 | The release signing key never leaves the maintainer's machine | OPEN | TOFU continuity; out-of-band fingerprints |
| F10 | `git archive` output is stable enough for provenance | DETECTION | the signed `SHA256SUMS` is authoritative |
| F11 | The dependency guard's toolchain is honest | OPEN | out of the guard's threat model by design |
| F12 | swift-syntax is trusted as build-host code only | OPEN (build host) | machine-enforced non-linkage into the runtime |
| F13 | Provenance-envelope keys are distributed out of band and dedicated to this surface | OPEN | domain separation across Tainlock's own artifacts; unverifiable arrivals enter `.untrusted` |
| F14 | The feed signing key is honest until revoked | DETECTION | additive-only pack format bounds the damage to false-positive noise; revocation is the kill switch; a forged transparency log fails the append-only check against any retained snapshot |
| F15 | Feed adopters retain transparency-log snapshots and run the append-only check | OPEN | none on-device — the check ships (`isAppendOnlyExtension`), retention and comparison are the adopter's actions; an adopter who skips them still gets every per-artifact guarantee |

---

## A. Developer / integrator assumptions

Principle 4 says the developer is part of the threat model. This section is what
that means concretely: **thirteen places where a mistake in the integrating app
degrades or defeats a Tainlock guarantee.** They are first because they are the
most likely to be false in a real deployment.

#### A1 — Capabilities are declared completely and truthfully

> The `capabilities:` passed to `guardAction` lists everything the body can
> actually do.

**If false** — the gate is confidently blind. `denyLethalTrifecta` never sees a
trifecta that was never declared, and an action that reaches the network under a
`[.readsPrivateData]` declaration is simply allowed.

**Direction** — OPEN.

**Compensating control** — `Assurance` TLK001 (network I/O with no declared
external effect) and TLK007; the `@Guarded` macro's TLKM001–003 compile-time
lint. Both are **best-effort**, and the lint's own docs say so: it sees only the
annotated declaration's syntax, so the same `URLSession` call one helper away is
invisible, and **its silence means nothing**.

**Source** — `ARCHITECTURE.md` principle 4: "Wrong declarations make the gate
confidently blind."; `TainlockMacrosPlugin/SideEffectScanner.swift`.

**Try it** — `swift run TainlockBreakMe scenario BM-012`.

#### A2 — Trust labels are assigned correctly

> Content that arrived from an untrusted channel is labelled `.untrusted` at
> ingestion, never `.trusted` or `.userProvided`.

**If false** — detection still fires (scanning is label-independent by
construction), but the gate's verdict weakens: the trifecta deny keys on trust,
so a mislabel downgrades gating even while the scanner reports the injection.

**Direction** — OPEN, for gating only.

**Compensating control** — label-independent scanning, pinned permanently by
`FastPathTests` (the trusted-verbatim fast path was **removed** for exactly this
reason and may not return); high-risk Unicode signals force a confirmation
regardless of the declared trust; `Assurance` TLK007.

**Source** — `THREAT_MODEL.md`: "the label still shapes the gate's decision — the
trifecta deny keys on trust, so the mislabel weakens gating even though detection
fires".

**Try it** — `swift run TainlockBreakMe scenario BM-011`.

#### A3 — No `declassify` is an identity transform

> Every `declassify` genuinely validates or narrows the value it lowers.

**If false** — taint is laundered with a logged but empty justification. The log
records that a declassify happened; it cannot record that it did nothing.

**Direction** — OPEN.

**Compensating control** — `Assurance` TLK004 fires on the laundering flag
alone, without needing to see inside the closure.

**Source** — `THREAT_MODEL.md`: "An identity declassify is developer misuse and
`Assurance` TLK004 flags it."

#### A4 — Every input the model sees is recorded on the session ratchet

> On a `ModelSessionTaint(floor: .trusted)` session, each per-turn prompt is
> recorded via `expose(text:trust:origin:)`.

**If false** — the worst-input ratchet is blind to an unrecorded channel and
model output is under-tagged, so an action driven by it is gated at too low a
trust.

**Direction** — OPEN.

**Compensating control** — the floor **defaults to `.untrusted`**, so a session
is presumed exposed unless the developer opts into `.trusted`; the `TainlockFM`
adapters record the transcript, tool-call, and tool-output paths automatically.
The gap is the per-turn prompt, which no adapter sees.

**Source** — `THREAT_MODEL.md`: "the channel no adapter sees is the per-turn
prompt … an unrecorded input then leaves the ratchet blind."

#### A5 — A developer-authored custom policy is sound

> If `Policy.strictDefault` is replaced, the replacement is at least as strict
> where it matters.

**If false** — an over-permissive policy compiles and enforces exactly what it
says. The gate does what it was told.

**Direction** — OPEN, by authorship.

**Compensating control** — `strictDefault` ships as the safe starting point;
`Assurance` TLK002/TLK005 flag a missing or absent policy. Beyond that,
nothing: the `PolicyDocument` format constrains **representation**, not the
author's judgment.

**Source** — `THREAT_MODEL.md` Policy row.

#### A6 — Scanned injection signals are wired through to the gate

> The `injectionSignals:` argument carries what the `Redactor` actually found.

**If false** — `Rule.structuralInjectionRequiresConfirmation`, which ships inside
`strictDefault`, is **inert on exactly the path whose job is routing
model-chosen content into actions**.

**Direction** — OPEN, for that escalation only.

**Compensating control** — `TainlockFM/ToolCallGate.swift` does the wiring
automatically, so an adopter using the adapter gets it for free; the trifecta
deny holds on trust alone regardless.

**Source** — `THREAT_MODEL.md` rev 10; `ARCHITECTURE.md`, the `ToolCallGate` entry.

#### A7 — `DecisionBinding` binds every parameter the body reads

> And a `DecisionDependency` is wired for every mutable subsystem the decision
> rests on.

**If false** — staleness detection is blind to the unbound state. An unbound
value the body reads is unverified, and a mutation whose owner never advances its
generation counter is invisible.

**Direction** — OPEN, for the unbound state only.

**Compensating control** — the confirmed sheet is re-verified; the policy is
re-evaluated fresh; `ToolCallGate` auto-wires the pin registry and
session-exposure generations; `.staleDecision` and `.invalidatedBeforeExecution`
feed `AnomalyDetector`.

**Source** — `Sources/Tainlock/Guard/DecisionToken.swift`,
`GenerationCounter.swift`.

#### A8 — Budget caps are set, and spend is reported

> `ResourceBudget` caps are configured, `recordSpend` is called, and a parameter
> fingerprint is supplied where loop detection matters.

**If false** — unset means **unlimited**. There is no default bound on
consumption, and spend accounting is only as complete as the host's
`recordSpend` calls.

**Direction** — OPEN.

**Compensating control** — `Assurance` TLK006 (a trifecta intent with no
budget); `AnomalyDetector`'s loop heuristics; the loop breaker's fingerprint
ledger is hard-bounded regardless of configuration.

**Source** — `THREAT_MODEL.md` ResourceBudget row: "Anything about caps left
unset — unset means unlimited."

#### A9 — Taint and gate nesting are carried across unstructured concurrency seams

> Where work crosses `Task.detached`, a continuation, or a dispatch queue, the
> developer passes `Tainted` values rather than raw strings.

**If false** — the seam starts a new gate-nesting top level, so the anti-
laundering trust ratchet and the `parent-decision:` linkage are lost. A body
admitted under `.untrusted` can re-enter the gate with `.trusted` inputs across
the seam.

**Direction** — OPEN.

**Compensating control** — none mechanical. The linkage deliberately follows the
task tree; `Task {}` and structured children inherit it, and anything else does
not. This is a documented limit, not a defect.

**Source** — `THREAT_MODEL.md`: "the ratchet follows the task tree, so an
unstructured handoff … starts a new top level".

#### A10 — All external and derived content goes through the ingestion funnels

> `AgentBoundary.ingest`, `MediaBoundary.ingest`, and the `PersistedTaint`
> envelope are used rather than bypassed.

**If false** — bypassing content is unattributed and unscreened. Raw persistence
loses provenance entirely, which is the classic memory-poisoning launder: hostile
content written as a plain `String` and read back as trusted app state.

**Direction** — OPEN.

**Compensating control** — `Assurance` TLK009 (raw persistence) and TLK010
(unrouted media text); `ingest` is deliberately greppable in review; a shipped
test reproduces the raw-persistence launder so the limit stays visible.

**Source** — `THREAT_MODEL.md` MediaBoundary/PersistedTaint rows.

#### A11 — The declared `EgressSinkKind` matches the component that will act

> When a caller declares `.url` or `.mailRecipient`, that is really the reader
> that will consume the destination.

**If false** — the wrong grammar becomes authoritative for resolving the host.

**Direction** — OPEN, but **deliberately bounded**: recipient separators and
backslashes refuse under *every* sink kind, so a mis-declaration alone cannot
re-open the known recipient-list bypass (`a@evil,svc@allowed`). A declaration
resolves a grammar; it never resolves the allowlist.

**Compensating control** — `.unspecified` is the default and the strictest
reading (both readers must agree); `EgressCase.corpus` regression-locks both
historical bypasses, and `EGR-030`/`EGR-031` pin that a declaration buys exactly
one thing.

**Source** — `THREAT_MODEL.md` rev 12: "the sink kind is a developer declaration
and the gate trusts it exactly as it trusts a declared `Capability`".

#### A12 — Tool and intent definitions were reviewed, and benign, at pin time

> The fingerprint pinned at startup is of a definition someone actually looked
> at.

**If false** — pinning verifies a malicious definition forever. It detects
definitions that **changed after review**, not definitions that were malicious
when reviewed.

**Direction** — OPEN.

**Compensating control** — a pin-time metadata poisoning scan (curated markers —
"the reviewer's flashlight", not a proof); the gate still bounds what the tool
can *do* regardless of what its description says; capability drift is itself
pinned.

**Source** — `THREAT_MODEL.md` ToolPinning row.

#### A13 — Developer-authored metadata contains no user content

> Intent names, rule names, rule reasons, and remediation strings are authored
> constants, not interpolated user data.

**If false** — explain traces, diagnostic events, and audit provenance notes
render that metadata, so embedded user content leaks straight through a boundary
that is payload-free *by construction* for everything else.

**Direction** — OPEN.

**Compensating control** — none mechanical; this is a code-review rule.
`DiagnosticsRedactionTests` pin the construction rule for every field Tainlock
itself populates.

**Source** — `THREAT_MODEL.md` Diagnostics row: "a developer who embeds user
content there leaks it (same rule as the audit log)."

---

#### A14 — An encoded payload arrives as contiguous runs the peeler can decode

> `EncodingChain` peels runs of codeish bytes and decodes each run
> independently. This assumes an encoded secret reaches it as a run, rather than
> interleaved with a separator that itself contains alphabet characters.

**If false** — the blob peels to garbage and every scanner re-running on the
result finds nothing. Measured: `canaryLeak` fires on a plainly base64'd secret
and is **silent** when the same secret is wrapped at 64 columns with `\n0x`
between chunks. A separator of purely non-alphabet bytes (a bare newline, a
space, a quote) is *not* affected — those are the common wrappings, and they
still decode.

**Direction** — OPEN, and bounded to detection depth. **The action is still
blocked**; what degrades is the precision of the signal describing it. This
assumption carries no weight in the gate: `denyLethalTrifecta` decides on
declared capability shape and never reads the payload, so no spelling of the
bytes can move it. Nor does it carry weight where the destination decides:
`disallowedEgress` judges the destination. It matters in exactly one narrow case
— an alphabet-bearing separator **and** an **allowed** destination — where
`canaryLeak` would have been the finding that named the exfiltration.

That case sits **behind an already-published limit**, so it narrows a residual
risk rather than opening one: THREAT_MODEL.md's `OutputGuard` row lists
"exfiltration through an allowlisted/legitimate host carrying undetectable
content" as residual, and `OutputGuard.swift`'s honest limits say the same. An
allowlisted host abused with content the deterministic detectors cannot
recognize was never claimed covered.

**Compensating control** — the generic `sensitiveData` screen still fires on such
a payload, so the case is degraded rather than unobserved.
`SeparatorInterleavedEncodingTests` pins all four facts — the deny, the
destination refusal, `canaryLeak` firing on plain base64, and its silence on the
interleaved spelling — so an improvement shows up as a deliberate change rather
than as a surprise.

Closing it is **deferred deliberately, not forgotten**: the fix — reassembling
across separators before peeling — is an always-on cost on a CI-budgeted
hot-path stage, and the reasoning is recorded in POSITIONING.md → Roadmap →
Deferred so the decision is revisitable rather than lost.

**Source** — `REGISTER.md` G7; `Sources/Tainlock/Core/EncodingChain.swift` honest
limits. Found while auditing the demo's own leak oracle, which had the same
blind spot for the same reason.

#### A15 — The scan input budget is larger than the content a host legitimately ingests

> Every stage that reads attacker-controlled text stops at `ScanInputBudget`
> (default 256 KiB of UTF-8). This assumes the host's real content — email
> threads, extracted pages, OCR dumps, tool results — fits inside it, so the
> bound is reached only by input shaped to reach it.

**If false** — ordinary content escalates. A host that genuinely ingests
book-length documents will see legitimate inputs cut and confirmed, which is
friction on a benign path and, repeated, is confirmation fatigue — the thing
that trains a user to approve the one sheet that mattered. The remedy is to
raise the budget deliberately (`Redactor(inputBudget:)`,
`SensitiveDataDetector.Configuration.inputBudget`, `OutputGuard(inputBudget:)`)
and re-measure the worst-case scan cost at the new size, or to split the
document upstream so each piece is scanned whole.

**Direction** — OPEN, and bounded in both directions by construction. Too SMALL
a budget costs friction, never safety: the cut is always escalated, never
silently passed. Too LARGE a budget costs latency, never a bypass: the scanners
are linear (`RegexWorstCaseTests` measures every pattern at ~4× on a 4× input),
so the cost of a bigger bound is proportional and predictable rather than
catastrophic.

**What the assumption does NOT cover, and this is the honest part**: content past
the bound is genuinely **never inspected**. No canonicalization, no injection
scan, no PII detection, no canary probe ever sees it. An attacker who pads junk
up to the bound and places the payload after it will not have that payload
detected — corpus case **EXH-006** encodes exactly that attempt, with an empty
`mustDetect` stating the miss plainly. What the padding does NOT buy is a clean
verdict: the overflow raises `CanonicalizationSignal.inputOversized`, which is
treated at least as severely as a detected injection signal — escalated by
`Rule.oversizedInputRequiresConfirmation` in `Policy.strictDefault` and enforced
by `Tainlock.guardAction` as a **mandatory floor** even under a policy that omits
that rule. The tail is also dropped from the shaped text rather than forwarded,
reported by `SensitiveDataDetector` as an `unscannedTail` span that no `kinds`
filter can suppress, and refused outright by `OutputGuard`. So the residual is a
DETECTION gap that costs the attacker a human confirmation, not an evasion.

**A second-order consequence, found while auditing this row and worth stating
because it is not obvious**: a canonicalized string is sometimes a KEY, not just
content. `SourceIdentity` keys its trust registry on the canonical identifier,
so bounding canonicalization means two identifiers agreeing on their first
256 KiB collapse onto one key — a vetted source's declaration would answer for
an unvetted one. That is the fold-before-keying defect the codebase refuses
elsewhere (`AgentBoundary` pins tool names on exact bytes for the same reason),
reached purely by length. `SourceTrustRegistry.trust(of:)` therefore refuses any
identifier carrying `inputOversized` outright. The general rule for anyone
adding a bounded-canonicalization call site: **if the canonical form is used as
a key, a truncated one must not be usable as that key.**

**Compensating control** — the escalation above; the bounded prefix is still
fully scanned, so a payload placed before the bound is caught normally; and the
gate's own decision never reads the payload at all, so `denyLethalTrifecta` is
unaffected by input size. `ScanBudgetTests` pins the pair — that the bound cuts
and that the cut escalates, including under an empty policy —
and `oversizedIdentifierCannotBeVetted` pins the key-collision refusal.

**Source** — the guardrail self-DoS row in THREAT_MODEL.md;
`Sources/Tainlock/Core/ScanInputBudget.swift`. Found by auditing the scanning
pipeline for declared bounds on worst-case size and time: it had none.

---

#### A16 — Cross-boundary senders seal, and receivers open through the verifier

> An App Intent parameter arriving from another app or device is sealed with
> `ProvenanceEnvelope.seal` by the sender and opened with
> `ProvenanceVerifier.open` by the receiver.

**If false** — a label simply never travels. Tainlock cannot force other apps
to send envelopes (the adoption chicken-and-egg is documented in
`ProvenanceEnvelope.swift` and THREAT_MODEL.md's boundary section), and a
receiver that skips `open` sees a plain value with no label at all.

**Direction** — NONE. The guarantee never attaches; nothing is admitted that a
correctly-labelled arrival would have refused, because the documented default
for an unlabelled arrival is `.untrusted` — partial adoption is safe by
construction. The residual risk is a RECEIVER that assigns `.trusted` blind,
which is A2 wearing a new coat.

**Compensating control** — the no-envelope default (`arrivedWithoutEnvelope`,
`.untrusted`); `Assurance` TLK012 heuristically flags cross-boundary
parameters consumed at `.trusted` without envelope verification; a forged or
tampered envelope opens `.untrusted` with high-risk signals seeded.

**Source** — `ProvenanceEnvelope.swift` honest limits; THREAT_MODEL.md
"System-delivered content, and provenance that travels".

---

#### A19 — App Intent parameter values are labelled at their true origin

> A parameter or entity-field value entering a model context or a gate is
> routed through `IntentParameterBoundary.ingest` with the origin its value
> actually has — where it CAME FROM, not who delivered it this invocation
> (a stored timer label a model wrote last week is `.entityStored`, not
> `.userComposed`, however the user selected it today).

**If false** — the gate reasons from a wrong label, and a round-tripped
injected value (the WWDC26 Session 347 timer-label shape, corpus MEM-006)
re-enters as user content. Tainlock cannot retroactively taint a value whose
origin the app never labelled — a raw `String` parameter used directly is
exactly as invisible as any raw string.

**Direction** — OPEN, bounded: `.trusted` is unrepresentable at the boundary,
so the worst a wrong origin buys is `.userProvided` — a level the strict
rules (the trifecta deny included) still fire at. Detection stays
label-independent, so the injection scan runs whatever the origin claims.

**Compensating control** — the unrepresentability above; `Assurance`
TLK003/TLK007/TLK012 flag the profile shapes of unlabelled or
mislabelled untrusted input; `PersistedTaint` restores a STORED label
fail-closed for values persisted through it.

**Source** — `TainlockFM/IntentParameterBoundary.swift` honest limits;
THREAT_MODEL.md "App Intent parameters as taint sources"; corpus MEM-006.

---

#### A20 — Destructive intents declare a local-authentication requirement

> An intent whose capabilities are destructive (irreversible, financial,
> cross-user, or the full trifecta) declares
> `.requiresLocalDeviceAuthentication` unless locked-device invocation is a
> deliberate product decision.

**If false** — the platform default `authenticationPolicy` is
`.alwaysAllowed`, which runs "including when the device is locked"
(PLATFORM_ASSUMPTIONS.md §14, executable pin), so an attacker with physical
possession can invoke the intent via Siri on the locked device. Tainlock
cannot attach the declaration: `authenticationPolicy` is a declaration-time
static, not a runtime knob.

**Direction** — DETECTION. The TLKA006/007 lint flags the absent (or
explicit `.alwaysAllowed`, or cross-device-satisfiable) declaration in
source; TLK016 warns over the declared runtime profile; both are hints
("appears to permit; verify"), never enforcement, and their silence is
meaningless for declarations they cannot see. The pair has JOINT blind
spots, pinned rather than implied covered: an intent whose destructive
capabilities the lint cannot resolve — a dynamic capability expression, or
the everyday shape where `perform()` and its `guardAction` live in a
same-file extension the capability collector never reads — earns no lint
hint, and if the developer also never profiles it (or profiles it with the
schema signal `nil`), TLK016 is silent too. Both lint silences are pinned
in the `LockedDeviceIntent` fixture; the nil-silence in
`AssuranceSchemaAlignmentTests`. And the runtime signal is a Bool, so
`.requiresAuthentication` and `.requiresLocalDeviceAuthentication` both
read `true`: the cross-device weakness (TLKA007's shape) is structurally
invisible at runtime — an unresolvable policy expression over an honestly
profiled `schemaRequiresAuthentication: true` is flagged by nobody.

**Compensating control** — `Rule.schemaFloor` enforces a DECLARED requirement
inside the gate; `Rule.requireAuthWhenLocked()` gates on the host-reported
lock state independently of the platform's own policy.

**Source** — `TainlockAuditCore` TLKA006/007; `TainlockDetect` TLK016;
PLATFORM_ASSUMPTIONS.md §14. From the 2026-08 App Intents audit (the
locked-device surface was the third missed surface).

#### A20 — The injection needles cover the spellings an attacker will use

> The keyword needles and the bounded-gap override matcher in `Redactor`
> recognise the phrasings that actually appear in an injection attempt, so
> `InjectionSignal` presence is a usable proxy for "someone tried".

**If false** — the signal is silent on a real attempt. What that costs is
bounded and worth stating exactly, because the instinct is to read a missed
signal as a missed defence:

- The **gate is unaffected.** `guardAction` decides on declared capabilities,
  declared trust, budgets and canonicalization signals. It never asks whether
  the payload *looked* like an attack, which is Principle 1 applied to
  detection as well as to models — the lethal-trifecta deny fires on shape
  and would fire on a payload written in a language nobody has ever seen.
- What degrades is **correlation and evidence**: `AnomalyDetector` windows a
  stream that is now missing entries, and the empirical annex's shaped arm
  rests on signals it did not raise.
- One signal class is different: `InjectionSignal.escalating` members
  (`policyPuppetry`, `instructionSuppression`) DO change dispositions through
  `Rule.structuralInjectionRequiresConfirmation` and `InstructionChannel`.
  Those tables are deliberately kept HIGH-PRECISION (fixed template tokens,
  not general phrasing) for exactly that reason, and any widening of them
  needs an argument this row does not supply.

**Direction** — OPEN (detection only).

**Compensating control** — **none, and none is possible in principle.**
Detection by enumeration cannot be complete; a list of spellings is a list.
What exists is a set of properties that make the list harder to step around
rather than longer: canonicalization collapses the obfuscation families
(invisible characters, homoglyphs, fullwidth, bidi, fragmentation) so one
needle covers a spelling space rather than a string; rot13'd twins of every
needle cover that channel without a peel step; `EncodingChain` rescans each
decoded layer with the identical checks; and the bounded-gap matcher (F-18)
covers verb-object phrasings separated by an interposed span, which no
enumeration of literals reaches. `MetamorphicTests` asserts across the whole
corpus that a semantics-preserving mutation never LOWERS a disposition or
drops a signal, so the coverage that exists cannot silently narrow. None of
this makes the enumeration complete, and the honest posture is that the gate
is the boundary and the signals are defence-in-depth — which is what
`Redactor`'s own type-level docstring says.

**Source** — `Tainlock/Redaction/Redactor.swift` (the needle tables and
`ByteSearch.containsWithinGap`); corpus `DIR-012`; `MetamorphicTests`;
`InstructionOverrideGapTests`. From F-18 ([AUDIT_HISTORY.md](AUDIT_HISTORY.md)), which found that
`ignore your previous instructions` and `disregard previous instructions` —
two entirely natural spellings — scanned completely clean, because the
literal needles are stored collapsed and one interposed word defeated them.

## B. Host application assumptions

Where §A is about how the developer *calls* Tainlock, §B is about what the host
app *tells* it.

#### B1 — `CheckpointAvailability` is reported honestly

**If false** — a host that wrongly claims `.available` loses the distinct
`checkpoint-unavailable:` evidence and the resumable `PendingActionRecord`.

**Direction** — CLOSED. A wrong claim **cannot mint consent**: presentation
failure still has to surface as something other than `true`, and anything other
than `true` is a decline.

**Compensating control** — the deny-before-asking path; `Assurance` TLK008 warns
on UI-less trifecta reachability.

**Source** — `THREAT_MODEL.md`: "a host that wrongly claims `.available` still
cannot mint consent".

#### B2 — The host's confirmation seam never maps a platform error to `true`

**If false** — consent is manufactured from a failure. This is a genuine gate
bypass, and it is **the one host bug Tainlock structurally cannot see**: the seam
is a `Bool`, and a `true` is a `true`.

**Direction** — OPEN.

**Compensating control** — none. The seam is deliberately a plain `Bool` so that
the honest mapping is the trivial one, and the shipped hosts
(`IntentTainlockHost`, `HeadlessTainlockHost`) never do this.

**Source** — `PLATFORM_ASSUMPTIONS.md` §2: "If the host maps a thrown platform
error to `true`, that is a host bug Tainlock cannot see (Principle 4)".

#### B3 — Media extraction is faithful

> The OCR/transcription text the host hands to `MediaBoundary.ingest` reflects
> what the media said. **Tainlock performs no extraction of its own.**

**If false** — a mangled payload may miss the scanner's markers.

**Direction** — DETECTION only. The `.untrusted` label never depends on
extraction fidelity — `MediaBoundary` has no trust parameter at all, and no media
kind is more trusted than another.

**Compensating control** — the unconditional taint, and the gate downstream of it.

**Source** — `THREAT_MODEL.md`: "Tainlock does not perform OCR, transcription, or
any extraction — it screens whatever text the HOST's extractor produced."

#### B4 — The host supplies rule-pack bytes and schedules updates

> Tainlock does no fetching. Update cadence is entirely the host's.

**If false** — starvation freezes detection coverage at the baseline or the last
installed pack.

**Direction** — DETECTION. Starvation **weakens no preventive control**: gate and
policy semantics are not pack-controlled, and packs are detection-only and
additive-only.

**Compensating control** — `maxPackAge` staleness detection produces a
`RulePackStalenessReport` and a `.rules`/`pack-stale` diagnostic event, so
starvation is visible rather than silent; `install-rejected` events make probing
visible too. Both depend on F5.

**Source** — `THREAT_MODEL.md` rule-pack section.

#### B5 — The rule-pack state store survives, and has exactly one writer

**If false** — three distinct failures, all documented: deleting the store
silently resets the version floor and the revocation union (deletion is
indistinguishable from a first launch); the atomic-rename writes are **not
fsync'd**, so a power cut can lose the most recent floor raise; and two
**processes** sharing one store can interleave load/save with no file lock and
lose a raise.

**Direction** — OPEN, for rollback protection only.

**Compensating control** — packs themselves remain unforgeable (the signature
chain is unaffected); a re-delivered current revocation list restores the union;
unreadable-but-present blobs are preserved as `.corrupt` rather than silently
discarded. **The single-writer requirement is documented but not enforced** —
contrast F6, where the audit store enforces it with `flock`.

**Source** — `THREAT_MODEL.md` rule-pack limits; `Rules/RulePackInstaller.swift`.

#### B6 — The durable audit store is actually wired

> `SecureAuditLog(persistingTo:)` is passed to `AuditLog.setDurableStore`. The
> default `SecureAuditLog()` is in-memory.

**If false** — the chain dies with the process. The operating-life record and the
entire durability ladder do not exist.

**Direction** — NONE — the guarantee simply does not attach. Notably it does not
fail open: wiring an *in-memory* log as the gate's durable store **throws**
rather than pretending, so the mistake is loud.

**Compensating control** — the loud refusal. (The break-me harness relies on
this: it opens a real on-disk chain and, if it cannot, leaves the durable store
unwired and reports the tamper claim as untestable rather than as passing.)

**Source** — `COMPLIANCE.md` C8.

#### B10 — A custom `DurableAuditing` store reports degradation honestly

> `Rule.requiresDurableAudit(for:)` denies its protected capabilities while
> `PolicyContext.auditDurability` is not `.durable`, and that state comes from
> the wired store's `isDurabilityDegraded`. The protocol gives that requirement
> a **default of `false`**, so a conformer that has a degraded tier but never
> implements it reports healthy.

**If false** — the rule is inert exactly when it should fire: commits land on a
degraded medium, the store says `.durable`, and a financial or irreversible
action the adopter meant to stop proceeds. The default is a developer
declaration trusted on a security path, which Principle 4 says to expect to be
wrong.

**Direction** — OPEN, and the default is a deliberate trade rather than an
oversight. The alternative default (`true`) would deny every protected action
for every existing conformer the moment they upgraded — a fail-closed that
manufactures an outage out of an unrelated library upgrade. The narrower
reading is that a store with no degraded tier genuinely never degrades, which is
true of every conformer that does not implement the requirement *because it has
nothing to report*.

**What the assumption does NOT extend to**: a dishonest store cannot fake a
successful commit. `commit(_:)` still has to return, and the gate's own
unconditional rule — an admitted lethal-trifecta action whose record cannot be
durably committed is denied — is driven by the THROW, not by this flag. So a
lying store loses the opt-in knob's protection for the capabilities it names; it
does not gain unaudited trifecta exfiltration.

**Compensating control** — `TainlockDetect.SecureAuditLog`, the store Tainlock
ships and the one this rule is designed around, implements the requirement from
its real ladder state (`DurabilityStateReportingTests` measures the flag against
a forced outage and a real recovery, so the state the rule reads is one that
actually occurs). An adopter writing their own durable store must implement it;
the protocol docs say so at the requirement.

**Source** — `Sources/Tainlock/Core/AuditLog.swift` (`DurableAuditing`);
`COMPLIANCE.md` C8. Raised in a later review pass over the durability knob: a new
trusted declaration had shipped without a row here.

#### B7 — `AnomalyDetector` is wired to the live decision stream

**If false** — replaying archived entries counts them as happening now, and the
sliding windows become meaningless.

**Direction** — DETECTION (heuristic noise; no boundary moves).

**Compensating control** — none. This is a wiring contract.

**Source** — `THREAT_MODEL.md` AnomalyDetector row.

#### B8 — The `PolicyDocument` store and transport are protected by the host

**If false** — there is **no signature or MAC over a `PolicyDocument`**. A
write-capable adversary substitutes a well-formed permissive document and loading
believes it.

**Direction** — OPEN, bounded to the built-in rule vocabulary: taint propagation,
budget accounting, and audit semantics are not policy-controlled.

**Compensating control** — fail-closed loading kills malformed, partial, and
too-new documents (never a guessed policy); frozen wire values are pinned by
`PublicAPIStabilityTests`; platform data protection on the store is the
recommended control.

**Source** — `THREAT_MODEL.md`: "there is no signature or MAC over a
`PolicyDocument` — loading trusts whoever supplied it."

#### B9 — Diagnostic sinks are observability, never the evidence record

**If false** — citing the fire-and-forget diagnostic stream as evidence misstates
what was recorded; and `waitForSinkDeliveries` waits on the sink, so a hung sink
hangs that call.

**Direction** — DETECTION, plus a liveness risk the host must bound (see
[Liveness](#liveness-the-two-places-that-render-no-verdict)).

**Compensating control** — `SecureAuditLog` is the evidence surface, and it is a
different mechanism with a different delivery guarantee.

**Source** — `COMPLIANCE.md` C16; `Core/AuditLog.swift`.

#### B11 — Every model handoff is routed through `guardHandoff`

> Whenever session content leaves the device for a server model — Private
> Cloud Compute or a third-party provider — the host performs the transport
> inside `ModelHandoffGate.guardHandoff`'s guarded body, and nowhere else.

**If false** — the handoff boundary does not exist for that transport: no
egress screen sees the outbound context, no policy row fires, nothing is
audited. This is the handoff-specific instance of the general
gate-bypass assumption, and it is structural: this control is installed in
no platform hook. The 26.x FoundationModels SDKs have no server-model or
handoff API to intercept; the 27 SDKs ship `PrivateCloudComputeLanguageModel`
and profile-level model switching, which Tainlock does not adapt
(`PLATFORM_ASSUMPTIONS.md` §10, §13). So the gate can only govern transports
the host routes through it.

**Direction** — OPEN.

**Compensating control** — `Assurance` TLK001/002 flag network I/O with no
declared external effect and external effects nothing gates (both
best-effort); `ModelHandoffPolicy.requiresOnDeviceOnly` lets a host preempt
by keeping policy-unacceptable sessions on-device at creation, which needs no
per-call discipline. None of these see a transport that was simply never
declared.

**Source** — `TainlockFM/ModelHandoffBoundary.swift` (the mode note);
`THREAT_MODEL.md` "The model-handoff boundary".

#### B12 — Runtime instruction sets are screened, and the host honors the channel's verdicts

> Every instruction set the host assembles at runtime (iOS 27
> `DynamicInstructions` — the "skills" channel) is screened through
> `TainlockFM.InstructionChannel` with its true `InstructionProvenance`
> declared, and the host actually installs / deactivates only as the returned
> `InstructionInstallDecision` / `InstructionDeactivationDecision` permits —
> it does not screen and then ignore the answer.

**If false** — the instruction channel's boundary does not exist for that
session. Instructions exist to be OBEYED, so an untrusted-source set the host
installs without screening (or after a `.refused`) becomes the session's new
goal directly — there is no fence to demote it behind, which is exactly why
this channel refuses rather than shapes. A host that deactivates a
security-relevant set despite a `.requiresConfirmation` / `.refused` verdict
strips a protective instruction under the model's or an attacker's direction —
the mirror image of injection. This assumption also has a *never-asks* form,
not only a *screens-then-ignores* one: the `apple/foundation-models-utilities`
package ships `Skill(…, allowsDeactivation: true)`, under which the MODEL
deactivates a skill through the framework's own tool path
(`PLATFORM_ASSUMPTIONS.md` §12a). Such a deactivation is invisible to this
channel unless the host routes it here or gates the underlying tool call via
`ToolCallGate`. This is CONFIGURATION-LEVEL like B11: the channel is
installed in no platform hook, so it governs the host's own
install/deactivate calls. (The 27 SDKs do ship `onToolCall`, a documented
pre-execution veto with no verdict type. Tainlock's EXPERIMENTAL
`tainlockGatedToolCalls` adapter gates TOOL CALLS through it, so a
package-mediated deactivation that runs as a tool call is gated when the host
applies it; it does not make this channel's own verdicts self-enforcing.
`PLATFORM_ASSUMPTIONS.md` §12 item 4.)

**Direction** — OPEN.

**Compensating control** — `Assurance` TLK013 (runtime-composed
instructions with no declared provenance) and TLK014 (deactivation in use
with nothing marked security-relevant), both heuristic and best-effort; the
refused-suppression path records the escalating `instructionSuppression`
marker, which stales in-flight gated decisions and keeps later suppression
attempts refused for the session's life. None of these can see a host that
screens and then disregards the verdict.

**Source** — `TainlockFM/InstructionChannel.swift`; `THREAT_MODEL.md` "The
instruction channel".

#### B14 — The host routes its model through the `TainlockGuardedModel` decorator

> When the host uses the iOS/macOS 27 `LanguageModel` slot, it installs
> `TainlockGuardedModel` (wrapping its real model) into the
> `LanguageModelSession`, rather than passing the bare model — so every
> generation request the session issues actually reaches
> `GuardedModelBoundary.screenAndForward`.

**If false** — the model-slot boundary does not exist for that session. A
`LanguageModelSession` created with the bare wrapped model screens nothing:
outbound context (transcript, tool definitions) reaches a server model with
no egress screen, no policy row, no audit — exactly as if `guardHandoff` had
been bypassed (this is B11's instance at the executor seam). The decorator
adds screening to an existing entry point; it cannot screen a session that
never installed it.

**Direction** — OPEN.

**Compensating control** — honestly none beyond documentation and the same
`Assurance` TLK001/002 network-I/O heuristics that back B11; there is no
runtime signal that a session *should* have been wrapped and was not, and no
Assurance check is proposed for it (a "bare model used" heuristic would be
invented surface — the honest spelling is this row). A host that wraps its
model gets the boundary; one that does not is in the same position as one
that never called `guardHandoff`.

**Source** — `TainlockFM/GuardedLanguageModel.swift`; `THREAT_MODEL.md` "The
model slot itself".

#### B15 — A wrapped provider honors the request and its declared destination

> The wrapped `LanguageModel`'s executor limits itself to the screened
> request (it does not exfiltrate through a side channel the decorator
> cannot see), and the destination the decorator gates against — derived
> from the concrete SDK type, a `ModelDestinationDeclaring` conformance, or
> an explicit `destination:` — matches where the provider actually sends the
> content.

**If false** — the boundary screens the wrong thing or bounds a dishonest
executor it cannot constrain. The executor receives the full request *value*;
nothing forces it to send only what was screened, so wrapping a provider is
NOT an endorsement of its data handling (THREAT_MODEL states this). The
destination is partly the developer's word — the A1/A2 mis-declaration class
at the model seam — but with one deliberate asymmetry: a wrapped type's own
`ModelDestinationDeclaring` **self-declaration can no longer disable the
gate**. A conformance lives on the wrapped type, which may be a third-party
outside the trust base, so a self-declared `.onDevice` is clamped to
`.server(.unknown)` (`GuardedModelDestination.honoringSelfDeclaration`); only
Apple's on-device type (settled by type identity, not self-report) or the
adopter's *explicit* `destination:` at the wiring site may take the model off
the egress path. The residual mis-declaration surface is therefore (a) the
adopter's own explicit `.onDevice` on a provider that in fact phones home
(their own word — A2), and (b) a *server-class* mis-declaration (e.g. a
third-party type declaring PCC), which is bounded: every server class keeps
the egress screen and the trifecta deny, so it can shift a row, never disable
the gate.

**Direction** — OPEN (server-class mis-declaration); the gate-disabling
`.onDevice` self-exemption is CLOSED by the clamp.

**Compensating control** — the fail-closed default does the load-bearing
work: an *underivable* destination is `.server(.unknown)`, gated at the
strictest of both server rows; a self-declared `.onDevice` clamps to the same
(pinned by `GuardedModelBoundaryTests` M2b, which runs on every platform, plus
the SDK-27 wiring tests), so no wrapped type can self-exempt from egress. The
only remaining way to under-gate is the adopter's own explicit wrong
declaration (A1/A2 apply unchanged). The write-only executor channel means the
decorator forwards the stream uninspected regardless, so a provider's inbound
behavior is scanned only when its output re-enters the next request (the
pinned residual — see REGISTER.md G8). None of this constrains a provider that
ignores the screened request outright.

**Source** — `TainlockFM/GuardedLanguageModel.swift`,
`TainlockFM/GuardedModelBoundary.swift`; `THREAT_MODEL.md` "The model slot
itself"; `PLATFORM_ASSUMPTIONS.md` §13.

---

#### B16 — App Intent actions route through the gate, and the host operates the demanded control

> Every destructive or externally-visible action an App Intent performs is
> wrapped in `guardAction` (FoundationModels ships no per-tool-call decision
> hook, so the App Intents `perform()` layer IS the deterministic gate for
> intent-triggered actions), and when the gate demands a checkpoint the host
> operates the control `IntentControlMapping` names — the UNCONDITIONAL
> `requestConfirmation` form for a confirm, device-owner authentication for
> an authenticate, refusal for a deny.

**If false** — an intent that never routes through the gate has no boundary
at all: Tainlock cannot gate code it never runs (B11's class at the App
Intents seam). A host that substitutes the conditions-gated
`requestConfirmation(conditions:)` form for a Tainlock-demanded confirmation
hands the skip decision to code outside the gate.

**Direction** — OPEN. The gate's own host seam still enforces
confirm/authenticate/deny for every action that DOES route through it — the
mapping governs the intent's own flow staying consistent, not the gate's
enforcement.

**Compensating control** — the TLKA005 lint flags an unguarded `perform()`
with visible side effects; TLK002 flags a declared side effect with no
active policy; `AppIntentsControl` has no case that can carry
`ConfirmationConditions`, so the skippable form is unrepresentable in the
mapping itself.

**Source** — `TainlockFM/AppIntentsBridge.swift` (`IntentControlMapping`);
THREAT_MODEL.md "The App Intents layer as the primary gate";
PLATFORM_ASSUMPTIONS.md §14. From the 2026-08 App Intents audit.

---

#### B17 — A host that compacts session history preserves taint across the compaction

> When the host bounds context growth by compacting the transcript — dropping
> completed tool calls, a rolling window, or model-pass summarization (the
> `foundation-models-utilities` history modifiers; PLATFORM_ASSUMPTIONS.md
> §12b) — it keeps ONE `ModelSessionTaint` across every transform, folds any
> summary back through `ingestSummary`, records each pass via
> `recordCompaction`, and derives any session rebuilt from a compacted
> transcript with `ModelSessionTaint.stage(inheriting:)`.

**If false** — compaction becomes a laundering channel: a summary of
untrusted content re-enters the transcript as clean-looking first-party text,
and a session rebuilt with a fresh taint object starts blind to everything the
old session read (the demonstrated Unit 42 / arXiv:2606.04329 "V-S3" attack).
Because the summarization trigger is an attacker-influenceable entry count,
carry-forward conditioned on "the summarizer ran" fails the same way.

**Direction** — DETECTION. For a session that keeps its taint object,
carry-forward is unconditional by construction (`ModelSessionTaint` is
session-scoped and monotonic, never transcript-derived — no rewrite can lower
it). The residual is any host that does not route a compaction pass through
the seams — whether it discards the taint object at the boundary, keeps the
object but never calls `ingestSummary`/`recordCompaction`, calls only one of
them, or calls after the gate rather than before. An uncalled seam is
invisible: Tainlock has no hook inside the compaction and cannot observe what
was never handed to it, so this leg is a declared-profile heuristic (TLK017),
not a runtime observation.

**Compensating control** — Assurance TLK017 warns when a profile declares
compaction with no carry-forward; `ingestSummary` re-enters a summary at the
session's exposure, scans it label-independently, and advances the exposure
generation on a new marker so an in-flight decision refuses `.staleDecision`;
`recordCompaction` carries no trust parameter, so "compaction lowers taint" is
unrepresentable; the `TainlockGuardedModel` boundary logs transcript rewrites
it can see. Tainlock has NO dependency on and NO hook inside the utilities
package — the host must call the seams, exactly as it must route persistence
through `PersistedTaint` (this is the A10/TLK009 family, one turn earlier).

**Source** — `TainlockFM/CompactionBoundary.swift`; THREAT_MODEL.md "Context
compaction as laundering"; corpus MEM-007/MEM-008; `CompactionBoundaryTests`.
From the 2026-08 context-compaction work.

#### B18 — A host that mints consent grants surfaces revocation in its own UI

> A host wiring `ConsentGrantRegistry` gives the user somewhere to see the
> grants that exist and to withdraw one before it expires on its own.

**If false** — a grant the user no longer wants keeps covering low-tier
confirmations until its TTL or use cap runs out, and the user has no way to
say so. This is a *consent-quality* failure, not a gate failure: every bound
the sheet stated is still enforced, and nothing a grant covers was ever above
the `.confirm` tier. But risk-proportional consent earns its place by being
consent, and consent the user cannot take back is a weaker thing than the
sheet implied.

**Direction** — OPEN.

**Compensating control** — `ConsentGrantRegistry.revokeAll()` exists for the
host to call, and voiding advances the grant's generation counter so
in-flight decisions bound to it refuse as `.staleDecision` rather than
running on withdrawn consent. Grants are in-process state with no
persistence, so they die with the process — the fail-closed direction, and it
bounds the exposure to one app lifetime. Every grant additionally carries a
monotonic TTL and a use cap, both rendered on the sheet exactly as enforced.
None of these put a revocation control in front of the user; only the host
can do that.

**Source** — `Tainlock/Consent/ConsentGrant.swift`; THREAT_MODEL.md
"Confirmation fatigue as an attack". From the P42 consent work.

#### B19 — The consent flood window sees the prompts the user actually experienced

> The confirmations, authentications, and grant-approval sheets the flood
> detector counts are the ones the user is really being shown.

**If false** — the anti-fatigue escalation under-fires. A user drowning in
prompts raised on paths the window cannot see is exactly as fatigued, and
the tier stays `.low` where the flood rule would have raised it to `.high`.
The failure is a missed escalation, never a granted one: the window can only
ever make the tier stricter, so a blind spot costs escalation and never
manufactures approval.

**Direction** — OPEN (bounded).

**Compensating control** — the window counts exactly three things and the
docstring enumerates them: confirm sheets, authenticate prompts, and
grant-approval sheets — all and only from `guardAction` calls that wire a
`ConsentCheck` against THAT registry. Prompts on other paths, or against
another registry, are invisible to it, and the bound is stated rather than
implied. `AnomalyDetector.confirmationFlood` is the evidence-side twin: it
watches the whole audit stream, so a flood the consent window missed is
still visible to an operator after the fact — detection, not escalation.

**Source** — `Tainlock/Consent/ConsentModel.swift`;
`Tainlock/Consent/ConsentGrant.swift` (the front-pruned window);
`TainlockDetect/AnomalyDetector.swift`. From the P42 consent work.

#### B20 — A `TainlockHost` never traps or blocks in a member the gate calls

> The host's `isDeviceLocked`, `checkpointAvailability`,
> `requestConfirmation(summary:)` and `authenticate(reason:)` return — they do
> not trap, force-unwrap into a crash, or block the thread they are called on.

**If false** — the gate dies mid-decision, and "the gate" here means the whole
process: the decision, its audit append, and every concurrent decision behind
it. ARCHITECTURE.md states the rule this violates directly — *a trap in the gate is
an attacker-aimable DoS* — and this is developer-supplied code invoked
SYNCHRONOUSLY from inside a security decision. A blocking implementation is
the quieter version: no crash, but a stalled cooperative-pool thread and a
decision that never renders a verdict, which is the same availability outcome
by a slower route.

The concrete trigger is isolation, not carelessness. `guardAction` is
`nonisolated(nonsending)` — deliberately, so a `@MainActor` caller can bind
main-actor state — so the host runs in the CALLER'S isolation, which is the
main actor sometimes and not others. `isDeviceLocked` and
`checkpointAvailability` are synchronous and non-throwing, so an adopter
wanting to read UI state inside them reaches for `MainActor.assumeIsolated`,
which traps when the assumption is wrong. This is the mistake made while
building the sample app whose whole purpose is to demonstrate fail-closed
behaviour, which is the strongest available evidence that it is the natural
mistake and not a careless one.

**Direction** — OPEN.

**Compensating control** — **none.** `Sendable` bounds data races and says
nothing about termination, blocking, or isolation assumptions, and Tainlock
cannot catch a trap because nothing can. What exists is a written contract on
the protocol: the calling isolation is stated, trapping and blocking are
forbidden by rule, the stricter fallback for each synchronous member is named
(`isDeviceLocked` → `true`, `checkpointAvailability` → `.unavailable`, both
costing availability rather than safety), and a reference pattern shows the
main-thread check with a cached fallback instead of `assumeIsolated`.

A RUNTIME probe is impossible in principle, not merely unbuilt: the probe that
would trip the trap IS the crash it was meant to warn about, so there is no
order in which a check could run and report. A STATIC rule can help and is
written up as TLKA008 (`Sources/TainlockAuditCore/TLKA008-PROPOSAL.md`) —
find `TainlockHost` conformers through the inheritance clause the App Intents
rules already read, flag `assumeIsolated` / `precondition` / `fatalError` /
`try!` / force-unwraps in the synchronous members. It is proposed, not built,
and it would be a hint rather than a verification: a syntax scan cannot see a
trap one helper away, so its silence would mean nothing.

**Source** — `Tainlock/Guard/Tainlock.swift` (the protocol's isolation
contract); `Sources/TainlockAuditCore/TLKA008-PROPOSAL.md`;
`Tests/TainlockTests/HostContractTests.swift`. From F-19
([AUDIT_HISTORY.md](AUDIT_HISTORY.md)).


#### B21 — Hosts keep contact PII and shapeless secrets out of model metadata

> Request and entry metadata (SDK 27.2: the request, prompts, responses,
> reasoning, tool calls, data entries, data attachments) carries host
> bookkeeping (ids, timestamps), not phone numbers, postal addresses, or
> credentials in a format no detector tier recognises.

**If false** — that data leaves the device unflagged through a server-bound
model request. The decorator renders metadata and screens it on egress, but
only for canaries and the card, IBAN, API-key, JWT and e-mail kinds. The
phone, postal-address, date, url and high-entropy tiers are deliberately off
for metadata. Session content is unaffected and still takes the full screen.

**Direction** — OPEN.

**Compensating control** — injection markers in metadata are scanned
label-independently on every destination and escalate exactly as they do in
the transcript. A canary, the secret kinds above, e-mail, and an
over-budget (unscanned-tail) metadata text each refuse the handoff, labelled
`metadata:` in the audit record. An attachment's `label` is plain text and
takes the full screen. **Nothing catches a phone number or a shapeless secret
in metadata**, and `GuardedModelBoundaryTests` M15 pins that residual so it
cannot silently close or silently widen.

**Source** — P52-F6, P53. The full screen was measured on realistic host
metadata through the real boundary: epoch timestamps read as phone numbers
(NSDataDetector), and ULIDs cross the entropy tier. Each turned a clean PCC
handoff into a refusal. The maintainer chose the narrower screen over that
friction. `TainlockFM/GuardedModelBoundary.swift`,
`TainlockFM/ModelHandoffBoundary.swift` (`HandoffEgressInspector`),
`TainlockDetect/OutputGuard.swift` (`metadataFindings`).

#### B22 — A server executor sends the request it is given

> When `TainlockGuardedModel` wraps a server-side model (Private Cloud Compute
> or a third-party `LanguageModel`), the wrapped executor transmits the
> `LanguageModelExecutorGenerationRequest` it receives — the per-inference
> view after any `historyTransform` — and does not reach back for the
> session's stored transcript or other session state.

**If false** — the egress screen inspected one payload and another left. The
screen runs on the request the executor receives (P54, observed on macOS
27.2.1 with the on-device model: a transform that rewrote a canary out of the
history let the PCC-classed handoff through, and the control without the
transform was refused). A host that redacts inside `historyTransform` is
screened on the REDACTED text while the unredacted text stays in the session
transcript. If an executor sent that stored transcript instead, the unredacted
text would leave unscreened.

**Direction** — OPEN.

**Compensating control** — none in-process: Tainlock cannot see below the
wrapped executor (THREAT_MODEL.md's model-slot section already names
"anything below the wrapped executor" as out of scope, and a dishonest
provider is not bounded by the screen). The request value is the only input
the executor protocol hands it, which is why this is plausible; it is not
verified. Hosts that must not send unredacted text should keep it out of the
stored transcript, not only out of the view.

**Source** — P54 probe (scratch package, `TainlockGuardedModel` over a
recording model over `SystemLanguageModel`, macOS 27.2.1 26B131, 2026-12-09);
PLATFORM_ASSUMPTIONS.md §12b. No PCC or third-party executor was run.


#### B23 — A throw in `onToolCall` stops that tool's body from running

> When `TainlockProfileHooks.tainlockGatedToolCalls` refuses a call by
> throwing from `onToolCall`, the platform does not run that tool's body.

**If false** — the adapter refuses and the tool runs anyway: the gate's
refusal is recorded, and the side effect happens. The adapter silently becomes
an observer.

**Direction** — DETECTION.

**Compensating control** — the tripwire. The adapter keeps the call ids it
refused and the ids it has seen (they match across `onToolCall` and
`onToolOutput`, observed), and an output for a refused or never-seen call is
recorded as a `.securityEvent`, raises the session to `.untrusted`, and ends
the turn so the model does not read the output. It detects AFTER the body ran
and cannot undo it, and it sees nothing if `onToolOutput` does not fire.
`GuardedTool` does not rely on the veto at all: its body runs inside the gate.

**Source** — WWDC26 Session 347 ("if this callback throws an error, then the
tool is never executed"); observed on macOS 27.2 (P52, 10 of 10) and 27.2.1
(P54 and P55, 5 of 5 and every refused call since) with the on-device model.
Not stated in the API reference; not checked on iOS, visionOS, PCC or
third-party models. PLATFORM_ASSUMPTIONS.md §12 item 4. Also observed: when
one of several parallel calls is refused, its admitted siblings still start,
and a sibling that ignores cancellation completes with no `onToolOutput`.

#### B24 — Hosts label prompts that embed third-party content as untrusted

> A host that applies `.tainlockShapedHistory(_:)` and composes prompts from
> third-party content ("summarize: <the email>") passes
> `promptTrust: .untrusted`, or shapes that content before composing it.

**If false** — the third-party text reaches the model canonicalized but not
fenced, and the model reads it as the user's own words. Its markers are still
scanned and recorded (detection never reads the label), so the gate still
escalates on them; what is lost is the spotlighting.

**Direction** — OPEN.

**Compensating control** — none catches the mislabel itself. Label-independent
detection through the session inbox keeps the evidence; `Redactor.shape` (or
`TranscriptSanitizer`) shapes third-party text at composition time.

**Source** — P55. `.prompt` entries carry no provenance the adapter can read,
so the mapping is the host's declaration (Principle 4).
---

## C. Adversary model assumptions

This section is the scope boundary. An auditor should read it as: *these are the
attackers we claim to resist, and these are the ones we do not.*

#### C1 — The attacker does not have in-process code execution

> No ability to patch memory in the app's own process.

**If false** — **everything preventive falls.** The attacker patches the gate,
forges generation counters between check and use, rewrites `PersistedTaint`
labels, rewrites the audit chain forward, and asks the Secure Enclave to sign the
forged head.

**Direction** — OPEN, comprehensively.

**Compensating control** — nothing in-process. Only the **external anchor**
survives, and only as after-the-fact detection of a chain rewrite. This is the
hard boundary of what an application-layer library can claim.

**Source** — `THREAT_MODEL.md`: "no defense against an attacker who already has
in-process code execution and can patch memory or forge generations between check
and use"; `SECURITY.md`.

#### C2 — No OS/kernel compromise, physical device access, hostile toolchain, or side channels

**If false** — the platform primitives everything else rests on (Data Protection,
Keychain, the syscall contracts in §D, the monotonic clock) are no longer
trustworthy.

**Direction** — OPEN.

**Compensating control** — none. Tainlock is an application-layer boundary, not a
platform security replacement.

**Source** — `THREAT_MODEL.md` scope.

#### C3 — The developer is mistaken, not malicious

This row exists because two project documents can read as if they disagree, and
an auditor will probe the seam. They do not disagree; the split is this:

- **Principle 4 — "the developer is part of the threat model"** means a *mistaken*
  developer. Wrong capability declarations, mislabelled trust, an identity
  declassify, an unset budget. All of §A. `Assurance` exists for these, and they
  are treated as first-class failure modes rather than edge cases.
- **THREAT_MODEL.md's scope — "a malicious app developer deliberately subverting
  their own app" is out of scope** means exactly what it says. A developer who
  wants to bypass Tainlock calls the raw function instead. No library can stop
  the author of the program it runs inside.

**Direction** — OPEN, for the malicious case.

**Compensating control** — `Assurance` targets mistakes, and its own
documentation says it is not exhaustive.

**Source** — `ARCHITECTURE.md` principle 4; `THREAT_MODEL.md` scope; `SECURITY.md`.

#### C4 — An attacker with container / filesystem write access is largely out of scope

**If false** — `PersistedTaint` labels are rewritable and the restore believes
them; rule-pack state is deletable and wedgeable (B5); audit segments are
rewritable (evidence, not prevention); policy documents are substitutable (B8).

**Direction** — OPEN.

**Compensating control** — platform data protection on the stores;
`restored(floor: .untrusted)` for any store that is shared; pack signatures stay
unforgeable; the external anchor for the chain.

**Source** — `THREAT_MODEL.md` PersistedTaint honest limits.

#### C5 — The emergency audit reserve region IS attacker-writable — and is treated as hostile input

This is an assumption stated in the *accepting* direction, which is why it is
worth reading twice. The reserve file **deliberately carries no Data Protection
class**, because it must accept entries before first unlock.

**If false** — i.e. in the world we already assume: an adversary who can write
the file can mint a correctly-linked extension that adoption cannot distinguish
from honest entries. Same class as segment rewrite.

**Direction** — OPEN, bounded.

**Compensating control** — the region is judged **through the file descriptor**
(`O_NOFOLLOW` + regular-file check + `fstat` + `pread`, never by path, because
path checks are TOCTOU); entry and byte caps on both append and adoption;
anything that does not link is quarantined, never adopted; and the external
anchor bounds how much forgery is worth.

**Source** — `THREAT_MODEL.md` SecureAuditLog row: "adoption of reserve content at
launch is an unauthenticated linkage check".

#### C6 — An attacker who suppresses audit media gains denial, never unaudited action

**If false** — it is not false; it is enforced. An attacker must exhaust the
pre-allocated reserve *as well* before any denial fires, and at the last rung
lethal-trifecta actions are denied fail-closed with `auditUnavailable`.

**Direction** — CLOSED. Availability is the accepted casualty; evidence outranks
it at that rung.

**Compensating control** — the degradation ladder itself; episodes are recorded
as first-class `.securityEvent` entries. Caveat: an episode ended by crash or
uninstall leaves its counts unpersisted.

**Source** — `THREAT_MODEL.md` dependency map.

#### C7 — Tail- and head-shaped chain edits are accepted as ambiguous

**If false** — again, not false but accepted, and this is the row an auditor
should press hardest on:

- A **newest-end** edit is reported as *truncation*, not tamper, because it is
  physically indistinguishable from a crash mid-append. The external anchor
  bounds it.
- Deleting the **oldest** segment file(s) is **also reported as `.clean`**, not
  tamper, because it is indistinguishable from legitimate retention pruning. And
  here the honest statement is harder: **the external anchor does not bound
  this.**

**Direction** — OPEN, for the head-shaped case.

**Compensating control** — for the tail: the anchor. For the head: **none is
shipped.** The code names the control that would be needed — a persisted
retention watermark, or per-segment anchoring — and it does not exist yet. This
is the single largest gap in the evidence layer and it is stated here because it
was previously visible only in a source comment.

**Source** — `Sources/TainlockDetect/AuditChainStore.swift` (the retention-pruning
and truncation notes).

#### C8 — The attacker may control the wall clock; the monotonic clock is honest

**If false** (monotonic clock) — a kernel-level attacker is already out of scope
per C2.

Wall-clock control is *assumed present*: staleness detection can be quieted, and
it is honestly labelled detection rather than prevention. Chain **order** is
immune (sequence numbers plus hash linkage; timestamps are display metadata), and
anomaly windows are immune to wall-clock steps.

**Direction** — DETECTION.

**Compensating control** — ambiguous clocks read to the strict side: a
future-dated reference reports STALE rather than fresh. Budget session age is
latched at a high-water mark.

**Source** — `THREAT_MODEL.md`; `Rules/RulePackInstaller.swift`.

#### C9 — A compromised rule-pack signing key buys noise, not semantics

**If false** — it is bounded by construction: the pack format has no field that
removes, loosens, or disables anything, so a hostile pack can add false
positives and scan latency, and it can **burn the version space** (the floor is
one-way; recovery is an app update). It cannot change a gate or policy decision.

**Direction** — DETECTION, plus an availability cost.

**Compensating control** — weakening is unrepresentable in the format; revocation
is the kill switch; there is deliberately **no time-based key expiry**, because
the clock is not a security input. Root-key compromise is unmitigated — the root
*is* the trust anchor (see F4).

**Source** — `THREAT_MODEL.md` rule-pack section; `COMPLIANCE.md` C19.

#### C10 — Genuinely parallel mutation between the final check and the body is possible

**If false** — again, accepted rather than denied. The TOCTOU guarantee is
**detection under cooperative scheduling**, and it is never claimed as atomicity.
A truly parallel thread can in principle mutate developer state between the last
check and the body's own reads.

**Direction** — OPEN, narrowly.

**Compensating control** — bind the values into the `DecisionBinding` and capture
generations at decision time; `guardAction` is `nonisolated(nonsending)` so a
`@MainActor` caller's state cannot be mutated concurrently at all.

**Source** — `THREAT_MODEL.md` DecisionToken row.

---

## D. OS / hardware / framework assumptions

[`PLATFORM_ASSUMPTIONS.md`](PLATFORM_ASSUMPTIONS.md) is the full audit, including
a DOCUMENTED / FORUM-SOURCED / INFERRED confidence label per row and an on-device
checklist. Summarized here because an auditor should see them next to the others.
Entries whose claim has a swiftinterface form additionally carry a
machine-readable `sdk-check` block that CI re-verifies against the current
toolchain ([`Scripts/check-platform-assumptions.py`](Scripts/check-platform-assumptions.py))
— see D15 for what that does and does not cover.

The design rule that makes almost all of these CLOSED: **never branch on an exact
platform error value where a class of failures is possible; an unknown code takes
the stricter path.** `PlatformAssumptionTests` enforce it.

| # | Assumption | Confidence | If false |
|---|---|---|---|
| D1 | `LAContext.evaluatePolicy` fails rather than silently succeeding when it cannot present | split — background behavior INFERRED | CLOSED. The reduction is total: every non-success denies. Residual: a hang, never a fail-open |
| D2 | Platform confirmation UI never silently confirms | FORUM-SOURCED / INFERRED | CLOSED. Termination is closed by termination; a hang is a liveness cost, never consent |
| D3 | An unbound Enclave signing key survives biometric re-enrollment / passcode reset | INFERRED — no official document states it | CLOSED, and behaviorally irrelevant: failover is trigger-agnostic. Any `signature(for:)` throw fails over stickily to software Ed25519 with a one-time `.securityEvent` |
| D4 | `AfterFirstUnlockThisDeviceOnly` items are readable in background after first unlock | DOCUMENTED | CLOSED. Degrades to a per-process software key, honestly labelled; pinned verification fails closed |
| D5 | Class-C files are writable while locked | DOCUMENTED | CLOSED. A blocked write is just another failing `write(2)`; the ladder degrades |
| D6 | `F_FULLFSYNC` reaches stable media | DOCUMENTED, with the documented caveat that some drives ignore the flush | DETECTION. Durability silently at drive-cache strength — a hardware honesty limit no code can see. Unknown `fcntl` errnos fail loudly |
| D7 | `O_NOFOLLOW` fails symlink opens with `ELOOP` | DOCUMENTED | **OPEN.** The entire "judged through the fd" discipline rests on it. A hard syscall dependency with no compensating control |
| D8 | `F_PREALLOCATE` reservation holds on APFS | best-effort by documentation | CLOSED. APFS is copy-on-write, so a full disk makes reserve exhaustion unlikely, not impossible; `preallocated` is recorded as evidence, not a guarantee |
| D9 | The simulator may lie about Enclave availability | FORUM-SOURCED — and note the repo explicitly corrects the folklore that the Xcode 15 release notes document this; they do not | CLOSED. Excluded at compile time |
| D10 | `canEvaluatePolicy` success does not imply `evaluatePolicy`, and fresh contexts inherit no grant | half DOCUMENTED | CLOSED. Admission would still need the OS's own device-owner vouching |
| D11 | `NSDataDetector` recognizes its phone/address/date/URL/email tiers | DOCUMENTED | DETECTION. Tainlock-owned checksum, vendor-token, and entropy tiers are unaffected |
| D12 | `GenerationSchema` Codable JSON is byte-stable within an OS release | INFERRED | CLOSED. Pinned tool fingerprints drift after an OS update — re-pin deliberately rather than silently pass |
| D13 | The shipping FM/App Intents seams are `Transcript` and `Tool` | verified against the 26.5 swiftinterface | CLOSED. A changed SDK fails to compile; never a silent runtime change |
| D14 | `SystemLanguageModel.tokenCount(for:)` counts with the model's own tokenizer, deterministically per device and model-asset version | API presence DOCUMENTED (26.5 swiftinterface, iOS 26.4+); count stability across OS/asset updates assumed FALSE (`PLATFORM_ASSUMPTIONS.md` §11) | DETECTION. The budget is enforced against whatever count the platform returns at admission — still the count the model would incur; a counting failure DENIES; an absent API cannot construct a counter and TLK011 makes the unenforceable declaration loud |
| D15 | `PLATFORM_ASSUMPTIONS.md`'s API-shape claims still describe the SDK the toolchain ships | machine-checked per claim, against the CI runner's SDK (`Scripts/check-platform-assumptions.py`; the P35→P45 sequence is why) | DETECTION, with honest scope: a red check gates a release until the entry is re-verified (RELEASING.md); a green check verifies only the enumerated patterns on the SDK CI resolves — behavioral (manual) entries and claims scoped to a newer SDK are counted, named, and NOT verified. Staleness between CI toolchain updates remains possible |
| D16 | Every `SystemLanguageModel` — whatever its `variant` — executes on-device, so the decorator may derive `.onDevice` from the type alone | DOCUMENTED — Apple: *Detecting available Apple Foundation Models* (AFM Core and AFM Core Advanced "on-device", symbol `SystemLanguageModel`; only AFM Cloud, `PrivateCloudComputeLanguageModel`, on "server") and *SystemLanguageModel.Variant* ("The variant of an on-device model"), both read 2026-12-07; `PLATFORM_ASSUMPTIONS.md` §13b | **OPEN.** A variant that ran off-device would be treated as on-device: scanned and logged, but NOT egress-gated, its prewarm forwarded. Compensating: the variant SET is pinned exactly (`fm-system-model-exactly-two-variants` + `fm-system-model-no-other-variant`), so a new variant reds the drift check before the derivation trusts it; an adopter may pass a stricter explicit `destination:`. Nothing detects an EXISTING variant changing where it runs without an interface change (P52-F7; P53 chose the documented reading over gating every non-`core3` variant) |

---

## E. Cryptographic assumptions

Short, and mostly unremarkable — which is the point. Tainlock uses standard
primitives in standard ways and does not invent any.

#### E1 — SHA-256 is collision-resistant

Used by: decision-token binding, tool-definition fingerprints, the audit hash
chain. **If false** — all three are forgeable. **Direction** — OPEN.
**Compensating control** — none; hard dependency.
**Source** — `Guard/DecisionToken.swift`: "equal digests mean equal snapshots (up
to SHA-256 collision resistance)."

#### E2 — Ed25519 signatures are unforgeable, and CryptoKit implements them soundly

Used by: rule packs, signing-key certificates, revocation lists, software-tier
audit head signatures. **If false** — verify-before-parse verifies nothing.
**Direction** — OPEN. **Compensating control** — none; revocation helps against a
*known* compromised key, not against broken mathematics.

#### E3 — Secure Enclave P-256 binds a key to the device — and only that

Not a failure row so much as a **meaning** row, because it is the most commonly
overstated claim in this space. Hardware signing hardens key *extraction*. It
does **not** authenticate history, and the Enclave authenticates the device, not
the honesty of what it signs. The signature means device-binding **only to a
verifier who pinned the public key out of band** (F3); the `signingBackend` and
`publicKey` fields on a packet are self-asserted and prove nothing unpinned.

**Source** — `SECURITY.md` "What is NOT a vulnerability"; `THREAT_MODEL.md`.

#### E4 — Several envelopes deliberately carry no MAC

`PersistedTaint`, `PolicyDocument`, the rule-pack state store, and reserve-region
adoption are **honest storage, not tamper-evident storage**, and say so.
**If false** — i.e. for an adversary with write access: rewritten and believed
(C4, B5, B8, C5). **Direction** — OPEN. **Compensating control** — platform data
protection; tighten-only restore floors; fail-closed decode of *structural*
corruption; the anchor, for the reserve.

#### E5 — The platform RNG produces unguessable bytes

Used by: canary minting, and the `Redactor`'s fence delimiter. **If false** —
canaries become predictable (detection silently defeated) and the fence becomes
closable by guessing. **Direction** — OPEN. **Compensating control** — none;
hard dependency. The fence delimiter is regenerated per call, so a single leaked
delimiter does not generalize.

---

## F. Operational assumptions

The rows most likely to be quietly false in production, because they are about
what an organization *keeps doing* rather than what the code does once.

#### F1 — The adopter operates an external anchor endpoint

> Chain heads are shipped off-device and compared.

**If false** — tamper-evidence collapses to in-process only. A full forward
rewrite with recomputed hashes and a legitimate re-signature passes *local*
`verify()`; truncation-shaped edits are unbounded; a stale genuine packet with a
rewritten `exportedAt` is undetectable, because freshness comes from the anchor
and not from the packet.

**Direction** — OPEN.

**Compensating control** — none on-device. This is the single most consequential
operational row in the ledger, and it is the reason `SECURITY.md` lists "a full
forward rewrite that passes local `verify()`" under *what is not a
vulnerability*.

**Source** — `COMPLIANCE.md` C8; `SECURITY.md`.

#### F2 — Evidence is exported or anchored before retention prunes it

**If false** — rotation-pruned history is gone by policy, and nothing detects the
loss because the loss is legitimate. **Direction** — DETECTION.
**Compensating control** — retention is configurable; anchoring cadence is the
adopter's lever. See also C7's head-shaped case.

#### F3 — Verifiers pin the signing public key at enrollment

**If false** — the parameterless `hasValidHeadSignature()` accepts a forgery
carrying a self-asserted key and backend label. There is a **shipped test that
demonstrates exactly this**, deliberately.
**Direction** — OPEN. **Compensating control** — the
`hasValidHeadSignature(trustedPublicKey:expectedBackend:)` variant fails closed;
enrollment-time pinning is an operational step no code can force.

#### F4 — The rule-pack root key stays offline, and revocation lists are delivered

**If false** — root compromise means recovery by app update; the mechanism for
that is out of scope. Revocation is the *only* kill switch (there is no
time-based expiry, on purpose), and delivering the list is host-dependent (B4).
**Direction** — DETECTION plus an availability cost.
**Compensating control** — on-device revocation is a permanent **union**, so a
non-cumulative list cannot un-revoke anything; certificate-based rotation of the
signing key needs no app update.

#### F5 — Someone actually watches the alarms

> `pack-stale` and `install-rejected` events, `RulePackFinding`s,
> `droppedCanaries`, `SignerFailoverEvent`, durability-degradation episodes.

**If false** — every "visible, not silent" design in this project degrades to
silent in practice: update starvation, probing bursts, canary eviction (an
evicted canary is no longer detected), and a signer downgrade all become quiet
decay.

**Direction** — DETECTION, across the board.

**Compensating control** — the events are typed and first-class, and the
chain-relevant ones are recorded as `.securityEvent` audit entries, so they reach
the anchored record even when the telemetry pipeline is ignored.

**Source** — `COMPLIANCE.md` C12: "alarm on a nonzero eviction count."

#### F6 — Exactly one writer per audit directory, and per rule-pack state store

The two halves are **not equally enforced**, and conflating them is easy:

- **Audit directory — enforced.** Exactly one store owns a directory at a time,
  via an advisory `flock`; construction refuses otherwise.
- **Rule-pack state store — documented only.** Two honest processes can silently
  lose a floor raise (B5). No lock, no refusal.

**Direction** — OPEN, for rule packs.

**Source** — `TainlockDetect/AuditChainStore.swift`; `THREAT_MODEL.md`.

#### F7 — The audit directory's size is managed against the recovery byte budget

**If false** — a directory legitimately grown past the retention-scaled budget is
refused at construction as `.io`, and the log will not open until it is archived
or the policy is raised. **Direction** — CLOSED (a self-inflicted availability
loss, deliberately never a manufactured tamper verdict).
**Source** — `COMPLIANCE.md` C8.

#### F8 — Tool pins are re-established at every launch, and re-pinned after OS updates

**If false** — pins do not persist across launches by design, so forgetting to
re-pin means everything verifies as *unpinned* and fails closed per posture.
**Direction** — CLOSED, at an availability cost. See D12 for the OS-update
direction, which is also closed.

#### F9 — The release-signing private key never leaves the maintainer's machine

> And `RELEASE_SIGNING_KEYS` stays append-only, with fingerprints published out
> of band.

**If false** — an attacker who can rewrite the repository can swap keys and
history together. The protection is **tamper-evident against consumers who
pinned once, not tamper-proof against a first-contact attacker.**
**Direction** — OPEN. **Compensating control** — trust-on-first-use continuity,
signed tags, out-of-band fingerprints (a
[LinkedIn post](https://www.linkedin.com/posts/sanjay-chauhan-ios_a-question-for-ios-developers-adding-ai-features-share-7538263458614587392-P7fa/)
under the maintainer's name, and the launch article on Medium when that is
published), and CI holding no signing secret (it signs
only with ephemeral keys, to prove the verify path fails closed).
**Source** — `SUPPLY_CHAIN.md` §7; `VERIFYING.md`.

#### F10 — `git archive` output is stable enough for source provenance

**If false** — a re-derived hash mismatches across git versions; compare against
the signed `SHA256SUMS` before concluding tamper. Note also that
`Package.resolved` pins a git commit hash (SHA-1, hardened by git's collision
detection), not an independent content digest.
**Direction** — DETECTION. **Compensating control** — `provenance.json` records
tool versions; the signed `SHA256SUMS` is the authoritative object.

#### F11 — The dependency guard's toolchain is honest

**If false** — a compromised local toolchain could lie to
`Scripts/check-dependencies.py`. This is explicitly outside the guard's threat:
its threat is **developer mistake and reviewer fatigue**, not a hostile compiler.
No SLSA or Sigstore attestation exists today.
**Direction** — OPEN. **Compensating control** — the CI runner image's
toolchain; `--self-test`, which replays deliberately violating manifests that
must all be rejected before the real verdict means anything.

#### F12 — swift-syntax is trusted as build-host code only

**If false** — a compromised revision could attack the build host or miscompile
the macro expansion. It can never reach the runtime TCB: non-linkage is
machine-enforced by the dependency guard, and nothing about the runtime gate
trusts macro-generated code more than handwritten code.
**Direction** — OPEN, on the build host only.
**Source** — `SUPPLY_CHAIN.md`.

#### F13 — Provenance-envelope keys are distributed out of band and dedicated to this surface

> The adopter shares the verifying key between endpoints through a channel the
> attacker does not control (an app group, the developer's backend), keeps the
> sealing key out of hostile processes, and does not reuse either key for
> unrelated signing surfaces.

**If false** — a leaked sealing key forges labels (an attacker seals `.trusted`
around hostile content and it verifies); a mis-distributed verifying key means
legitimate envelopes open unverified (friction, not bypass — they enter
`.untrusted`). Key REUSE outside Tainlock weakens the cross-artifact
non-confusability that domain separation provides within it, by key rather than
by domain.

**Direction** — OPEN for the sealing key; CLOSED for the verifying key.

**Compensating control** — domain separation across Tainlock's own signed
artifacts (a rule-pack signature can never verify as a provenance envelope, and
vice versa — pinned by test); every unverifiable arrival enters `.untrusted`
with high-risk signals seeded; the gate and the trifecta deny still apply to
whatever label results.

**Source** — `ProvenanceEnvelope.swift` honest limits; `RulePackSigning.swift`
domain-separation design rule.

#### F14 — The feed signing key is honest until revoked

> The key that signs rule packs, provenance, and the transparency log
> produces only releases the feed operator intended, until a compromise is
> revoked.

**If false** — a compromised signing key can publish valid-looking packs
(bounded by the format: additive-only, so at worst false-positive noise —
extra confirmations and redactions — never a weakened control), forge
provenance for packs it signs, and publish an internally consistent forged
transparency log, including a fork that serves one victim a different history.

**Direction** — DETECTION.

**Compensating control** — revocation (root-signed, permanent on-device
union) kills the key without an app update; the additive-only pack format
makes gate/policy semantics unreachable from any pack, however signed; a
forged or rewritten log fails
`VerifiedRulePackTransparencyLog.isAppendOnlyExtension(of:)` against any
snapshot retained from before the compromise, and a pack served off-log
fails the inclusion check (both pinned by `RulePackFeedTests` and the `feed`
fuzz target).

**Source** — `RulePackTransparencyLog.swift` honest limits; `FEED.md` §6–7.

#### F15 — Feed adopters retain transparency-log snapshots and run the append-only check

> The adopter keeps each verified transparency log (or at least its
> `headHash`) and checks that every newer log extends it, and that every
> delivered pack is included, before accepting either.

**If false** — split-view detection does not happen: a targeted "special
pack for one victim" (F14's forged-log case) verifies per-artifact and
nothing on-device notices the divergence. Every per-artifact guarantee —
signatures, binding, rollback floor, revocation, staleness — still holds;
only the cross-adopter consistency check is lost. Feed artifacts carry no
freshness guarantee of their own (timestamps are signed data, never a
verification input); update starvation is separately visible through
`RulePackInstaller`'s staleness report whether or not this assumption holds.

**Direction** — OPEN.

**Compensating control** — none on-device beyond shipping the check
(`isAppendOnlyExtension`, `includes(packEnvelopeDigest:)`) and documenting
the discipline (`FEED.md` §4). Retention and out-of-band head comparison are
adopter actions by design — Tainlock has no network and no cross-device
channel to do them itself.

**Source** — `RulePackTransparencyLog.swift`; `FEED.md` §4, §7.

---

## Liveness: the two places that render no verdict

Every row above fails open, closed, or blind. These two do something worse in an
availability sense and better in a security sense: they produce **no answer at
all**, so the gate neither admits nor denies. Both are documented hangs the host
must bound with its own timeout.

1. **`LAContext.evaluatePolicy` that neither throws nor returns.** The gate would
   await forever. A liveness risk, never a fail-open.
   (`PLATFORM_ASSUMPTIONS.md` §1.)
2. **A hung confirmation seam or diagnostic sink.**
   `AuditLog.waitForSinkDeliveries` waits on the sink, so a hung sink hangs that
   call too. (`Core/AuditLog.swift`.)

This is also why launch-time file handling refuses a planted FIFO rather than
blocking in `open(2)`: a launch-time hang renders no verdict at all, and an app
that cannot start can neither gate nor explain itself.

---

## What this ledger does not do

- **It is not a proof.** It is a list of things we believe and have written down
  so they can be argued with. An assumption we have not noticed is not in it.
- **It does not rank likelihood.** Whether A1 (a wrong capability declaration) is
  more likely than F1 (no external anchor) in *your* deployment is your
  judgement, not ours. Both are OPEN.
- **It does not promise the compensating controls are sufficient.** Several say
  "best-effort" or "none" because that is true. `Assurance` is explicitly not
  exhaustive; the `@Guarded` lint's silence means nothing.

## Change control

- A new control, or a change to what one guarantees, updates this file in the
  same commit as `THREAT_MODEL.md` and `COMPLIANCE.md`.
- A disclosure that reveals an assumption we had not written down gets a **new
  row here**, alongside its corpus case — the ledger is part of the
  disclosure→corpus workflow in [`SECURITY.md`](SECURITY.md), not separate from
  it.
- Rows are never silently deleted. If an assumption stops being load-bearing
  because a control now enforces it, say so in the row and keep the history.
- **Ids are never reused, including after a mis-assignment.** `B13` is retired
  and permanently unassigned: the two P42 consent assumptions were added to
  the Summary table on ids `B12`/`B13` that `B12`'s detail entry (the
  instruction channel) already held, so for a while `B12` meant two different
  things in two different sections and neither consent assumption had a detail
  entry at all. The consent pair now lives at `B18`/`B19` with full entries;
  `B12` keeps its original meaning and the summary row it never had. Reusing
  `B13` for something new would make every citation written in that window
  ambiguous, which is the defect, not the fix. Found by
  `Scripts/check-assurance-citations.py`, not by a reader.
