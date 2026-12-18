# Getting started

Add a deterministic gate to a risky App Intent in four steps.

## Overview

This walkthrough closely follows the compile-checked `TainlockExamples` target
(the budget and multi-catch below extend its `SendSummaryIntent` to show the
fuller gate). The running example is the classic dangerous intent: *"summarize
this email and send the summary."* It hits all three legs of the lethal trifecta — it reads private
data, ingests an attacker-controllable email body, and sends a message.

### 1. Install

```swift
.package(url: "https://github.com/tainlock/tainlock.git", from: "0.2.0")
```

Releases are tags `vX.Y.Z` on this repository; `from: "0.2.0"` resolves to the newest release at or above 0.2.0. Verify a release before depending on it: see `VERIFYING.md` at the repository root.

Add `Tainlock` (and `TainlockDetect` for the egress guard) to your target's
dependencies. If your app drives a Foundation Models session or exposes App
Intents, also add `TainlockFM` — its `TranscriptSanitizer`, `ToolCallGate`/
`GuardedTool`, and `IntentSchemaDefaults` adapters drop this pipeline into
those frameworks' real seams (`Transcript`, `Tool`, `authenticationPolicy`);
see the worked example in `TainlockExamples/FMToolExamples.swift`.

### 2. Label data by provenance

The moment data enters, wrap it in a ``Tainted`` so its trust level travels with
it. Taint is contagious: combining values takes the *worst* level.

```swift
// The canonicalizing factory for untrusted TEXT: zero-width/tag-block/bidi
// smuggling is stripped, and the observed signals ride ON the value from
// here to the gate.
let body = Tainted.untrusted(canonicalized: emailBody, origin: "email")
let to   = Tainted.userProvided(recipient, origin: "param")  // the user typed it
```

### 3. Shape untrusted content for the model

Never splice untrusted text into the channel that carries trusted instructions.
``Redactor/shape(instruction:untrusted:)`` fences it as data, scans it for
known injection signals, and strips common exfiltration sinks. Keep the
result: `shaped.injectionSignals` goes to the gate in step 4 — discarding it
would leave the strict default's structural-injection rule with nothing to
fire on.

```swift
let redactor = Redactor()
let shaped = redactor.shape(
    instruction: "Summarize this email in two sentences.",
    untrusted: body
)
// shaped.prompt is what the model sees; shaped.injectionSignals is evidence
// the gate needs (defense-in-depth, not the boundary).
```

### 4. Gate the dangerous action

Wrap the side effect in ``Tainlock/guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)``.
The strict default policy is **deny-by-default for the lethal trifecta**: an
action that reads private data, ingests untrusted content, and can act externally
is refused when the incoming data is not first-party `.trusted`. Catch the refusal
and restructure into something safe — and note the gate can refuse in more than
one way (a policy `denied`, an exhausted `budgetExhausted`, a blocked
`egressBlocked`, a TOCTOU `decisionInvalidated`), so degrade on all of them,
not just policy denial.

```swift
// Provide a `TainlockHost` — wire confirmation/auth to your UI and
// LocalAuthentication, or use `TainlockFM.IntentTainlockHost` on Apple platforms.
struct MyHost: TainlockHost {
    var isDeviceLocked: Bool { false }
    func requestConfirmation(summary: String) async -> Bool { /* show UI */ true }
    func authenticate(reason: String) async -> Bool { /* LAContext */ true }
}

let tainlock = Tainlock(host: MyHost())
let outputGuard = OutputGuard(egress: EgressPolicy(allowedHosts: ["assistant.myapp.com"]))

// One tracker per agent session: even a hijacked loop cannot run away —
// here at most 20 gated actions, 5 sends, and 3 identical repeats.
let tracker = BudgetTracker(budget: ResourceBudget(
    maxSteps: 20, maxToolCalls: ["SendSummaryIntent": 5], maxIdenticalInvocations: 3))

// The model's reply to `prompt` from step 3 — a stand-in here; in a real app
// it arrives through your session and stays tainted until declassified.
let summary = "Quarterly numbers look strong; two action items inside."

do {
    try await tainlock.guardAction(
        intent: "SendSummaryIntent",
        capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
        // Every labelled value the action consumes, listed once: trust,
        // provenance, and canonicalization signals are derived from the
        // values themselves, so no leg can be dropped from a parallel array.
        deriving: body, to,
        // The shaping's structural scan from step 3, threaded to the policy.
        injectionSignals: shaped.injectionSignals,
        budget: BudgetCheck(using: tracker, parameterFingerprint: "to=\(to.unsafeValue)"),
        // `sink:` names the reader that will act on the destination, so a mail
        // address is judged as an address. Omit it and the destination clears
        // only when every plausible reader agrees — the stricter default.
        egress: EgressCheck(using: outputGuard, destination: to.unsafeValue,
                            sink: .mailRecipient, payload: summary),
        summary: "Send this summary to \(to.unsafeValue)?",
        perform: { try await Mailer.send(to: to.unsafeValue, body: summary) }
    )
} catch TainlockError.denied, TainlockError.budgetExhausted,
        TainlockError.egressBlocked, TainlockError.decisionInvalidated {
    // Any gate refusal — policy, budget, egress, or a decision invalidated
    // by state that changed during the wait — degrades to a safe draft.
    try await Mailer.saveDraft(to: to.unsafeValue, body: summary)
}
```

### What just happened

- A **compromised model cannot bypass the gate** — it is plain Swift, evaluated
  before `perform` runs.
- The `egress:` screen is a second, independent fail-closed check: a `data:`
  sink, a disallowed host, or a leaked canary in the outbound payload blocks the
  send even after the policy permits it.
- The decision and the exact summary the user approves are digest-bound into a
  single-use ``DecisionToken`` and **re-verified immediately before the send**:
  if the summary would now render differently, or the policy on fresh device
  state turns stricter during the confirmation wait, the gate throws
  ``TainlockError/decisionInvalidated(reason:)`` instead of executing. The
  example's body captures immutable locals, so nothing can drift; a body that
  re-reads *mutable* state should also pass `binding:` — a ``DecisionBinding``
  that reads the same values — so a parameter swapped mid-confirmation fails
  closed too.
- The `budget:` ledger is charged **before** the policy runs: a session that
  exhausts its step, spend, or loop cap is denied deterministically, whatever
  the model wants (see ``ResourceBudget``).
- Every decision is recorded in an ``AuditLog`` for forensics and diligence.
  By default that record is in-memory; to make it survive crashes, wire the
  detective layer's persistent hash-chained log as the write-ahead store —
  the decision is then committed to disk *before* the guarded body runs:

  ```swift
  import TainlockDetect

  let evidence = try SecureAuditLog(
      persistingTo: SecureAuditLog.defaultAuditDirectory())
  await tainlock.audit.setDurableStore(evidence)
  // evidence.recovery reports what launch found: .clean, .freshStart, or
  // .truncatedTail (a torn record from a crash — recovered, loss quantified).
  ```

  With a durable store wired, a lethal-trifecta action whose decision record
  cannot be committed is denied fail-closed
  (``TainlockError/auditUnavailable(reason:)``) — an unloggable high-risk
  action does not run. Don't *also* feed the same log via `setSink`; the sink
  seam stays for asynchronous observers like `AnomalyDetector`.

## The ladder: three tiers, one gate

Tainlock is layered so a team grows into it without rewriting anything. Every
tier bottoms out in the same ``Tainlock/guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)``
against the same rules — a higher tier adds vocabulary, never a fork.

1. **Drop-in defaults** — what this walkthrough's core is: `Tainlock(host:)`
   (the strict default policy), `deriving:` for the labelled values, one
   ``EgressCheck``. The safe configuration is the default; every relaxation
   is a visible, explicit call.
2. **The declarative policy** — teams with real requirements swap the policy,
   nothing else: author rules with `Policy { … }`, or load a versioned
   `PolicyDocument` from disk/MDM (fail-closed on every edge). Tier-1 call
   sites are untouched — the policy is a constructor argument.
3. **The full primitives** — `floor:`, `binding:` + `DecisionDependency`,
   `budget:`, `consent:`, `ModelSessionTaint`, `SecureAuditLog`, signed rule
   packs. Each is an additional argument or an additional object wired beside
   what tiers 1–2 already wrote.

## Test it under attack

`TainlockTestKit` ships a versioned, openly-benchmarkable adversarial corpus
(`100+` cases across Tainlock's own agentic-risk categories and attack
classes, **mapped** to OWASP ASI 2026 — eight of the ten ASI categories today;
ASI04 (Agentic Supply Chain) and ASI10 (Rogue Agents) have no cases, and
`BENCHMARK.md` names which identifiers are actually cited rather than
implying the catalog is covered). Each case
declares an honest `DefenseStatus` — `.defended`, `.mitigated`, or `.knownGap` —
and the label drives the assertion, so a loosened gate, a weakened scanner, or a
silently-closed gap all fail the build.

```swift
import Testing
import TainlockTestKit

@Test("Every corpus case behaves as its DefenseStatus declares",
      arguments: AttackCase.corpus)
func honest(_ attack: AttackCase) {
    let r = AdversarialHarness().run(attack)
    switch attack.defenseStatus {
    case .defended, .mitigated: #expect(r.passed)
    case .knownGap:             #expect(!r.passed)   // the gap must still reproduce
    }
}

// Print the living, honest scorecard (per ASI category and attack class):
print(CorpusCoverage().report())
```
