# Debugging Your Policy

Understand exactly why the gate decided what it decided — with tools that are
read-only, deterministic, and safe to leave compiled in release.

## Overview

Tainlock's decisions are deterministic, so they are *explainable*: for any
(capabilities × trust × signals × device state) you can reproduce the exact
rule evaluation the gate performed. This article covers the three legibility
surfaces and the guarantees they share:

- **Enriched errors** — a thrown ``TainlockError`` tells you *what* refused,
  *why*, and what to do about it.
- **Explain mode** — ``Tainlock/explain(intent:capabilities:inputs:canonicalization:injectionSignals:floor:auditDurability:)``
  prints the full decision trace without running anything.
- **Structured diagnostics** — ``DiagnosticSink`` streams redaction-safe
  events from the gate, egress, anomaly, and budget subsystems.

All three are **observability only**. They never participate in a decision
(the gate consults `Policy.decide` and nothing else), and they carry **no
input payloads by construction**: traces and events are built from trust
levels, capability flags, signal labels, and rule metadata — the tainted
values themselves cannot flow in, so the output is safe to log in release.
The residual is developer-authored metadata (intent names, rule names,
rule reasons, remediation text): keep user content out of those, exactly as
the audit log already requires.

## Reading an enriched denial

When the policy (or a call-site floor) denies, the thrown
``TainlockError/denied(reason:)`` reason is multi-line:

```
Untrusted content cannot drive an external action while private data is in scope (lethal trifecta).
decided-by: rule 'denyLethalTrifecta' | capabilities: readsPrivateData+consumesUntrustedContent+externalSideEffect | trust: untrusted | signals: none
remediation: Restructure so no single action combines private data, untrusted content, and an external send: …
```

Line 1 is always the deciding rule's verbatim reason — safe to match on.
The `decided-by` line names the rule (or `call-site floor`), the declared
capabilities, the *effective* incoming trust (after the nesting ratchet),
and any canonicalization signals. The `remediation` line appears when the
deciding rule declares one (see ``Rule/remediation``).

Every ``TainlockError`` also exposes ``TainlockError/guidance`` — stable,
per-case advice — and conforms to `LocalizedError`, so `errorDescription` /
`recoverySuggestion` work with standard error presentation.

The same attribution lands in the audit trail: records of confirm,
authenticate, and deny decisions carry a `decided-by:` provenance note
(an allow needs no attribution — nothing objected — so allow records stay
note-free), and an egress block carries an `egress-findings:` note listing
finding *kinds* (never contents). Record content is a pure function of the
decision: wiring a diagnostics sink never changes what the evidence says.

## Explain mode

To see the whole evaluation — including rules that did *not* fire — ask the
gate to explain instead of act:

```swift
let trace = tainlock.explain(
    intent: "SendSummaryEmail",
    capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
    inputs: [.untrusted]
)
print(trace)
```

```
decision trace for 'SendSummaryEmail':
  capabilities: readsPrivateData+consumesUntrustedContent+externalSideEffect (lethal trifecta)
  incoming trust: untrusted
  device locked: false
  canonicalization signals: none
  policy evaluation (strictest disposition wins):
    1. denyLethalTrifecta → deny — Untrusted content cannot drive an external action while private data is in scope (lethal trifecta).  ← decided
    2. confirmExternalEffects → confirm — This will send something outside the app based on untrusted data.
    3. confusableInputRequiresConfirmation → not applicable
    4. authenticateHighStakes → not applicable
    5. requireAuthWhenLocked → not applicable
  resolved: deny — Untrusted content cannot drive an external action while private data is in scope (lethal trifecta).
final: deny — Untrusted content cannot drive an external action while private data is in scope (lethal trifecta). — decided by rule 'denyLethalTrifecta'
remediation: Restructure so no single action combines private data, untrusted content, and an external send: …
```

``Tainlock/explain(intent:capabilities:inputs:canonicalization:injectionSignals:floor:auditDurability:)``
mirrors `guardAction`'s decision computation faithfully:

- empty `inputs` fail closed to `.untrusted`,
- called *inside* a guarded body it applies the parent's trust ratchet
  (``DecisionExplanation/effectiveTrust`` vs
  ``DecisionExplanation/declaredTrust``),
- a `floor:` merges strictest-wins, with ties keeping the policy's reason,
- device-lock state is read fresh from the host.

What it deliberately does **not** cover: resource budgets, egress screening,
checkpoint availability, the nesting-depth circuit breaker, and the TOCTOU
re-verification are evaluated live by the gate and can only *tighten* a
real outcome relative to the trace.
Explain also never writes an audit entry and never consumes budget — probing
it in a loop is free, by design.

To trace a bare policy without a gate, use ``Policy/explain(_:)``.

### Naming your rules

Attribution is only as good as your rule names. Built-in rules are named
after their factory methods; name custom rules at the call site:

```swift
Rule.custom(name: "quietHours",
            remediation: "Sends are queued outside 09:00–18:00; see SendQueue.") { ctx in
    Calendar.autoupdatingCurrent.component(.hour, from: .now) < 9
        ? .deny(reason: "Sends are paused outside working hours.") : nil
}
```

A rule must be a pure function of its context plus any live state it
*deliberately* reads (the standing ``Rule/custom(name:remediation:_:)``
requirement — the gate re-evaluates rules, so the quiet-hours clock read
above is fine; a verdict that flips randomly is not). When a rule's verdict
does differ between the gate's evaluation and the attribution re-trace, the
decision stands on the gate's evaluation and the attribution honestly
reports `policy (unattributed)` rather than guessing.

## Structured diagnostics

Wire a ``DiagnosticSink`` to stream events — one per gate record, plus
budget-cap denials, egress screens, and anomaly heuristics:

```swift
let tainlock = Tainlock(host: host, diagnostics: OSLogDiagnosticSink())
let tracker  = BudgetTracker(budget: budget, diagnostics: OSLogDiagnosticSink())
```

``OSLogDiagnosticSink`` forwards to the unified logging system (subsystem
`dev.tainlock.diagnostics`, one category per ``DiagnosticSubsystem``) and
emits an `OSSignposter` event per emission so activity lines up on an
Instruments timeline. Its interpolations are `privacy: .public` — safe
because events are redaction-safe *by construction*: ``DiagnosticEvent`` can
only be minted inside Tainlock, and every construction site is restricted to
labels, names, counts, and booleans. Summaries, payloads, provenance notes,
parameter fingerprints, and finding details never enter an event (this is
asserted adversarially in `DiagnosticsRedactionTests`).

Custom sinks conform to ``DiagnosticSink``; `emit` is called synchronously
on security-path code, so hand the event off and return — never block.
Events are `Encodable` for JSON/structured export — and deliberately not
`Decodable`: decoding would mint events outside the package-scoped
initializer that *is* the redaction boundary.

## What to reach for when

| Question | Surface |
|---|---|
| "Why did this throw?" | The error's reason + ``TainlockError/guidance`` |
| "Which rule would fire if…?" | ``Tainlock/explain(intent:capabilities:inputs:canonicalization:injectionSignals:floor:auditDurability:)`` |
| "What has the gate been deciding?" | The audit log (`decided-by:` notes) |
| "Live visibility in Console/Instruments?" | ``DiagnosticSink`` / ``OSLogDiagnosticSink`` |
| "Did I misconfigure Tainlock itself?" | `Assurance` (TainlockDetect) |
