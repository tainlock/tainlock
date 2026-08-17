# ``Tainlock``

Deterministic trust-boundary guardrails for App Intents + Foundation Models.

## Overview

When an iOS app lets an AI agent — Siri, or your own on-device Foundation Models
features — take actions, it crosses a dangerous boundary: the agent reads
*untrusted content* (an email, a web page, a calendar invite), that content can
carry hidden instructions, and the agent can *act* (send, share, pay, delete).
Simon Willison named this the **lethal trifecta**: private data + untrusted
content + the ability to externally communicate.

Tainlock enforces the boundary with a small, auditable, **deterministic** engine.
The gate is plain Swift, evaluated *before* your action runs — so even a fully
prompt-injected model cannot talk its way past it, because the gate never asks
the model's opinion.

### The four principles

1. **Deterministic security path.** No model inference ever enters a security
   decision.
2. **Honest limits over bold claims.** Every control documents what it does
   *not* guarantee.
3. **Fail closed.** Ambiguity resolves to the stricter disposition.
4. **The developer is part of the threat model.** Wrong capability declarations
   make the gate confidently blind; `Assurance` (in `TainlockDetect`) exists to
   catch that.

## Topics

### Getting started

- <doc:GettingStarted>
- <doc:DebuggingYourPolicy>
- <doc:CatchingMisconfiguration>

### Provenance

- ``Tainted``
- ``TrustLevel``
- ``declassify(_:reason:via:)``

### Classifying actions

- ``Capability``
- ``Disposition``

### Policy

- ``Policy``
- ``Rule``
- ``PolicyContext``

### The gate

- ``Tainlock``
- ``TainlockHost``
- ``TainlockError``
- ``DecisionToken``
- ``DecisionBinding``
- ``EgressInspecting``
- ``EgressCheck``
- ``EgressSinkKind``

### Shaping untrusted input

- ``Redactor``
- ``RedactionResult``
- ``InjectionSignal``

### Evidence

- ``AuditLog``
- ``AuditEntry``
- ``DurableAuditing``

### Legibility & diagnostics (read-only)

- ``DecisionExplanation``
- ``PolicyExplanation``
- ``RuleTrace``
- ``DecisionAttribution``
- ``DiagnosticEvent``
- ``DiagnosticSubsystem``
- ``DiagnosticLevel``
- ``DiagnosticSink``
- ``OSLogDiagnosticSink``
