<!-- SPDX-License-Identifier: Apache-2.0 -->

# TLKA008 (PROPOSED, NOT BUILT) — a trapping `TainlockHost`

**Status:** written proposal. Nothing implements this. It lives beside the
rules it would join so a future implementer finds the design and the reasoning
together, rather than re-deriving both. Implementing it is new capability and
belongs in its own change.

**Finding it addresses:** F-19 ([AUDIT_HISTORY.md](../../AUDIT_HISTORY.md)). `TainlockHost`'s
synchronous members are called from the caller's isolation, `guardAction` is
`nonisolated(nonsending)`, and until now the protocol stated no contract at
all. An adopter writing a UI app reasonably assumes the main actor and reaches
for `MainActor.assumeIsolated` — which traps. ARCHITECTURE.md is explicit that a
trap in the gate is an attacker-aimable denial of service, and this is
developer-supplied code invoked synchronously mid-decision. The contract is
now documented on the protocol (`Tainlock.swift`); this proposal is the
mechanical half.

## Why a runtime probe cannot work, in principle

The obvious alternative is to detect the problem at runtime: call the host
once at wiring time, or wrap the call, and report if it misbehaves. That
cannot work, and the reason is not an engineering limitation.

**The probe that trips the trap IS the crash it was meant to warn about.** A
trap is not a Swift error and not an Objective-C exception; there is no
`catch`, no `NSSetUncaughtExceptionHandler`, no supervisor to recover in.
Calling `checkpointAvailability` from a background context to see whether it
traps *is* calling it from a background context — the process is gone before
any diagnostic could be produced. And calling it only from the main actor
proves nothing about the case that matters, which is the call from somewhere
else.

The same argument rules out a "safe mode" that probes on first use, a debug-
only assertion wrapper, and a timeout-based blocking detector (a blocked
cooperative-pool thread is a stall, not a signal something can observe from
inside that pool without already having the thread it is waiting for).

So the check must be **static**, or it must not exist.

## What the rule would do

Find types conforming to `TainlockHost` and flag termination-risking
constructs in their synchronous members.

**Discovery.** The machinery already exists: `AuditRuleVisitor` reads
`inheritanceClause` on `StructDeclSyntax` / `ClassDeclSyntax` /
`ActorDeclSyntax` (`:215-234`) for the App Intents conformance rules, and
`:560-561` already resolves an extension's inheritance clause. A conformer is
a type whose inheritance clause names `TainlockHost`, or an
`extension T: TainlockHost`. Same limits as the existing conformance rules,
and they must be restated rather than assumed: a conformance declared through
a `typealias`, a generic constraint, or a protocol that itself refines
`TainlockHost` is invisible to a syntax-only scan.

**Members in scope.** The two synchronous ones are the finding:
`isDeviceLocked` and `checkpointAvailability`. The `async` pair
(`requestConfirmation(summary:)`, `authenticate(reason:)`) should be scanned
at a lower severity — trapping there is equally fatal, but the isolation
mistake that motivates the rule is specific to the synchronous members,
because an `async` member can simply `await` the hop it needs.

**Constructs to flag,** in rough order of how often they are the actual bug:

| Construct | Why |
|---|---|
| `MainActor.assumeIsolated` (any `assumeIsolated`) | The motivating case: traps when the assumption is wrong, and the assumption is wrong exactly when it matters |
| `precondition`, `preconditionFailure`, `assertionFailure`, `fatalError` | Trap by definition; `assert` too, since a host may ship a debug build |
| `try!`, `as!` | Trap on the failure path |
| Force-unwrap (`!` as a postfix operator) | The commonest accidental trap; needs care to distinguish from `!=` and prefix `!` |
| `DispatchQueue.*.sync`, `NSLock` held across a call, semaphore waits | Blocking rather than trapping — rule 2 of the contract, and worth a distinct message |

**Severity and phrasing.** Same discipline as every other TLKA rule: a HINT to
verify, never a verification. The message should name the contract and the
stricter fallback, not merely the construct — "`checkpointAvailability` is
called from the caller's isolation and must never trap; return `.unavailable`
when the answer cannot be determined here" is actionable, while "force-unwrap
found" sends the reader to reformat one line.

**Known false positives, to be stated in the rule's own summary rather than
discovered by an adopter:** a force-unwrap on a compile-time-constant literal
(`URL(string: "https://…")!`), a `fatalError` in an unreachable `default` of a
frozen enum switch, and a trap inside a nested closure that is stored rather
than executed. The rule cannot resolve types or follow calls (a macro/lint
sees syntax only — the same blind spot `SideEffectScanner` documents), so a
trap one helper away is invisible and **the rule's silence means nothing**.
That sentence belongs in the output.

## What it would not close

A syntax scan cannot see a trap in a dependency, in a stored closure, or
behind a call. It is a hint, like every TLKA rule, and it does not turn
ASSUMPTIONS B20 from OPEN to CLOSED — it narrows the commonest instance. The
honest posture stays: the contract is documentation, the lint is a hint, and
the developer remains part of the threat model.
