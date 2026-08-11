// SPDX-License-Identifier: Apache-2.0
//
//  GateNesting.swift
//  Sentinel
//
//  Reentrancy semantics for the gate. A guarded body may itself invoke
//  `guardAction` — a composite App Intent running a guarded sub-step, a
//  Foundation Models tool call that fans out into another gated tool. That
//  nesting must not be invisible: the child decision is causally downstream
//  of everything the parent admitted, so it inherits the parent's incoming
//  trust (the worst-input ratchet crosses the nesting boundary), its audit
//  records link back to the parent decision, and runaway recursion is cut by
//  a hard depth cap that fails closed.
//
//  The mechanism is a task-local — deterministic, allocation-cheap, and
//  structured-concurrency-correct: the linkage follows the task tree (child
//  tasks and `Task {}` inherit it; `Task.detached` deliberately starts a new
//  top level). No global registry, no lock, nothing an interleaved parallel
//  gate call could corrupt.
//

/// Task-local linkage between a guarded body and any guarded action it
/// triggers. Internal on purpose: the linkage is gate mechanics, not API —
/// its outputs (provenance notes, inherited trust, the depth denial) are the
/// contract.
enum GateNesting {
    /// The decision whose body is currently executing on this task, or `nil`
    /// at top level. Set by `guardAction` around the body only — the gate's
    /// own checks never run "inside" the parent.
    @TaskLocal static var parent: ParentDecision?

    /// Reentrancy circuit breaker: a guarded action nested deeper than this
    /// is denied fail-closed before its policy is consulted. Generous — an
    /// honest composition is a few levels — while bounding a recursion bomb
    /// long before stack exhaustion; the depth is a plain increment over a
    /// capped range, so it cannot overflow by construction.
    static let maxDepth = 32
}

/// What a nested `guardAction` learns about the decision whose body invoked
/// it. Immutable snapshot, minted after the parent's own inheritance was
/// applied — so trust and depth compose transitively through grandchildren.
struct ParentDecision: Sendable {
    /// The parent's intent name, as recorded in its audit entries.
    let intent: String
    /// `DecisionSnapshot.provenancePrefix` of the parent's decision-token
    /// snapshot digest — what the parent's decision was BOUND TO. Useful
    /// context; NOT an identifier, because with no `DecisionBinding` it is a
    /// pure function of intent + capabilities + trust and is therefore the same
    /// for every invocation of that intent, everywhere.
    let tokenFingerprint: String
    /// The parent's ``DecisionToken/decisionID`` — which ONE decision this
    /// child descends from.
    ///
    /// This is the identifier the linkage actually needs, and it was missing.
    /// `tokenFingerprint` was doing the job and could not: an intent loop
    /// invoking `SummarizeInbox` 200 times stamped all 200 audit trees with the
    /// identical `parent-decision:` note, so no child could be attributed to a
    /// parent and 200 parents were indistinguishable from one — the exact
    /// question "walk the decision tree" exists to answer. Two concurrent
    /// siblings had the same problem.
    let decisionID: String
    /// The parent's EFFECTIVE incoming trust (its declared inputs already
    /// ratcheted by its own ancestors). A child's trust starts here.
    let incomingTrust: TrustLevel
    /// 1 for a top-level decision, +1 per nesting level.
    let depth: Int
}
