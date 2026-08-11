// SPDX-License-Identifier: Apache-2.0
//
//  GenerationCounter.swift
//  Sentinel
//
//  Optimistic-concurrency primitives for the gate's pre-execution staleness
//  validation. A hash re-check proves the VALUES a decision was bound to are
//  unchanged, but it is blind to state that mutated and mutated back (ABA),
//  and it can only cover state that is cheap to re-read and render. A
//  GENERATION is the complement: a monotonic counter advanced by the owner of
//  a piece of decision-relevant mutable state on every security-relevant
//  mutation. The gate captures the generation vector when the decision is
//  made and re-validates it — synchronously — in both pre-execution
//  re-verification passes; ANY advance means the world the decision was made
//  in no longer exists, and the gate fails closed with the distinct audit
//  outcome `.staleDecision` so the intervening mutation is visible in
//  forensics rather than silently retried.
//
//  Deterministic, like everything on the security path: an integer equality
//  comparison. No model, no heuristics.
//

import Foundation

/// A monotonic generation for one piece of decision-relevant mutable state.
///
/// The state's owner performs every security-relevant mutation (a re-pin, an
/// exposure raise, a config swap) inside ``withMutation(_:)``, which advances
/// the generation and runs the write in ONE critical section of the counter's
/// lock. The gate captures ``current`` at decision time through a
/// ``DecisionDependency`` and refuses execution — fail closed, audit outcome
/// `.staleDecision` — if the value moved by the time the side effect would
/// run.
///
/// **Guarantees:** the counter only ever rises (there is no API to lower or
/// reset it); the advance and the owner's write are one atomic section with
/// respect to every ``current`` read, so a *reported* mutation can never
/// leave changed state behind an unchanged generation — a capture
/// serialized against the mutation either follows it (the decision then
/// reads the post-mutation state) or precedes it (re-validation then sees
/// the advance and refuses). At its representational maximum the counter
/// SATURATES rather than wrapping or trapping — and a saturated counter can
/// no longer witness mutations, so the gate treats a captured `UInt64.max`
/// as already stale (fail closed, per the package's "counters never wrap,
/// never trap" rule; unreachable by honest use at 2⁶⁴ mutations). **Does not
/// guarantee:** anything about mutations the owner does not report — a write
/// that happens outside ``withMutation(_:)`` is invisible, exactly as a
/// parameter a ``DecisionBinding`` never reads is unverified (the developer
/// is part of the threat model); nor anything about state a decision READ
/// BEFORE capturing the generation — capture the version first, then read
/// the data it versions (`DecisionDependency.init(label:of:capturedAt:)` is
/// the seam for that); nor defense against an in-process attacker who can
/// patch the counter itself.
///
/// A lock-guarded final class rather than an actor, deliberately (the same
/// pattern as `DecisionToken`'s `ExecutionClaim`): the gate reads generations
/// inside its synchronous re-verification passes, and an actor hop there
/// would add a suspension point inside the very window the validation exists
/// to police.
///
/// @unchecked Sendable is justified (per the project rule requiring the
/// justification in a comment): the only mutable state is a single UInt64 and
/// every access — including the mutation body's bracketing — is inside `lock`.
public final class GenerationCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value: UInt64 = 0

    public init() {}

    /// The current generation. Starts at 0. Blocks (briefly) while a
    /// ``withMutation(_:)`` body is running, which is what makes an observed
    /// value always a *settled* one.
    public var current: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    /// Perform one security-relevant mutation of the owned state: the
    /// generation advance and `body` run in a single critical section of the
    /// counter's lock, so no ``current`` read can ever observe the write
    /// without the advance (the straddle a bare post-write increment would
    /// leave). Saturating at `UInt64.max`: a saturated counter stays there,
    /// and the gate treats any decision captured at that value as stale
    /// (fail closed) because further mutations could no longer be observed.
    ///
    /// `body` must be brief and MUST NOT touch this counter again (the lock
    /// is not reentrant); it may take the owner's own lock — Sentinel's
    /// owners do — provided no code path acquires that lock first and then
    /// reads this counter.
    public func withMutation<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        if value != .max { value += 1 }
        return try body()
    }
}

/// One piece of decision-relevant mutable state whose generation the gate
/// must capture at decision time and re-validate before execution. Attach to
/// a ``DecisionBinding``; on any divergence the gate refuses the body with
/// ``SentinelError/decisionInvalidated(reason:)`` and the distinct audit
/// outcome `.staleDecision`.
///
/// This is the optimistic-concurrency complement to the binding's parameter
/// digest: the digest proves the *values* are unchanged; the generation
/// proves *nothing decision-relevant mutated in between* — including a
/// mutation that restored the original value (ABA), which a digest alone can
/// never see.
///
/// **Guarantees:** the generation is re-read synchronously in the caller's
/// isolation in each pre-execution re-verification pass and compared by
/// exact equality against the captured value, so any advance — by any
/// thread — between capture and execution fails closed. **Does not
/// guarantee:** coverage of state whose owner never advances its counter,
/// nor of dependencies not listed here (bind everything the decision
/// depends on), nor of state the decision read BEFORE the generation was
/// captured — when the tracked state is read before `guardAction` is even
/// entered (an integrity floor, a session exposure), capture the generation
/// first and hand it in via ``init(label:of:capturedAt:)``; the default
/// ``init(label:of:)`` captures at token-mint time, which only covers state
/// read at or after the mint (the binding's parameters, the summary, the
/// body).
public struct DecisionDependency: Sendable {
    /// Redaction-safe name recorded in the `stale-decision:` audit note when
    /// this dependency invalidates a decision (e.g. `"tool-pin-registry"`).
    /// A label, never content.
    public let label: String

    /// Synchronous, side-effect-free read of the owner's current generation.
    let readGeneration: @Sendable () -> UInt64

    /// Caller-captured generation, taken BEFORE the caller read the state
    /// this counter versions (version before data). `nil` means capture at
    /// token-mint time instead.
    let precaptured: UInt64?

    /// Track `counter`, capturing its generation at token-mint time: the
    /// decision goes stale if it advances between the mint and the side
    /// effect. Use this when the tracked state is only read at or after the
    /// mint; for state read earlier, use ``init(label:of:capturedAt:)``.
    public init(label: String, of counter: GenerationCounter) {
        self.label = label
        self.readGeneration = { counter.current }
        self.precaptured = nil
    }

    /// Track `counter` against a generation the CALLER captured before
    /// reading the state it versions — the classic optimistic-concurrency
    /// order (version before data). Any mutation after the capture — during
    /// the caller's own read, the gate's policy path, or the human wait —
    /// re-validates stale (fail closed). Capture with
    /// ``GenerationCounter/current`` immediately before the first read of
    /// the tracked state.
    public init(label: String, of counter: GenerationCounter, capturedAt generation: UInt64) {
        self.label = label
        self.readGeneration = { counter.current }
        self.precaptured = generation
    }

    /// TEST SEAM — internal on purpose (reachable only via `@testable`): a
    /// scripted generation read, so staleness landing in exact windows (the
    /// admission audit append; a saturated capture) is provable
    /// deterministically. Production dependencies always wrap a
    /// ``GenerationCounter``, whose monotonicity is by construction.
    init(label: String, generation: @escaping @Sendable () -> UInt64) {
        self.label = label
        self.readGeneration = generation
        self.precaptured = nil
    }
}

/// A dependency's generation as captured at decision time — the element of
/// the token's generation vector. Internal: evidence lives in audit notes,
/// not on the token's public surface.
struct CapturedGeneration: Sendable, Equatable {
    let label: String
    let generation: UInt64

    init(reading dependency: DecisionDependency) {
        self.label = dependency.label
        // A caller pre-capture (taken before the caller read the tracked
        // state) wins over a mint-time read: sealing the EARLIER value is the
        // fail-closed direction — anything that mutated in between makes the
        // decision stale rather than silently current.
        self.generation = dependency.precaptured ?? dependency.readGeneration()
    }
}
