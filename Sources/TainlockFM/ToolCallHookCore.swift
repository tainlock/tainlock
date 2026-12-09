// SPDX-License-Identifier: Apache-2.0
//
//  ToolCallHookCore.swift
//  TainlockFM
//
//  The SDK-independent brain of the iOS/macOS 27 `onToolCall` adapter
//  (`TainlockProfileHooks.tainlockGatedToolCalls`, ProfileHookAdapters.swift).
//  A NEW ENTRY POINT to existing semantics: each model tool call is decided
//  by `ToolCallGate.run` exactly as `GuardedTool` decides it — the request is
//  built by the same `ToolCallRequest.modelAuthored`, capabilities come from
//  the gate's pin-time declarations, arguments are canonicalized and scanned,
//  and the session's exposure, both signal classes and its exposure
//  generation are bound in. No new policy, disposition, or wire value.
//
//  WHAT IS WEAKER THAN `GuardedTool`, stated first (P55 A3). Through the
//  hook, the gate decides with an EMPTY body, and the platform runs the tool
//  after the hook returns, outside the gate:
//   • the decision token's second re-validation runs before the empty body,
//     not before the tool, so a pin or exposure change between the hook and
//     the tool body is not caught;
//   • the token is spent on the empty body, not bound to the execution;
//   • that the body receives the arguments the hook saw is OBSERVED on macOS
//     27.2.1 (14 of 14 calls), not guaranteed;
//   • the admission record attests admission; execution is confirmed only by
//     the session-log line `onToolOutput` writes. Every record of a hook
//     decision carries the `executionNote` provenance line saying so.
//  `GuardedTool` re-validates immediately before the body and runs the body
//  inside the gate. It stays the stronger seam, and a tool wrapped in it is
//  passed straight through here (one decision, one charge, one prompt).
//
//  THE TRIPWIRE (P55 A7). Apple states the veto in a WWDC session, not in
//  the API reference, and it was observed on one platform. If an OS stopped
//  honouring a throw, this adapter would silently become an observer. The
//  hook ids match across `onToolCall` and `onToolOutput` (observed), so the
//  core keeps the calls it refused and the calls it has seen, and an output
//  for a REFUSED call, or for a call it NEVER saw, is proof the veto failed
//  or was bypassed: a `.securityEvent` audit record, the session raised to
//  `.untrusted`, and a throw that ends the turn before the model reads the
//  output. It cannot undo the side effect — the body already ran.
//
//  Bounds. Outstanding calls (seen, no output yet) and refused calls are
//  each capped at 1024 and cleared at every turn boundary (`onPrompt`).
//  Outstanding entries leave the set when their output arrives, so a long
//  sequential tool loop never approaches the cap. At the cap a NEW call is
//  refused (fail closed) rather than tracked blind. A refused id past its cap
//  is evicted oldest-first; its output then reads as "never seen", which
//  still trips.
//
//  Principle 1 holds: the decision is ToolCallGate's deterministic gate; the
//  bookkeeping here is sets of strings.
//

import Foundation
import Tainlock
import TainlockDetect

/// How the hook adapter treats one tool the host registered with it.
struct HookToolRegistration: Sendable {
    /// A ``GuardedTool``: it gates every call inside its own body, so the
    /// hook only does tripwire bookkeeping for it.
    let passThrough: Bool
    /// Trust of the tool's output as content the model reads.
    let outputTrust: TrustLevel
    /// The tool's live definition, verified against the gate's pins when an
    /// integrity registry is wired.
    let metadata: ToolMetadata?
}

/// The SDK-independent core of the `onToolCall`/`onToolOutput` adapter.
///
/// **Guarantees:** for the same tool name, argument leaves and session
/// state, ``decide(callID:toolName:leaves:)`` reaches the decision
/// `ToolCallGate.run` reaches for `GuardedTool` (shared request
/// construction, same gate); a tool the host did not register is refused;
/// a tool output for a refused or never-seen call trips the tripwire.
/// **Does not guarantee:** re-validation between the decision and the tool
/// body, or anything about a call the platform runs without invoking the
/// hook at all (only its OUTPUT can trip the wire, and only if
/// `onToolOutput` fires).
///
/// `@unchecked Sendable` is justified (project rule): the only mutable state
/// is the two bookkeeping sets and the refused-id order, all accessed inside
/// `lock`.
final class ToolCallHookCore: @unchecked Sendable {
    static let maxOutstanding = 1024
    static let maxRefused = 1024

    /// On every record of a decision reached through the hook.
    static let executionNote =
        "execution: outside-gate (onToolCall hook): on admission the tool body runs "
        + "after the gate returns, without re-validation; GuardedTool is the stronger seam"

    let gate: ToolCallGate
    let session: ModelSessionTaint
    let tools: [String: HookToolRegistration]

    private let lock = NSLock()
    private var outstanding: Set<String> = []
    private var refused: Set<String> = []
    private var refusedOrder: [String] = []

    init(gate: ToolCallGate, session: ModelSessionTaint, tools: [String: HookToolRegistration]) {
        self.gate = gate
        self.session = session
        self.tools = tools
    }

    /// A new turn (`onPrompt`): nothing from the previous turn can still
    /// produce an output, so both sets start empty.
    func beginTurn() {
        lock.lock()
        defer { lock.unlock() }
        outstanding.removeAll()
        refused.removeAll()
        refusedOrder.removeAll()
    }

    /// Decide one model tool call (`onToolCall`). Returns normally to admit;
    /// throws to refuse, which the platform turns into a vetoed call and an
    /// ended turn.
    func decide(
        callID: String,
        toolName: String,
        leaves: [(path: String, text: String)]
    ) async throws {
        guard track(callID) else {
            markRefused(callID)
            await gate.recordAdapterEvent(
                toolName: toolName, outcome: .denied, incomingTrust: .untrusted,
                provenance: [Self.executionNote,
                             "onToolCall adapter: \(Self.maxOutstanding) calls outstanding; "
                                + "refusing rather than tracking blind"])
            throw TainlockError.denied(reason:
                "Too many tool calls outstanding (\(Self.maxOutstanding)) for the onToolCall "
                + "adapter to track; refusing (fail closed).")
        }
        guard let registration = tools[toolName] else {
            markRefused(callID)
            await gate.recordAdapterEvent(
                toolName: toolName, outcome: .denied, incomingTrust: .untrusted,
                provenance: [Self.executionNote,
                             "onToolCall adapter: tool not registered with the adapter"])
            throw TainlockError.denied(reason:
                "Tool '\(ToolCallGate.displaySafe(toolName))' was not registered with the "
                + "onToolCall adapter; refusing (fail closed).")
        }
        if registration.passThrough { return }
        let exposure = await session.exposure
        let request = ToolCallRequest.modelAuthored(
            toolName: toolName, leaves: leaves, exposure: exposure)
        do {
            try await gate.run(
                request,
                toolMetadata: registration.metadata,
                session: session,
                toolOutputTrust: registration.outputTrust,
                adapterProvenance: [Self.executionNote]
            ) { () }
        } catch {
            markRefused(callID)
            throw error
        }
    }

    /// Record one tool output (`onToolOutput`) and run the tripwire.
    ///
    /// - Parameters:
    ///   - texts: the output's text segments, rendered.
    ///   - unscannable: segments with no text form.
    func observeOutput(
        callID: String,
        toolName: String,
        texts: [String],
        unscannable: Int
    ) async throws {
        enum State { case expected, refusedProducedOutput, neverSeen }
        let state: State = {
            lock.lock()
            defer { lock.unlock() }
            if refused.contains(callID) { return .refusedProducedOutput }
            return outstanding.remove(callID) == nil ? .neverSeen : .expected
        }()
        switch state {
        case .refusedProducedOutput:
            try await trip(toolName: toolName,
                           reason: "a call the onToolCall adapter refused produced output; "
                               + "the platform did not honour the veto")
        case .neverSeen:
            try await trip(toolName: toolName,
                           reason: "a tool produced output for a call the onToolCall adapter "
                               + "never saw; the hook was bypassed")
        case .expected:
            guard let registration = tools[toolName], !registration.passThrough else {
                // A GuardedTool recorded its own output inside the gate.
                return
            }
            let origin = "\(ToolCallGate.displaySafe(toolName)) output (onToolOutput)"
            for text in texts {
                await session.expose(text: text, trust: registration.outputTrust, origin: origin)
            }
            if texts.isEmpty || unscannable > 0 {
                await session.expose(
                    to: registration.outputTrust,
                    origin: "\(origin): \(unscannable) segment(s) with no text form")
            }
        }
    }

    private func trip(toolName: String, reason: String) async throws {
        await gate.recordAdapterEvent(
            toolName: toolName, outcome: .securityEvent, incomingTrust: .untrusted,
            provenance: [Self.executionNote, "onToolCall tripwire: \(reason)"])
        await session.expose(to: .untrusted, origin: "onToolCall tripwire: \(reason)")
        throw TainlockError.denied(reason: "onToolCall tripwire: \(reason). The tool body "
            + "already ran; the turn is ended so the model does not read its output.")
    }

    /// Track a newly seen call. False when the outstanding set is full.
    private func track(_ callID: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if outstanding.contains(callID) { return true }
        guard outstanding.count < Self.maxOutstanding else { return false }
        outstanding.insert(callID)
        return true
    }

    private func markRefused(_ callID: String) {
        lock.lock()
        defer { lock.unlock() }
        outstanding.remove(callID)
        guard refused.insert(callID).inserted else { return }
        refusedOrder.append(callID)
        if refusedOrder.count > Self.maxRefused {
            refused.remove(refusedOrder.removeFirst())
        }
    }

    /// Test seam: the bookkeeping sizes.
    var trackedCounts: (outstanding: Int, refused: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (outstanding.count, refused.count)
    }
}
