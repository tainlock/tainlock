// SPDX-License-Identifier: Apache-2.0
//
//  ProfileHookAdapters.swift
//  TainlockFM
//
//  The iOS/macOS 27 GLUE that plugs Tainlock into Foundation Models' own
//  `LanguageModelSession.DynamicProfile` hooks (P55). Compile-gated exactly
//  like GuardedLanguageModel.swift — `canImport(_CoreSpotlight_FoundationModels)`
//  is the SDK-27 discriminator — and mapped in
//  Scripts/check-conditional-coverage.py to the blocking Xcode 27.2 lane.
//  Under Xcode 26.x this file compiles to nothing; the cores it drives
//  (ToolCallHookCore.swift, HistoryShapingCore.swift) build and are tested
//  on every platform.
//
//  The shapes it rests on are machine-checked (PLATFORM_ASSUMPTIONS.md §12,
//  `fm-ontoolcall-signature`, `fm-ontooloutput-signature`,
//  `fm-historytransform-sync-nonthrowing`,
//  `fm-transcript-toolcall-and-output-members`). The BEHAVIOUR it rests on —
//  that a throw in `onToolCall` stops the tool body — is stated in WWDC26
//  Session 347 and OBSERVED on macOS 27.2/27.2.1 with the on-device model,
//  not stated in the API reference, and not checked on iOS, visionOS, PCC or
//  third-party models (§12 item 4). The tripwire exists for that reason.
//

#if canImport(FoundationModels) && canImport(_CoreSpotlight_FoundationModels) && (os(iOS) || os(macOS) || os(visionOS))
import Foundation
import FoundationModels
import Tainlock
import TainlockDetect

/// Per-session state shared by Tainlock's `DynamicProfile` adapters. Create
/// ONE per session, with the same `ModelSessionTaint` the session's other
/// Tainlock seams use, and the same tools the profile registers.
///
/// **EXPERIMENTAL** (API_STABILITY.md).
///
/// **Guarantees:** a tool call decided through ``LanguageModelSession/DynamicProfile/tainlockGatedToolCalls(_:)``
/// reaches the decision `GuardedTool` would reach for the same inputs (one
/// shared request construction, the same `ToolCallGate`); a tool not passed
/// in `tools` is refused; a tool already wrapped in `GuardedTool` is passed
/// straight through (one decision, one budget charge, one prompt); an output
/// for a refused or never-seen call trips a tripwire (`.securityEvent`,
/// session raised to `.untrusted`, turn ended). **Does not guarantee:**
/// re-validation between the hook's decision and the tool body — the body
/// runs after the hook returns, outside the gate, and `GuardedTool` is the
/// stronger seam for exactly that reason; anything about tools in a profile
/// that does not apply the modifier; anything if the platform stops honouring
/// the veto beyond the tripwire's after-the-fact record.
@available(iOS 27.0, macOS 27.0, visionOS 27.0, *)
public final class TainlockProfileHooks: Sendable {
    let toolCalls: ToolCallHookCore

    /// - Parameters:
    ///   - gate: the gate every tool call is decided by. Its declared
    ///     capabilities, policy, budget and integrity registry apply exactly
    ///     as they do for `GuardedTool`.
    ///   - session: the session taint shared with the session's other seams.
    ///   - tools: the SAME tools the profile registers. A call to a tool not
    ///     listed here is refused. A `GuardedTool` listed here is passed
    ///     through to its own gate.
    ///   - toolOutputTrust: per tool name (exact bytes), the trust of its
    ///     output as content the model reads. Missing names default to
    ///     `.untrusted`, the over-broad direction.
    public init(
        gate: ToolCallGate,
        session: ModelSessionTaint,
        tools: [any Tool],
        toolOutputTrust: [String: TrustLevel] = [:]
    ) {
        var registrations: [String: HookToolRegistration] = [:]
        for tool in tools where registrations[tool.name] == nil {
            registrations[tool.name] = HookToolRegistration(
                passThrough: tool is any PerCallGatedTool,
                outputTrust: toolOutputTrust[tool.name] ?? .untrusted,
                // Same rule as GuardedTool: present metadata only when a
                // registry will verify it (presenting it with none is a
                // misconfiguration the gate denies).
                metadata: gate.verifiesDefinitions ? ToolMetadata(of: tool) : nil)
        }
        self.toolCalls = ToolCallHookCore(gate: gate, session: session, tools: registrations)
    }

    func toolCall(_ call: Transcript.ToolCall) async throws {
        try await toolCalls.decide(
            callID: call.id,
            toolName: call.toolName,
            leaves: ModelAuthoredArguments.leaves(of: call.arguments, at: ""))
    }

    func toolOutput(_ call: Transcript.ToolCall, _ output: Transcript.ToolOutput) async throws {
        var texts: [String] = []
        var unscannable = 0
        for segment in output.segments {
            switch segment {
            case .text(let text): texts.append(text.content)
            case .structure(let structure): texts.append(structure.content.jsonString)
            default: unscannable += 1
            }
        }
        try await toolCalls.observeOutput(
            callID: call.id, toolName: call.toolName, texts: texts, unscannable: unscannable)
    }
}

@available(iOS 27.0, macOS 27.0, visionOS 27.0, *)
extension LanguageModelSession.DynamicProfile {
    /// Decide every model tool call in this profile through Tainlock's gate,
    /// via the platform's own `onToolCall` veto. **EXPERIMENTAL.**
    ///
    /// Installs `onPrompt` (a turn boundary for the tripwire), `onToolCall`
    /// (the decision: admit returns, refuse throws) and `onToolOutput` (the
    /// output is recorded into the session at its declared trust, and the
    /// tripwire runs).
    ///
    /// **Read before relying on it:** a refusal ENDS THE TURN. The platform
    /// throws `LanguageModelSession.ToolCallError` from `respond`, and it
    /// rolls the turn — the user's prompt included — out of the transcript,
    /// so the host must catch the error and resend. Parallel tool calls are
    /// decided concurrently, and when one is refused its admitted siblings
    /// still START (observed on macOS 27.2.1); a sibling body that ignores
    /// cancellation runs to completion with no `onToolOutput`. The tool body
    /// runs after the hook returns, outside the gate — wrap a tool in
    /// `GuardedTool` where re-validation immediately before the body matters.
    public func tainlockGatedToolCalls(
        _ hooks: TainlockProfileHooks
    ) -> some LanguageModelSession.DynamicProfile {
        self
            .onPrompt { _ in hooks.toolCalls.beginTurn() }
            .onToolCall { call in try await hooks.toolCall(call) }
            .onToolOutput { call, output in try await hooks.toolOutput(call, output) }
    }
}
#endif
