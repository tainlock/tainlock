// SPDX-License-Identifier: Apache-2.0
//
//  ProfileHookExamples.swift
//  TainlockExamples
//
//  The iOS/macOS 27 DynamicProfile hook adapters, end to end, compile-checked
//  (P55). The SDK-27 discriminator gates it exactly like the adapters
//  themselves, so under Xcode 26.x this file compiles to nothing.
//
//  Read the two honest limits before copying it:
//   • `.tainlockGatedToolCalls` is WEAKER than wrapping each tool in
//     `GuardedTool`: the tool body runs after the hook returns, outside the
//     gate, with no re-validation in between. Wrap a tool whose decision
//     must hold right up to its side effect.
//   • `.tainlockShapedHistory` has a measured COST (EMPIRICAL_ANNEX.md):
//     preamble echo in answers, suppressed legitimate tool use, and PII
//     redaction of untrusted tool output in the model's view. It is defence
//     in depth; the gate is the boundary. Leave it off unless you want it.
//

#if canImport(FoundationModels) && canImport(_CoreSpotlight_FoundationModels) && (os(iOS) || os(macOS) || os(visionOS))
import Foundation
import FoundationModels
import Tainlock
import TainlockFM

@available(iOS 27.0, macOS 27.0, visionOS 27.0, *)
enum ProfileHookExamples {
    /// One session whose model tool calls are decided by Tainlock through
    /// Apple's own `onToolCall` veto, with history shaping turned on.
    ///
    /// A refusal ends the turn: `respond` throws
    /// `LanguageModelSession.ToolCallError` and the platform drops the turn
    /// from the transcript, so the caller catches it and decides what to do.
    static func guardedSession(tainlock: Tainlock) -> (LanguageModelSession, ModelSessionTaint) {
        let send = SendMessageTool()
        let gate = ToolCallGate(
            tainlock: tainlock,
            capabilities: [send.name: [.readsPrivateData, .externalSideEffect]])
        let session = ModelSessionTaint(label: "mail-assistant")
        let hooks = TainlockProfileHooks(gate: gate, session: session, tools: [send])
        let profile = LanguageModelSession.Profile { send }
            .tainlockGatedToolCalls(hooks)
            .tainlockShapedHistory(hooks) // optional; read its cost first
        return (LanguageModelSession(profile: profile), session)
    }

    /// Calling it: a refused tool call surfaces as an error from `respond`.
    static func run(_ prompt: String, tainlock: Tainlock) async -> String {
        let (model, _) = guardedSession(tainlock: tainlock)
        do {
            return try await model.respond(to: prompt).content
        } catch let error as LanguageModelSession.ToolCallError {
            // The gate refused a tool call (or the user declined it). The
            // turn is gone from the transcript; resend once the user decides.
            return "Not sent: \(error.underlyingError)"
        } catch {
            return "Failed: \(error)"
        }
    }
}
#endif
