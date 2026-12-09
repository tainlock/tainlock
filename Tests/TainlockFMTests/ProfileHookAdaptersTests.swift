// SPDX-License-Identifier: Apache-2.0
//
//  ProfileHookAdaptersTests.swift
//  TainlockFMTests — the 27 glue of the DynamicProfile hook adapters (P55)
//
//  The decisions live in ToolCallHookCore (and its tests, on every platform).
//  These pin what only the SDK-27 glue can show: that the modifiers compose
//  into a real profile and session, that a GuardedTool is recognised as the
//  stronger seam and passed through, that every other tool is gated, and
//  that `Transcript.ToolCall.arguments` flatten exactly as GuardedTool's
//  typed arguments do. Gated on the SDK-27 discriminator at compile time and
//  on #available at run time, like GuardedLanguageModelTests.
//

#if canImport(FoundationModels) && canImport(_CoreSpotlight_FoundationModels) && (os(iOS) || os(macOS) || os(visionOS))
import Foundation
import FoundationModels
import Tainlock
import Testing

@testable import TainlockFM

@available(iOS 27.0, macOS 27.0, visionOS 27.0, *)
@Generable
private struct HookNoteArguments {
    var text: String
    var tags: [String]
}

@available(iOS 27.0, macOS 27.0, visionOS 27.0, *)
private struct HookNoteTool: Tool {
    let name = "record_note"
    let description = "Records a note."
    func call(arguments: HookNoteArguments) async throws -> String { "recorded" }
}

@available(iOS 27.0, macOS 27.0, visionOS 27.0, *)
private struct HookSendTool: Tool {
    let name = "send_message"
    let description = "Sends a message."
    func call(arguments: HookNoteArguments) async throws -> String { "sent" }
}

@Suite("TainlockProfileHooks — the 27 glue")
struct ProfileHookAdaptersTests {
    private func gate() -> ToolCallGate {
        ToolCallGate(
            tainlock: Tainlock(policy: .strictDefault, host: RecordingHost(), audit: AuditLog()),
            capabilities: ["record_note": [.mutatesLocalState], "send_message": [.externalSideEffect]])
    }

    @Test("G1: the modifier composes into a real profile and session")
    func modifierComposes() throws {
        guard #available(iOS 27.0, macOS 27.0, visionOS 27.0, *) else { return }
        let hooks = TainlockProfileHooks(
            gate: gate(), session: ModelSessionTaint(label: "g1"), tools: [HookNoteTool()])
        let profile = LanguageModelSession.Profile { HookNoteTool() }
            .tainlockGatedToolCalls(hooks)
        _ = LanguageModelSession(profile: profile)
    }

    @Test("G2: a GuardedTool is passed through; a bare tool is gated; output trust is per name")
    func registration() throws {
        guard #available(iOS 27.0, macOS 27.0, visionOS 27.0, *) else { return }
        let g = gate()
        let session = ModelSessionTaint(label: "g2")
        let hooks = TainlockProfileHooks(
            gate: g, session: session,
            tools: [GuardedTool(HookNoteTool(), gate: g, taint: session), HookSendTool()],
            toolOutputTrust: ["send_message": .userProvided])
        let note = try #require(hooks.toolCalls.tools["record_note"])
        let send = try #require(hooks.toolCalls.tools["send_message"])
        #expect(note.passThrough)
        #expect(!send.passThrough)
        #expect(send.outputTrust == .userProvided)
        #expect(note.outputTrust == .untrusted, "an unnamed tool's output defaults to untrusted")
        #expect(send.metadata == nil, "no integrity registry wired, so no metadata is presented")
    }

    /// The SAME leaves, possibly in a different ORDER: content parsed from
    /// JSON lists keys sorted, a typed value lists them in declaration order
    /// (measured here on 27.2). No decision reads the order — signals are
    /// unioned — but the argument provenance lines and the budget's
    /// repeat-call fingerprint follow it, so a hook call and a GuardedTool
    /// call with equal arguments may fingerprint differently. Each path is
    /// consistent with itself. Named in the adapter's limits.
    @Test("G3: hook arguments flatten to the same leaves as GuardedTool's typed arguments")
    func argumentFlatteningMatches() throws {
        guard #available(iOS 27.0, macOS 27.0, visionOS 27.0, *) else { return }
        let content = try GeneratedContent(json: #"{"text": "buy milk", "tags": ["home", "a.b"]}"#)
        let typed = try HookNoteArguments(content)
        let fromHook = ModelAuthoredArguments.leaves(of: content, at: "")
        let fromTyped = ModelAuthoredArguments.leaves(of: typed.generatedContent, at: "")
        #expect(Set(fromHook.map { "\($0.path)=\($0.text)" })
                == Set(fromTyped.map { "\($0.path)=\($0.text)" }))
        #expect(fromHook.count == fromTyped.count)
    }
}
#endif
