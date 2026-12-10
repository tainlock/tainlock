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
import UniformTypeIdentifiers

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
    let history: HistoryShapingCore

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
    ///     `.untrusted`, the over-broad direction. Under
    ///     ``LanguageModelSession/DynamicProfile/tainlockShapedHistory(_:)``
    ///     an `.untrusted` output is FENCED and PII-REDACTED in the model's
    ///     view, so a tool whose job is to return contact details needs a
    ///     declared trust here (or a sanitizer configured without those
    ///     kinds).
    ///   - promptTrust: how ``LanguageModelSession/DynamicProfile/tainlockShapedHistory(_:)``
    ///     treats prompt entries. Default `.userProvided` (canonicalized,
    ///     not fenced). A host that builds prompts from third-party content
    ///     ("summarize: <email>") must pass `.untrusted` or shape that
    ///     content itself.
    ///   - sanitizer: the PII/secret configuration shaping uses.
    public init(
        gate: ToolCallGate,
        session: ModelSessionTaint,
        tools: [any Tool],
        toolOutputTrust: [String: TrustLevel] = [:],
        promptTrust: TrustLevel = .userProvided,
        sanitizer: TranscriptSanitizer = TranscriptSanitizer()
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
        self.history = HistoryShapingCore(
            session: session, redactor: sanitizer.configuredRedactor,
            promptTrust: promptTrust, toolOutputTrust: toolOutputTrust)
    }

    // MARK: historyTransform: Transcript.Entry <-> ShapingEntry

    func shape(_ entries: [Transcript.Entry]) -> [Transcript.Entry] {
        let views = entries.map(Self.shapingEntry)
        let shaped = history.shape(views)
        return zip(entries, shaped).map(Self.apply)
    }

    static func shapingEntry(_ entry: Transcript.Entry) -> ShapingEntry {
        var texts: [String] = []
        var scanned: [String] = []
        var unscannable = 0

        #if canImport(FoundationModels, _version: 2.1.14)
        func addMetadata(_ fields: [String: GeneratedContent]) {
            guard !fields.isEmpty else { return }
            scanned.append(fields.sorted { $0.key < $1.key }
                .map { "\($0.key): \($0.value.jsonString)" }.joined(separator: "\n"))
        }
        #endif

        func collect(_ segments: [Transcript.Segment]) {
            for segment in segments {
                switch segment {
                case .text(let text):
                    texts.append(text.content)
                case .structure(let structure):
                    scanned.append(structure.content.jsonString)
                case .attachment(let attachment):
                    if let label = attachment.label, !label.isEmpty { scanned.append(label) }
                    switch attachment.content {
                    case .image:
                        unscannable += 1
                    #if canImport(FoundationModels, _version: 2.1.14)
                    case .data(let data):
                        if #available(iOS 27.2, macOS 27.2, visionOS 27.2, *),
                           let text = GuardedModelRequestContext.textualDataContent(
                               contentType: data.contentType, content: data.content) {
                            scanned.append(text)
                        } else {
                            unscannable += 1
                        }
                    #endif
                    @unknown default:
                        unscannable += 1
                    }
                @unknown default:
                    unscannable += 1
                }
            }
        }

        let kind: ShapingEntry.Kind
        switch entry {
        case .instructions(let instructions):
            kind = .instructions
            collect(instructions.segments)
        case .prompt(let prompt):
            kind = .prompt
            collect(prompt.segments)
            #if canImport(FoundationModels, _version: 2.1.14)
            addMetadata(prompt.metadata)
            #endif
        case .toolOutput(let output):
            kind = .toolOutput(toolName: output.toolName)
            collect(output.segments)
        case .response(let response):
            kind = .modelOutput
            collect(response.segments)
        case .reasoning(let reasoning):
            kind = .modelOutput
            collect(reasoning.segments)
        case .toolCalls(let calls):
            kind = .modelOutput
            for call in calls { scanned.append("\(call.toolName)(\(call.arguments.jsonString))") }
        #if canImport(FoundationModels, _version: 2.1.14)
        case .data(let data):
            if #available(iOS 27.2, macOS 27.2, visionOS 27.2, *),
               let text = GuardedModelRequestContext.textualDataContent(
                   contentType: data.contentType, content: data.content) {
                kind = .textualData
                texts.append(text)
            } else {
                kind = .unshapeable
            }
        #endif
        @unknown default:
            kind = .unshapeable
        }
        return ShapingEntry(id: entry.id, kind: kind, texts: texts,
                            scannedOnly: scanned, unscannable: unscannable)
    }

    /// Write the shaped texts back into the entry's TEXT segments, in order.
    /// Everything else — structure, attachments, ids, options, metadata — is
    /// left exactly as it was.
    static func apply(_ entry: Transcript.Entry, _ shaped: ShapingEntry) -> Transcript.Entry {
        var replacements = shaped.texts.makeIterator()
        func rewrite(_ segments: [Transcript.Segment]) -> [Transcript.Segment] {
            segments.map { segment in
                guard case .text(var text) = segment, let next = replacements.next() else {
                    return segment
                }
                text.content = next
                return .text(text)
            }
        }
        switch entry {
        case .instructions(var instructions):
            instructions.segments = rewrite(instructions.segments)
            return .instructions(instructions)
        case .prompt(var prompt):
            prompt.segments = rewrite(prompt.segments)
            return .prompt(prompt)
        case .toolOutput(var output):
            output.segments = rewrite(output.segments)
            return .toolOutput(output)
        #if canImport(FoundationModels, _version: 2.1.14)
        case .data(var data):
            if #available(iOS 27.2, macOS 27.2, visionOS 27.2, *),
               shaped.kind == .textualData, let text = shaped.texts.first {
                data.content = Data(text.utf8)
                return .data(data)
            }
            return entry
        #endif
        default:
            return entry
        }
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

    /// Shape the history the model sees on each inference: untrusted tool
    /// output (and, with `promptTrust: .untrusted`, prompts) is fenced,
    /// sink-stripped and PII-redacted, behind a preamble that tells the
    /// model not to obey it. **EXPERIMENTAL.**
    ///
    /// **COST FIRST.** The empirical annex (EMPIRICAL_ANNEX.md) measures, on
    /// Apple's on-device model, that most shaped answers echo the preamble
    /// back to the user and that on benign mail shaping suppresses the action
    /// tool — LEGITIMATE tool use too. Its figures are attributed to an OS
    /// build, fence format and commit, and are not copied here. Untrusted tool output is
    /// PII-REDACTED in the model's view: a tool that returns contact details
    /// returns placeholders unless its output trust is declared in
    /// `toolOutputTrust` or the sanitizer is configured without those kinds.
    /// Shaping is defence in depth; the gate is the boundary.
    ///
    /// **What it cannot do.** It cannot refuse anything (the transform cannot
    /// throw), and it changes ONE inference's view: the stored transcript
    /// keeps the original text. Egress still needs `TainlockGuardedModel`,
    /// which screens the shaped view (ASSUMPTIONS.md B22), and stored history
    /// still needs `CompactionBoundary`. Every text it sees is queued into the
    /// session before it shapes, and the session absorbs that before any
    /// read, so nothing is shaped away unrecorded whatever order the
    /// modifiers are applied in.
    public func tainlockShapedHistory(
        _ hooks: TainlockProfileHooks
    ) -> some LanguageModelSession.DynamicProfile {
        self.historyTransform { entries in hooks.shape(entries) }
    }
}
#endif
