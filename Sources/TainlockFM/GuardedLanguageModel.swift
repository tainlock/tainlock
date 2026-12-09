// SPDX-License-Identifier: Apache-2.0
//
//  GuardedLanguageModel.swift
//  TainlockFM
//
//  The iOS/macOS 27 `LanguageModel` decorator: wrap any conforming model and
//  every generation request the session issues is screened by
//  `GuardedModelBoundary` BEFORE the wrapped executor runs — outbound
//  context canonicalized and scanned, server-bound requests gated as the
//  egress events they are (`ModelHandoffGate`), refusals thrown instead of
//  forwarded. A new ENTRY POINT to existing semantics, never new semantics:
//  the equivalence suite (GuardedModelBoundaryTests M1) pins that a wrapped
//  call and a hand-written `guardAction` reach the identical disposition.
//
//  COMPILE GATE (why this exact condition): `canImport(FoundationModels)`
//  is true from SDK 26, but `LanguageModel`/`LanguageModelExecutor` exist
//  only from SDK 27 — referencing them under the plain condition breaks
//  every 26.x build. `_CoreSpotlight_FoundationModels` ships first in
//  SDK 27 (its presence is machine-watched by the
//  `spotlight-search-tool-present-since-27` claim; verified importable
//  under Xcode 27 and NOT importable under Xcode 26.5, both directions,
//  2026-08-09), so its importability is the build-time "is this SDK 27+"
//  discriminator. The os() clause keeps the file off platforms where
//  `SystemLanguageModel` is unavailable.
//
//  WHAT THIS SEAM CANNOT SEE (verified against the 27.2 swiftinterface, first
//  against 27.0 beta 4; PLATFORM_ASSUMPTIONS.md §13):
//  - Streamed output: the executor channel's `Event`/`Action` types expose
//    constructors and no readers, so the decorator forwards the channel to
//    the wrapped executor UNINSPECTED. Output is scanned when it reappears
//    in the next request's transcript; a final turn's output never does —
//    that residual is pinned (M7), not defended. Typed data streamed through
//    27.2's `Event.data` (P52-F5) re-enters as an `Entry.data` and follows
//    the same rule: scanned on re-entry when textual, counted when not.
//  - `generationOptions`: SDK/host configuration, not screened. Request and
//    entry `metadata` IS rendered from SDK 27.2 (P52-F6) but takes a NARROWER
//    egress screen than session content — injection scan, canary check, and
//    only the card/IBAN/API-key/JWT/e-mail detector kinds — so a phone
//    number or a shapeless secret placed in metadata is not caught.
//  - A provider that ignores the request: the wrapped executor receives the
//    full request value; nothing forces it to honor, or limit itself to,
//    the screened content. Wrapping a provider is NOT an endorsement of its
//    data handling — the gate bounds what an honest executor receives, and
//    detects nothing about a dishonest one beyond what left through it.
//  - Anything below the wrapped executor: PCC internals, a provider's
//    backend, the on-device model's own guardrails.
//

#if canImport(FoundationModels) && canImport(_CoreSpotlight_FoundationModels) && (os(iOS) || os(macOS) || os(visionOS))
import Foundation
import FoundationModels
import Tainlock
import TainlockDetect
import UniformTypeIdentifiers

// MARK: - The decorator

/// Wraps any `LanguageModel` so that every generation request is screened
/// and — when the destination is off-device — gated before the wrapped
/// executor runs. Drop-in: pass the wrapped value to
/// `LanguageModelSession(model:)` instead of the bare one.
///
/// **Guarantees:** every `respond` the session routes through this model's
/// executor is screened by ``GuardedModelBoundary`` first (see that type
/// for the exact guarantees — this type adds none of its own); a refusal
/// throws the underlying `TainlockError` from the executor, which the SDK
/// surfaces from the session's `respond`/`streamResponse` call; a prewarm
/// that cannot be gated is dropped rather than forwarded off-device.
/// **Does not guarantee:** anything listed under "what this seam cannot
/// see" in the file header, or anything about sessions created with the
/// bare wrapped model — the decorator only exists where it is installed.
@available(iOS 27.0, macOS 27.0, visionOS 27.0, *)
public struct TainlockGuardedModel<Wrapped: LanguageModel>: LanguageModel {
    let wrapped: Wrapped
    let boundary: GuardedModelBoundary

    /// The wrapped model's own capabilities, unchanged: the decorator adds
    /// screening, never capability claims.
    public var capabilities: LanguageModelCapabilities { wrapped.capabilities }

    public var executorConfiguration: Executor.Configuration {
        Executor.Configuration(wrapped: wrapped.executorConfiguration)
    }

    /// - Parameters:
    ///   - wrapped: the model to guard.
    ///   - gate: the handoff gate for server-bound requests; its policy,
    ///     inspector, and budget apply exactly as for a hand-written
    ///     handoff.
    ///   - session: the session taint this model records into and gates
    ///     against. Share it with the session's `GuardedTool`s and
    ///     `TranscriptSanitizer` so one ratchet covers the whole session.
    ///   - destination: where the wrapped model runs. `nil` (the default)
    ///     derives it: `SystemLanguageModel` → on-device,
    ///     `PrivateCloudComputeLanguageModel` → PCC, a
    ///     ``ModelDestinationDeclaring`` conformer → its declared SERVER
    ///     class (a self-declared `.onDevice` is clamped to
    ///     `.server(.unknown)` — a wrapped provider cannot self-exempt from
    ///     the egress gate), anything else → `.server(.unknown)`, the
    ///     strictest reading. An explicit value overrides derivation and is
    ///     the caller's own word (Principle 4) — the only channel that may
    ///     vouch for `.onDevice`.
    ///   - sessionReadPrivateData: standing declaration that the session
    ///     was exposed to private data the context scan cannot see.
    public init(
        wrapping wrapped: Wrapped,
        gate: ModelHandoffGate,
        session: ModelSessionTaint,
        destination: GuardedModelDestination? = nil,
        sessionReadPrivateData: Bool = false
    ) {
        self.wrapped = wrapped
        self.boundary = GuardedModelBoundary(
            gate: gate,
            destination: destination ?? Self.derivedDestination(of: wrapped),
            session: session,
            sessionReadPrivateData: sessionReadPrivateData)
    }

    /// The destination class, where the type system can determine it —
    /// unknown, and therefore strictest, where it cannot. The two platform
    /// branches are settled by TYPE IDENTITY (`is`), not self-report; only
    /// the ``ModelDestinationDeclaring`` branch trusts a wrapped type's own
    /// word, and that word is CLAMPED so it can never disable the gate.
    static func derivedDestination(of model: Wrapped) -> GuardedModelDestination {
        // Every SystemLanguageModel is on-device WHATEVER its 27 `variant`:
        // Apple documents both variants (AFM Core, AFM Core Advanced) as
        // on-device and only AFM Cloud — PrivateCloudComputeLanguageModel —
        // as server-side (PLATFORM_ASSUMPTIONS.md §13b, DOCUMENTED with both
        // URLs; ASSUMPTIONS.md D16). The variant set is drift-pinned, so a
        // new variant fails CI before this line can trust it.
        if model is SystemLanguageModel { return .onDevice }
        if model is PrivateCloudComputeLanguageModel { return .server(.privateCloudCompute) }
        if let declaring = model as? any ModelDestinationDeclaring {
            // A wrapped type's self-declaration may refine the server class
            // but never take the model off the egress path — see
            // ``GuardedModelDestination/honoringSelfDeclaration(_:)`` for the
            // full rationale (a self-declared `.onDevice` clamps to
            // `.server(.unknown)`; a wrapped provider is outside the trust
            // base, Principles 3 and 4).
            return GuardedModelDestination
                .honoringSelfDeclaration(declaring.tainlockModelDestination)
        }
        return .server(.unknown)
    }

    // MARK: The decorating executor

    /// The executor the session drives. Screens each request through the
    /// model's boundary, then forwards request, wrapped model, and the
    /// UNTOUCHED channel to the wrapped executor — the channel's event
    /// types are write-only at this seam, so forwarding wholesale is the
    /// honest spelling of "Tainlock does not inspect the stream".
    public struct Executor: LanguageModelExecutor {
        public typealias Model = TainlockGuardedModel<Wrapped>

        /// Wraps the wrapped executor's configuration; carries nothing of
        /// Tainlock's (policy and session live on the MODEL value, which
        /// `respond` receives — configurations must stay `Hashable`).
        public struct Configuration: Hashable, Sendable {
            let wrapped: Wrapped.Executor.Configuration
        }

        private let wrappedExecutor: Wrapped.Executor

        public init(configuration: Configuration) throws {
            self.wrappedExecutor = try Wrapped.Executor(
                configuration: configuration.wrapped)
        }

        /// Forwarded ONLY for an on-device destination. A prewarm carries
        /// the transcript and this hook is synchronous and non-throwing —
        /// it cannot await the gate — so for any server or unknown
        /// destination it is dropped (fail closed: warm-start latency is
        /// the price of not leaking a transcript around the gate).
        public func prewarm(model: Model, transcript: Transcript) {
            guard model.boundary.forwardsPrewarm else { return }
            wrappedExecutor.prewarm(model: model.wrapped, transcript: transcript)
        }

        public func respond(
            to request: LanguageModelExecutorGenerationRequest,
            model: Model,
            streamingInto channel: LanguageModelExecutorGenerationChannel
        ) async throws {
            let context = GuardedModelRequestContext(request: request)
            try await model.boundary.screenAndForward(context) {
                try await wrappedExecutor.respond(
                    to: request,
                    model: model.wrapped,
                    streamingInto: channel)
            }
        }
    }
}

// MARK: - Rendering a request for the screen

@available(iOS 27.0, macOS 27.0, visionOS 27.0, *)
extension GuardedModelRequestContext {
    /// Everything screenable in one generation request, flattened to text:
    /// every transcript segment (instructions, prompts, responses, tool
    /// calls and outputs, reasoning), plus every enabled tool's definition —
    /// name, description, and canonical schema text, the same rendering
    /// `ToolMetadata` pins, because those are model-visible text that
    /// leaves the device with the request.
    ///
    /// Segments with no faithful text form fail toward EVIDENCE, never
    /// silence: image attachments count as unscannable, and so does every
    /// entry, segment, or attachment kind these switches do not name —
    /// carried by the `@unknown default` arms, counted, never skipped.
    ///
    /// SDK 27.2's typed data payloads — `Entry.data` and `Attachment.data`
    /// (P52-F2) — are named explicitly: a textual payload (declared
    /// `public.text` AND valid UTF-8) is rendered as a segment and scanned
    /// exactly like any other; anything else counts as unscannable. Those
    /// two cases exist only from 27.2, so their arms are compiled only when
    /// `canImport(FoundationModels, _version: 2.1.14)` — the module version
    /// the 27.2 SDK ships on every platform (beta 4 of 27.0 ships 2.0.6x,
    /// 26.5 ships 1.5.2; verified on those three SDKs, 2026-12-06). On an
    /// SDK below that version the arms compile away and a data payload, if
    /// that SDK has one, reaches `@unknown default` and is counted: the
    /// gate can only err toward the weaker DETECTION, never toward a build
    /// break or a silent skip. 27.0 GA and 27.1 SDKs were not available to
    /// verify against.
    ///
    /// The switch names ONLY cases present in every SDK it builds against.
    /// Beta 4 of SDK 27.0 shipped `Segment.custom`; the 27.2 SDK does not
    /// (P52-F1 — naming it was a hard compile error for every adopter on a
    /// released Xcode 27). It is deliberately not named here, so the file
    /// compiles whether or not the SDK in use declares it; where it still
    /// exists it reaches the `@unknown default` arm and counts as
    /// unscannable. The 27.2 case lists of all three enums are pinned
    /// exactly by the `fm-transcript-*-cases` sdk-check claims
    /// (PLATFORM_ASSUMPTIONS.md §13.6, P52-F3), so the next added, removed,
    /// or reordered case goes red in the drift check before it reaches an
    /// adopter's build.
    init(request: LanguageModelExecutorGenerationRequest) {
        var texts: [String] = []
        var unscannable = 0
        var metadata: [String] = []

        #if canImport(FoundationModels, _version: 2.1.14)
        // METADATA (P52-F6). From SDK 27.2 every metadata field the request
        // and its entries carry is `GeneratedContent`, which has a faithful
        // text form — the same `jsonString` rendering structured segments
        // use. Beta 4 typed them `any Codable & Sendable & Equatable`, with
        // no faithful rendering, so this stays behind the 27.2 module gate.
        // One text per metadata SOURCE, keys sorted so the rendering is
        // deterministic. Empty metadata renders nothing.
        func addMetadata(_ fields: [String: GeneratedContent]) {
            guard !fields.isEmpty else { return }
            metadata.append(
                fields.sorted { $0.key < $1.key }
                    .map { "\($0.key): \($0.value.jsonString)" }
                    .joined(separator: "\n"))
        }
        func addMetadata(_ content: GeneratedContent) {
            guard content != GeneratedContent(properties: [:]) else { return }
            metadata.append(content.jsonString)
        }
        addMetadata(request.metadata)
        #endif

        /// A typed data payload: rendered and scanned when textual, counted
        /// when not — see `textualDataContent(contentType:content:)`.
        func renderData(contentType: UTType, content: Data) {
            if let text = Self.textualDataContent(contentType: contentType, content: content) {
                texts.append(text)
            } else {
                unscannable += 1
            }
        }

        func render(_ attachment: Transcript.Attachment) {
            switch attachment {
            case .image:
                unscannable += 1
            #if canImport(FoundationModels, _version: 2.1.14)
            case .data(let data):
                if #available(iOS 27.2, macOS 27.2, visionOS 27.2, *) {
                    renderData(contentType: data.contentType, content: data.content)
                    addMetadata(data.metadata)
                } else {
                    unscannable += 1
                }
            #endif
            @unknown default:
                unscannable += 1
            }
        }

        func render(_ segments: [Transcript.Segment]) {
            for segment in segments {
                switch segment {
                case .text(let text):
                    texts.append(text.content)
                case .structure(let structure):
                    texts.append(structure.content.jsonString)
                case .attachment(let attachment):
                    // The label is plain model-visible TEXT and takes the
                    // normal full screen as a segment (P52-F6).
                    if let label = attachment.label, !label.isEmpty {
                        texts.append(label)
                    }
                    render(attachment.content)
                @unknown default:
                    unscannable += 1
                }
            }
        }

        for entry in request.transcript {
            switch entry {
            case .instructions(let instructions):
                render(instructions.segments)
            case .prompt(let prompt):
                render(prompt.segments)
                #if canImport(FoundationModels, _version: 2.1.14)
                addMetadata(prompt.metadata)
                #endif
            case .response(let response):
                render(response.segments)
                #if canImport(FoundationModels, _version: 2.1.14)
                addMetadata(response.metadata)
                #endif
            case .reasoning(let reasoning):
                render(reasoning.segments)
                #if canImport(FoundationModels, _version: 2.1.14)
                addMetadata(reasoning.metadata)
                #endif
            case .toolOutput(let output):
                render(output.segments)
            case .toolCalls(let calls):
                for call in calls {
                    texts.append("\(call.toolName)(\(call.arguments.jsonString))")
                    #if canImport(FoundationModels, _version: 2.1.14)
                    addMetadata(call.metadata)
                    #endif
                }
            #if canImport(FoundationModels, _version: 2.1.14)
            case .data(let data):
                if #available(iOS 27.2, macOS 27.2, visionOS 27.2, *) {
                    renderData(contentType: data.contentType, content: data.content)
                    addMetadata(data.metadata)
                } else {
                    unscannable += 1
                }
            #endif
            @unknown default:
                unscannable += 1
            }
        }

        self.init(
            transcriptSegments: texts,
            toolDefinitionTexts: request.enabledToolDefinitions.map { definition in
                definition.name + "\n" + definition.description + "\n"
                    + ToolMetadata.canonicalSchemaText(definition.parameters)
            },
            unscannableSegmentCount: unscannable)
        self.metadataTexts = metadata
    }
}

// MARK: - ToolCallingMode from the posture rule

@available(iOS 27.0, macOS 27.0, visionOS 27.0, *)
extension SessionToolPosture.Verdict {
    /// The SDK knob for this verdict. Total over the two-case vocabulary,
    /// and structurally incapable of producing `.required` — forcing the
    /// model to call a tool is never a security posture.
    public var toolCallingMode: GenerationOptions.ToolCallingMode {
        switch self {
        case .allowed: return .allowed
        case .disallowed: return .disallowed
        }
    }
}
#endif
