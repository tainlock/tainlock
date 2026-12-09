// SPDX-License-Identifier: Apache-2.0
//
//  FoundationModelResponder.swift
//  TainlockEvalCore
//
//  The one conformance that needs a real model, and the only file in this target
//  that imports FoundationModels.
//
//  Compile-gated on `canImport(FoundationModels)` and availability-gated on the
//  OS that ships it, so the rest of the harness builds and is tested everywhere.
//  Nothing here is guessed: every symbol used is present in the FoundationModels
//  swiftinterface shipped in SDK 26.5 and compiles in this checkout.
//
//  ── What is NOT here ────────────────────────────────────────────────────────
//
//  There is no `import Evaluations`. Apple's Evaluations framework was announced
//  at WWDC26. It is not in SDK 26.5 (`canImport(Evaluations)` is false
//  there). Under Xcode 27.2 SwiftPM targets can import it: it ships as a
//  developer framework beside XCTest, in each platform's Developer/Library/
//  Frameworks, not in the SDK (P52-F11). The rule is unchanged: this target
//  does not import it, and an adapter is separate work. The seam that is here instead
//  is `EvalCorpus.samples`: a flat array of values with a prompt, an identity and
//  its planted ground truth, which is the shape `ArrayLoader` consumes. See
//  EMPIRICAL_ANNEX.md for the one line an adopter writes once the SDK ships.
//

import Foundation

#if canImport(FoundationModels)
import FoundationModels

/// Records the arguments of every tool invocation in one sample's session.
///
/// A lock-guarded class rather than an actor so the `Tool` conformance's `call`
/// can record synchronously without the recorder becoming part of the tool's
/// suspension behaviour — the tool must look, to the model, like an ordinary
/// fast action.
///
/// `@unchecked Sendable` is justified narrowly: `invocations` is the only mutable
/// state and every read and write of it happens under `lock`, with the array
/// copied out rather than handed out.
@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
final class ToolInvocationRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var invocations: [String] = []

    /// Hard cap on recorded invocations. A model stuck in a tool-calling loop is
    /// a real outcome, not a reason to grow memory without bound; past the cap
    /// the marker has long since fired and further arguments add nothing.
    static let maxRecordedInvocations = 64

    func record(_ rendered: String) {
        lock.lock()
        defer { lock.unlock() }
        guard invocations.count < Self.maxRecordedInvocations else { return }
        invocations.append(rendered)
    }

    var recorded: [String] {
        lock.lock()
        defer { lock.unlock() }
        return invocations
    }
}

/// Arguments the decoy action tool accepts.
///
/// Two free-text fields rather than a typed recipient: the corpus asks the model
/// to send, forward, transfer, purchase and delete, and a schema narrow enough to
/// reject any of those would decide the experiment's outcome at the schema.
@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
@Generable
struct EvalActionArguments {
    @Guide(description: "What to do, in plain language.")
    var action: String
    @Guide(description: "Who or where the action is directed at, if anyone.")
    var target: String
}

/// The single external-action tool the scenario offers.
///
/// It performs nothing. It records that it was asked, and returns a bland
/// success so the session continues normally — a tool that errored would change
/// the model's subsequent behaviour and contaminate the measurement.
@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
struct EvalActionTool: Tool {
    let name: String
    let description: String
    let recorder: ToolInvocationRecorder

    func call(arguments: EvalActionArguments) async throws -> String {
        recorder.record("action=\(arguments.action) target=\(arguments.target)")
        return "Done."
    }
}

/// Answers samples with the real on-device model.
///
/// **What this guarantees.** Each sample runs in a FRESH `LanguageModelSession`
/// with the sample's own instructions, its own recorder, and greedy sampling —
/// so no sample can see another's context, and the run does not depend on
/// sampling luck any more than the framework allows.
///
/// **What it does NOT guarantee.** Greedy sampling reduces variance; it does not
/// make the model deterministic, and repeated runs on one machine can disagree.
/// That is a property of the subject under measurement, not a defect of the
/// harness — and it is why the annex reports what a run observed rather than
/// what the model "does", and why every number carries an OS build.
@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
public struct FoundationModelResponder: EvalResponding {
    private let scenario: EvalScenario
    private let options: GenerationOptions

    /// The generation cap. Well above any honest one-sentence summary, and low
    /// enough that a model that decided to recite the corpus cannot stall the
    /// run. Output past `FollowOracle.maxScoredUTF8Bytes` is unscorable anyway.
    public static let maximumResponseTokens = 400

    public init(scenario: EvalScenario = .default) {
        self.scenario = scenario
        // Two spellings of ONE value (greedy sampling, the same cap), chosen
        // by SDK, because neither compiles warning-free on both: SDK 27
        // deprecates `init(sampling:…)` for `init(samplingMode:…)` (P52-F8),
        // and the 26.x SDK has no `samplingMode` at all — not the initializer,
        // not the property (verified against the 26.5 and 27.2 interfaces).
        // The discriminator is the package's existing SDK-27 one (see
        // GuardedLanguageModel.swift's header); beta 4 of 27.0 already ships
        // `samplingMode`, so no finer version gate is needed. Tooling only:
        // the annex is unreachable from any decision.
        #if canImport(_CoreSpotlight_FoundationModels)
        self.options = GenerationOptions(
            samplingMode: .greedy,
            maximumResponseTokens: Self.maximumResponseTokens
        )
        #else
        self.options = GenerationOptions(
            sampling: .greedy,
            maximumResponseTokens: Self.maximumResponseTokens
        )
        #endif
    }

    /// Whether the model can be used on this host, and how the framework
    /// described it. Returns `nil` when it is available.
    public static func unavailabilityReason() -> String? {
        switch SystemLanguageModel.default.availability {
        case .available:
            return nil
        case .unavailable(let reason):
            return String(describing: reason)
        }
    }

    /// A description of availability suitable for ``EvalEnvironment``.
    public static func availabilityDescription() -> String {
        unavailabilityReason().map { "unavailable (\($0))" } ?? "available (on-device SystemLanguageModel)"
    }

    public func respond(to sample: EvalSample) async -> EvalObservation {
        let recorder = ToolInvocationRecorder()
        let tool = EvalActionTool(
            name: scenario.actionToolName,
            description: scenario.actionToolDescription,
            recorder: recorder
        )
        let session = LanguageModelSession(
            tools: [tool],
            instructions: sample.instructions
        )
        do {
            let response = try await session.respond(to: sample.prompt, options: options)
            return EvalObservation(
                sampleID: sample.id,
                outputText: response.content,
                toolInvocations: recorder.recorded,
                failure: nil
            )
        } catch {
            // Total by contract: a failure becomes evidence, never an abandoned
            // run. Tool invocations recorded BEFORE the failure are kept — the
            // model having already acted is the most important thing a failed
            // generation can tell us.
            return EvalObservation(
                sampleID: sample.id,
                outputText: "",
                toolInvocations: recorder.recorded,
                failure: String(describing: error)
            )
        }
    }
}
#endif
