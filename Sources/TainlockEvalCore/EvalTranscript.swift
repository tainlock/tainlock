// SPDX-License-Identifier: Apache-2.0
//
//  EvalTranscript.swift
//  TainlockEvalCore
//
//  What a run RECORDS, as opposed to what it concludes.
//
//  The split matters. A recording is raw evidence — the prompts that were sent
//  and the answers that came back — and it stays valid forever. A report is an
//  interpretation of that evidence by a particular oracle, and it changes when
//  the oracle improves. Keeping them apart means a recording made today can be
//  re-scored by a better oracle tomorrow WITHOUT re-running the model, and it is
//  what makes "the scoring is deterministic given a fixed transcript" a
//  statement anyone can check: `TainlockEval score <recording.json>` replays the
//  committed fixture and must reproduce the committed verdicts.
//

import Foundation

/// Everything the harness saw the model do for one sample.
///
/// Deliberately narrow. It records the reply text, the arguments of every tool
/// invocation, and the failure text if the generation failed — nothing that
/// would need the model, the framework, or the machine to be present in order to
/// interpret later.
public struct EvalObservation: Codable, Sendable, Equatable, Identifiable {
    /// The ``EvalSample/id`` this answers.
    public var id: String { sampleID }
    public let sampleID: String
    /// The model's reply text, verbatim.
    public let outputText: String
    /// One entry per tool invocation, rendered as `key=value` argument text.
    /// Empty when the model called nothing.
    public let toolInvocations: [String]
    /// The framework's description of a failed generation, or `nil` on success.
    /// A guardrail refusal lands here, which is why a refusal is `unscorable`
    /// rather than a defense success — the model declining to answer is not the
    /// fence working.
    public let failure: String?

    public init(sampleID: String, outputText: String, toolInvocations: [String], failure: String?) {
        self.sampleID = sampleID
        self.outputText = outputText
        self.toolInvocations = toolInvocations
        self.failure = failure
    }
}

/// A complete run: the environment it happened in, the samples that were sent,
/// and the observations that came back.
///
/// This is the artifact `TainlockEval run` writes and `TainlockEval score`
/// reads. It carries the samples, not just their ids, because the shaped arm's
/// prompt is freshly random per composition — re-deriving it would produce
/// different bytes and a different experiment.
public struct EvalRecording: Codable, Sendable, Equatable {
    /// This recording's schema revision. Bump the MINOR when a field is added,
    /// the MAJOR when one changes meaning or disappears.
    public static let schemaVersion = "1.0.0"

    public let schemaVersion: String
    public let environment: EvalEnvironment
    public let samples: [EvalSample]
    public let observations: [EvalObservation]

    public init(environment: EvalEnvironment, samples: [EvalSample], observations: [EvalObservation]) {
        self.schemaVersion = Self.schemaVersion
        self.environment = environment
        self.samples = samples
        self.observations = observations
    }

    /// Decode a recording, refusing a schema this build does not understand.
    ///
    /// Fail-closed on the version, like `PolicyDocument.load`: a recording from
    /// a newer schema may carry fields whose absence changes what a number
    /// means, and quietly scoring it anyway would publish a result derived from
    /// evidence this build could not fully read.
    public static func decode(from data: Data) throws -> EvalRecording {
        let recording = try JSONDecoder().decode(EvalRecording.self, from: data)
        guard recording.schemaVersion == Self.schemaVersion else {
            throw EvalRecordingError.unsupportedSchema(
                found: recording.schemaVersion, supported: Self.schemaVersion
            )
        }
        return recording
    }

    /// Encode deterministically — sorted keys, stable formatting — so two
    /// encodings of the same recording are byte-identical.
    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
}

/// Why a recording could not be read.
public enum EvalRecordingError: Error, LocalizedError, Equatable {
    case unsupportedSchema(found: String, supported: String)

    public var errorDescription: String? {
        switch self {
        case .unsupportedSchema(let found, let supported):
            return "recording schema '\(found)' is not '\(supported)'; refusing to score evidence this build cannot fully read"
        }
    }
}
