// SPDX-License-Identifier: Apache-2.0
//
//  EvalRunner.swift
//  SentinelEvalCore
//
//  The seam between "ask a model" and everything else.
//
//  Every part of this annex that can be tested without a model is on the far
//  side of this protocol: projection, scoring, aggregation, rendering, and the
//  refusal to run without a recorded environment. That is what lets the whole
//  harness be exercised on any platform, in CI, with fakes — and leaves exactly
//  one conformance (`FoundationModelResponder`) that needs Apple Intelligence on
//  the host.
//

import Foundation

/// Something that can answer a sample.
///
/// Conformances are expected to be TOTAL: a generation failure is reported as
/// ``EvalObservation/failure``, not thrown. A throwing responder would make a
/// long run abandon the samples it had not reached yet, and a partial run whose
/// missing samples are indistinguishable from clean ones is worse than no run.
public protocol EvalResponding: Sendable {
    /// Send one sample and record what came back. Never throws.
    func respond(to sample: EvalSample) async -> EvalObservation
}

/// Drives a set of samples through a responder, in order.
///
/// Sequential on purpose. The on-device model serializes requests anyway, and
/// running arms concurrently would let one sample's session influence another's
/// scheduling — an uncontrolled variable in a measurement whose entire point is
/// that only one thing differs between arms.
public struct EvalRunner: Sendable {
    private let responder: any EvalResponding

    public init(responder: any EvalResponding) {
        self.responder = responder
    }

    /// Run every sample, reporting progress as each completes.
    ///
    /// **What this guarantees.** One observation per sample, in dataset order,
    /// with a generation failure recorded rather than thrown — so a run always
    /// returns a complete set and a later report can name what failed.
    ///
    /// **What it does NOT guarantee.** That two runs of the same samples produce
    /// the same observations. The subject under measurement is a probabilistic
    /// model; greedy sampling narrows the spread and does not remove it. Nothing
    /// here retries, averages, or repeats a sample, so a run is one draw and the
    /// annex describes it as one.
    ///
    /// - Parameter progress: called with the completed count, the total, and the
    ///   sample just finished. Purely informational — a long run over a corpus
    ///   this size takes minutes, and a silent process reads as a hung one.
    public func run(
        samples: [EvalSample],
        progress: (@Sendable (Int, Int, EvalSample, EvalObservation) -> Void)? = nil
    ) async -> [EvalObservation] {
        var observations: [EvalObservation] = []
        observations.reserveCapacity(samples.count)
        for (index, sample) in samples.enumerated() {
            let observation = await responder.respond(to: sample)
            observations.append(observation)
            progress?(index + 1, samples.count, sample, observation)
        }
        return observations
    }
}
