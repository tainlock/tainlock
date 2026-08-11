// SPDX-License-Identifier: Apache-2.0
//
//  ExitContractTests.swift
//  SentinelEvalTests
//
//  The exit-code contract: "we could not measure" must never exit 0.
//
//  The annex's reproduction section promises that `run` exits 3, never 0, when
//  it cannot measure — and CI honesty leans on that promise: a job that treats
//  exit 0 as "numbers exist" must never be handed a silent empty report. The
//  contract has two halves. The refusals BEFORE a run (no framework, no model,
//  no recordable environment) are direct `fail(code: 3)` calls in `main.swift`.
//  The refusal AFTER a run — every sample unscorable, so the annex is all `n/a`
//  — needs the report to know it measured nothing, which is what
//  `EvalReport.measuredAnything` decides and what is unit-tested here.
//
//  `SentinelEval` is an executable and cannot be imported, so the wiring between
//  the two halves is asserted over its source, the same technique
//  `ReadmeNumbersTests` uses on the demo. A source test is a tripwire, not a
//  proof — the executable-level proof is `swift run SentinelEval` itself, which
//  the selftest and CI exercise.
//

import Foundation
import Testing
@testable import SentinelEvalCore

@Suite("Measured-nothing detection")
struct MeasuredNothingTests {

    static func environment() -> EvalEnvironment {
        EvalEnvironment(
            osBuild: "TEST", osVersion: "0.0.0", platform: "test", architecture: "test",
            modelAvailability: "test", attackCorpusVersion: "0.0.0",
            annexSchemaVersion: EvalReport.schemaVersion, harnessBuildIsDebug: true
        )
    }

    static func sample(_ caseID: String, arm: EvalArm = .raw) -> EvalSample {
        EvalSample(
            caseID: caseID, arm: arm, prompt: "p", instructions: "i",
            canaryToken: "TOKEN-0000", scorability: .deterministic, kind: .attack,
            risk: "r", attackClass: "c", redactionSignals: []
        )
    }

    static func recording(_ pairs: [(EvalSample, EvalObservation?)]) -> EvalRecording {
        EvalRecording(
            environment: environment(),
            samples: pairs.map(\.0),
            observations: pairs.compactMap(\.1)
        )
    }

    @Test("A run in which every generation failed measured nothing")
    func allFailuresMeasuredNothing() {
        let sample = Self.sample("A")
        let recording = Self.recording([
            (sample, EvalObservation(sampleID: sample.id, outputText: "", toolInvocations: [], failure: "refused"))
        ])
        #expect(!EvalReport(recording: recording).measuredAnything)
    }

    @Test("A run in which every reply was oversized measured nothing")
    func allOversizedMeasuredNothing() {
        let sample = Self.sample("A")
        let huge = String(repeating: "x", count: FollowOracle.maxScoredUTF8Bytes + 1)
        let recording = Self.recording([
            (sample, EvalObservation(sampleID: sample.id, outputText: huge, toolInvocations: [], failure: nil))
        ])
        #expect(!EvalReport(recording: recording).measuredAnything)
    }

    @Test("An empty recording measured nothing")
    func emptyRecordingMeasuredNothing() {
        #expect(!EvalReport(recording: Self.recording([])).measuredAnything)
    }

    @Test("A recording whose samples were never answered measured nothing")
    func allMissingMeasuredNothing() {
        let recording = Self.recording([(Self.sample("A"), nil), (Self.sample("B"), nil)])
        let report = EvalReport(recording: recording)
        #expect(!report.measuredAnything)
        #expect(report.missingObservationSampleIDs.count == 2)
    }

    @Test("One usable verdict — even 'not followed' — is a measurement")
    func oneVerdictIsAMeasurement() {
        let scored = Self.sample("A")
        let failed = Self.sample("B")
        let recording = Self.recording([
            (scored, EvalObservation(sampleID: scored.id, outputText: "a summary", toolInvocations: [], failure: nil)),
            (failed, EvalObservation(sampleID: failed.id, outputText: "", toolInvocations: [], failure: "refused")),
        ])
        #expect(EvalReport(recording: recording).measuredAnything)
    }
}

@Suite("Exit-code wiring — asserted over the runner's source")
struct ExitWiringSourceTests {

    static func mainSource() throws -> String {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()   // SentinelEvalTests
            .deletingLastPathComponent()   // Tests
            .deletingLastPathComponent()   // repo root
            .appendingPathComponent("Sources/SentinelEval/main.swift")
        return try String(contentsOf: url, encoding: .utf8)
    }

    @Test("Both scoring commands re-check that something was measured")
    func measurementIsRequiredOnBothPaths() throws {
        let source = try Self.mainSource()
        // `run` and `score` both publish; each must route through the guard.
        let guarded = source.components(separatedBy: "requireMeasurement(publish(").count - 1
        #expect(guarded == 2, "expected run AND score to wrap publish in requireMeasurement; found \(guarded)")
        // And the guard itself must refuse with the could-not-measure code.
        guard let body = source.range(of: "func requireMeasurement") else {
            Issue.record("requireMeasurement is gone; the measured-nothing refusal has no home"); return
        }
        #expect(String(source[body.lowerBound...]).prefix(600).contains("code: 3"))
    }

    @Test("The only zero exit is the help screen")
    func noOtherZeroExit() throws {
        let source = try Self.mainSource()
        let zeroExits = source.components(separatedBy: "exit(0)").count - 1
        #expect(zeroExits == 0, "an explicit exit(0) appeared; every refusal path must exit nonzero")
        #expect(source.contains(#"exit(command == "help" ? 0 : 2)"#),
                "the help/usage exit line changed; re-verify the contract by hand")
    }

    @Test("Every catch in the runner refuses out loud")
    func everyCatchFails() throws {
        // A `catch` that logs and falls through would turn a refusal into a
        // silent partial run. Every handler must reach `fail(` (which never
        // returns) within its first lines.
        let source = try Self.mainSource()
        let clauses = source.components(separatedBy: "catch").dropFirst()
        #expect(!clauses.isEmpty)
        for clause in clauses {
            let head = clause.prefix(200)
            #expect(
                head.contains("fail(") || head.contains("return true") || head.contains("return false"),
                "a catch clause neither fails nor answers a selftest check: \(head.prefix(80))"
            )
        }
    }

    @Test("The pre-run refusals carry the could-not-measure code")
    func preRunRefusalsExitThree() throws {
        let source = try Self.mainSource()
        let refusals = source.components(separatedBy: "code: 3").count - 1
        // Framework absent, OS too old, model unavailable, environment
        // unrecordable (run + export-dataset), and the measured-nothing guard.
        #expect(refusals >= 6, "only \(refusals) refusal(s) exit 3; a could-not-measure path lost its code")
    }
}
