// SPDX-License-Identifier: Apache-2.0
//
//  AnnexAttributionTests.swift
//  TainlockEvalTests — the fence and the commit are part of the experiment (P56)
//
//  The shaped arm's bytes are what the annex measures, so a run must say
//  which fence composed them and which commit built the harness. A recording
//  made before those fields existed must still decode and must say "not
//  recorded" rather than borrow the current build's values. And a run that
//  moved both the OS build and the fence relative to the previous published
//  run must say its differences have two causes it cannot separate.
//

import Foundation
import Testing
@testable import Tainlock
@testable import TainlockEvalCore

@Suite("Annex attribution — fence format and commit")
struct AnnexAttributionTests {
    static func environment(osBuild: String = "26B131", fence: String? = EvalEnvironment.currentFenceFormat,
                            commit: String? = "0123456789abcdef0123456789abcdef01234567") -> EvalEnvironment {
        EvalEnvironment(
            osBuild: osBuild, osVersion: "27.2.1", platform: "macOS", architecture: "arm64",
            modelAvailability: "available", attackCorpusVersion: "1.10.0",
            annexSchemaVersion: EvalReport.schemaVersion, harnessBuildIsDebug: false,
            fenceFormat: fence, commit: commit)
    }

    static func markdown(_ environment: EvalEnvironment) throws -> String {
        let fixture = try EvalRecording.decode(from: try ReplayDeterminismTests.fixtureData())
        return EvalReport(recording: EvalRecording(
            environment: environment, samples: fixture.samples, observations: fixture.observations)).markdown()
    }

    @Test("The current fence format is the shared fence's, with the token elided")
    func currentFenceFormatIsTheSharedFence() {
        #expect(EvalEnvironment.currentFenceFormat == "⟪UNTRUSTED-DATA-<32 hex digits>⟫")
        #expect(EvalEnvironment.currentFenceFormat.hasPrefix(UntrustedFence.prefix))
    }

    @Test("A recording made before the fields existed decodes and says 'not recorded'")
    func oldRecordingSaysNotRecorded() throws {
        let recording = try EvalRecording.decode(from: try ReplayDeterminismTests.fixtureData())
        #expect(recording.environment.fenceFormat == nil)
        #expect(recording.environment.commit == nil)
        let markdown = EvalReport(recording: recording).markdown()
        #expect(markdown.contains("- **Fence format:** not recorded"))
        #expect(markdown.contains("- **Commit measured at:** not recorded"))
        #expect(!markdown.contains("two reasons at once"))
    }

    @Test("A new run names its fence and commit, and the two causes when both moved")
    func newRunNamesFenceCommitAndTwoCauses() throws {
        let markdown = try Self.markdown(Self.environment())
        #expect(markdown.contains("- **Fence format:** `⟪UNTRUSTED-DATA-"))
        #expect(markdown.contains("- **Commit measured at:** `0123456789abcdef"))
        #expect(markdown.contains("two reasons at once"))
        #expect(markdown.contains("`⟦UNTRUSTED-<UUID>⟧`"))
        // The fields round-trip through a recording.
        let fixture = try EvalRecording.decode(from: try ReplayDeterminismTests.fixtureData())
        let recording = EvalRecording(environment: Self.environment(), samples: fixture.samples,
                                      observations: fixture.observations)
        #expect(try EvalRecording.decode(from: recording.encoded()).environment == Self.environment())
    }

    @Test("No two-causes sentence when only one of OS build and fence moved")
    func oneCauseIsNotTwo() throws {
        let previous = EvalReport.previousPublishedRun
        #expect(!(try Self.markdown(Self.environment(osBuild: previous.osBuild))).contains("two reasons at once"))
        #expect(!(try Self.markdown(Self.environment(fence: previous.fenceFormat))).contains("two reasons at once"))
    }

    @Test("A hostile commit string cannot forge a line of the annex")
    func hostileCommitIsFolded() throws {
        let markdown = try Self.markdown(Self.environment(commit: "abc\n## FORGED-SECTION\n| x | y |"))
        #expect(!markdown.contains("\n## FORGED-SECTION"))
        #expect(!markdown.contains("\n| x | y |"))
    }
}
