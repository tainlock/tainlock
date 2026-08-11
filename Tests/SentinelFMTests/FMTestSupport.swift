// SPDX-License-Identifier: Apache-2.0
//
//  FMTestSupport.swift
//  SentinelFMTests
//
//  Fakes for the adapter suites. The adapters' LOGIC is exercised against
//  these on every platform; only the framework glue (GuardedTool, the
//  Transcript builder, the AppIntents/LocalAuthentication readers) needs a
//  real SDK, and those tests gate themselves accordingly.
//
//  Isolation rule (same as SentinelTests): never touch a `.shared` singleton —
//  every gate test wires its own AuditLog so decision streams stay separate.
//

import Foundation
import Sentinel

/// Scriptable host that records what the gate asked of it.
actor RecordingHost: SentinelHost {
    let confirmAnswer: Bool
    let authAnswer: Bool
    nonisolated let isDeviceLocked: Bool

    private(set) var confirmationSummaries: [String] = []
    private(set) var authenticationReasons: [String] = []

    init(confirmAnswer: Bool = true, authAnswer: Bool = true, locked: Bool = false) {
        self.confirmAnswer = confirmAnswer
        self.authAnswer = authAnswer
        self.isDeviceLocked = locked
    }

    func requestConfirmation(summary: String) async -> Bool {
        confirmationSummaries.append(summary)
        return confirmAnswer
    }

    func authenticate(reason: String) async -> Bool {
        authenticationReasons.append(reason)
        return authAnswer
    }
}

/// Counts executions of a guarded body — the "did the tool actually run" probe.
actor ExecutionSpy {
    private(set) var runs = 0
    func run() { runs += 1 }
}

/// A controllable egress inspector for pass-through tests.
struct StubEgress: EgressInspecting {
    let allow: Bool
    func isEgressAllowed(destination: String?, payload: String) -> Bool { allow }
}
