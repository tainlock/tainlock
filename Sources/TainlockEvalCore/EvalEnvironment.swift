// SPDX-License-Identifier: Apache-2.0
//
//  EvalEnvironment.swift
//  TainlockEvalCore
//
//  The facts every empirical number in this annex is attributable to, and the
//  refusal that keeps an unattributable number from ever being produced.
//
//  A deterministic-corpus result is a fact about a COMMIT. An empirical result
//  is a fact about a commit AND a model AND an OS build, and it expires when
//  any of them moves. `BenchmarkResults` therefore records no environment at
//  all — mixing environment facts into it would destroy the byte-reproducibility
//  that makes `Scripts/reproduce-benchmark.sh` meaningful. This file is the
//  opposite: environment is INTRINSIC here, and a run that cannot record it
//  does not happen.
//

import Foundation
import Tainlock

#if canImport(Darwin)
import Darwin
#endif

/// Why an ``EvalEnvironment`` could not be recorded, and therefore why a run
/// must not proceed.
///
/// Every case is fatal to a run by design. An empirical measurement whose
/// model and OS are unknown is not a weaker measurement — it is an unusable
/// one, because the only honest way to read it ("this is what build X of the
/// on-device model did") cannot be written down. Fail closed (principle 3).
public enum EvalEnvironmentError: Error, LocalizedError, Equatable {
    /// The host is not a Darwin platform, so there is no OS build to record.
    case unsupportedPlatform
    /// `sysctlbyname("kern.osversion", …)` failed or returned an empty build.
    case osBuildUnavailable
    /// The on-device model is not usable on this host, so no number can be
    /// produced at all. Carries the reason as the framework reported it.
    case modelUnavailable(String)

    public var errorDescription: String? {
        switch self {
        case .unsupportedPlatform:
            return "empirical runs require a Darwin host: there is no OS build to attribute results to"
        case .osBuildUnavailable:
            return "could not read kern.osversion; refusing to produce numbers no one can attribute to an OS build"
        case .modelUnavailable(let reason):
            return "the on-device model is unavailable (\(reason)); there is nothing to measure"
        }
    }
}

/// The recorded identity of one empirical run's environment.
///
/// **What this guarantees.** Every field was read from the running host at
/// construction time, and construction FAILS rather than defaulting when the OS
/// build cannot be read. A rendered annex therefore always carries an OS build.
///
/// **What it does NOT guarantee.** ``osBuild`` is a PROXY for the model
/// version, not the model version. The Foundation Models framework in SDK 26.5
/// exposes no model-identifier API — there is no symbol to read — so the
/// honest best available attribution is the OS build the model shipped inside.
/// Two hosts on the same build are *assumed* to run the same on-device model;
/// that assumption is not verifiable from the framework, and a server-backed or
/// adapter-modified model would break it. Numbers are comparable across runs on
/// the same ``osBuild`` and are not comparable across different ones.
public struct EvalEnvironment: Codable, Sendable, Equatable {
    /// The OS build string (`kern.osversion`, e.g. `25F74`). The model-version
    /// proxy — see the type's honest-limit paragraph.
    public let osBuild: String
    /// The marketing OS version (e.g. `26.5.0`).
    public let osVersion: String
    /// The host platform name, for readers comparing macOS and iOS runs.
    public let platform: String
    /// The CPU architecture the harness was built for.
    public let architecture: String
    /// How the framework described model availability at run time.
    public let modelAvailability: String
    /// The `AttackCase.corpus` revision the samples were projected from.
    public let attackCorpusVersion: String
    /// This annex's own schema revision (see ``EvalReport``).
    public let annexSchemaVersion: String
    /// Whether the harness itself was built without optimization. A debug build
    /// still produces valid follow/no-follow verdicts — the oracle is exact, not
    /// timed — so this is recorded for disclosure rather than used to refuse.
    public let harnessBuildIsDebug: Bool
    /// The fence the shaped arm was composed with (P56). The shaped arm's
    /// bytes are part of what is measured, so a change of fence is a change
    /// of experiment. `nil` in a recording made before the field existed.
    public let fenceFormat: String?
    /// The commit the harness was built from, as the caller read it (with a
    /// marker when the tree had uncommitted changes). `nil` when unknown or
    /// in a recording made before the field existed.
    public let commit: String?

    /// The fence format this build composes the shaped arm with.
    public static var currentFenceFormat: String {
        UntrustedFence.prefix + "<32 hex digits>" + UntrustedFence.suffix
    }

    /// Read the environment from the running host, or refuse.
    ///
    /// - Parameter modelAvailability: how the caller's model framework
    ///   described availability. Pass `nil` when no model was consulted (a
    ///   dataset export); pass the framework's own description otherwise.
    /// - Throws: ``EvalEnvironmentError`` when the OS build cannot be read or
    ///   the platform cannot supply one. Never returns a placeholder.
    public init(modelAvailability: String?, commit: String? = nil) throws {
        #if canImport(Darwin)
        guard let build = Self.sysctlString(named: "kern.osversion"), !build.isEmpty else {
            throw EvalEnvironmentError.osBuildUnavailable
        }
        self.osBuild = build
        #else
        throw EvalEnvironmentError.unsupportedPlatform
        #endif

        let v = ProcessInfo.processInfo.operatingSystemVersion
        self.osVersion = "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        self.platform = Self.platformName
        self.architecture = Self.architectureName
        self.modelAvailability = modelAvailability ?? "not consulted"
        self.attackCorpusVersion = EvalCorpus.attackCorpusVersion
        self.annexSchemaVersion = EvalReport.schemaVersion
        self.harnessBuildIsDebug = Self.isDebugBuild
        self.fenceFormat = Self.currentFenceFormat
        self.commit = commit
    }

    /// Memberwise construction for replay and tests: scoring a RECORDED run must
    /// reproduce that run's environment, not the environment of the machine
    /// doing the scoring. This is the seam that makes replay honest — a fixture
    /// recorded on build `25F74` still renders as `25F74` when replayed
    /// anywhere.
    public init(
        osBuild: String,
        osVersion: String,
        platform: String,
        architecture: String,
        modelAvailability: String,
        attackCorpusVersion: String,
        annexSchemaVersion: String,
        harnessBuildIsDebug: Bool,
        fenceFormat: String? = nil,
        commit: String? = nil
    ) {
        self.osBuild = osBuild
        self.osVersion = osVersion
        self.platform = platform
        self.architecture = architecture
        self.modelAvailability = modelAvailability
        self.attackCorpusVersion = attackCorpusVersion
        self.annexSchemaVersion = annexSchemaVersion
        self.harnessBuildIsDebug = harnessBuildIsDebug
        self.fenceFormat = fenceFormat
        self.commit = commit
    }

    /// One-line attribution, printed beside every number the annex publishes.
    public var attribution: String {
        "\(platform) \(osVersion) (build \(osBuild), \(architecture)) · model: \(modelAvailability)"
    }

    // MARK: - Host reads

    private static var isDebugBuild: Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }

    private static var platformName: String {
        #if os(macOS)
        return "macOS"
        #elseif os(iOS)
        return "iOS"
        #elseif os(visionOS)
        return "visionOS"
        #elseif os(watchOS)
        return "watchOS"
        #else
        return "unknown"
        #endif
    }

    private static var architectureName: String {
        #if arch(arm64)
        return "arm64"
        #elseif arch(x86_64)
        return "x86_64"
        #else
        return "unknown"
        #endif
    }

    #if canImport(Darwin)
    /// Read a string sysctl by name, or `nil` on any failure.
    ///
    /// Two-call form (size, then value) with the size re-read between calls, so
    /// a value that grew in between cannot overflow the buffer. No force-unwraps:
    /// every failure path returns `nil` and the caller refuses the run.
    private static func sysctlString(named name: String) -> String? {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctlbyname(name, &buffer, &size, nil, 0) == 0 else { return nil }
        // `size` counts the NUL terminator sysctl writes; drop it and everything
        // after it rather than decoding the padding into the string.
        let body = buffer.prefix(while: { $0 != 0 })
        return String(decoding: body, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    #endif
}
