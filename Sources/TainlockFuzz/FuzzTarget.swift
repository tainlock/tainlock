// SPDX-License-Identifier: Apache-2.0
//
//  FuzzTarget.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//
//  A target is one parser/canonicalizer surface plus the ORACLES that decide
//  whether its answer was acceptable. "It did not crash" is the floor, never
//  the whole test: each target asserts properties taken from the guarantees
//  its source file actually documents, and a violated property is a finding
//  about the LIBRARY, not about the harness.
//

import Foundation

/// Defaults shared by the run loop and `replay`, so the two can never disagree
/// about the threshold a time oracle is measured against.
enum FuzzDefaults {
    /// The base per-case cap (`--max-case-seconds`). A target's enforced cap is
    /// this times its ``FuzzTarget/caseTimeMultiplier``.
    static let maxCaseSeconds = 5.0

    /// How far past its cap a case may run before the watchdog treats it as
    /// hung and terminates the process. Slack, not a second budget: the cap
    /// itself is the assertion, and this only bounds an UNINTERRUPTIBLE call.
    static let hangSlackMultiplier = 4.0
}

/// An oracle that did not hold. Carries enough to reproduce and to explain.
struct OracleViolation: Error {
    /// Which property failed (short, stable — it names the oracle, not the input).
    let oracle: String
    /// What was observed, rendered terminal-safe by the thrower.
    let detail: String

    init(_ oracle: String, _ detail: String) {
        self.oracle = oracle
        self.detail = detail
    }
}

/// One fuzzable surface: a generator tuned to the shapes it actually faces,
/// plus the oracles it must satisfy.
protocol FuzzTarget: Sendable {
    /// Stable name used by `--target`, in artifacts, and in `replay`.
    var name: String { get }

    /// The largest input this target is fed, in bytes. Targets whose cost is
    /// dominated by `NSDataDetector` (Apple's cost, not Tainlock's — see the
    /// benchmark suite's two cost classes) take a smaller cap so one case can
    /// never eat the whole time budget; the pure-Swift text targets take the
    /// full pathological size.
    var maxInputBytes: Int { get }

    /// How much slower than the driver's `--max-case-seconds` cap this target
    /// is allowed to be. TWO COST CLASSES, exactly as the benchmark suite
    /// splits them: Tainlock-owned stages get the tight cap (1×), while a
    /// target dominated by `NSDataDetector` gets a looser one, because that
    /// cost is Apple's and an adversarial payload already blows past the
    /// benign-fixture measurement the benchmark budgets were calibrated on: a
    /// 4 KB payload of repeated digit groups (`"1234567890 "` × 400) measures
    /// ~0.30 s per `detect()` — the phone-number recognizer alone is ~0.17 s —
    /// against `PerformanceBudget.piiDetect`'s ~12 ms measured median on
    /// benign 4 KB text. The cost scales LINEARLY (~42 µs/byte for that tier),
    /// so it is a high constant, not a quadratic blow-up. The multiplier keeps
    /// the per-case oracle meaningful as a REGRESSION tripwire instead of
    /// re-reporting that known Apple-side cost on every run.
    var caseTimeMultiplier: Double { get }

    /// Produce one case. Must draw ONLY from `rng` so the sequence is
    /// reproducible from the seed.
    func generate(rng: inout FuzzRandom) -> FuzzInput

    /// Run every oracle against `input`. Throws ``OracleViolation`` on a
    /// violated property; returning normally means every property held.
    func check(_ input: FuzzInput) throws
}

extension FuzzTarget {
    var maxInputBytes: Int { 256 << 10 }
    var caseTimeMultiplier: Double { 1 }
}

/// The registered targets, in a stable order (the driver round-robins over
/// them, so a run with a fixed seed covers each of them evenly).
enum FuzzTargets {
    static let all: [any FuzzTarget] = [
        CanonicalizerTarget(),
        TextNormalizationTarget(),
        SensitiveDataTarget(),
        OutputGuardTarget(),
        PolicyDocumentTarget(),
        RulePackTarget(),
        FeedTarget(),
        PersistenceTarget(),
        ProvenanceEnvelopeTarget(),
        ConsoleTarget(),
        ConsentTarget(),
        EvalOracleTarget(),
    ]

    static func named(_ name: String) -> (any FuzzTarget)? {
        all.first { $0.name == name }
    }

    static var names: [String] { all.map(\.name) }
}

// MARK: - Small assertion helpers

/// Throw an ``OracleViolation`` unless `condition` holds. `detail` is
/// `@autoclosure` so rendering a hostile input costs nothing on the passing
/// path (which is every path but one).
func require(
    _ condition: Bool, _ oracle: String, _ detail: @autoclosure () -> String
) throws {
    if !condition { throw OracleViolation(oracle, detail()) }
}

/// A bounded, terminal-safe rendering of a string for a violation message.
func brief(_ s: String, limit: Int = 160) -> String {
    FuzzInput.escaped(s, limit: limit)
}
