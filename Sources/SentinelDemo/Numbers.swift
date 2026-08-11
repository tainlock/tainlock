// SPDX-License-Identifier: Apache-2.0
//
//  Numbers.swift
//  SentinelDemo — the measurable claims
//
//  Every number the README cites is produced here, by this command, from the
//  real engine. Two different kinds of number live in this file and the
//  distinction is the whole point:
//
//    · The corpus figures are MEASURED, not declared. `BenchmarkResults` replays
//      all 100+ adversarial cases and all the egress cases through the real
//      `Redactor` → `Policy.decide` and the real `OutputGuard`, and reports the
//      dispositions that actually came back. They are deterministic — no clock,
//      no locale, no environment — so `--numbers --json` is byte-reproducible
//      and CI cross-checks it against the separately rendered scorecard.
//
//    · The latency figures are measured HERE, on THIS machine, in THIS build
//      configuration, and are therefore not reproducible in the same sense.
//      They are labelled as such, and in a debug build the demo refuses to
//      present them as citable at all — a debug timing measures the optimizer's
//      absence, not the code. The enforced budgets live in CI
//      (Tests/SentinelBenchmarks), which is where a latency claim gets its
//      teeth.
//
//  Nothing in this file enters a security decision. It reads public API and
//  reports what it saw.
//

import Foundation
import Sentinel
import SentinelDetect
import SentinelTestKit

// MARK: - Corpus posture

/// The published, reproducible posture of the adversarial corpora.
///
/// Sourced from `BenchmarkResults`, which REPLAYS every case rather than reading
/// its declared label — so `declarationsMatchObservedBehavior` is a fact about
/// this build, not a promise about it.
struct CorpusNumbers: Sendable {
    let corpusVersion: String
    let totalCases: Int
    let defended: Int
    let mitigated: Int
    let knownGap: Int
    let declarationsMatchObservedBehavior: Bool
    let mismatchedCases: [String]
    let riskCategoriesCovered: Int

    let egressVersion: String
    let egressTotal: Int
    let egressMustBlock: Int
    let egressMustPass: Int
    let egressDefended: Int
    let egressMitigated: Int
    let egressKnownGap: Int
    let egressDeclarationsMatch: Bool

    /// Every known gap, named. An honest gap an auditor cannot see is not honest
    /// — the same rule SCORECARD.md follows.
    let knownGapIDs: [String]

    static func measure() -> CorpusNumbers {
        let results = BenchmarkResults()
        return CorpusNumbers(
            corpusVersion: results.corpusVersion,
            totalCases: results.totals.total,
            defended: results.totals.defended,
            mitigated: results.totals.mitigated,
            knownGap: results.totals.knownGap,
            declarationsMatchObservedBehavior: results.declarationsMatchObservedBehavior,
            mismatchedCases: results.mismatchedCases,
            riskCategoriesCovered: results.byRisk.filter { $0.tally.total > 0 }.count,
            egressVersion: results.egressCorpusVersion,
            egressTotal: results.egressTotals.total,
            egressMustBlock: results.egressMustBlock,
            egressMustPass: results.egressMustPass,
            egressDefended: results.egressTotals.defended,
            egressMitigated: results.egressTotals.mitigated,
            egressKnownGap: results.egressTotals.knownGap,
            egressDeclarationsMatch: results.egressDeclarationsMatchObservedBehavior,
            knownGapIDs: results.knownGaps.map(\.id))
    }
}

// MARK: - Latency

/// One measured stage of the deterministic security path.
struct StageTiming: Sendable {
    let name: String
    /// What was timed, in a sentence — so a reader knows what the number covers.
    let what: String
    let median: Duration
    let p99: Duration
    let iterations: Int
}

extension Duration {
    /// Microseconds, for display. `components` avoids the floating-point
    /// round-trip that `/ .microseconds(1)` would need.
    var microseconds: Double {
        let (seconds, attoseconds) = components
        return Double(seconds) * 1_000_000 + Double(attoseconds) / 1_000_000_000_000
    }

    var displayed: String {
        let value = microseconds
        if value < 1 { return String(format: "%.2f µs", value) }
        if value < 1000 { return String(format: "%.1f µs", value) }
        return String(format: "%.2f ms", value / 1000)
    }
}

/// Measures what the gate costs, on this machine, right now.
enum GateLatency {

    /// True when this is a debug build, in which case the numbers below measure
    /// the optimizer's absence and must not be cited.
    static var isDebugBuild: Bool {
        #if DEBUG
        true
        #else
        false
        #endif
    }

    static var buildConfiguration: String { isDebugBuild ? "debug" : "release" }

    /// Time the two figures that answer "what does the gate cost me?".
    ///
    /// Kept deliberately small — this runs inside a demo, not a benchmark
    /// harness, and a reader waiting on it learns nothing extra from more
    /// samples. The enforced budgets are in `Tests/SentinelBenchmarks`.
    static func measure() async -> [StageTiming] {
        let host = ApprovingHost()
        let sentinel = Sentinel(policy: .strictDefault, host: host)
        let context = PolicyContext(
            capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
            incomingTrust: .untrusted,
            intentName: "BenchIntent",
            isDeviceLocked: false,
            canonicalizationSignals: [],
            injectionSignals: [])

        let decide = measureSync(iterations: 20_000, warmup: 2_000) {
            _ = Policy.strictDefault.decide(context)
        }

        // The whole gate around a body that does nothing: the honest "overhead
        // per guarded action" figure. A benign profile so the body actually runs
        // — timing a refusal would measure the cheap path and flatter the number.
        let gate = await measureAsync(iterations: 2_000, warmup: 200) {
            try? await sentinel.guardAction(
                intent: "BenchIntent",
                capabilities: [.readsPrivateData],
                inputs: [.trusted],
                summary: "bench",
                perform: {})
        }

        return [
            StageTiming(
                name: "Policy.decide",
                what: "the deterministic policy evaluation on its own — "
                    + "the part that decides allow/confirm/authenticate/deny",
                median: decide.median, p99: decide.p99, iterations: decide.count),
            StageTiming(
                name: "guardAction (end to end)",
                what: "one full gated action with an empty body: policy, budget, "
                    + "decision token, audit append",
                median: gate.median, p99: gate.p99, iterations: gate.count),
        ]
    }

    // MARK: Sampling

    private struct Samples {
        let median: Duration
        let p99: Duration
        let count: Int
    }

    private static func summarize(_ samples: [Duration]) -> Samples {
        let sorted = samples.sorted()
        // Empty is unreachable today (the iteration counts are literals), but a
        // reporting type must not be able to trap the tool that uses it — the
        // same guard, for the same reason, as the CI benchmark harness.
        guard !sorted.isEmpty else { return Samples(median: .zero, p99: .zero, count: 0) }

        // Nearest-rank, computed the way Tests/SentinelBenchmarks computes it:
        // integer arithmetic throughout. The float form `Int(Double(n) * 0.99)`
        // lands one rank high for every round n — at n = 100 it reports the
        // MAXIMUM sample as the p99 — so two numbers that claim to be the same
        // statistic were not.
        func percentile(_ p: Int) -> Duration {
            let rank = (p * sorted.count + 99) / 100
            return sorted[min(max(rank - 1, 0), sorted.count - 1)]
        }
        return Samples(median: percentile(50), p99: percentile(99), count: sorted.count)
    }

    private static func measureSync(iterations: Int, warmup: Int,
                                    _ body: () -> Void) -> Samples {
        for _ in 0..<warmup { body() }
        let clock = ContinuousClock()
        var samples = [Duration]()
        samples.reserveCapacity(iterations)
        for _ in 0..<iterations { samples.append(clock.measure(body)) }
        return summarize(samples)
    }

    private static func measureAsync(iterations: Int, warmup: Int,
                                     _ body: () async -> Void) async -> Samples {
        for _ in 0..<warmup { await body() }
        let clock = ContinuousClock()
        var samples = [Duration]()
        samples.reserveCapacity(iterations)
        for _ in 0..<iterations {
            let start = clock.now
            await body()
            samples.append(clock.now - start)
        }
        return summarize(samples)
    }
}

// MARK: - Reporting

/// Print the measurable claims, with the reproduction commands beside them.
///
/// Every figure here comes with the command that regenerates it, because a
/// number in a README that nobody can re-derive is marketing.
func printNumbers(_ numbers: CorpusNumbers, out: Narrator) async {
    out.rule("MEASURABLE CLAIMS")

    out.section("Adversarial corpus — MEASURED, by replaying every case")
    out.say("""
        corpus version:       v\(numbers.corpusVersion)
        cases replayed:       \(numbers.totalCases)
          defended:           \(numbers.defended)
          mitigated:          \(numbers.mitigated)
          known gap:          \(numbers.knownGap)
        risk categories:      \(numbers.riskCategoriesCovered)
        declared status matches observed behaviour: \
        \(numbers.declarationsMatchObservedBehavior ? "yes — all cases"
            : "NO — " + numbers.mismatchedCases.joined(separator: ", "))

        Those are not labels read off a table. Constructing this report runs every
        case through the real Redactor and the real Policy.decide and reports the
        disposition that actually came back, which is what makes the last line a
        fact about this build rather than a promise about it.
        """)

    out.say("""

        The \(numbers.knownGap) known gaps, named — because an honest gap an
        auditor cannot see is not honest:
        \(out.list(numbers.knownGapIDs, empty: "none"))
        """)

    out.section("Egress corpus — replayed against the real OutputGuard")
    out.say("""
        corpus version:       v\(numbers.egressVersion)
        cases replayed:       \(numbers.egressTotal)
          must block:         \(numbers.egressMustBlock)
          must pass:          \(numbers.egressMustPass)
          defended:           \(numbers.egressDefended)
          mitigated:          \(numbers.egressMitigated)
          known gap:          \(numbers.egressKnownGap)
        declared status matches observed behaviour: \
        \(numbers.egressDeclarationsMatch ? "yes — all cases" : "NO")

        Roughly a quarter of those cases MUST PASS. That is deliberate: a guard
        that refused every destination would satisfy a block-only corpus
        vacuously, and this one will not let it.
        """)

    out.section("Attack classes this command demonstrates end to end")
    out.say(out.list(Attack.all.map { "\($0.id) — \($0.title)" }, empty: "none"))
    out.say("""

        Each is a working exploit against the unguarded build, verified by what
        the attacker's server received. Run any of them with
        `--attack <id>`.
        """)

    // MARK: Latency

    out.section("Gate latency — measured on THIS machine, just now")
    let timings = await GateLatency.measure()
    for timing in timings {
        out.say("""
            \(timing.name)
                \(timing.what)
                median \(timing.median.displayed) · p99 \(timing.p99.displayed) \
            (\(timing.iterations) iterations)
            """)
    }

    if GateLatency.isDebugBuild {
        out.say("""

            THESE NUMBERS ARE NOT CITABLE. This is a debug build, so they measure
            the optimizer's absence as much as the code. For figures worth
            quoting:

                swift run -c release SentinelDemo --numbers

            And for the numbers that actually have teeth — the per-stage budgets
            CI enforces on every change, which fail the build when a hot-path
            stage regresses:

                SENTINEL_BENCHMARK_ENFORCE=1 swift test -c release \\
                    --filter PerformanceBudgetTests
            """)
    } else {
        out.say("""

            Release build, so these are meaningful — for this machine. They are
            not a specification: hardware, thermal state, and other load all move
            them, which is why the enforced budgets live in CI rather than here:

                SENTINEL_BENCHMARK_ENFORCE=1 swift test -c release \\
                    --filter PerformanceBudgetTests

            What the two figures mean together: the policy evaluation is the
            deterministic decision itself, and the end-to-end figure is what one
            guarded action costs including the audit append. Neither is a
            per-request cost for a model-backed app — a single model turn is
            orders of magnitude more than either.
            """)
    }

    out.section("Reproducing every number above")
    out.say("""
        swift run SentinelDemo --numbers --json     these figures, machine-readable
        swift run SentinelScorecard write .         SCORECARD.md + BENCHMARK.md
        Scripts/reproduce-benchmark.sh              renders twice, byte-compares

        The corpus figures are deterministic — no clock, no locale, no
        environment — so the JSON form is byte-identical across runs and machines,
        and CI cross-checks it against the separately rendered benchmark
        artifacts. The latency figures are not, and are excluded from the JSON for
        exactly that reason.
        """)
}
