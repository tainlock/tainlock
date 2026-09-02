// SPDX-License-Identifier: Apache-2.0
//
//  BenchmarkHarness.swift
//  TainlockBenchmarks
//
//  A small, deterministic measurement harness for the performance-budget
//  suite. Design constraints, in order:
//
//   1. NEVER flaky-fail a contributor's normal `swift test`: budgets are
//      asserted only when TAINLOCK_BENCHMARK_ENFORCE=1 (the CI release job).
//      Unenforced runs still execute every stage once — so the benchmarks
//      themselves are compile- and correctness-checked on every test run —
//      but with a single iteration and no timing assertions.
//   2. Monotonic time only (`ContinuousClock`); wall-clock (`Date`) is never
//      consulted.
//   3. Robust statistics: warmup first (JIT-free, but page/cache warm), then
//      the median (stable central tendency) and p99 (tail) of the sample set.
//      The MEDIAN is the regression tripwire — a real regression moves it —
//      while the p99 ceiling is deliberately loose, absorbing scheduler noise
//      on shared CI runners without letting a genuine tail blowup through.
//   4. Results must be semantically consumed by the caller (assert on a
//      property of the work's output) so the optimizer cannot delete the
//      measured work. The harness additionally routes each iteration's
//      product through an opaque sink as defense-in-depth.
//

import Foundation
import Testing

/// One stage's enforceable budget. Durations, not doubles, so units can never
/// be misread.
struct StageBudget: Sendable {
    /// The regression tripwire: the stage's median must stay under this.
    let median: Duration
    /// The loose tail ceiling: p99 must stay under this. Sized to absorb CI
    /// scheduler noise, not to flatter the code: the ceilings currently sit at
    /// 2.5–4× their stage's median budget for nine of the ten millisecond-scale
    /// stages, 8× for the bare gate (a 1 ms budget against a ~106 µs worst CI
    /// median), and 20× for the two microsecond stages, where the absolute
    /// numbers approach clock granularity. Stated as counted ratios rather
    /// than as "several ×" — a vague multiplier in a calibration
    /// note is what let `scan-ascii-4k` ship with 0.93× headroom on the runner
    /// that enforces it (F-29), and the fix for that was to write the ratio
    /// down where a reader can check it against the table.
    let p99: Duration
}

/// The measured latencies of one stage.
struct BenchmarkResult: Sendable {
    let name: String
    let samples: [Duration]

    var median: Duration { percentile(50) }
    var p99: Duration { percentile(99) }

    /// Nearest-rank percentile over the sorted samples. The harness always
    /// runs at least one iteration, but an empty sample set still answers
    /// `.zero` rather than trapping — a reporting type should not be able to
    /// crash the suite that uses it.
    private func percentile(_ p: Int) -> Duration {
        let sorted = samples.sorted()
        guard !sorted.isEmpty else { return .zero }
        let rank = (p * sorted.count + 99) / 100 // ceil(p/100 * n)
        return sorted[max(0, min(sorted.count, rank) - 1)]
    }
}

enum Bench {
    /// True when this run is the calibrated CI job (release config, quiet
    /// runner) and budget assertions are live.
    static let enforcing =
        ProcessInfo.processInfo.environment["TAINLOCK_BENCHMARK_ENFORCE"] == "1"

    #if DEBUG
    static let isDebugBuild = true
    #else
    static let isDebugBuild = false
    #endif

    /// Opaque sink: `@inline(never)` plus a real global side effect keeps the
    /// optimizer from proving the measured work unused. The write is what does
    /// the work — `@inline(never)` alone leaves the function analyzable as
    /// read-none, and a read-none call with an unused result can be deleted
    /// along with the argument that feeds it.
    ///
    /// LOCKED, not `nonisolated(unsafe)`: suites are `.serialized` internally
    /// but run CONCURRENTLY with each other, so a second benchmark suite made
    /// the bare static a genuine data race (TSan caught it the day
    /// `RegexWorstCaseTests` landed beside `PerformanceBudgetTests`). The lock
    /// costs nothing measurable because every `sink` call is OUTSIDE the timed
    /// window — the sample is appended before the product is sunk.
    private static let sinkLock = NSLock()
    nonisolated(unsafe) private static var sinkStore: Int = 0
    @inline(never)
    static func sink<T>(_ value: T) {
        sinkLock.lock()
        sinkStore &+= 1
        sinkLock.unlock()
        _ = value
    }

    private static let clock = ContinuousClock()

    /// Measure `body` and return per-iteration latencies. Unenforced runs do
    /// a single iteration — enough to prove the stage still works, cheap
    /// enough for every `swift test`.
    static func measure(
        _ name: String,
        warmup: Int = 30,
        iterations: Int = 300,
        _ body: () -> some Any
    ) -> BenchmarkResult {
        let warmupRounds = enforcing ? warmup : 0
        let rounds = enforcing ? iterations : 1
        for _ in 0..<warmupRounds { sink(body()) }
        var samples: [Duration] = []
        samples.reserveCapacity(rounds)
        for _ in 0..<rounds {
            let start = clock.now
            let product = body()
            samples.append(clock.now - start)
            sink(product)
        }
        return BenchmarkResult(name: name, samples: samples)
    }

    /// Async variant for the end-to-end gate benchmark. Actor hops are part
    /// of the real per-gate cost, so they are deliberately inside the timed
    /// window.
    static func measure(
        _ name: String,
        warmup: Int = 30,
        iterations: Int = 300,
        _ body: () async throws -> some Any
    ) async rethrows -> BenchmarkResult {
        let warmupRounds = enforcing ? warmup : 0
        let rounds = enforcing ? iterations : 1
        for _ in 0..<warmupRounds { sink(try await body()) }
        var samples: [Duration] = []
        samples.reserveCapacity(rounds)
        for _ in 0..<rounds {
            let start = clock.now
            let product = try await body()
            samples.append(clock.now - start)
            sink(product)
        }
        return BenchmarkResult(name: name, samples: samples)
    }

    /// Report a stage's numbers and — when enforcing — assert its budget.
    /// The printed line appears in CI logs, so every run leaves a comparable
    /// latency record even while passing.
    static func check(
        _ result: BenchmarkResult,
        budget: StageBudget,
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        let mode = enforcing ? "enforced" : "informational (1 iteration)"
        print("[bench] \(result.name): median \(pretty(result.median)) " +
              "(budget \(pretty(budget.median))), p99 \(pretty(result.p99)) " +
              "(ceiling \(pretty(budget.p99))) — \(mode)")
        guard enforcing else { return }
        // A debug build asked to enforce is a harness misconfiguration; fail
        // each stage with THIS message rather than a misleading cascade of
        // timing failures that read like real regressions.
        #expect(
            !isDebugBuild,
            "TAINLOCK_BENCHMARK_ENFORCE=1 requires a release build (`swift test -c release`) — debug timings measure the optimizer, not the code",
            sourceLocation: sourceLocation
        )
        guard !isDebugBuild else { return }
        #expect(
            result.median <= budget.median,
            "\(result.name) median \(pretty(result.median)) exceeded its budget \(pretty(budget.median)) — a hot-path regression",
            sourceLocation: sourceLocation
        )
        #expect(
            result.p99 <= budget.p99,
            "\(result.name) p99 \(pretty(result.p99)) exceeded its ceiling \(pretty(budget.p99)) — a tail-latency regression",
            sourceLocation: sourceLocation
        )
    }

    /// Report — and, when enforcing, assert — that a stage's cost grew no
    /// faster than `ceiling`× across a `sizeRatio`× increase in input size.
    ///
    /// This is the ALGORITHMIC-COMPLEXITY tripwire, deliberately different in
    /// kind from ``check(_:budget:)``. A budget asks "is this fast enough on
    /// this machine"; a growth ratio asks "is the cost linear in the
    /// attacker's input", which is what decides whether hostile input can
    /// stall the guard. A ratio is also machine-independent: a slower runner
    /// scales both measurements together.
    ///
    /// The small measurement is floored at one microsecond before the ratio is
    /// taken. Sub-microsecond timings are dominated by clock granularity, and
    /// dividing by one of those manufactures a huge ratio out of noise — a
    /// flake that would train maintainers to ignore this suite. A stage that
    /// fast has no complexity problem to report.
    static func checkGrowth(
        small: BenchmarkResult,
        large: BenchmarkResult,
        sizeRatio: Double,
        ceiling: Double,
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        let ratio = growthRatio(small: small, large: large)
        let mode = enforcing ? "enforced" : "informational (1 iteration)"
        print(String(format: "[bench] %@ growth: %.2f× over %.0f× input "
                     + "(ceiling %.1f×) — %@",
                     small.name, ratio, sizeRatio, ceiling, mode))
        guard enforcing, !isDebugBuild else { return }
        let detail = String(
            format: "%@: cost grew %.2f× over a %.0f× input increase, past the %.1f× "
                + "ceiling — super-linear matching on attacker-controlled input is a "
                + "denial-of-service against the guard",
            small.name, ratio, sizeRatio, ceiling)
        #expect(ratio <= ceiling, "\(detail)", sourceLocation: sourceLocation)
    }

    /// The measured cost ratio between two sizes of the same stage. Factored
    /// out of ``checkGrowth(small:large:sizeRatio:ceiling:)`` so the ratio the
    /// tripwire uses can itself be watched firing on a known-quadratic body —
    /// an oracle nobody has seen fire is a claim, not a check.
    ///
    /// The small measurement is floored at one microsecond: sub-microsecond
    /// timings are clock granularity, and dividing by one manufactures a huge
    /// ratio out of noise.
    static func growthRatio(small: BenchmarkResult, large: BenchmarkResult) -> Double {
        micros(large.median) / max(micros(small.median), 1.0)
    }

    private static func micros(_ d: Duration) -> Double {
        Double(d.components.seconds) * 1_000_000
            + Double(d.components.attoseconds) / 1e12
    }

    private static func pretty(_ d: Duration) -> String {
        let micros = Double(d.components.seconds) * 1_000_000
            + Double(d.components.attoseconds) / 1e12
        if micros >= 1000 { return String(format: "%.2fms", micros / 1000) }
        return String(format: "%.1fµs", micros)
    }
}
