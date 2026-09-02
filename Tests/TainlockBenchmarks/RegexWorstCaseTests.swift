// SPDX-License-Identifier: Apache-2.0
//
//  RegexWorstCaseTests.swift
//  TainlockBenchmarks
//
//  THE LINEAR-TIME DISCIPLINE, made enforceable per pattern.
//
//  Every regex in the deterministic path runs over attacker-controlled text.
//  PerformanceBudgetTests measures REPRESENTATIVE input; catastrophic
//  backtracking does not show up there by construction — it needs input shaped
//  to make the engine restart. That is the gap this file closes: one
//  pathological string per compiled-in pattern, fed through the public entry
//  point that actually runs it, measured at two sizes.
//
//  THE ASSERTION IS ON GROWTH, not on an absolute time, and that is the point.
//  An absolute budget answers "is this fast on this runner today"; a growth
//  ratio answers "is the cost linear in the attacker's input", which is the
//  property that decides whether a large hostile input can stall the guard. At
//  a 4× size step, linear predicts ~4×; the ceiling below is 8×, generous
//  enough to absorb cache effects and scheduler noise while still catching
//  quadratic (~16×) and anything worse by a wide margin. The measured pattern
//  that motivated `Redactor.maxSinkSpan` — 8 KB 0.5 s, 32 KB 7.7 s — scores
//  ~15× here and would fail loudly.
//
//  Like every stage in this target, assertions are live only under
//  TAINLOCK_BENCHMARK_ENFORCE=1 on a release build; a normal `swift test` runs
//  each case once so the benchmarks stay compile- and correctness-checked.
//  Debug timings measure the optimizer, not the code.
//
//  Per-pattern sizes stay under `ScanInputBudget.default` on purpose: those
//  cases measure the SCANNERS, and input past the bound is not scanned at all.
//  Measuring across the budget cut would flatter every pattern — the second
//  size would be truncated back to the first — and prove nothing about the
//  regex. The bound ITSELF is a separate control with its own worst case,
//  measured here too (`defaultBudgetWorstCase`) at the shipped 256 KiB.
//
//  RUN THIS SUITE ALONE when enforcing. Swift Testing runs suites
//  CONCURRENTLY — `.serialized` orders a suite's own tests, not suites against
//  each other — and these fixtures are heavy enough to perturb a neighbouring
//  measurement: run in one `--filter` with PerformanceBudgetTests, they
//  inflated its `scan-ascii-4k` stage from 948µs to 2.28ms and failed a 2ms
//  budget, i.e. reported a measurement artefact as a hot-path regression. CI
//  gives each suite its own step for exactly this reason.
//

import Foundation
import Testing
import Tainlock
import TainlockDetect

/// One pattern's worst case: a name, and a generator producing the shape that
/// makes THAT pattern backtrack, at a requested size.
private struct PathologicalCase: Sendable {
    let name: String
    /// Builds the hostile input at approximately `bytes` bytes.
    let make: @Sendable (Int) -> String
    /// Runs the stage that executes the pattern. Returns something the
    /// benchmark sink consumes so the work cannot be optimized away.
    let run: @Sendable (String) -> Int
}

/// The growth ceiling at a 4× size step. Linear ≈ 4×; quadratic ≈ 16×.
private let growthCeiling = 8.0

/// Observable side effect for the tripwire self-check's synthetic work.
///
/// A return value routed through `Bench.sink` is NOT enough here: the self
/// check's quadratic body is a local function over local data, so a release
/// build can prove the whole computation unused and delete it — measured, it
/// did, scoring 0.08× and failing the self-check for the wrong reason. A write
/// to a global is observable, so the loop must run. `nonisolated(unsafe)` is
/// justified the usual way: the suite is `.serialized` and nothing else
/// touches it.
nonisolated(unsafe) private var tripwireAccumulator = 0
/// Fixture sizes. The enforced pair is 16 KiB → 64 KiB; an unenforced run
/// shrinks to a quarter, because there it is only proving the fixtures build
/// and the stages run. Cost matters even for a correctness check: the whole
/// suite runs in parallel and, under Thread Sanitizer, full-size fixtures here
/// starved a neighbouring test's wall-clock deadline into failing.
private let smallSize = Bench.enforcing ? (16 << 10) : (4 << 10)
private let largeSize = smallSize * 4

/// Ceiling for canonicalizing a FULL-BUDGET hostile input (256 KiB). Loose on
/// purpose — this is an algorithmic-complexity tripwire, not a latency budget:
/// the pre-fix quadratic grapheme walk took MINUTES on this shape, so anything
/// in this range distinguishes correct from catastrophic with room to spare.
///
/// RECALIBRATED 2026-09-02, from 250 ms / 1500 ms. One number covers four
/// shapes whose CI medians span 4.9 ms to 219.6 ms, and the expensive one —
/// `nfkc-expanding` — was sitting at 88% of the old budget (197.4, 196.4,
/// 181.8, 219.6 ms across the four recorded runs). A tripwire whose job is to
/// separate "correct" from "minutes" had 1.14× margin on a runner whose
/// medians move 20% between runs, so its next failure would have been a
/// calibration artefact wearing the words "catastrophic regression" — the
/// same shape as F-29 on `scan-ascii-4k`, found by applying that finding's
/// rule to the rest of the suite rather than by another red build.
///
/// 750 ms is 3.4× the worst observed. It stays a complexity tripwire: the
/// blowup this guards against was MINUTES, so 750 ms still catches it by
/// roughly two orders of magnitude. The three cheap shapes keep a very loose
/// budget, which is the accepted cost of one shared number — a per-shape
/// budget would tighten them into latency budgets, which this deliberately
/// is not.
private let defaultBudgetWorstCaseBudget =
    StageBudget(median: .milliseconds(750), p99: .milliseconds(3000))

@Suite("Regex worst case — every pattern stays linear on hostile input", .serialized)
struct RegexWorstCaseTests {

    // MARK: - The cases (one per compiled-in pattern family)

    private static let redactor = Redactor()
    private static let detector = SensitiveDataDetector()
    // Canaries off: this measures the REGEX stages, and an active canary
    // registry would add a byte scan whose cost is unrelated to backtracking.
    private static let guardian = OutputGuard(egress: .locked, canaries: CanaryRegistry())

    private static let cases: [PathologicalCase] = [
        // Redactor.sinkPatternCores — inline link. All-`[` never reaches `](`,
        // so every start position scans forward for a terminator that is not
        // there. THE shape that motivated `maxSinkSpan`.
        PathologicalCase(
            name: "redactor.sink.inline",
            make: { String(repeating: "[", count: $0) },
            run: { redactor.scan($0).count }),
        // Reference-style definition: `[` runs that reach a `]:` prefix but
        // never a scheme, exercising the `[^\]]{1,256}` core with a live
        // pre-gate hit (so the regex genuinely runs, not just the byte scan).
        PathologicalCase(
            name: "redactor.sink.reference",
            make: { String(repeating: "[a]: ", count: $0 / 5) },
            run: { redactor.scan($0).count }),
        // Autolink: `<` runs that never close.
        PathologicalCase(
            name: "redactor.sink.autolink",
            make: { String(repeating: "<http:", count: $0 / 6) },
            run: { redactor.scan($0).count }),
        // Encoded-payload base64 run: one maximal alphabet run, no terminator.
        PathologicalCase(
            name: "redactor.encoded.base64",
            make: { String(repeating: "A", count: $0) },
            run: { redactor.scan($0).count }),
        // Percent-encoding: `%` followed by ONE hex digit — every repetition
        // starts and fails, the `{8,}` never completes.
        PathologicalCase(
            name: "redactor.encoded.percent",
            make: { String(repeating: "%A", count: $0 / 2) },
            run: { redactor.scan($0).count }),
        // HTML numeric entities: `&#x` runs with no `;`. This is the pattern
        // whose digit run was unbounded (`+`) until the linear-time audit
        // bounded it to `{1,8}`; an unbounded run here is the nested-quantifier
        // shape Tainlock refuses from third-party packs.
        PathologicalCase(
            name: "redactor.encoded.entities",
            make: { String(repeating: "&#x", count: $0 / 3) },
            run: { redactor.scan($0).count }),
        // …and the other half of that shape: ONE entity opener followed by an
        // enormous hex run that never terminates. Unbounded, this makes the
        // engine consume the whole run and back off one digit at a time.
        PathologicalCase(
            name: "redactor.encoded.entityDigits",
            make: { "&#x" + String(repeating: "0", count: $0 - 3) },
            run: { redactor.scan($0).count }),
        // OutputGuard.urlPattern — generic-scheme branch. A long alphanumeric
        // blob with no `:` is the O(n²) restart shape the `{0,31}` bound
        // exists to kill.
        PathologicalCase(
            name: "outputGuard.url.schemeRun",
            make: { String(repeating: "a", count: $0) },
            run: { guardian.inspectOutput($0).count }),
        // …and the branch that DOES anchor: `https:` followed by an endless
        // body of characters the terminator class excludes.
        PathologicalCase(
            name: "outputGuard.url.body",
            make: { "https://" + String(repeating: "a", count: $0 - 8) },
            run: { guardian.inspectOutput($0).count }),
        // SensitiveDataDetector.creditCardPattern — digits with separators,
        // the `(?:\d[ -]{0,2}){12,18}` core: each start has up to 3 separator
        // splits per position, and no run ever satisfies Luhn.
        PathologicalCase(
            name: "pii.creditCard",
            make: { String(repeating: "1 - ", count: $0 / 4) },
            run: { detector.detect($0).count }),
        // ibanPattern — the optional space inside `{1,7}`: a country-code-like
        // prefix followed by endless 4-char groups that never validate.
        PathologicalCase(
            name: "pii.iban",
            make: { String(repeating: "DE12 ABCD ", count: $0 / 10) },
            run: { detector.detect($0).count }),
        // JWT pattern — `eyJ` openers whose base64url runs never reach the
        // required `.` separators, so all three `{5,}` runs fail late.
        PathologicalCase(
            name: "pii.jwt",
            make: { "eyJ" + String(repeating: "A", count: $0 - 3) },
            run: { detector.detect($0).count }),
        // Entropy tier — one maximal token run (also the sliding-window
        // scan's worst case, which must stay O(n) alongside the regex).
        PathologicalCase(
            name: "pii.entropyToken",
            make: { String(repeating: "aB3+/", count: $0 / 5) },
            run: { detector.detect($0).count }),
        // The layered decoder behind the rescans: a wide fan-out of decodable
        // runs, bounded by EncodingChain's own budget.
        PathologicalCase(
            name: "encodingChain.fanout",
            make: { String(repeating: "aGVsbG8gd29ybGQK ", count: $0 / 17) },
            run: { redactor.scan($0).count }),
    ]

    // MARK: - The measurement

    @Test("Fixtures really are pathological (non-empty, right size, and inspected)")
    func fixturesAreWellFormed() {
        for c in Self.cases {
            let small = c.make(smallSize)
            #expect(!small.isEmpty, "\(c.name): empty fixture measures nothing")
            // Within a factor of two of the requested size: the generators
            // repeat multi-character units, so exactness is neither possible
            // nor needed — only that the two sizes really differ by ~4×.
            #expect(small.utf8.count >= smallSize / 2 && small.utf8.count <= smallSize * 2,
                    "\(c.name): fixture is \(small.utf8.count) bytes, wanted ~\(smallSize)")
            // Every fixture must stay UNDER the scan budget, or the second
            // size gets truncated and the growth ratio measures the bound
            // rather than the pattern.
            #expect(c.make(largeSize).utf8.count < ScanInputBudget.default.maxUTF8Bytes,
                    "\(c.name): the large fixture crosses the scan budget")
            // And the stage must actually run to completion on it.
            #expect(c.run(small) >= 0)
        }
    }

    @Test("Every pattern's cost grows linearly in hostile input size")
    func patternsGrowLinearly() {
        for c in Self.cases {
            let small = c.make(smallSize)
            let smallResult = Bench.measure(
                "\(c.name)@\(smallSize >> 10)KiB", warmup: 3, iterations: 25) {
                c.run(small)
            }
            // The LARGE fixture runs only when the measurement is real. These
            // inputs are 4–16× the representative 4 KB the other stages use,
            // and an unenforced run cannot assert anything about a debug
            // timing — so scanning them anyway is pure load. It is not
            // hypothetical load either: under Thread Sanitizer (~10× slower,
            // whole suite in parallel) it starved a neighbouring test's
            // deadline assertion into failing. The small run above still
            // executes every case on every `swift test`, which is what keeps
            // the fixtures and the stages correctness-checked.
            guard Bench.enforcing, !Bench.isDebugBuild else { continue }
            let large = c.make(largeSize)
            let largeResult = Bench.measure("\(c.name)@64KiB", warmup: 3, iterations: 25) {
                c.run(large)
            }
            Bench.checkGrowth(
                small: smallResult, large: largeResult,
                sizeRatio: Double(largeSize) / Double(smallSize),
                ceiling: growthCeiling)
        }
    }

    @Test("The SHIPPED default budget's own worst case stays inside its cost claim")
    func defaultBudgetWorstCase() {
        // `ScanInputBudget.default` is 256 KiB, and that number is a claim
        // about COST — that a full-budget hostile input cannot stall the
        // guard. A claim about cost needs a measurement at the value hosts
        // actually run; a bound exercised only at 1 KiB (as the correctness
        // suite does, for readable fixtures) says nothing about it.
        //
        // Four shapes, each maximizing a different cost term of the bound and
        // the pass behind it: the grapheme walk (one mega-grapheme), the
        // per-grapheme walk (a full budget of distinct ASCII), the scalar
        // sweep (invisible-dense), and NFKC expansion (ligatures that expand
        // ~18×, the shape that also broke idempotence before the fold was
        // re-bounded).
        //
        // It lives HERE rather than beside the correctness tests for a reason
        // learned the hard way: as a plain test it ran on every `swift test`,
        // and its allocations slowed the parallel suite enough to trip three
        // neighbouring wall-clock assertions. Behind the enforcement gate it
        // runs in the CI performance job, on a release build, where the
        // numbers mean something.
        guard Bench.enforcing, !Bench.isDebugBuild else { return }
        let budget = ScanInputBudget.default
        let canonicalizer = Canonicalizer(inputBudget: budget)
        let shapes: [(name: String, text: String)] = [
            ("mega-grapheme", "a" + String(repeating: "\u{0301}", count: 300_000)),
            ("ascii-at-bound", String(repeating: "x", count: budget.maxUTF8Bytes * 2)),
            ("invisible-dense", String(repeating: "a\u{200B}", count: 200_000)),
            ("nfkc-expanding", String(repeating: "\u{FDFA}", count: 120_000)),
        ]
        for shape in shapes {
            let result = Bench.measure(
                "scanBudget.default.\(shape.name)", warmup: 2, iterations: 15) {
                canonicalizer.canonicalize(shape.text)
            }
            Bench.check(result, budget: defaultBudgetWorstCaseBudget)
            // Correctness alongside cost: the bound must actually bind, or a
            // fast measurement would just be measuring an early return.
            let bounded = canonicalizer.canonicalize(shape.text)
            #expect(bounded.signals.contains(.inputOversized), "\(shape.name) was not bounded")
            #expect(bounded.text.utf8.count <= budget.maxUTF8Bytes,
                    "\(shape.name) came back over the budget it promises")
        }
    }

    @Test("Ingestion cost is bounded by the budget, not by the attacker's input size")
    func ingestionCostDoesNotGrowPastTheBudget() async {
        // The COST half of the extent property `ScanBudgetTests` pins exactly
        // (`sessionTaintScansOnlyTheBoundedPrefix`). That test can prove an
        // ingestion path did not READ past the bound; only a measurement can
        // prove it did not PAY past it.
        //
        // The regression this catches is a real one, found in review:
        // `ModelSessionTaint` canonicalized the bounded prefix but ran
        // `Redactor.scan` — which has no bound of its own — over the RAW text.
        // One 8 MiB tool result cost 23.6 s against ~5 ms for the bounded
        // path. Both inputs below are already far past the budget, so beyond
        // the cut there is nothing left to legitimately do: a path whose cost
        // still tracks input size is scanning something it should not.
        guard Bench.enforcing, !Bench.isDebugBuild else { return }
        let budget = ScanInputBudget.default
        let small = String(repeating: "the quarterly report is attached. ",
                           count: budget.maxUTF8Bytes / 34 * 2)   // ~2× budget
        let large = String(repeating: "the quarterly report is attached. ",
                           count: budget.maxUTF8Bytes / 34 * 8)   // ~8× budget

        let smallResult = await Bench.measure(
            "ingest.sessionTaint@2xBudget", warmup: 2, iterations: 15) {
            let session = ModelSessionTaint(label: "bench")
            await session.expose(text: small, trust: .untrusted, origin: "tool-result")
            return await session.snapshot().signals
        }
        let largeResult = await Bench.measure(
            "ingest.sessionTaint@8xBudget", warmup: 2, iterations: 15) {
            let session = ModelSessionTaint(label: "bench")
            await session.expose(text: large, trust: .untrusted, origin: "tool-result")
            return await session.snapshot().signals
        }
        // A 4× input step past a bound that already cut both should cost
        // ESSENTIALLY THE SAME. The ceiling is generous — the unavoidable
        // residue is materializing the caller's string, not inspecting it —
        // but far under the 9× the raw-scan regression produced.
        Bench.checkGrowth(small: smallResult, large: largeResult,
                          sizeRatio: 4, ceiling: 2.5)
    }

    @Test("The growth tripwire itself fires on a known-quadratic stage")
    func growthTripwireDetectsQuadratic() {
        // An oracle nobody has watched fire is a claim, not a check. Every
        // case above PASSES, so this suite proves nothing unless the ratio it
        // asserts on can be shown to reject genuinely super-linear work.
        //
        // Skipped entirely when not enforcing. Unlike the pattern cases —
        // which run once unenforced so the fixtures and stages stay
        // correctness-checked — this body has no product to check: its only
        // output is a TIMING, meaningless in a debug build. Running it anyway
        // burned seconds of CPU beside the parallel test suite and pushed a
        // neighbouring wall-clock assertion over its limit, which is a real
        // failure caused entirely by the measurement.
        guard Bench.enforcing, !Bench.isDebugBuild else { return }

        // Deliberately quadratic and deliberately NOT a regex: the point is
        // the tripwire's discrimination, not any particular engine's
        // backtracking. Sizes are far smaller than the pattern cases — a
        // quadratic REGEX at 16 KiB would run for minutes, which is exactly
        // the failure mode being demonstrated; this synthetic byte loop is
        // cheap enough to size for measurement robustness instead.
        //
        // AND THAT SIZING IS THE POINT OF THE 4 KiB FLOOR. This self-check
        // used 1 KiB, where one iteration is ~40 µs and fifteen of them span
        // well under a millisecond — short enough that a single scheduler
        // slice on a shared runner moves the MEDIAN, not just the tail. CI run
        // 33612987922 measured 5.30× and failed, on a machine where the same
        // build measures 16.28× and where the three previous CI runs measured
        // 14.73×, 15.42× and 16.47×. The stage had not changed; the small
        // sample was too short to measure.
        //
        // A flaky self-check is worse than none: its whole job is to stop the
        // fourteen linear-time assertions above from being vacuous, and an
        // oracle maintainers learn to re-run until it goes green has stopped
        // being an oracle. So the small sample is now long enough that
        // scheduling noise is a small fraction of it, and the sample count is
        // large enough for the median to be robust — while the 4× step and the
        // shared `growthCeiling` stay exactly as they are, because this check
        // has to vouch for the SAME ratio, at the SAME step, against the SAME
        // ceiling the real assertions use. Widening the step to 8× would make
        // the check comfortably pass and mean nothing: a LINEAR stage grows 8×
        // over an 8× input, which is the ceiling itself.
        //
        // The residual is stated rather than fixed: the discrimination margin
        // is 16× measured against an 8× ceiling, so a 2× inflation of the
        // small median still produces a false failure. Sizing reduces that
        // probability; it does not eliminate it. If this flakes again the
        // answer is a longer sample, never a looser ceiling — the ceiling is
        // shared with the assertions this exists to defend.
        func quadraticWork(_ text: String) -> Int {
            let bytes = Array(text.utf8)
            var total = 0
            for i in 0..<bytes.count {
                for j in i..<bytes.count where bytes[j] == bytes[i] { total &+= 1 }
            }
            return total
        }
        let small = String(repeating: "a", count: 4 << 10)
        let large = String(repeating: "a", count: 16 << 10) // 4× the input
        tripwireAccumulator = 0
        let smallResult = Bench.measure("tripwire.quadratic@4KiB", warmup: 3, iterations: 40) {
            tripwireAccumulator &+= quadraticWork(small)
            return tripwireAccumulator
        }
        let largeResult = Bench.measure("tripwire.quadratic@16KiB", warmup: 3, iterations: 40) {
            tripwireAccumulator &+= quadraticWork(large)
            return tripwireAccumulator
        }
        #expect(tripwireAccumulator != 0, "the synthetic work was optimized away")
        let ratio = Bench.growthRatio(small: smallResult, large: largeResult)
        print(String(format: "[bench] tripwire self-check: quadratic stage grew %.2f× "
                     + "over 4× input (ceiling %.1f×)", ratio, growthCeiling))
        let detail = String(
            format: "the growth tripwire did not reject a quadratic stage (measured %.2f×) "
                + "— the linear-time assertions above are then vacuous", ratio)
        #expect(ratio > growthCeiling, "\(detail)")
    }
}
