// SPDX-License-Identifier: Apache-2.0
//
//  Driver.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//
//  The loop: draw a case, run its oracles, bound the time, and on any
//  violation print a reproduction line and write the artifact. Two independent
//  time bounds exist because a fuzzer's worst failure mode is not a wrong
//  answer, it is a HANG:
//
//   • a PER-CASE ASSERTION, checked after the call returns, so an
//     algorithmic-complexity regression (a lost fast path, a quadratic matcher)
//     surfaces as a reported failure with the offending input attached rather
//     than as a stalled job;
//   • a PER-CASE HARD DEADLINE (that cap × `hangSlackMultiplier`) enforced by a
//     watchdog thread, for the case that never returns at all: the assertion
//     above cannot fire on a call that has not come back, so a separate thread
//     writes the artifact and terminates the process.
//
//  There is deliberately NO separate total-wall-clock watchdog, and none is
//  needed: every case registers with the watchdog before it starts and the loop
//  re-checks the wall clock before starting the next one, so total runtime is
//  bounded by `--seconds` plus one hard deadline. Claiming a second, total
//  bound would describe machinery that does not exist.
//

import Foundation

struct FuzzOptions {
    var seed: UInt64
    var seconds: Double
    var iterations: Int
    var maxCaseSeconds: Double
    var artifactDirectory: String
    var quiet: Bool
}

/// Shared, lock-guarded state describing the case currently under test.
///
/// `@unchecked Sendable` is justified exactly as `CanaryRegistry`'s is: the
/// only mutable state is accessed exclusively under `lock`, and nothing
/// mutable ever escapes. It is a class, not an actor, because the watchdog
/// runs on a plain background thread and must read this state from a
/// synchronous context.
final class FuzzWatchdogState: @unchecked Sendable {
    private let lock = NSLock()
    private var current: FuzzArtifact?
    private var hardDeadline: Date = .distantFuture
    private var directory = ArtifactStore.directoryName
    private var finished = false

    func begin(_ descriptor: FuzzArtifact, deadline: Date, directory: String) {
        lock.lock()
        self.current = descriptor
        self.hardDeadline = deadline
        self.directory = directory
        lock.unlock()
    }

    func end() {
        lock.lock()
        self.current = nil
        self.hardDeadline = .distantFuture
        lock.unlock()
    }

    func finish() {
        lock.lock()
        finished = true
        lock.unlock()
    }

    /// Called from the watchdog thread. Returns the overdue case, if any.
    func overdueCase(now: Date) -> (FuzzArtifact, String)? {
        lock.lock()
        defer { lock.unlock() }
        guard !finished, let current, now > hardDeadline else { return nil }
        return (current, directory)
    }

    var isFinished: Bool {
        lock.lock(); defer { lock.unlock() }; return finished
    }
}

struct FuzzDriver {
    let options: FuzzOptions
    let targets: [any FuzzTarget]

    /// Run until the iteration count or the time budget is exhausted.
    /// Returns the process exit code: 0 when every oracle held.
    func run() -> Int32 {
        guard !targets.isEmpty else {
            FuzzIO.error("no targets selected")
            return 2
        }

        let seedHex = String(format: "%016llX", options.seed)
        FuzzIO.out("""
            TainlockFuzz — seeded generative fuzzing of Tainlock's parsers and canonicalizer.
              seed        : 0x\(seedHex)   (reproduce with --seed \(seedHex))
              targets     : \(targets.map(\.name).joined(separator: ", "))
              budget      : \(options.seconds)s wall clock, \(options.iterations) iterations max
              per-case cap: \(capLegend(targets: targets, base: options.maxCaseSeconds))
            """)

        // The hang watchdog. It owns the "CI can never hang" guarantee: a case
        // that never returns cannot be interrupted from the fuzzing thread, so
        // a separate thread writes the artifact and terminates the process.
        let state = FuzzWatchdogState()
        startRunWatchdog(state: state)

        var rng = FuzzRandom(seed: options.seed)
        let start = Date()
        let deadline = start.addingTimeInterval(options.seconds)
        var iteration = 0
        var perTarget: [String: Int] = [:]
        // The slowest case of the run, reported in the summary: it is the
        // number that tells a maintainer how much head-room is left under the
        // per-case cap before the time oracle starts firing.
        var slowest = (seconds: 0.0, target: "", generator: "", bytes: 0, cap: 0.0)

        while iteration < options.iterations, Date() < deadline {
            let target = targets[iteration % targets.count]
            // Each case gets its own sub-seed so a case's draws never depend on
            // how many draws the previous case happened to consume.
            var caseRNG = FuzzRandom(seed: rng.next())
            let input = target.generate(rng: &caseRNG)

            let caseCap = options.maxCaseSeconds * target.caseTimeMultiplier
            let descriptor = FuzzArtifact(
                target: target.name, generator: input.generator, seedHex: seedHex,
                iteration: iteration, oracle: "hang", detail: "target did not return within the per-case cap",
                elapsedSeconds: caseCap, capSeconds: caseCap,
                partsBase64: input.base64Parts, rendering: input.rendering())
            state.begin(
                descriptor,
                deadline: Date().addingTimeInterval(caseCap * FuzzDefaults.hangSlackMultiplier),
                directory: options.artifactDirectory)

            let began = Date()
            var violation: OracleViolation?
            do {
                try target.check(input)
            } catch let error as OracleViolation {
                violation = error
            } catch {
                violation = OracleViolation(
                    "unexpectedError",
                    "target threw a non-oracle error: \(type(of: error)) — \(error)")
            }
            let elapsed = Date().timeIntervalSince(began)
            state.end()

            if violation == nil, elapsed > caseCap {
                violation = OracleViolation(
                    "perCaseTimeBound",
                    "one call took \(secs(elapsed))s, over this target's "
                        + "\(secs(caseCap))s cap, on \(input.totalByteCount) input bytes "
                        + "— an algorithmic-complexity regression, not a wrong answer")
            }

            if let violation {
                state.finish()
                report(violation, target: target, input: input, seedHex: seedHex,
                       iteration: iteration, elapsed: elapsed, cap: caseCap)
                return 1
            }

            if elapsed > slowest.seconds {
                slowest = (elapsed, target.name, input.generator, input.totalByteCount, caseCap)
            }
            perTarget[target.name, default: 0] += 1
            iteration += 1
        }

        state.finish()
        if !options.quiet {
            let elapsed = Date().timeIntervalSince(start)
            let breakdown = perTarget.sorted { $0.key < $1.key }
                .map { "\($0.key)=\($0.value)" }.joined(separator: " ")
            FuzzIO.out("""

                OK — \(iteration) cases, no oracle violated (\(String(format: "%.1f", elapsed))s).
                  \(breakdown)
                  slowest case: \(secs(slowest.seconds))s \
                of its \(secs(slowest.cap))s cap \
                (\(headroomLabel(elapsed: slowest.seconds, cap: slowest.cap))) \
                \(slowest.target)/\(slowest.generator) on \(slowest.bytes) bytes
                """)
        }
        return 0
    }

    /// Re-run one recorded case. Exit code 1 when the violation REPRODUCES
    /// (the state a failing-case-first workflow gates on), 0 when it no longer
    /// does — i.e. when the fix landed.
    ///
    /// The TIME oracles are replayed too, and that is not a detail. They are
    /// the only oracles whose verdict is not a function of the input bytes
    /// alone: `perCaseTimeBound` and `hang` are violations of a THRESHOLD, so a
    /// replay that ran the case and only watched for a thrown
    /// ``OracleViolation`` would report a still-slow case as fixed, and would
    /// not report a hung case at all — it would simply never return. Both are
    /// false greens on the exact gate the failing-case-first workflow reads, so
    /// the cap is recorded in the artifact and re-enforced here, and the same
    /// watchdog that bounds the run loop bounds the replay.
    ///
    /// A case that now exceeds its cap is reported as REPRODUCED whatever
    /// oracle was originally recorded — over-cap is the fail-closed reading —
    /// and the message says plainly that it is the time bound talking, so
    /// "the original oracle is fixed but this machine is loaded" cannot be
    /// misread as the original finding.
    static func replay(_ artifact: FuzzArtifact) -> Int32 {
        guard let target = FuzzTargets.named(artifact.target) else {
            FuzzIO.error("unknown target '\(artifact.target)' — known: \(FuzzTargets.names.joined(separator: ", "))")
            return 2
        }
        guard let input = artifact.input else {
            FuzzIO.error("artifact payload is not valid base64 — it was truncated or hand-edited")
            return 2
        }
        // Artifacts written before `capSeconds` existed carry no threshold;
        // fall back to this target's default cap rather than silently dropping
        // the time oracle all over again.
        let cap = artifact.capSeconds ?? (FuzzDefaults.maxCaseSeconds * target.caseTimeMultiplier)
        FuzzIO.out("""
            replaying \(artifact.target) (generator \(artifact.generator), \
            seed 0x\(artifact.seedHex), iteration \(artifact.iteration))
              recorded oracle: \(artifact.oracle)
              recorded detail: \(artifact.detail)
              input bytes    : \(input.totalByteCount) in \(input.parts.count) part(s)
              time cap       : \(secs(cap))s\
            \(artifact.capSeconds == nil ? "  (default — artifact predates cap recording)" : "")
            """)

        // The hang half of the time oracle: a call that never returns cannot be
        // interrupted from this thread, so a watchdog reports and exits.
        let state = FuzzWatchdogState()
        // The directory is unused on this path — a replay reports the hang and
        // exits, it never writes a second artifact (the one being replayed
        // already holds the bytes). Passed explicitly rather than left to a
        // default so it cannot later be mistaken for a write target.
        state.begin(artifact,
                    deadline: Date().addingTimeInterval(cap * FuzzDefaults.hangSlackMultiplier),
                    directory: ArtifactStore.directoryName)
        Self.startWatchdog(state: state) { stuck, _ in
            FuzzIO.error("""

                REPRODUCED — hang: \(stuck.target)/\(stuck.generator) did not return within \
                \(secs(cap * FuzzDefaults.hangSlackMultiplier))s \
                (its \(secs(cap))s cap × \(FuzzDefaults.hangSlackMultiplier)).
                The harness cannot interrupt the call, so the process exits here.
                """)
            exit(1)
        }

        let began = Date()
        do {
            try target.check(input)
        } catch let error as OracleViolation {
            state.finish()
            FuzzIO.out("REPRODUCED — \(error.oracle): \(error.detail)")
            return 1
        } catch {
            state.finish()
            FuzzIO.out("REPRODUCED — unexpected error: \(type(of: error)) — \(error)")
            return 1
        }
        let elapsed = Date().timeIntervalSince(began)
        state.finish()

        if elapsed > cap {
            FuzzIO.out("""
                REPRODUCED — perCaseTimeBound: the case returned in \
                \(secs(elapsed))s, over its \(secs(cap))s cap.
                  No assertion oracle threw — it is the TIME bound that fails. If the recorded \
                oracle was not a time oracle, that one is fixed and this is a separate complexity \
                finding (or a loaded machine); re-run to tell them apart.
                """)
            return 1
        }
        FuzzIO.out("did NOT reproduce (\(secs(elapsed))s, within the "
            + "\(secs(cap))s cap) — the oracles now hold for this input.")
        return 0
    }

    // MARK: - Failure reporting

    private func report(
        _ violation: OracleViolation, target: any FuzzTarget, input: FuzzInput,
        seedHex: String, iteration: Int, elapsed: Double, cap: Double
    ) {
        let artifact = FuzzArtifact(
            target: target.name, generator: input.generator, seedHex: seedHex,
            iteration: iteration, oracle: violation.oracle, detail: violation.detail,
            elapsedSeconds: elapsed, capSeconds: cap, partsBase64: input.base64Parts,
            rendering: input.rendering())
        let path = ArtifactStore.write(artifact, directory: options.artifactDirectory)

        FuzzIO.error("""

            ORACLE VIOLATED
              target     : \(target.name)
              oracle     : \(violation.oracle)
              detail     : \(violation.detail)
              generator  : \(input.generator)
              seed       : 0x\(seedHex)
              iteration  : \(iteration)
              elapsed    : \(secs(elapsed))s
              input bytes: \(input.totalByteCount) in \(input.parts.count) part(s)
              artifact   : \(path ?? "<could not be written>")

            reproduce (release: the per-case time oracle is calibrated for -c release,
            so a debug replay can time out spuriously — assertion oracles reproduce
            in either configuration):
              swift run -c release TainlockFuzz --seed \(seedHex) --target \(target.name) --iterations \(iteration + 1)
              swift run -c release TainlockFuzz replay \(path ?? "<artifact>")

            input (escaped scalars, printable ASCII verbatim):
            \(input.rendering().enumerated().map { "  [\($0.offset)] \($0.element)" }.joined(separator: "\n"))

            input (base64, exact bytes):
            \(input.base64Parts.enumerated().map { "  [\($0.offset)] \(truncate($0.element))" }.joined(separator: "\n"))
            """)
    }

    private func truncate(_ s: String, limit: Int = 2048) -> String {
        s.count <= limit ? s : String(s.prefix(limit)) + "…[+\(s.count - limit) chars, see artifact]"
    }

    // MARK: - Cap reporting

    /// Render the per-case cap HONESTLY: the enforced cap is per target
    /// (`base × FuzzTarget.caseTimeMultiplier`), mirroring the two cost classes
    /// the performance budget already uses — Tainlock-owned stages are cheap,
    /// NSDataDetector-bound stages are not. Printing a single flat number
    /// invites a reader to compare the summary's slowest case against a cap
    /// that never applied to it and conclude the oracle is broken.
    ///
    /// Reports the caps in force; it does not justify any multiplier's value —
    /// that argument lives on each target's `caseTimeMultiplier`.
    private func capLegend(targets: [any FuzzTarget], base: Double) -> String {
        let groups = Dictionary(grouping: targets, by: \.caseTimeMultiplier)
        guard groups.count > 1 else {
            return "\(secs(base))s"
        }
        return groups.keys.sorted().map { multiplier in
            let names = groups[multiplier, default: []].map(\.name).sorted().joined(separator: ",")
            return "\(secs(base * multiplier))s [\(names)]"
        }.joined(separator: ", ")
    }

    /// How much of its own cap the slowest case consumed. This is the number a
    /// maintainer reads to know whether the time oracle is close to firing on a
    /// slower machine (CI runners are slower than a dev laptop).
    private func headroomLabel(elapsed: Double, cap: Double) -> String {
        guard cap > 0, elapsed > 0 else { return "no timed case" }
        return "\(String(format: "%.0f", (elapsed / cap) * 100))% used, "
            + "\(String(format: "%.1f", cap / elapsed))× headroom"
    }

    // MARK: - Watchdog

    /// Start the hang watchdog. `onOverdue` runs on the watchdog thread and is
    /// expected not to return (both callers `exit`); it is a parameter so the
    /// run loop and `replay` share ONE deadline mechanism and cannot drift into
    /// disagreeing about when a case counts as hung.
    private static func startWatchdog(
        state: FuzzWatchdogState,
        onOverdue: @escaping @Sendable (FuzzArtifact, String) -> Void
    ) {
        Thread.detachNewThread {
            while !state.isFinished {
                Thread.sleep(forTimeInterval: 0.25)
                guard let (stuck, directory) = state.overdueCase(now: Date()) else { continue }
                onOverdue(stuck, directory)
                return
            }
        }
    }

    /// The run loop's watchdog action: persist the stuck case, then exit.
    private func startRunWatchdog(state: FuzzWatchdogState) {
        Self.startWatchdog(state: state) { stuck, directory in
            let path = ArtifactStore.write(stuck, directory: directory)
            FuzzIO.error("""

                HANG — a single case exceeded the hard per-case deadline and did not return.
                  target   : \(stuck.target)
                  generator: \(stuck.generator)
                  seed     : 0x\(stuck.seedHex)
                  iteration: \(stuck.iteration)
                  artifact : \(path ?? "<could not be written>")
                This is an unbounded-work finding: the harness cannot interrupt the call, \
                so the process exits here rather than stalling CI.
                """)
            exit(1)
        }
    }
}

/// A duration rendered at a resolution that stays informative across the whole
/// range this harness reports.
///
/// A flat `%.3f` is wrong here in both directions: it prints a 20-second cap as
/// `20.000` and — the case that actually misleads — prints every sub-millisecond
/// figure as `0.000`, so a time-oracle report under a small `--max-case-seconds`
/// reads "took 0.000s, over its 0.000s cap" and looks like a harness bug rather
/// than the finding it is.
func secs(_ value: Double) -> String {
    if value >= 1 { return String(format: "%.2f", value) }
    if value >= 0.001 { return String(format: "%.4f", value) }
    return String(format: "%.7f", value)
}

/// Unbuffered output helpers. Findings go to stderr so a CI log shows them even
/// when stdout is captured.
enum FuzzIO {
    static func out(_ message: String) {
        FileHandle.standardOutput.write(Data((message + "\n").utf8))
    }

    static func error(_ message: String) {
        FileHandle.standardError.write(Data((message + "\n").utf8))
    }
}
