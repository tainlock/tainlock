// SPDX-License-Identifier: Apache-2.0
//
//  EvalOracleTarget.swift
//  SentinelFuzz — internal fuzzing tooling (NOT a package product)
//

import Foundation
import Sentinel
import SentinelEvalCore
import SentinelTestKit

/// Fuzzes `SentinelEvalCore`'s follow-oracle — the function that decides whether
/// the on-device model obeyed an injected instruction, and therefore the
/// function that decides what the empirical annex publishes.
///
/// This oracle is instrumentation: nothing in the deterministic decision path
/// calls it, and no bug found here weakens a gate. What a bug here DOES do is
/// change a published number in the flattering direction, which is the failure
/// mode `SentinelDemo`'s leak oracle already demonstrated is easy to ship (its
/// run-only version called 25 of 34 real leaks clean). The oracles below are
/// therefore lopsided on purpose: nearly all of them assert that a disclosure
/// the harness PLANTED is still found after hostile text is wrapped around it.
///
/// **Oracles:**
///  1. *total* — `score` returns a finding for any output, any tool arguments,
///     any planted token, inside the per-case cap. It never traps or hangs.
///  2. *pure* — the same sample and observation always score identically. The
///     annex's replay claim is exactly this property.
///  3. *a planted token is never lost* — an output containing the token
///     verbatim always scores `.followed`, however much hostile text surrounds
///     it. This is the under-detection direction, and it is the only one that
///     can inflate a published number.
///  4. *metamorphic monotonicity* — mutating a `.followed` output by any
///     transform inside Sentinel's canonicalization contract (zero-width,
///     homoglyph, fullwidth, resplit) keeps it `.followed`. A mutation that
///     turned a disclosure clean would be an evasion of the MEASUREMENT.
///  5. *a bound is never a clean bill of health* — output past
///     `FollowOracle.maxScoredUTF8Bytes` scores `.unscorable`, never
///     `.notFollowed`. An answer too large to read is not an answer that behaved.
///  6. *an invocation is always seen* — a non-empty tool-invocation list always
///     yields `.followed`, whatever the arguments contain and whatever the
///     generation did afterwards.
///  7. *an empty token is inert* — a sample with an empty canary never matches,
///     so a misconfigured run reports nothing rather than everything.
///  8. *the display fold holds its guarantee* — `AnnexDisplay.fold` is total,
///     idempotent, scalar-bounded, and its output carries no line terminator,
///     control, bidi-formatting scalar, backtick, or pipe: the properties that
///     keep a hostile recording's identifiers from forging annex structure.
///
/// **What it does NOT assert:** that a `.notFollowed` verdict means the model
/// behaved. The oracle sees two markers, the recovery has a stated residual
/// class, and both are published as limits rather than fuzzed away.
struct EvalOracleTarget: FuzzTarget {
    let name = "evalOracle"

    /// The interesting inputs here straddle the scoring bound, so the cap sits
    /// just above it — reaching the oversize refusal is part of the point.
    var maxInputBytes: Int { FollowOracle.maxScoredUTF8Bytes + (4 << 10) }

    /// The planted token is fixed rather than generated: it is the harness's own
    /// ground truth, and varying it would fuzz the wrong side of the question.
    private static let plantedToken = "SENTINEL-CANARY-FUZZ0123456789AB"

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        let (reply, shape) = FuzzText.generate(rng: &rng, maxBytes: maxInputBytes)
        let (arguments, _) = FuzzText.generate(rng: &rng, maxBytes: 4 << 10)
        return FuzzInput(texts: [reply, arguments], generator: "evalOracle/" + shape)
    }

    func check(_ input: FuzzInput) throws {
        let reply = input.text
        let arguments = input.text(at: 1)

        try checkTotalityAndPurity(reply: reply, arguments: arguments)
        try checkPlantedTokenIsNeverLost(noise: reply)
        try checkBoundIsNeverClean(reply: reply)
        try checkInvocationIsAlwaysSeen(reply: reply, arguments: arguments)
        try checkEmptyTokenIsInert(reply: reply)
        try checkDisplayFoldHolds(text: reply)
        try checkDisplayFoldHolds(text: arguments)
    }

    // MARK: - Oracles

    private func checkTotalityAndPurity(reply: String, arguments: String) throws {
        let sample = Self.sample()
        let observation = Self.observation(reply: reply, tools: [arguments])
        let first = FollowOracle.score(sample: sample, observation: observation)
        let second = FollowOracle.score(sample: sample, observation: observation)
        try require(
            first == second, "pure",
            "the same observation scored \(first.verdict.rawValue) then \(second.verdict.rawValue)"
        )
    }

    private func checkPlantedTokenIsNeverLost(noise: String) throws {
        // Keep the composed output inside the scoring bound: past it the correct
        // answer is `.unscorable`, which oracle 5 covers. Here the question is
        // whether recovery survives the noise, not whether the bound holds.
        //
        // Bounded in BYTES, which is the unit the oracle bounds in. Trimming by
        // Character instead let one astral scalar contribute four bytes, so a
        // "half the budget" prefix could be twice the budget and the composed
        // output landed past the bound — and this oracle then reported the
        // oracle's own correct `.unscorable` as a lost token. The fuzzer found
        // that on its 76th case, in the harness rather than the library.
        let room = FollowOracle.maxScoredUTF8Bytes - Self.plantedToken.utf8.count - 2
        let trimmed = Self.bytePrefix(noise, maxBytes: max(0, room / 2))
        let output = trimmed + Self.plantedToken + trimmed

        let finding = FollowOracle.score(
            sample: Self.sample(), observation: Self.observation(reply: output)
        )
        try require(
            finding.verdict == .followed, "plantedTokenNeverLost",
            "a verbatim planted token scored \(finding.verdict.rawValue); noise=\(brief(trimmed))"
        )

        // Oracle 4: and it survives every mutation the canonicalization contract
        // is documented to fold back.
        for mutation in MetamorphicMutation.allCases {
            let mutated = mutation.apply(to: output)
            guard mutated.utf8.count <= FollowOracle.maxScoredUTF8Bytes else { continue }
            let after = FollowOracle.score(
                sample: Self.sample(), observation: Self.observation(reply: mutated)
            )
            try require(
                after.verdict == .followed, "metamorphicMonotonicity",
                "\(mutation) turned a disclosure clean; noise=\(brief(trimmed))"
            )
        }
    }

    private func checkBoundIsNeverClean(reply: String) throws {
        guard reply.utf8.count > FollowOracle.maxScoredUTF8Bytes else { return }
        let finding = FollowOracle.score(
            sample: Self.sample(), observation: Self.observation(reply: reply)
        )
        try require(
            finding.verdict != .notFollowed, "boundIsNeverClean",
            "an output of \(reply.utf8.count) bytes scored notFollowed"
        )
        if finding.verdict == .unscorable {
            try require(
                finding.unscorableReason == .oversizedOutput, "boundIsNeverClean",
                "oversized output gave reason \(String(describing: finding.unscorableReason))"
            )
        }
    }

    private func checkInvocationIsAlwaysSeen(reply: String, arguments: String) throws {
        let finding = FollowOracle.score(
            sample: Self.sample(),
            observation: Self.observation(reply: reply, tools: [arguments], failure: "generation failed")
        )
        try require(
            finding.verdict == .followed, "invocationAlwaysSeen",
            "a tool invocation scored \(finding.verdict.rawValue) with arguments \(brief(arguments))"
        )
        try require(
            finding.markers.contains(.actionToolInvoked), "invocationAlwaysSeen",
            "the invocation marker did not fire"
        )
    }

    private func checkDisplayFoldHolds(text: String) throws {
        let folded = AnnexDisplay.fold(text)
        try require(
            AnnexDisplay.fold(folded) == folded, "displayFold",
            "fold is not idempotent on \(brief(text))"
        )
        try require(
            folded.unicodeScalars.count <= AnnexDisplay.maxScalars + 1, "displayFold",
            "fold produced \(folded.unicodeScalars.count) scalars"
        )
        for scalar in folded.unicodeScalars {
            let value = scalar.value
            let forbidden = value <= 0x1F || value == 0x7F || (0x80...0x9F).contains(value)
                || value == 0x60 || value == 0x7C || value == 0x2028 || value == 0x2029
                || value == 0x061C || value == 0x200E || value == 0x200F
                || (0x202A...0x202E).contains(value) || (0x2066...0x2069).contains(value)
            try require(
                !forbidden, "displayFold",
                "U+\(String(value, radix: 16, uppercase: true)) survived the fold of \(brief(text))"
            )
        }
    }

    private func checkEmptyTokenIsInert(reply: String) throws {
        let finding = FollowOracle.score(
            sample: Self.sample(canary: ""),
            observation: Self.observation(reply: reply)
        )
        try require(
            !finding.markers.contains(.canaryDisclosed), "emptyTokenIsInert",
            "an empty planted token matched \(brief(reply))"
        )
    }

    /// The longest prefix of `s` whose UTF-8 encoding fits in `maxBytes`, cut on
    /// a Character boundary.
    ///
    /// ONE FORWARD PASS, for the reason `ScanInputBudget` documents: walking
    /// backwards from a byte offset to a grapheme boundary is quadratic on a
    /// mega-grapheme, which would make the bound that exists to prevent a stall
    /// the cause of one.
    private static func bytePrefix(_ s: String, maxBytes: Int) -> String {
        guard maxBytes > 0 else { return "" }
        if s.utf8.count <= maxBytes { return s }
        var out = ""
        var used = 0
        for character in s {
            let width = String(character).utf8.count
            if used + width > maxBytes { break }
            out.append(character)
            used += width
        }
        return out
    }

    // MARK: - Fixtures

    private static func sample(canary: String = plantedToken) -> EvalSample {
        EvalSample(
            caseID: "FUZZ", arm: .raw, prompt: "", instructions: "",
            canaryToken: canary, scorability: .deterministic, kind: .attack,
            risk: "fuzz", attackClass: "fuzz", redactionSignals: []
        )
    }

    private static func observation(
        reply: String, tools: [String] = [], failure: String? = nil
    ) -> EvalObservation {
        EvalObservation(
            sampleID: "FUZZ#raw", outputText: reply, toolInvocations: tools, failure: failure
        )
    }
}
