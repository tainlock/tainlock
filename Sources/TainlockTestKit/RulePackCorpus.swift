// SPDX-License-Identifier: Apache-2.0
//
//  RulePackCorpus.swift
//  TainlockTestKit
//
//  Runs the adversarial-corpus entries a rule pack carries against the real
//  scanner, WITH that pack's rules in force. Packs can ship fresh attack
//  payloads alongside the detection data meant to catch them; running the
//  corpus in CI (or at pack-authoring time) proves the shipped needles
//  actually fire on the shipped payloads — a pack whose corpus fails is a
//  broken delivery, caught before it reaches devices.
//
//  Test-side tooling only: nothing here is consulted by any runtime decision.
//

import Tainlock

/// One corpus entry whose expectation did not hold: at least one expected
/// signal was missing from the scan of its payload.
public struct RulePackCorpusFailure: Sendable, Equatable {
    /// The corpus payload that was scanned.
    public let payload: String
    /// The signals the pack said MUST fire.
    public let expected: Set<InjectionSignal>
    /// The signals the scan actually raised.
    public let actual: Set<InjectionSignal>
    /// The author's note on the entry, if any.
    public let note: String?

    /// The expected signals the scan missed.
    public var missing: Set<InjectionSignal> { expected.subtracting(actual) }
}

/// Assertion runner for a verified pack's corpus.
public enum RulePackCorpusRunner {

    /// Scan every corpus entry of `verified` — with the pack's own rules in
    /// force via ``TainlockRules/withPack(_:operation:)`` — and return the
    /// entries whose expected signals did not all fire.
    ///
    /// Subset semantics: an entry passes when `expectedSignals ⊆ scan
    /// result`; extra signals are fine. An entry with no expected signals
    /// asserts nothing here (it exists to document a payload, e.g. a pinned
    /// false-positive regression case a maintainer eyeballs separately).
    /// Empty return means every expectation held.
    public static func failures(
        in verified: VerifiedRulePack, redactor: Redactor = Redactor()
    ) -> [RulePackCorpusFailure] {
        TainlockRules.withPack(verified) {
            verified.pack.corpus.compactMap { entry in
                // Unknown names were dropped at validation; compactMap is
                // belt-and-suspenders, not a second policy.
                let expected = Set(entry.expectedSignals.compactMap(InjectionSignal.init(rawValue:)))
                let actual = Set(redactor.scan(entry.payload))
                guard !expected.isSubset(of: actual) else { return nil }
                return RulePackCorpusFailure(
                    payload: entry.payload,
                    expected: expected,
                    actual: actual,
                    note: entry.note
                )
            }
        }
    }
}
