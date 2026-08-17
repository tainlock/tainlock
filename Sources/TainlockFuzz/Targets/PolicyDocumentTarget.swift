// SPDX-License-Identifier: Apache-2.0
//
//  PolicyDocumentTarget.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//

import Foundation
import Tainlock

/// Fuzzes `Tainlock/Policy/PolicyDocument.swift` — `load(from:)` and the direct
/// `Codable` decode, on structurally-malformed and purely random bytes.
///
/// **Oracles:**
///  1. *fail-closed typing* — loading either returns a document or throws a
///     `PolicyFormatError`. Any other error escaping (a raw `DecodingError`, a
///     Foundation error) means a caller's `catch` for the documented error type
///     would miss it and could treat the failure as something else.
///  2. *never a partial policy* — when a load SUCCEEDS, the returned rule count
///     equals the number of entries in the input's `rules` array. This is the
///     header's central claim: "silently dropping an unrecognized rule could
///     drop a `.deny` (fail OPEN)". A document that loaded with fewer rules
///     than it named would be exactly that.
///  3. *version is normalized* — a loaded document is always stamped at
///     `currentFormatVersion`, so no downstream code can be handed a document
///     claiming a version this binary does not implement.
///  4. *round-trip stability* — re-encoding a loaded document and loading it
///     again yields an equal document, and both compile to policies that decide
///     identically over a fixed context matrix.
///  5. *rules are enforced, not decorative* — a document that names
///     `denyLethalTrifecta` compiles to a policy that DENIES a lethal-trifecta
///     context with untrusted input.
///  6. *empty-on-error is refused* — random bytes never produce a loaded
///     document with zero rules (which would be an allow-all policy).
///     Constructed documents may legitimately carry zero rules; that is an
///     authoring choice the format documents, so the oracle is scoped to the
///     random-bytes class.
///
/// **What it does NOT assert:** anything about migration (v1 is the only shipped
/// format and the migration table is internal), or about the integrity of the
/// bytes — `PolicyDocument` is explicitly a FORMAT, not an integrity envelope,
/// so a well-formed permissive document loading successfully is correct
/// behaviour, not a finding.
struct PolicyDocumentTarget: FuzzTarget {
    let name = "policydoc"
    let maxInputBytes = 64 << 10

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        switch rng.weighted([10, 5, 4, 3]) {
        case 0: return FuzzInput(text: mutatedDocument(rng: &rng), generator: "policydoc/mutated")
        case 1: return FuzzInput(text: FuzzJSON.value(rng: &rng), generator: "policydoc/json")
        case 2: return FuzzInput(parts: [FuzzText.randomBytes(rng: &rng, maxBytes: 4096)],
                                 generator: "policydoc/bytes")
        default:
            let (text, shape) = FuzzText.generate(rng: &rng, maxBytes: 4096)
            return FuzzInput(text: text, generator: "policydoc/text-" + shape)
        }
    }

    /// A document that *looks* like a policy, with one or more fields attacked:
    /// wrong version types, unknown rule names, missing discriminators, wrong
    /// parameter types, extra fields, huge arrays, deep nesting.
    private func mutatedDocument(rng: inout FuzzRandom) -> String {
        let version: String
        switch rng.weighted([8, 2, 2, 2, 2, 2, 2]) {
        case 0: version = "1"
        case 1: version = "0"
        case 2: version = "-1"
        case 3: version = "2"
        case 4: version = "9223372036854775808"
        case 5: version = "\"1\""
        default: version = "1.5"
        }

        let knownRules = [
            "denyLethalTrifecta", "confirmExternalEffects", "authenticateHighStakes",
            "requireAuthWhenLocked", "confusableInputRequiresConfirmation",
            "structuralInjectionRequiresConfirmation",
        ]
        let unknownRules = [
            "allowEverything", "denyLethalTrifectaX", "DENYLETHALTRIFECTA", "",
            "deny\u{200B}LethalTrifecta", "custom", "rule",
        ]

        let count = rng.weighted([6, 3, 1]) == 2 ? rng.int(64, 512) : rng.int(0, 6)
        var entries: [String] = []
        for _ in 0..<count {
            switch rng.weighted([10, 3, 2, 2, 2]) {
            case 0:
                let rule = rng.element(knownRules) ?? "denyLethalTrifecta"
                var fields = ["\"rule\":\(FuzzJSON.quoted(rule))"]
                if rng.chance(0.5) {
                    let (reason, _) = FuzzText.generate(rng: &rng, maxBytes: 128)
                    fields.append("\"reason\":\(FuzzJSON.quoted(reason))")
                }
                if rng.chance(0.4) {
                    fields.append("\"minTrust\":\(rng.int(-2, 5))")
                }
                if rng.chance(0.3) {
                    fields.append("\"\(FuzzJSON.key(rng: &rng))\":\(FuzzJSON.scalarValue(rng: &rng))")
                }
                entries.append("{" + fields.joined(separator: ",") + "}")
            case 1:
                let rule = rng.element(unknownRules) ?? ""
                entries.append("{\"rule\":\(FuzzJSON.quoted(rule))}")
            case 2:
                entries.append("{}")                                   // no discriminator
            case 3:
                entries.append(FuzzJSON.scalarValue(rng: &rng))        // not an object
            default:
                entries.append(FuzzJSON.value(rng: &rng))              // arbitrary JSON
            }
        }

        var fields = ["\"policyFormatVersion\":\(version)", "\"rules\":[" + entries.joined(separator: ",") + "]"]
        if rng.chance(0.2) {
            // Never a DUPLICATE of a required key: JSONDecoder and
            // JSONSerialization need not resolve duplicates the same way, and
            // the rule-count oracle below compares the two readings.
            let extra = FuzzJSON.key(rng: &rng)
            if extra != "rules", extra != "policyFormatVersion" {
                fields.append("\"\(extra)\":\(FuzzJSON.scalarValue(rng: &rng))")
            }
        }
        if rng.chance(0.1) { fields.removeFirst() }                    // version missing
        if rng.chance(0.1) { fields = fields.filter { !$0.hasPrefix("\"rules\"") } }
        return "{" + fields.joined(separator: ",") + "}"
    }

    func check(_ input: FuzzInput) throws {
        let data = Data(input.bytes)

        let loaded: PolicyDocument?
        do {
            loaded = try PolicyDocument.load(from: data)
        } catch is PolicyFormatError {
            loaded = nil                                                // 1: the documented refusal
        } catch {
            throw OracleViolation(
                "loadThrowsPolicyFormatError",
                "load(from:) threw \(type(of: error)) instead of PolicyFormatError: \(error)")
        }

        // The direct decode must be equally well-typed: it either succeeds at
        // the current version or throws (a DecodingError is acceptable there —
        // the type documents `load(from:)` as the version-handling entry point).
        if let direct = try? JSONDecoder().decode(PolicyDocument.self, from: data) {
            try require(direct.policyFormatVersion == PolicyDocument.currentFormatVersion,
                        "directDecodeVersion",
                        "a direct decode produced format v\(direct.policyFormatVersion)")
        }

        guard let document = loaded else { return }

        // 3.
        try require(document.policyFormatVersion == PolicyDocument.currentFormatVersion,
                    "loadedVersionNormalized",
                    "loaded document is stamped v\(document.policyFormatVersion), "
                        + "expected v\(PolicyDocument.currentFormatVersion)")

        // 2. Compare against the rule count the INPUT literally named.
        if let object = try? JSONSerialization.jsonObject(with: data),
           let dictionary = object as? [String: Any],
           let rules = dictionary["rules"] as? [Any] {
            try require(document.rules.count == rules.count, "noSilentRuleDrop",
                        "input named \(rules.count) rules but the loaded document has "
                            + "\(document.rules.count) — a dropped rule can be a dropped deny")
        }

        // 6.
        if input.generator.hasSuffix("/bytes") {
            try require(!document.rules.isEmpty, "randomBytesNeverAllowAll",
                        "random bytes loaded as a zero-rule (allow-all) policy")
        }

        // 4 + 5.
        let policy = document.compiled()
        let reencoded: Data
        do {
            reencoded = try JSONEncoder().encode(document)
        } catch {
            throw OracleViolation("reencodeFailed",
                "a loaded document could not be re-encoded: \(error)")
        }
        let reloaded: PolicyDocument
        do {
            reloaded = try PolicyDocument.load(from: reencoded)
        } catch {
            throw OracleViolation("roundTripLoadFailed",
                "a document this binary just wrote would not load back: \(error)")
        }
        try require(reloaded == document, "roundTripStable",
                    "document → JSON → document was not stable")

        let reloadedPolicy = reloaded.compiled()
        for context in Self.contextMatrix {
            let a = policy.decide(context)
            let b = reloadedPolicy.decide(context)
            try require(a.severity == b.severity, "roundTripDecidesIdentically",
                        "round-tripped policy decided \(b) where the original decided \(a) "
                            + "for intent \(context.intentName)")
        }

        // 5. A named deny is an enforced deny.
        if document.rules.contains(where: { if case .denyLethalTrifecta = $0 { return true } else { return false } }) {
            let verdict = policy.decide(Self.lethalTrifectaContext)
            try require(verdict.severity == Disposition.deny(reason: "").severity,
                        "namedDenyIsEnforced",
                        "a document naming denyLethalTrifecta compiled to a policy that "
                            + "returned \(verdict) on a lethal-trifecta context")
        }
    }

    /// The fixed decision matrix the round-trip is compared over. Deliberately
    /// spans every leg of the trifecta, both lock states, and both signal sets.
    static let contextMatrix: [PolicyContext] = [
        PolicyContext(capabilities: [], incomingTrust: .trusted,
                      intentName: "inert", isDeviceLocked: false),
        lethalTrifectaContext,
        PolicyContext(capabilities: [.externalSideEffect], incomingTrust: .untrusted,
                      intentName: "send", isDeviceLocked: false),
        PolicyContext(capabilities: [.financialTransaction, .irreversible],
                      incomingTrust: .userProvided, intentName: "pay", isDeviceLocked: true),
        PolicyContext(capabilities: [.readsPrivateData], incomingTrust: .untrusted,
                      intentName: "read", isDeviceLocked: false,
                      canonicalizationSignals: [.mixedScriptConfusable, .bidiOverride],
                      injectionSignals: []),
    ]

    static let lethalTrifectaContext = PolicyContext(
        capabilities: .lethalTrifecta, incomingTrust: .untrusted,
        intentName: "summarizeAndSend", isDeviceLocked: false)
}
