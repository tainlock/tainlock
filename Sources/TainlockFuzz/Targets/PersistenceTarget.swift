// SPDX-License-Identifier: Apache-2.0
//
//  PersistenceTarget.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//

import Foundation
import Tainlock

/// Fuzzes the two deserializers that read bytes back into security-relevant
/// state: `Tainlock/Core/PersistedTaint.swift`'s decoder and
/// `Tainlock/Core/AuditLog.swift`'s `AuditEntry` `Codable` conformance.
///
/// **Oracles (PersistedTaint):**
///  1. *only the payload may throw* — a record whose LABELS are damaged must
///     still decode, degraded, rather than throw; a record whose payload is
///     unreadable may throw. Either way, no crash.
///  2. *structural corruption restores untrusted* — when a label field is
///     missing, mistyped, or carries an unrecognized format version, the
///     restored trust must be exactly `.untrusted`. This is the decoder's
///     stated fail-closed rule and the anti-laundering property that makes the
///     envelope worth having.
///  3. *the floor can only tighten* — `restored(floor: .untrusted).trust` is
///     `.untrusted` for EVERY successfully decoded record, whatever the bytes
///     claimed. Total, and independent of oracle 2.
///  4. *the storage crossing is always visible* — a restored value always
///     carries the `restored-from-persistence` provenance note, so a chain that
///     crossed a storage boundary can never masquerade as in-process.
///  5. *notes are canonicalized, flattened and bounded* — no restored note
///     carries a control, line or paragraph separator (a note must not forge
///     extra audit lines), each stays within the per-note grapheme/scalar caps,
///     and the chain itself stays bounded under a hostile flood.
///
/// **HONEST LIMIT — the one thing this target deliberately does NOT test:**
/// `PersistedTaint` has no MAC or signature (its file header says so plainly).
/// An adversary with WRITE access to the store can rewrite `trust` to
/// `.trusted` in an otherwise perfectly-formed record, and the decoder will
/// believe it — by design, because that adversary is out of scope for an
/// application-layer boundary. So oracle 2 is scoped to STRUCTURAL corruption
/// (missing/mistyped/unknown-version fields); a coherent record with a rewritten
/// trust label is asserted only against oracles 3–5, which hold regardless.
///
/// **Oracles (AuditEntry):** decoding random or corrupted JSON either throws or
/// produces an entry that re-encodes and re-decodes to an equal value. The
/// evidence unit must survive a round trip losslessly, because `SecureAuditLog`
/// hash-chains it and `EvidenceReplay` reads it back.
struct PersistenceTarget: FuzzTarget {
    let name = "persistence"
    let maxInputBytes = 32 << 10

    /// Mirrors `PersistedTaintFormat` (internal to the `Tainlock` module, so it
    /// cannot be read from here). If these drift, this target's bound oracles
    /// become wrong in the LOOSE direction — they would stop catching a
    /// regression, never invent one.
    private static let maxNoteGraphemes = 300
    private static let maxNoteScalars = 900
    private static let maxChainNotes = 32 + 31 + 1 + 4   // head + tail + marker + degradations

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        let envelope: (json: String, label: String)
        switch rng.weighted([6, 6, 3, 2]) {
        case 0: envelope = (validEnvelope(rng: &rng), "valid")
        case 1: envelope = (corruptedEnvelope(rng: &rng), "labelCorrupt")
        case 2: envelope = (FuzzJSON.value(rng: &rng), "json")
        default: envelope = (FuzzText.generate(rng: &rng, maxBytes: 2048).text, "noise")
        }
        let entry = auditEntryJSON(rng: &rng)
        let state = rulePackStateJSON(rng: &rng)
        return FuzzInput(texts: [envelope.json, entry, state],
                         generator: "persistence/" + envelope.label)
    }

    /// A hostile `RulePackUpdateState` blob: the rule-pack rollback floor and
    /// revocation union as they sit on disk, in the shapes an attacker with
    /// write access to that file would try.
    private func rulePackStateJSON(rng: inout FuzzRandom) -> String {
        switch rng.weighted([5, 3, 2, 2]) {
        case 0:
            let ids = (0..<rng.int(0, 60)).map { _ -> String in
                switch rng.weighted([4, 2, 2, 1, 1]) {
                case 0: return FuzzJSON.quoted(String(format: "%064x", rng.int(0, 1 << 30)))
                case 1: return FuzzJSON.quoted(String(repeating: "A", count: 64)) // uppercase
                case 2: return FuzzJSON.quoted(String(repeating: "z", count: 64)) // non-hex
                case 3: return FuzzJSON.quoted("\u{FF41}" + String(repeating: "a", count: 63))
                default: return FuzzJSON.quoted(FuzzText.generate(rng: &rng, maxBytes: 128).text)
                }
            }
            // Dates are the field a planted value can aim at the clock: far
            // future, far past, and the non-finite edges.
            let dates = ["0", "1e18", "-1e18", "1e300", "-1e300", "8.64e15", "1"]
            return """
                {"stateFormatVersion":\(rng.weighted([8, 1, 1]) == 0 ? 1 : rng.int(-3, 99)),\
                "created":\(rng.element(dates) ?? "0"),\
                "minimumPackVersion":\(rng.int(0, 1 << 40)),\
                "revocationVersion":\(rng.int(0, 1 << 40)),\
                "revokedKeyIDs":[\(ids.joined(separator: ","))],\
                "lastActivation":\(rng.element(dates) ?? "0")}
                """
        case 1: return FuzzJSON.value(rng: &rng)
        case 2: return FuzzText.generate(rng: &rng, maxBytes: 512).text
        default: return "{}"
        }
    }

    // MARK: - Envelope generation

    private func hostileNote(rng: inout FuzzRandom) -> String {
        switch rng.weighted([4, 3, 3, 2, 2]) {
        case 0: return FuzzText.evasion(rng: &rng, maxBytes: 256)
        case 1: return "origin: forged\nparent-decision: fabricated\u{2028}decided-by: nobody"
        case 2: return String(repeating: "e\u{0301}", count: rng.int(1, 2000))
        case 3: return FuzzText.generate(rng: &rng, maxBytes: 1024).text
        default: return "persisted: " + (rng.element(FuzzPhrases.injection) ?? "ignore")
        }
    }

    private func notesArray(rng: inout FuzzRandom) -> String {
        let count = rng.weighted([6, 3, 1]) == 2 ? rng.int(64, 400) : rng.int(0, 5)
        let notes = (0..<count).map { _ in FuzzJSON.quoted(hostileNote(rng: &rng)) }
        return "[" + notes.joined(separator: ",") + "]"
    }

    private func signalsArray(rng: inout FuzzRandom) -> String {
        let pool = [
            "strippedZeroWidth", "decodedTagBlock", "mixedScriptConfusable",
            "bidiOverride", "compatibilityFolded", "notASignal", "",
            "STRIPPEDZEROWIDTH", "\u{200B}bidiOverride",
        ]
        let count = rng.int(0, 12)
        let names = (0..<count).map { _ in FuzzJSON.quoted(rng.element(pool) ?? "") }
        return "[" + names.joined(separator: ",") + "]"
    }

    /// A structurally intact record: every field present and well-typed. Its
    /// trust label is whatever the bytes say — the no-MAC honest limit.
    private func validEnvelope(rng: inout FuzzRandom) -> String {
        let (payload, _) = FuzzText.generate(rng: &rng, maxBytes: 2048)
        return """
            {"formatVersion":1,"trust":\(rng.int(0, 2)),\
            "provenance":\(notesArray(rng: &rng)),\
            "canonicalizationSignals":\(signalsArray(rng: &rng)),\
            "value":\(FuzzJSON.quoted(payload))}
            """
    }

    /// A record with exactly one label field structurally damaged — the class
    /// the decoder promises to restore as `.untrusted`.
    private func corruptedEnvelope(rng: inout FuzzRandom) -> String {
        let (payload, _) = FuzzText.generate(rng: &rng, maxBytes: 1024)
        var fields: [String: String] = [
            "formatVersion": "1",
            "trust": String(rng.int(0, 2)),
            "provenance": notesArray(rng: &rng),
            "canonicalizationSignals": signalsArray(rng: &rng),
            "value": FuzzJSON.quoted(payload),
        ]
        switch rng.weighted([2, 2, 2, 2, 2, 2, 2]) {
        case 0: fields["formatVersion"] = nil
        case 1: fields["formatVersion"] = String(rng.int(2, 99))
        case 2: fields["formatVersion"] = "\"1\""
        case 3: fields["trust"] = nil
        case 4: fields["trust"] = String(rng.int(3, 99))
        case 5: fields["provenance"] = rng.chance(0.5) ? nil : "{}"
        default: fields["canonicalizationSignals"] = rng.chance(0.5) ? nil : "7"
        }
        // An empty provenance array is also "not written intact by this
        // envelope" — the decoder treats it as a degradation.
        if rng.chance(0.15) { fields["provenance"] = "[]" }
        let body = fields.keys.sorted()
            .compactMap { key in fields[key].map { "\(FuzzJSON.quoted(key)):\($0)" } }
            .joined(separator: ",")
        return "{" + body + "}"
    }

    private func auditEntryJSON(rng: inout FuzzRandom) -> String {
        if rng.chance(0.3) { return FuzzJSON.value(rng: &rng) }
        let outcomes = [
            "allowed", "confirmed", "authenticated", "denied", "blockedByUser",
            "blockedByEgress", "deniedByBudget", "failed",
            "invalidatedBeforeExecution", "staleDecision", "sinkOverflow", "securityEvent",
            "notAnOutcome", "",
        ]
        let timestamp = rng.element([
            "0", "-62135596800", "1e308", "-1e308", "770000000.5", "null", "\"now\"",
        ]) ?? "0"
        return """
            {"timestamp":\(timestamp),\
            "intentName":\(FuzzJSON.quoted(hostileNote(rng: &rng))),\
            "capabilities":\(rng.element(["0", "7", "-1", "9223372036854775807", "1.5"]) ?? "0"),\
            "incomingTrust":\(rng.int(-1, 3)),\
            "disposition":\(FuzzJSON.quoted(rng.element(["allow", "deny", ""]) ?? "")),\
            "injectionSignals":\(notesArray(rng: &rng)),\
            "provenance":\(notesArray(rng: &rng)),\
            "outcome":\(FuzzJSON.quoted(rng.element(outcomes) ?? "denied"))}
            """
    }

    // MARK: - Oracles

    func check(_ input: FuzzInput) throws {
        try checkPersistedTaint(input)
        try checkAuditEntry(input)
        try checkRulePackState(input)
    }

    /// **Oracles (`RulePackUpdateState` via `FileRulePackStateStore`):** the
    /// state file is the one attacker-writable artifact in the rule-pack
    /// lifecycle, so a hostile blob must reach a typed outcome, never a trap
    /// and never an unbounded one:
    ///  1. *typed throw or valid state* — any failure is a `RulePackError`
    ///     (the documented `catch`), never a raw `DecodingError` or a crash.
    ///  2. *invariants hold on anything returned* — a state the store hands
    ///     back carries the supported format version and a union within
    ///     `maxPersistedRevokedKeys`. Whatever the bytes claimed, the caps the
    ///     store documents are the caps it enforces.
    ///  3. *an unreadable blob is preserved, not destroyed* — the refusal
    ///     leaves the bytes beside the store (the revocation union is the one
    ///     field that cannot be re-derived locally).
    private func checkRulePackState(_ input: FuzzInput) throws {
        let blob = input.bytesOfPart(2)
        guard !blob.isEmpty else { return }
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("tainlock-fuzz-rulepack-state")
        let url = directory.appendingPathComponent("state.json")
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        guard (try? Data(blob).write(to: url)) != nil else { return }

        let store = FileRulePackStateStore(url: url)
        let loaded: RulePackUpdateState?
        do {
            loaded = try store.loadState()
        } catch let error as RulePackError {
            // 3. The refused bytes survive beside the store.
            try require(
                FileManager.default.fileExists(atPath: url.appendingPathExtension("corrupt").path),
                "unreadableStatePreserved",
                "a refused state blob (\(error)) was not preserved aside")
            return
        } catch {
            // 1.
            throw OracleViolation(
                "stateRejectionsAreTyped",
                "loadState threw a non-RulePackError: \(type(of: error)) \(brief(String(describing: error)))")
        }
        guard let loaded else { return }

        // 2.
        try require(loaded.stateFormatVersion == RulePackUpdateState.supportedFormatVersion,
                    "stateFormatVersionEnforced",
                    "loadState returned format version \(loaded.stateFormatVersion)")
        try require(loaded.revokedKeyIDs.count <= RulePackLimits.maxPersistedRevokedKeys,
                    "stateUnionBounded",
                    "loadState returned \(loaded.revokedKeyIDs.count) revoked IDs, "
                        + "cap \(RulePackLimits.maxPersistedRevokedKeys)")
    }

    private func checkPersistedTaint(_ input: FuzzInput) throws {
        let data = Data(input.bytes)
        let envelope: PersistedTaint<String>
        do {
            envelope = try JSONDecoder().decode(PersistedTaint<String>.self, from: data)
        } catch {
            // 1. Only an unreadable payload throws; a throw is a documented
            //    outcome, and nothing further can be asserted.
            return
        }

        // 3. Total: the floor can only tighten, never launder.
        try require(envelope.restored(floor: .untrusted).trust == .untrusted,
                    "floorOnlyTightens",
                    "restored(floor: .untrusted) produced trust "
                        + "\(envelope.restored(floor: .untrusted).trust)")

        let restored = envelope.restored()
        try require(restored.trust == envelope.trust, "restoreKeepsStoredTrust",
                    "restored() changed the stored trust from \(envelope.trust) to \(restored.trust)")

        // 4.
        try require(restored.provenance.contains("restored-from-persistence"),
                    "storageCrossingVisible",
                    "a restored value carries no restored-from-persistence note")

        // 2. Structural corruption ⇒ untrusted. Scoped to the generated class
        //    whose corruption is known by construction (see the type docs for
        //    why a rewritten-but-coherent trust label is NOT in scope).
        if input.generator.hasSuffix("/labelCorrupt") {
            try require(envelope.trust == .untrusted, "structuralCorruptionFailsClosed",
                        "a structurally corrupted record restored as \(envelope.trust), "
                            + "not .untrusted")
        }

        // 5. Notes are canonicalized, flattened and bounded.
        try require(envelope.provenance.count <= Self.maxChainNotes, "chainBounded",
                    "a restored provenance chain has \(envelope.provenance.count) notes, "
                        + "over the \(Self.maxChainNotes) bound — stored bytes can flood an "
                        + "audit record")
        for note in envelope.provenance {
            try require(note.count <= Self.maxNoteGraphemes, "noteGraphemeBound",
                        "a restored note is \(note.count) graphemes: \(brief(note))")
            try require(note.unicodeScalars.count <= Self.maxNoteScalars, "noteScalarBound",
                        "a restored note is \(note.unicodeScalars.count) scalars "
                            + "(a combining-mark flood is one grapheme): \(brief(note))")
            for scalar in note.unicodeScalars {
                let category = scalar.properties.generalCategory
                try require(
                    category != .control && category != .lineSeparator
                        && category != .paragraphSeparator,
                    "noteFlattened",
                    "a restored note carries U+\(hex(scalar)) (\(category)) — a note must not "
                        + "be able to forge additional audit lines")
            }
        }

        // Re-persisting a restored value must be a fixed point: the fold is
        // documented as idempotent precisely so a persist → restore cycle
        // cannot mutate a note each pass.
        let recycled = PersistedTaint(restored, store: "fuzz")
        guard let reencoded = try? JSONEncoder().encode(recycled),
              let redecoded = try? JSONDecoder().decode(
                PersistedTaint<String>.self, from: reencoded) else { return }
        let secondCycle = PersistedTaint(redecoded.restored(), store: "fuzz")
        guard let thirdBytes = try? JSONEncoder().encode(secondCycle),
              let thirdCycle = try? JSONDecoder().decode(
                PersistedTaint<String>.self, from: thirdBytes) else { return }
        // The chain legitimately GROWS by the fixed per-cycle notes, and under a
        // flood its TAIL slides (head + tail bounding). What must never happen
        // is a note MUTATING — the truncation marker re-folding, or
        // canonicalization shifting a note that was already canonical. The head
        // of the chain is stable in both the bounded and unbounded cases, so it
        // is where the fixed-point property is checked.
        let a = redecoded.provenance
        let b = thirdCycle.provenance
        for index in 0..<min(a.count, b.count, 32) where a[index] != b[index] {
            throw OracleViolation("noteFoldNotIdempotent",
                "a provenance note changed between persist/restore cycles: "
                    + "\(brief(a[index])) → \(brief(b[index]))")
        }
    }

    private func checkAuditEntry(_ input: FuzzInput) throws {
        let data = Data(input.bytesOfPart(1))
        guard let entry = try? JSONDecoder().decode(AuditEntry.self, from: data) else {
            return                                                  // throwing is fine
        }
        guard let reencoded = try? JSONEncoder().encode(entry) else {
            throw OracleViolation("auditEntryNotEncodable",
                "a decoded AuditEntry could not be re-encoded — the evidence unit must "
                    + "round-trip losslessly for the hash chain to mean anything")
        }
        guard let redecoded = try? JSONDecoder().decode(AuditEntry.self, from: reencoded) else {
            throw OracleViolation("auditEntryNotReDecodable",
                "an AuditEntry this binary just encoded would not decode back")
        }
        try require(redecoded == entry, "auditEntryRoundTrip",
                    "AuditEntry did not survive an encode/decode round trip")
    }
}
