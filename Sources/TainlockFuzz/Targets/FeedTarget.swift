// SPDX-License-Identifier: Apache-2.0
//
//  FeedTarget.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//

import CryptoKit
import Foundation
import Tainlock

/// Fuzzes the FEED artifacts layered on the rule-pack mechanism —
/// `Tainlock/Rules/RulePackProvenance.swift` and `RulePackTransparencyLog.swift`
/// behind `RulePackVerifier.verifyProvenance` / `verifyTransparencyLog`. Two
/// new envelope parsers sit on the attack surface; this target exists because
/// the rulepack target's own history says a parser without fuzz coverage is a
/// finding.
///
/// **Oracles:**
///  1. *unsigned bytes never verify* — an arbitrary blob (random, or wearing
///     a feed magic) offered to either feed verifier must always throw, and
///     the refusal must be a typed `RulePackError` (untyped errors slip past
///     a host's documented `catch`).
///  2. *a payload byte flip fails as `.invalidSignature`* — never a parse or
///     validation error, which would prove bytes were parsed before the
///     signature chain was checked.
///  3. *authenticated garbage still fails closed* — a VALID signature over
///     hostile payload bytes must be answered by a typed refusal or a
///     verified artifact, never a crash: parsing and validation are total.
///  4. *what verifies obeys the format's invariants* — a verified provenance
///     has a well-formed 64-hex digest, well-formed ASCII corpus-case IDs,
///     and in-cap entry counts; a verified log has contiguous indices, a
///     valid hash chain from the genesis, and strictly increasing pack
///     versions.
///  5. *binding cannot be transplanted* — a validly signed provenance
///     presented with a DIFFERENT pack envelope fails as
///     `.provenanceMismatch` (digest first, before the pack is parsed).
///  6. *the append-only comparison detects rewrites* — a re-linked, re-signed
///     log that dropped or replaced a retained entry verifies internally but
///     must fail `isAppendOnlyExtension(of:)` against the retained snapshot.
///  7. *the counterweight* — a well-formed provenance + log round-trip, so
///     oracles 1–6 cannot be satisfied by verifiers that reject everything.
///  8. *the certified formats and the empty-payload rule* — format-2
///     envelopes for both artifacts obey the same flip and totality oracles,
///     and a signed all-header envelope (empty payload, either format, either
///     artifact) is refused as exactly `.malformedEnvelope` — the rule the
///     flip oracles' empty-payload skips rest on, asserted every case.
///
/// **What it does NOT assert:** anything about pack CONTENTS (the rulepack
/// target owns that), staleness, or freshness — timestamps are data here and
/// the oracles never read a clock.
struct FeedTarget: FuzzTarget {
    let name = "feed"
    let maxInputBytes = 32 << 10

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        // part 0: a hostile candidate envelope.
        // part 1: provenance-shaped (or arbitrary) JSON to be signed in check.
        // part 2: 32 bytes of key material + selectors.
        // part 3: transparency-log-shaped (or arbitrary) JSON.
        let envelope: [UInt8]
        switch rng.weighted([4, 3, 3]) {
        case 0:
            envelope = FuzzText.randomBytes(rng: &rng, maxBytes: 4096)
        case 1:
            // Wearing a feed magic (direct or certified format byte) so the
            // slicing, not the magic check, is what the bytes reach.
            var bytes = Array((rng.chance(0.5) ? "TNLKPV" : "TNLKTL").utf8)
            bytes.append(0x00)
            bytes.append(rng.chance(0.5) ? 0x01 : 0x02)
            bytes += rng.bytes(rng.int(0, 4096))
            envelope = bytes
        default:
            // A feed magic with an arbitrary format byte, or truncated near a
            // header boundary.
            var bytes = Array((rng.chance(0.5) ? "TNLKPV" : "TNLKTL").utf8)
            bytes.append(0x00)
            bytes.append(UInt8(truncatingIfNeeded: rng.below(256)))
            bytes += rng.bytes(rng.int(0, 200))
            envelope = bytes
        }

        let provenancePayload: [UInt8]
        switch rng.weighted([5, 3, 2]) {
        case 0: provenancePayload = Array(provenanceJSON(rng: &rng).utf8)
        case 1: provenancePayload = Array(FuzzJSON.value(rng: &rng).utf8)
        default: provenancePayload = FuzzText.randomBytes(rng: &rng, maxBytes: 2048)
        }

        let logPayload: [UInt8]
        switch rng.weighted([5, 3, 2]) {
        case 0: logPayload = Array(logJSON(rng: &rng).utf8)
        case 1: logPayload = Array(FuzzJSON.value(rng: &rng).utf8)
        default: logPayload = FuzzText.randomBytes(rng: &rng, maxBytes: 2048)
        }

        return FuzzInput(
            parts: [envelope, provenancePayload, rng.bytes(40), logPayload],
            generator: "feed/envelope")
    }

    /// Provenance JSON with hostile fields: mis-shaped digests, bidi and
    /// control characters, degenerate combining-mark graphemes, malformed
    /// corpus-case IDs, negative timestamps, unknown fields.
    private func provenanceJSON(rng: inout FuzzRandom) -> String {
        let digest = rng.element([
            String(repeating: "ab", count: 32),
            String(repeating: "AB", count: 32),
            String(repeating: "ab", count: 31),
            String(repeating: "ab", count: 33),
            "", "zz", String(repeating: "0", count: 64),
        ]) ?? ""
        let changelog = rng.element([
            "Adds needles for the staged-instruction family.",
            "line one\nline two",
            "bidi \u{202E}sneak",
            "x" + String(repeating: "\u{0301}", count: rng.int(0, 4000)),
            "ctrl\u{0007}", "", "sep\u{2028}arated",
        ]) ?? ""
        let id = rng.element([
            "INJ-001", "EXH-006", "", "bad id", "ИNJ-1", "-lead",
            String(repeating: "x", count: 70), "a.b_c-d",
        ]) ?? "INJ-001"
        let entryCount = rng.int(0, 6)
        let entries = (0..<entryCount).map { index -> String in
            let ids = rng.chance(0.2)
                ? "[]"
                : "[\(FuzzJSON.quoted(id)),\(FuzzJSON.quoted("CASE-\(index)"))]"
            return "{\"summary\":\(FuzzJSON.quoted(rng.chance(0.8) ? "entry \(index)" : "two\nlines")),"
                + "\"corpusCaseIDs\":\(ids)}"
        }
        var fields = [
            "\"formatVersion\":\(rng.chance(0.85) ? "1" : String(rng.int(-1, 4)))",
            "\"packVersion\":\(rng.chance(0.85) ? String(rng.int(1, 50)) : "0")",
            "\"packEnvelopeDigest\":\(FuzzJSON.quoted(digest))",
            "\"publishedAtMillis\":\(rng.element(["0", "1754500000000", "-5", "9999999999999"]) ?? "0")",
            "\"changelog\":\(FuzzJSON.quoted(changelog))",
            "\"entries\":[\(entries.joined(separator: ","))]",
        ]
        if rng.chance(0.3) {
            fields.append("\"\(FuzzJSON.key(rng: &rng))\":\(FuzzJSON.scalarValue(rng: &rng))")
        }
        return "{" + fields.joined(separator: ",") + "}"
    }

    /// Log JSON with hostile structure: wrong indices, broken or transplanted
    /// links, duplicate versions, mis-shaped digests, unknown fields.
    private func logJSON(rng: inout FuzzRandom) -> String {
        let count = rng.int(0, 5)
        let entries = (0..<count).map { index -> String in
            let claimedIndex = rng.chance(0.7) ? index : rng.int(0, 9)
            let version = rng.chance(0.7) ? index + 1 : rng.int(0, 3)
            let previous = rng.chance(0.5)
                ? String(repeating: "0", count: 64)
                : String(repeating: "ab", count: 32)
            return "{\"index\":\(claimedIndex),\"packVersion\":\(version),"
                + "\"packEnvelopeDigest\":\(FuzzJSON.quoted(String(repeating: "cd", count: 32))),"
                + "\"publishedAtMillis\":\(rng.element(["0", "-1", "1754500000000"]) ?? "0"),"
                + "\"previousEntryHash\":\(FuzzJSON.quoted(previous))}"
        }
        var fields = [
            "\"formatVersion\":\(rng.chance(0.85) ? "1" : String(rng.int(-1, 4)))",
            "\"entries\":[\(entries.joined(separator: ","))]",
        ]
        if rng.chance(0.3) {
            fields.append("\"\(FuzzJSON.key(rng: &rng))\":\(FuzzJSON.scalarValue(rng: &rng))")
        }
        return "{" + fields.joined(separator: ",") + "}"
    }

    func check(_ input: FuzzInput) throws {
        let seed = input.bytesOfPart(2)
        var keyBytes = Array(seed.prefix(32))
        keyBytes += Array(repeating: 0x3C, count: max(0, 32 - keyBytes.count))
        guard let signingKey = try? Curve25519.Signing.PrivateKey(
            rawRepresentation: Data(keyBytes)) else {
            throw OracleViolation("keyDerivation",
                "could not derive an Ed25519 key from 32 bytes — a CryptoKit contract change")
        }
        let verifier: RulePackVerifier
        let packEnvelope: Data
        do {
            verifier = try RulePackVerifier(
                trustedPublicKey: signingKey.publicKey.rawRepresentation)
            packEnvelope = try RulePackSigner.envelope(
                for: RulePack(version: 1), signingKey: signingKey.rawRepresentation)
        } catch {
            throw OracleViolation("fixtureAuthoring",
                "authoring a minimal pack fixture failed: \(error)")
        }

        // 1. An arbitrary blob must always be refused by BOTH feed verifiers,
        // with a typed error.
        let hostile = Data(input.bytes)
        try expectTypedRejection(oracle: "unsignedProvenanceVerified",
                                 context: "arbitrary bytes as a provenance envelope") {
            _ = try verifier.verifyProvenance(hostile, forPackEnvelope: packEnvelope)
        }
        try expectTypedRejection(oracle: "unsignedLogVerified",
                                 context: "arbitrary bytes as a transparency log") {
            _ = try verifier.verifyTransparencyLog(hostile)
        }
        for cut in [0, 7, 8, 71, 72, 167, 168] where cut <= hostile.count {
            let truncated = hostile.prefix(cut)
            try expectTypedRejection(oracle: "truncatedProvenance",
                                     context: "a provenance envelope truncated to \(cut) bytes") {
                _ = try verifier.verifyProvenance(Data(truncated), forPackEnvelope: packEnvelope)
            }
            try expectTypedRejection(oracle: "truncatedLog",
                                     context: "a log envelope truncated to \(cut) bytes") {
                _ = try verifier.verifyTransparencyLog(Data(truncated))
            }
        }

        // The rule every empty-payload skip below rests on, asserted rather
        // than assumed: `RulePackSigner` will happily sign an empty payload,
        // and the resulting all-header envelope must be refused as exactly
        // `.malformedEnvelope` — for both feed artifacts (the certified
        // variants are asserted in `checkCertifiedFeedEnvelopes`, which owns
        // the certified fixtures).
        try expectExactRejection(.malformedEnvelope, oracle: "emptyDirectProvenance",
                                 context: "a signed all-header direct provenance envelope") {
            _ = try verifier.verifyProvenance(
                RulePackSigner.provenanceEnvelope(
                    payloadJSON: Data(), signingKey: signingKey.rawRepresentation),
                forPackEnvelope: packEnvelope)
        }
        try expectExactRejection(.malformedEnvelope, oracle: "emptyDirectLog",
                                 context: "a signed all-header direct log envelope") {
            _ = try verifier.verifyTransparencyLog(
                RulePackSigner.transparencyLogEnvelope(
                    payloadJSON: Data(), signingKey: signingKey.rawRepresentation))
        }

        // 2 + 3 + 4 (provenance). Sign the hostile payload ourselves so the
        // parse/validation surface is reached only through a real signature.
        try checkSignedProvenance(
            payload: Data(input.bytesOfPart(1)), signingKey: signingKey,
            verifier: verifier, packEnvelope: packEnvelope, input: input)

        // 2 + 3 + 4 (log).
        try checkSignedLog(
            payload: Data(input.bytesOfPart(3)), signingKey: signingKey,
            verifier: verifier, input: input)

        // 5 + 6 + 7. Deterministic authored artifacts.
        try checkAuthoredArtifacts(
            signingKey: signingKey, verifier: verifier, packEnvelope: packEnvelope,
            selector: Int(seed.first ?? 0))

        // Authoring/verifier agreement, as a property: whatever `appending`
        // ACCEPTS must verify — its docstring's "authoring must be loud, not
        // produce a log every verifier will refuse" — driven with hostile
        // versions (0, non-monotonic repeats) and timestamps (negative).
        try checkAuthoringAgreement(
            signingKey: signingKey, verifier: verifier, seed: seed)

        // 8. The CERTIFIED (format 2) feed envelopes — the format the operated
        // feed actually publishes (FEED.md §3).
        try checkCertifiedFeedEnvelopes(
            signingKey: signingKey,
            provenancePayload: Data(input.bytesOfPart(1)),
            logPayload: Data(input.bytesOfPart(3)),
            selector: Int(seed.first ?? 0))
    }

    /// 8. Format 2 for BOTH feed artifacts, mirroring the rulepack target's
    /// certified oracles: a signed all-header envelope is exactly
    /// `.malformedEnvelope`; a flipped certificate byte fails as
    /// `.invalidCertificate` and a flipped payload byte as `.invalidSignature`
    /// — each BEFORE any parse and INDEPENDENT of payload contents; the
    /// INTACT envelope is total (typed refusal or invariant-obeying success);
    /// and a well-formed certified provenance round-trips (the counterweight).
    private func checkCertifiedFeedEnvelopes(
        signingKey: Curve25519.Signing.PrivateKey,
        provenancePayload: Data, logPayload: Data, selector: Int
    ) throws {
        let rootSeed = Data(SHA256.hash(data: signingKey.rawRepresentation))
        guard let rootKey = try? Curve25519.Signing.PrivateKey(rawRepresentation: rootSeed) else {
            throw OracleViolation("keyDerivation",
                "could not derive a root Ed25519 key from a SHA-256 digest")
        }
        let rootVerifier: RulePackVerifier
        let certificate: Data
        let packEnvelope: Data
        do {
            rootVerifier = try RulePackVerifier(
                rootPublicKeys: [rootKey.publicKey.rawRepresentation])
            certificate = try RulePackSigner.signingKeyCertificate(
                signingPublicKey: signingKey.publicKey.rawRepresentation,
                rootKey: rootKey.rawRepresentation)
            packEnvelope = try RulePackSigner.envelope(
                for: RulePack(version: 1), signingKey: signingKey.rawRepresentation,
                certificate: certificate)
        } catch {
            throw OracleViolation("certifiedFeedAuthoringFailed",
                "the authoring side refused a valid hierarchy: \(error)")
        }
        let header = 8 + 32 + 64 + 64

        // The certified half of the empty-payload rule (the direct half is
        // asserted in `check`): an all-header certified envelope must be
        // refused as exactly `.malformedEnvelope`.
        try expectExactRejection(.malformedEnvelope, oracle: "emptyCertifiedProvenance",
                                 context: "a signed all-header certified provenance envelope") {
            _ = try rootVerifier.verifyProvenance(
                RulePackSigner.provenanceEnvelope(
                    payloadJSON: Data(), signingKey: signingKey.rawRepresentation,
                    certificate: certificate),
                forPackEnvelope: packEnvelope)
        }
        try expectExactRejection(.malformedEnvelope, oracle: "emptyCertifiedLog",
                                 context: "a signed all-header certified log envelope") {
            _ = try rootVerifier.verifyTransparencyLog(
                RulePackSigner.transparencyLogEnvelope(
                    payloadJSON: Data(), signingKey: signingKey.rawRepresentation,
                    certificate: certificate))
        }

        // Hostile payloads under a real certified chain: flip oracles per
        // artifact, then totality on the intact envelope. Empty payloads are
        // skipped here because the flip oracles' expected errors do not apply
        // to an all-header envelope — the rule that makes that skip sound is
        // asserted just above, not assumed.
        var candidates: [(String, Data?)] = []
        if !provenancePayload.isEmpty {
            candidates.append(("provenance", try? RulePackSigner.provenanceEnvelope(
                payloadJSON: provenancePayload, signingKey: signingKey.rawRepresentation,
                certificate: certificate)))
        }
        if !logPayload.isEmpty {
            candidates.append(("log", try? RulePackSigner.transparencyLogEnvelope(
                payloadJSON: logPayload, signingKey: signingKey.rawRepresentation,
                certificate: certificate)))
        }
        for (label, envelope) in candidates {
            guard let envelope else {
                throw OracleViolation("certifiedFeedSigningFailed",
                    "the authoring side refused to sign a certified \(label) envelope")
            }
            let run = { (mutated: Data) throws -> RulePackError? in
                do {
                    if label == "provenance" {
                        _ = try rootVerifier.verifyProvenance(
                            mutated, forPackEnvelope: packEnvelope)
                    } else {
                        _ = try rootVerifier.verifyTransparencyLog(mutated)
                    }
                    return nil
                } catch let error as RulePackError {
                    return error
                }
                // Untyped errors escape to the caller and fail the case.
            }

            var flippedCert = [UInt8](envelope)
            flippedCert[8 + selector % 96] ^= 0xFF // signing pubkey ‖ cert signature
            guard try run(Data(flippedCert)) == .invalidCertificate else {
                throw OracleViolation("certifiedFeedFlippedCert",
                    "a certified \(label) with a flipped certificate byte was not "
                        + "rejected as .invalidCertificate")
            }

            if envelope.count > header {
                var flippedPayload = [UInt8](envelope)
                flippedPayload[header + selector % (flippedPayload.count - header)] ^= 0xFF
                guard try run(Data(flippedPayload)) == .invalidSignature else {
                    throw OracleViolation("certifiedFeedFlippedPayload",
                        "a certified \(label) with a flipped payload byte was not "
                            + "rejected as .invalidSignature — a parse may have run first")
                }
            }

            // Totality on the INTACT envelope: authenticated garbage under a
            // certified chain is answered by a typed refusal or a verified
            // artifact that obeys the format's invariants — never a crash,
            // never an untyped error.
            do {
                if label == "provenance" {
                    let verified = try rootVerifier.verifyProvenance(
                        envelope, forPackEnvelope: packEnvelope)
                    try checkProvenanceInvariants(verified)
                } else {
                    let verified = try rootVerifier.verifyTransparencyLog(envelope)
                    try checkLogInvariants(verified)
                }
            } catch let violation as OracleViolation {
                throw violation
            } catch is RulePackError {
                // Typed refusal of authenticated garbage — the documented outcome.
            } catch {
                throw OracleViolation("certifiedFeedIntactUntypedError",
                    "an intact certified \(label) produced \(type(of: error)): \(error)")
            }
        }

        // The counterweight on format 2: a well-formed certified provenance
        // verifies against the root-pinned verifier.
        do {
            let provenance = RulePackProvenance(
                packVersion: 1,
                packEnvelopeDigest: RulePackVerifier.envelopeDigest(packEnvelope),
                publishedAtMillis: 1_754_500_000_000,
                changelog: "Certified round trip.",
                entries: [.init(summary: "needles", corpusCaseIDs: ["INJ-002"])])
            let envelope = try RulePackSigner.provenanceEnvelope(
                for: provenance, signingKey: signingKey.rawRepresentation,
                certificate: certificate)
            let verified = try rootVerifier.verifyProvenance(
                envelope, forPackEnvelope: packEnvelope)
            try require(verified.provenance == provenance, "certifiedProvenanceRoundTrip",
                        "a known-good certified provenance did not round-trip")
        } catch let violation as OracleViolation {
            throw violation
        } catch {
            throw OracleViolation("certifiedProvenanceRejected",
                "a well-formed certified provenance did not verify: \(type(of: error)) — \(error)")
        }
    }

    private func checkSignedProvenance(
        payload: Data, signingKey: Curve25519.Signing.PrivateKey,
        verifier: RulePackVerifier, packEnvelope: Data, input: FuzzInput
    ) throws {
        // Empty payload: the flip oracle has no payload byte to flip, and the
        // all-header envelope's exact refusal is asserted by the dedicated
        // empty-payload oracle in `check`.
        guard !payload.isEmpty else { return }
        let envelope: Data
        do {
            envelope = try RulePackSigner.provenanceEnvelope(
                payloadJSON: payload, signingKey: signingKey.rawRepresentation)
        } catch {
            throw OracleViolation("provenanceSigningFailed",
                "the authoring side refused to sign \(payload.count) bytes: \(error)")
        }

        // 2. Flip one payload byte: the signature must fail before any parse.
        var mutated = [UInt8](envelope)
        let header = 8 + 64
        if mutated.count > header {
            let selector = Int(input.bytesOfPart(2).last ?? 0)
            mutated[header + selector % (mutated.count - header)] ^= 0xFF
            do {
                _ = try verifier.verifyProvenance(
                    Data(mutated), forPackEnvelope: packEnvelope)
                throw OracleViolation("corruptedProvenanceVerified",
                    "a provenance with a flipped payload byte VERIFIED")
            } catch let violation as OracleViolation {
                throw violation
            } catch let error as RulePackError {
                try require(error == .invalidSignature, "corruptedProvenanceWrongError",
                            "a flipped provenance byte was rejected as \(error) rather than "
                                + ".invalidSignature — a parse ran before the signature check")
            } catch {
                throw OracleViolation("corruptedProvenanceUntypedError",
                    "a flipped provenance byte produced \(type(of: error)): \(error)")
            }
        }

        // 3 + 4. The genuine signature: totality, and invariants on success.
        do {
            let verified = try verifier.verifyProvenance(
                envelope, forPackEnvelope: packEnvelope)
            try checkProvenanceInvariants(verified)
        } catch let violation as OracleViolation {
            throw violation
        } catch is RulePackError {
            return // typed refusal of authenticated garbage — the documented outcome
        } catch {
            throw OracleViolation("signedProvenanceUntypedError",
                "a signed provenance payload produced \(type(of: error)): \(error)")
        }
    }

    /// 4. What verifies must obey the provenance format.
    private func checkProvenanceInvariants(_ verified: VerifiedRulePackProvenance) throws {
        let provenance = verified.provenance
        try require(provenance.packVersion == verified.pack.version, "provenanceVersionBinding",
                    "a verified provenance claims version \(provenance.packVersion) "
                        + "for a v\(verified.pack.version) pack")
        try require(provenance.entries.count <= RulePackLimits.maxProvenanceEntries,
                    "provenanceEntryCap",
                    "\(provenance.entries.count) entries survived the cap")
        for entry in provenance.entries {
            try require(!entry.corpusCaseIDs.isEmpty, "untraceableEntry",
                        "a verified provenance kept an entry citing no corpus case")
            for id in entry.corpusCaseIDs {
                try require(RulePackProvenance.isWellFormedCorpusCaseID(id),
                            "malformedCorpusCaseID",
                            "a verified provenance kept a malformed corpus-case id")
            }
        }
    }

    private func checkSignedLog(
        payload: Data, signingKey: Curve25519.Signing.PrivateKey,
        verifier: RulePackVerifier, input: FuzzInput
    ) throws {
        // Empty payload: same skip-with-asserted-rule as the provenance path.
        guard !payload.isEmpty else { return }
        let envelope: Data
        do {
            envelope = try RulePackSigner.transparencyLogEnvelope(
                payloadJSON: payload, signingKey: signingKey.rawRepresentation)
        } catch {
            throw OracleViolation("logSigningFailed",
                "the authoring side refused to sign \(payload.count) bytes: \(error)")
        }

        var mutated = [UInt8](envelope)
        let header = 8 + 64
        if mutated.count > header {
            let selector = Int(input.bytesOfPart(2).first ?? 0)
            mutated[header + selector % (mutated.count - header)] ^= 0xFF
            do {
                _ = try verifier.verifyTransparencyLog(Data(mutated))
                throw OracleViolation("corruptedLogVerified",
                    "a log with a flipped payload byte VERIFIED")
            } catch let violation as OracleViolation {
                throw violation
            } catch let error as RulePackError {
                try require(error == .invalidSignature, "corruptedLogWrongError",
                            "a flipped log byte was rejected as \(error) rather than "
                                + ".invalidSignature — a parse ran before the signature check")
            } catch {
                throw OracleViolation("corruptedLogUntypedError",
                    "a flipped log byte produced \(type(of: error)): \(error)")
            }
        }

        do {
            let verified = try verifier.verifyTransparencyLog(envelope)
            try checkLogInvariants(verified)
        } catch let violation as OracleViolation {
            throw violation
        } catch is RulePackError {
            return
        } catch {
            throw OracleViolation("signedLogUntypedError",
                "a signed log payload produced \(type(of: error)): \(error)")
        }
    }

    /// 4. What verifies must be a valid chain: contiguous indices, links that
    /// recompute, strictly increasing versions.
    private func checkLogInvariants(_ verified: VerifiedRulePackTransparencyLog) throws {
        var previousHash = RulePackTransparencyLog.genesisHash
        var previousVersion: UInt64 = 0
        for (position, entry) in verified.log.entries.enumerated() {
            try require(entry.index == UInt64(position), "logIndexGap",
                        "a verified log claims index \(entry.index) at position \(position)")
            try require(entry.packVersion > previousVersion, "logVersionOrder",
                        "a verified log's pack versions do not strictly increase")
            try require(entry.previousEntryHash == previousHash, "logBrokenLink",
                        "a verified log's hash chain does not recompute")
            previousHash = try RulePackTransparencyLog.entryHash(of: entry)
            previousVersion = entry.packVersion
        }
        try require(verified.headHash == previousHash, "logHeadHash",
                    "a verified log's head hash does not match its recomputed chain")
    }

    /// The authoring/verifier agreement property behind `appending`'s
    /// loudness guarantee: every append either throws a typed refusal or
    /// leaves a log the verifier accepts. Seed bytes map onto versions that
    /// include 0 and non-monotonic repeats, and timestamps that include
    /// negatives, so both refusal paths and the surviving log are exercised.
    private func checkAuthoringAgreement(
        signingKey: Curve25519.Signing.PrivateKey, verifier: RulePackVerifier,
        seed: [UInt8]
    ) throws {
        var log = RulePackTransparencyLog()
        for byte in seed.prefix(8) {
            do {
                log = try log.appending(
                    packVersion: UInt64(byte % 5),
                    packEnvelopeDigest: RulePackVerifier.envelopeDigest(Data([byte])),
                    publishedAtMillis: Int64(byte) - 64)
            } catch is RulePackError {
                continue // the loud refusal — the documented outcome
            }
        }
        do {
            _ = try verifier.verifyTransparencyLog(
                RulePackSigner.transparencyLogEnvelope(
                    for: log, signingKey: signingKey.rawRepresentation))
        } catch {
            throw OracleViolation("authoredLogRefusedByVerifier",
                "a log built solely through `appending` was refused by the verifier: \(error)")
        }
    }

    /// 5 + 6 + 7 on artifacts this target authors deterministically.
    private func checkAuthoredArtifacts(
        signingKey: Curve25519.Signing.PrivateKey, verifier: RulePackVerifier,
        packEnvelope: Data, selector: Int
    ) throws {
        do {
            // 7. Counterweight: a well-formed provenance verifies…
            let provenance = RulePackProvenance(
                packVersion: 1,
                packEnvelopeDigest: RulePackVerifier.envelopeDigest(packEnvelope),
                publishedAtMillis: 1_754_500_000_000,
                changelog: "Adds one needle family.",
                entries: [.init(summary: "override needles", corpusCaseIDs: ["INJ-001"])])
            let provenanceEnvelope = try RulePackSigner.provenanceEnvelope(
                for: provenance, signingKey: signingKey.rawRepresentation)
            let verified = try verifier.verifyProvenance(
                provenanceEnvelope, forPackEnvelope: packEnvelope)
            try require(verified.provenance == provenance, "provenanceRoundTrip",
                        "a known-good provenance did not round-trip")

            // 5. …and cannot be transplanted onto other pack bytes.
            let otherPack = try RulePackSigner.envelope(
                for: RulePack(version: 2), signingKey: signingKey.rawRepresentation)
            do {
                _ = try verifier.verifyProvenance(
                    provenanceEnvelope, forPackEnvelope: otherPack)
                throw OracleViolation("provenanceTransplanted",
                    "a provenance verified for a pack envelope it does not name")
            } catch let violation as OracleViolation {
                throw violation
            } catch let error as RulePackError {
                guard case .provenanceMismatch = error else {
                    throw OracleViolation("provenanceTransplantWrongError",
                        "a transplanted provenance was rejected as \(error) rather than "
                            + ".provenanceMismatch")
                }
            }

            // 6 + 7. A three-release log round-trips; a re-linked, re-signed
            // rewrite verifies internally but fails the append-only check.
            var log = RulePackTransparencyLog()
            for version in 1...3 {
                log = try log.appending(
                    packVersion: UInt64(version),
                    packEnvelopeDigest: RulePackVerifier.envelopeDigest(
                        Data([UInt8(truncatingIfNeeded: version + selector)])),
                    publishedAtMillis: Int64(version) * 1000)
            }
            let retained = try verifier.verifyTransparencyLog(
                RulePackSigner.transparencyLogEnvelope(
                    for: log, signingKey: signingKey.rawRepresentation))
            try require(retained.log.entries.count == 3, "logRoundTrip",
                        "a known-good log did not round-trip")

            var rewritten = RulePackTransparencyLog()
            let survivors = [log.entries[0], log.entries[2]]
            for entry in survivors {
                rewritten = try rewritten.appending(
                    packVersion: entry.packVersion,
                    packEnvelopeDigest: entry.packEnvelopeDigest,
                    publishedAtMillis: entry.publishedAtMillis)
            }
            let verifiedRewrite = try verifier.verifyTransparencyLog(
                RulePackSigner.transparencyLogEnvelope(
                    for: rewritten, signingKey: signingKey.rawRepresentation))
            try require(!verifiedRewrite.isAppendOnlyExtension(of: retained),
                        "rewrittenLogPassedAppendOnly",
                        "a re-signed log that dropped a retained entry passed the append-only check")
            try require(retained.isAppendOnlyExtension(of: retained), "selfExtension",
                        "a log is not an extension of itself")
        } catch let violation as OracleViolation {
            throw violation
        } catch {
            throw OracleViolation("authoredArtifactsFailed",
                "authoring/verifying known-good feed artifacts failed: \(type(of: error)) — \(error)")
        }
    }

    /// Run `body` and require the EXACT typed refusal `expected` — never
    /// success, never a different `RulePackError`, never an untyped error.
    private func expectExactRejection(
        _ expected: RulePackError, oracle: String, context: String,
        _ body: () throws -> Void
    ) throws {
        do {
            try body()
            throw OracleViolation(oracle, "\(context) was ACCEPTED")
        } catch let violation as OracleViolation {
            throw violation
        } catch let error as RulePackError {
            guard error == expected else {
                throw OracleViolation(oracle,
                    "\(context) was rejected as \(error) rather than \(expected)")
            }
        } catch {
            throw OracleViolation("\(oracle)UntypedError",
                "\(context) produced \(type(of: error)) instead of RulePackError: \(error)")
        }
    }

    /// Run `body` and require a typed `RulePackError` — never success, never
    /// an untyped error.
    private func expectTypedRejection(
        oracle: String, context: String, _ body: () throws -> Void
    ) throws {
        do {
            try body()
            throw OracleViolation(oracle, "\(context) was ACCEPTED")
        } catch let violation as OracleViolation {
            throw violation
        } catch is RulePackError {
            return
        } catch {
            throw OracleViolation("\(oracle)UntypedError",
                "\(context) produced \(type(of: error)) instead of RulePackError: \(error)")
        }
    }
}
