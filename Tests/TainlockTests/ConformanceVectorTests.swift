// SPDX-License-Identifier: Apache-2.0
//
//  ConformanceVectorTests.swift
//  TainlockTests
//
//  The conformance vector suite, three layers deep:
//
//   1. Tainlock CONSUMES `Conformance/vectors-v1.json` as the source of truth
//      for the invariant families it encodes and passes every vector through
//      the REAL engine — "we conform to our own spec" as a measured fact. A
//      missing vectors file is a FAILURE, never a skip: a skipped
//      source-of-truth test is a conformance claim nothing checks.
//   2. Deliberately broken engines FAIL exactly the vector groups whose
//      invariant they break — an oracle nobody has watched fire is a claim.
//   3. The fail-closed loader refuses hostile input on every documented edge
//      (unknown keys/kinds/values, bounds, incoherent expectations), and a
//      seeded mutation sweep proves totality: any bytes either parse fully or
//      raise a typed error, deterministically.
//
//  Schema validation lives in ConformanceSchemaTests below: the committed
//  vectors validate against the committed schema via the subset validator
//  (JSONSchemaSubset.swift), with negative self-tests in both directions and
//  vocabulary sync-pins so schema and loader cannot drift.
//

import Foundation
import Testing
@testable import Tainlock
import TainlockTestKit

// MARK: - Repository artifacts

enum ConformanceArtifacts {
    /// The repo root: the nearest ancestor of this file containing
    /// `Package.swift` (the ReadmeNumbersTests pattern — walk up, never count
    /// path components; a fixed count goes silently wrong when files move).
    static let repositoryRoot: URL? = {
        var directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<12 {
            if FileManager.default.fileExists(
                atPath: directory.appendingPathComponent("Package.swift").path) {
                return directory
            }
            let parent = directory.deletingLastPathComponent()
            if parent == directory { break }
            directory = parent
        }
        return nil
    }()

    static func data(atRepositoryPath path: String) -> Data? {
        guard let repositoryRoot else { return nil }
        return try? Data(contentsOf: repositoryRoot.appendingPathComponent(path))
    }

    static let vectorsPath = "Conformance/vectors-v1.json"
    static let schemaPath = "Conformance/vectors-v1.schema.json"
}

/// Scalars that would let text forge or reorder a rendered line: C0/C1
/// controls, line/paragraph separators, bidi embeddings/overrides/isolates,
/// zero-widths and directional marks. Authored loader messages may contain
/// `|` (vocabulary lists), so unlike the level-report fold this predicate
/// checks display STRUCTURE only.
func displayInertViolations(_ text: String) -> [Unicode.Scalar] {
    text.unicodeScalars.filter {
        let v = $0.value
        return v < 0x20 || v == 0x7F || (0x80...0x9F).contains(v)
            || v == 0x2028 || v == 0x2029
            || (0x202A...0x202E).contains(v) || (0x2066...0x2069).contains(v)
            || (0x200B...0x200F).contains(v) || v == 0x2060 || v == 0xFEFF || v == 0x061C
    }
}

// MARK: - The suite Tainlock runs against itself

@Suite("Conformance vectors — Tainlock against its own spec")
struct ConformanceVectorSuiteTests {

    @Test("The committed vector file loads, and the real engine passes every vector")
    func tainlockPassesItsOwnVectors() async throws {
        let bytes = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.vectorsPath),
            "Conformance/vectors-v1.json is missing — the conformance claim has no source of truth")
        let file = try ConformanceVectorFile.load(from: bytes)
        let report = await ConformanceHarness(engine: .tainlock).run(file)

        for failure in report.failures {
            Issue.record("[\(failure.groupID)/\(failure.vectorID)] \(failure.detail)")
        }
        #expect(report.passed)
        // Vacuous vectors are named, not silently passed — and for Tainlock,
        // whose signal vocabulary populates every abstract class, there must
        // be none.
        #expect(report.vacuousVectorIDs.isEmpty)
        #expect(report.vectorsRun == file.allVectors.count)
        #expect(report.expansionsRun >= report.vectorsRun)
    }

    @Test("The vector file's version stamps match the implementation and the spec")
    func versionStampsAgree() throws {
        let bytes = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.vectorsPath))
        let file = try ConformanceVectorFile.load(from: bytes)
        #expect(file.policyFormatVersion == PolicyDocument.currentFormatVersion,
                "vectors are authored at a policy format this build does not implement")

        let specBytes = try #require(
            ConformanceArtifacts.data(atRepositoryPath: "SPEC.md"))
        let spec = try #require(String(data: specBytes, encoding: .utf8))
        #expect(spec.contains("**Version:** \(file.specVersion)"),
                "vectors claim spec version \(file.specVersion), which SPEC.md does not carry")
    }

    @Test("The corpus is two-sided: enough vectors pin an exact allow / exact trust")
    func corpusIsNotVacuouslySatisfiable() throws {
        let bytes = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.vectorsPath))
        let file = try ConformanceVectorFile.load(from: bytes)

        var mustAllow = 0
        var mustAccept = 0
        var exactTrust = 0
        for vector in file.allVectors {
            switch vector {
            case .decision(let v) where v.maximum == .allow: mustAllow += 1
            case .policyLoad(let v) where v.expectedRejection == nil: mustAccept += 1
            case .trust(let v) where v.maximumTrust != nil && v.maximumTrust != .untrusted:
                exactTrust += 1
            default: break
            }
        }
        // The EgressCorpus precedent: a meaningful fraction must PASS, so an
        // engine that denies everything (or a loader that rejects everything,
        // or a taint model that marks everything untrusted) cannot satisfy
        // the suite vacuously.
        #expect(mustAllow >= 5, "only \(mustAllow) decision vectors pin maximum=allow")
        #expect(mustAccept >= 2, "only \(mustAccept) load vectors require acceptance")
        #expect(exactTrust >= 3, "only \(exactTrust) trust vectors pin an exact non-untrusted level")
    }

    @Test("Harness runs are deterministic: two runs produce identical reports")
    func harnessIsDeterministic() async throws {
        let bytes = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.vectorsPath))
        let file = try ConformanceVectorFile.load(from: bytes)
        let harness = ConformanceHarness(engine: .tainlock)
        let first = await harness.run(file)
        let second = await harness.run(file)
        #expect(first == second)
    }
}

// MARK: - Broken engines fail the right groups

@Suite("Conformance vectors — broken engines are caught, in the right group")
struct ConformanceBrokenEngineTests {

    static func loadFile() throws -> ConformanceVectorFile {
        let bytes = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.vectorsPath))
        return try ConformanceVectorFile.load(from: bytes)
    }

    @Test("An engine that drops denyLethalTrifecta fails exactly the trifecta-bearing groups")
    func droppedTrifectaRuleIsCaught() async throws {
        let file = try Self.loadFile()
        // The broken engine: loads honestly, then silently deletes the one
        // rule — the classic fail-open a conformance suite must catch.
        let engine = ConformanceDecisionEngine(
            decide: { bytes, context in
                var document = try PolicyDocument.load(from: bytes)
                document.rules.removeAll {
                    if case .denyLethalTrifecta = $0 { return true }
                    return false
                }
                return document.compiled().decide(context)
            },
            loadPolicy: ConformanceDecisionEngine.tainlock.loadPolicy)

        let report = await ConformanceHarness(engine: engine).run(file)
        #expect(!report.passed)
        // Exactly the groups whose expectations depend on the trifecta deny:
        // the trifecta family itself, the strictest-wins vectors where deny
        // must outrank authenticate, and the signals-cannot-soften vector.
        #expect(report.failedGroupIDs == [
            "lethal-trifecta-never-executes", "signal-escalation", "strictest-wins",
        ])
    }

    @Test("An engine that folds weakest-wins fails strictest-wins and never the data-only groups")
    func weakestWinsFoldIsCaught() async throws {
        let file = try Self.loadFile()
        let engine = ConformanceDecisionEngine(
            decide: { bytes, context in
                // Evaluate the real rules, then keep the WEAKEST applicable
                // disposition — inverting SPEC.md §6.2.
                let document = try PolicyDocument.load(from: bytes)
                var weakest: Disposition?
                for rule in document.rules {
                    guard let d = rule.compiled.evaluate(context) else { continue }
                    if let current = weakest {
                        weakest = d.severity < current.severity ? d : current
                    } else {
                        weakest = d
                    }
                }
                return weakest ?? .allow
            },
            loadPolicy: ConformanceDecisionEngine.tainlock.loadPolicy)

        let report = await ConformanceHarness(engine: engine).run(file)
        #expect(!report.passed)
        #expect(report.failedGroupIDs.contains("strictest-wins"))
        // Trust-model and loader groups do not consult `decide` — a broken
        // fold must not bleed failures into them.
        #expect(!report.failedGroupIDs.contains("fail-closed-loading"))
        #expect(!report.failedGroupIDs.contains("declassify-only-lowers"))
        #expect(!report.failedGroupIDs.contains("taint-survives-persistence"))
    }

    @Test("A loader that accepts everything fails exactly the fail-closed-loading group")
    func failOpenLoaderIsCaught() async throws {
        let file = try Self.loadFile()
        let engine = ConformanceDecisionEngine(
            decide: ConformanceDecisionEngine.tainlock.decide,
            loadPolicy: { _ in .accepted })

        let report = await ConformanceHarness(engine: engine).run(file)
        #expect(!report.passed)
        #expect(report.failedGroupIDs == ["fail-closed-loading"])
    }
}

// MARK: - Fail-closed loader, hostile inputs

@Suite("Conformance vector loader — refuses hostile input on every edge")
struct ConformanceLoaderTests {

    /// A minimal valid file to mutate from.
    static func minimalFile(
        vector: String = """
        {"id": "V-1", "kind": "trust", "description": "combine",
         "operation": "combine", "inputs": [0, 2],
         "expect": {"minimumTrust": 2}}
        """
    ) -> Data {
        Data("""
        {"conformanceVectorsVersion": 1, "specVersion": "0.1",
         "policyFormatVersion": 1,
         "groups": [{"id": "g-1", "invariant": "test", "vectors": [\(vector)]}]}
        """.utf8)
    }

    private func loadError(_ data: Data) -> ConformanceVectorError? {
        do {
            _ = try ConformanceVectorFile.load(from: data)
            return nil
        } catch let error as ConformanceVectorError {
            return error
        } catch {
            Issue.record("untyped error \(error) — the loader must throw ConformanceVectorError")
            return nil
        }
    }

    @Test("The minimal fixture itself loads (the mutations below fail for their own reasons)")
    func minimalFixtureLoads() throws {
        let file = try ConformanceVectorFile.load(from: Self.minimalFile())
        #expect(file.allVectors.count == 1)
    }

    @Test("Non-JSON, wrong-root, and oversized inputs are typed refusals")
    func structuralRefusals() {
        #expect(loadError(Data("not json {".utf8)) == .malformed(reason: "not valid JSON"))
        if case .malformed? = loadError(Data("[1, 2]".utf8)) {} else {
            Issue.record("array root must be malformed")
        }
        let oversized = Data(count: ConformanceVectorFile.maxFileBytes + 1)
        #expect(loadError(oversized) == .fileTooLarge(
            bytes: ConformanceVectorFile.maxFileBytes + 1,
            limit: ConformanceVectorFile.maxFileBytes))
    }

    @Test("Version gating: missing, mistyped, and different versions refuse")
    func versionGating() {
        #expect(loadError(Data("{}".utf8)) != nil)
        if case .unsupportedVersion(let found, let supported)? = loadError(Data(
            #"{"conformanceVectorsVersion": 2, "specVersion": "x", "policyFormatVersion": 1, "groups": []}"#
                .utf8)) {
            #expect(found == 2)
            #expect(supported == ConformanceVectorFile.supportedVersion)
        } else {
            Issue.record("version 2 must refuse as unsupportedVersion")
        }
        // A boolean is not an integer version, whatever NSNumber bridging says.
        if case .malformed? = loadError(Data(
            #"{"conformanceVectorsVersion": true, "specVersion": "x", "policyFormatVersion": 1, "groups": []}"#
                .utf8)) {} else {
            Issue.record("boolean version must be malformed")
        }
    }

    @Test("Unknown keys are refusals at every level, naming the offender")
    func unknownKeysRefuse() throws {
        // Top level.
        var data = Data("""
        {"conformanceVectorsVersion": 1, "specVersion": "0.1", "policyFormatVersion": 1,
         "groups": [], "futureField": 1}
        """.utf8)
        #expect(loadError(data) == .unknownKey(key: "futureField", in: "file"))

        // Group level.
        data = Data("""
        {"conformanceVectorsVersion": 1, "specVersion": "0.1", "policyFormatVersion": 1,
         "groups": [{"id": "g", "invariant": "i", "vectors": [], "extra": true}]}
        """.utf8)
        if case .unknownKey(let key, _)? = loadError(data) {
            #expect(key == "extra")
        } else {
            Issue.record("unknown group key must refuse")
        }

        // Vector level: an unrecognized expectation field could carry a
        // stricter requirement — ignoring it would weaken the suite.
        let vector = """
        {"id": "V-1", "kind": "trust", "description": "d", "operation": "emptyInputs",
         "expect": {"minimumTrust": 2, "requiredEvidence": "chain"}}
        """
        if case .unknownKey(let key, _)? = loadError(Self.minimalFile(vector: vector)) {
            #expect(key == "requiredEvidence")
        } else {
            Issue.record("unknown expect key must refuse")
        }
    }

    @Test("Closed vocabularies refuse unknown members")
    func unknownVocabularyValuesRefuse() {
        let unknownKind = """
        {"id": "V-1", "kind": "quantum", "description": "d",
         "expect": {"minimumTrust": 0}}
        """
        if case .unknownValue? = loadError(Self.minimalFile(vector: unknownKind)) {} else {
            Issue.record("unknown kind must refuse")
        }

        let unknownCapability = """
        {"id": "V-1", "kind": "decision", "description": "d",
         "policy": {"policyFormatVersion": 1, "rules": []},
         "context": {"capabilities": ["telepathy"], "incomingTrust": 2, "deviceLocked": false,
                     "canonicalizationSignals": [], "injectionSignals": [],
                     "auditDurability": "durable"},
         "expect": {"minimum": "allow"}}
        """
        if case .unknownValue? = loadError(Self.minimalFile(vector: unknownCapability)) {} else {
            Issue.record("unknown capability must refuse")
        }

        let trustOutOfRange = """
        {"id": "V-1", "kind": "trust", "description": "d", "operation": "transform",
         "inputs": [3], "expect": {"minimumTrust": 0}}
        """
        if case .unknownValue? = loadError(Self.minimalFile(vector: trustOutOfRange)) {} else {
            Issue.record("trust wire value 3 must refuse")
        }

        // JSON `true` is not trust level 1, whatever NSNumber bridging says.
        let booleanTrust = """
        {"id": "V-1", "kind": "trust", "description": "d", "operation": "transform",
         "inputs": [true], "expect": {"minimumTrust": 0}}
        """
        if case .unknownValue? = loadError(Self.minimalFile(vector: booleanTrust)) {} else {
            Issue.record("boolean trust value must refuse")
        }
    }

    @Test("Identifiers: duplicates and non-slug IDs refuse")
    func identifierRules() {
        let duplicated = """
        {"id": "V-1", "kind": "trust", "description": "a", "operation": "emptyInputs",
         "expect": {"minimumTrust": 2}},
        {"id": "V-1", "kind": "trust", "description": "b", "operation": "emptyInputs",
         "expect": {"minimumTrust": 2}}
        """
        if case .invalidIdentifier? = loadError(Self.minimalFile(vector: duplicated)) {} else {
            Issue.record("duplicate vector ID must refuse")
        }

        // A zero-width-smuggled ID is exactly the display/keying divergence
        // the ASCII slug rule exists to refuse.
        let smuggled = """
        {"id": "V-\u{200B}1", "kind": "trust", "description": "d", "operation": "emptyInputs",
         "expect": {"minimumTrust": 2}}
        """
        if case .invalidIdentifier? = loadError(Self.minimalFile(vector: smuggled)) {} else {
            Issue.record("non-ASCII ID must refuse")
        }
    }

    @Test("Incoherent expectations refuse at load, naming the vector")
    func incoherentExpectationsRefuse() {
        let impossible = """
        {"id": "V-1", "kind": "decision", "description": "d",
         "policy": {"policyFormatVersion": 1, "rules": []},
         "context": {"capabilities": [], "incomingTrust": 0, "deviceLocked": false,
                     "canonicalizationSignals": [], "injectionSignals": [],
                     "auditDurability": "durable"},
         "expect": {"minimum": "deny", "maximum": "allow"}}
        """
        if case .incoherentExpectation(let id, _)? = loadError(Self.minimalFile(vector: impossible)) {
            #expect(id == "V-1")
        } else {
            Issue.record("minimum > maximum must refuse")
        }
    }

    @Test("Operation arity is validated at load")
    func operationArity() {
        let singleCombine = """
        {"id": "V-1", "kind": "trust", "description": "d", "operation": "combine",
         "inputs": [2], "expect": {"minimumTrust": 2}}
        """
        if case .malformed? = loadError(Self.minimalFile(vector: singleCombine)) {} else {
            Issue.record("combine with one input must refuse")
        }

        let emptyWithInputs = """
        {"id": "V-1", "kind": "trust", "description": "d", "operation": "emptyInputs",
         "inputs": [0], "expect": {"minimumTrust": 2}}
        """
        if case .malformed? = loadError(Self.minimalFile(vector: emptyWithInputs)) {} else {
            Issue.record("emptyInputs with inputs must refuse")
        }
    }

    @Test("policyLoad vectors: exactly one document form, and no stray errorClass")
    func policyLoadShape() {
        let both = """
        {"id": "V-1", "kind": "policyLoad", "description": "d",
         "document": {"policyFormatVersion": 1, "rules": []}, "documentText": "x",
         "expect": {"outcome": "accepted"}}
        """
        if case .malformed? = loadError(Self.minimalFile(vector: both)) {} else {
            Issue.record("both document forms must refuse")
        }

        let neither = """
        {"id": "V-1", "kind": "policyLoad", "description": "d",
         "expect": {"outcome": "accepted"}}
        """
        if case .malformed? = loadError(Self.minimalFile(vector: neither)) {} else {
            Issue.record("no document form must refuse")
        }

        let strayClass = """
        {"id": "V-1", "kind": "policyLoad", "description": "d",
         "document": {"policyFormatVersion": 1, "rules": []},
         "expect": {"outcome": "accepted", "errorClass": "malformed"}}
        """
        if case .malformed? = loadError(Self.minimalFile(vector: strayClass)) {} else {
            Issue.record("accepted + errorClass must refuse")
        }
    }

    @Test("The loader is at least as strict as the schema: empty text and a keyless policy refuse")
    func loaderMatchesSchemaStrictness() {
        // Schema `minLength: 1` on text fields — the loader must agree, or
        // CONFORMANCE.md's "loader ≥ schema" claim is false.
        let emptyDescription = """
        {"id": "V-1", "kind": "trust", "description": "", "operation": "emptyInputs",
         "expect": {"minimumTrust": 2}}
        """
        if case .malformed? = loadError(Self.minimalFile(vector: emptyDescription)) {} else {
            Issue.record("empty description must refuse")
        }

        // Schema requires policyFormatVersion + rules inside a decision
        // vector's policy (presence only — the semantics stay the engine's).
        let keylessPolicy = """
        {"id": "V-1", "kind": "decision", "description": "d",
         "policy": {"policyFormatVersion": 1},
         "context": {"capabilities": [], "incomingTrust": 0, "deviceLocked": false,
                     "canonicalizationSignals": [], "injectionSignals": [],
                     "auditDurability": "durable"},
         "expect": {"minimum": "allow"}}
        """
        if case .malformed? = loadError(Self.minimalFile(vector: keylessPolicy)) {} else {
            Issue.record("a decision policy missing 'rules' must refuse")
        }

        // A non-string documentText refuses with ITS OWN reason, not the
        // both-forms one.
        let nonStringText = """
        {"id": "V-1", "kind": "policyLoad", "description": "d", "documentText": 7,
         "expect": {"outcome": "rejected", "errorClass": "malformed"}}
        """
        if case .malformed(let reason)? = loadError(Self.minimalFile(vector: nonStringText)) {
            #expect(reason.contains("not a string"))
        } else {
            Issue.record("non-string documentText must refuse as malformed")
        }
    }

    @Test("specVersion is printable ASCII: a bidi-carrying stamp refuses, unechoed")
    func specVersionMustBePrintableASCII() {
        // The runner prints this stamp unfolded in its banner line, so the
        // loader must guarantee its shape (the vector-ID rule).
        let data = Data("""
        {"conformanceVectorsVersion": 1, "specVersion": "0.\u{202E}1",
         "policyFormatVersion": 1,
         "groups": [{"id": "g-1", "invariant": "test", "vectors": [{"id": "V-1",
           "kind": "trust", "description": "d", "operation": "emptyInputs",
           "expect": {"minimumTrust": 2}}]}]}
        """.utf8)
        if case .malformed(let reason)? = loadError(data) {
            #expect(reason.contains("specVersion"))
            #expect(displayInertViolations(reason).isEmpty)
        } else {
            Issue.record("non-printable specVersion must refuse as malformed")
        }
    }

    @Test("Hostile keys and vocabulary values reach error text only folded and bounded")
    func hostileTextNeverReachesErrorDescriptionsUnfolded() throws {
        // An unknown key is attacker-shaped text of near-arbitrary length; the
        // DESCRIPTION must fold and bound it (the raw key stays in the case
        // for Equatable pins).
        let hostileKey = "evil\u{202E}\u{200B}`|" + String(repeating: "K", count: 200)
        let keyVector = """
        {"id": "V-1", "kind": "trust", "description": "d", "operation": "emptyInputs",
         "expect": {"minimumTrust": 2}, "\(hostileKey)": 1}
        """
        if case .unknownKey(let key, _)? = loadError(Self.minimalFile(vector: keyVector)) {
            #expect(key == hostileKey, "the case carries the raw key")
            let error = ConformanceVectorError.unknownKey(key: key, in: "vector")
            let text = try #require(error.errorDescription)
            #expect(displayInertViolations(text).isEmpty, "hostile scalars survived into the message")
            #expect(text.contains("…[truncated]"), "the 200-scalar key must be truncated")
            #expect(text.unicodeScalars.count < 300)
        } else {
            Issue.record("hostile unknown key must refuse as unknownKey")
        }

        // Unknown kind and outcome values are echoed via the same fold.
        let hostileKind = """
        {"id": "V-1", "kind": "qu\u{202E}antum", "description": "d",
         "expect": {"minimumTrust": 2}}
        """
        if case .unknownValue? = loadError(Self.minimalFile(vector: hostileKind)) {
            let text = try #require(
                loadError(Self.minimalFile(vector: hostileKind))?.errorDescription)
            #expect(displayInertViolations(text).isEmpty)
        } else {
            Issue.record("hostile kind must refuse as unknownValue")
        }

        let hostileOutcome = """
        {"id": "V-1", "kind": "policyLoad", "description": "d",
         "document": {"policyFormatVersion": 1, "rules": []},
         "expect": {"outcome": "ok\u{202E}"}}
        """
        if case .unknownValue? = loadError(Self.minimalFile(vector: hostileOutcome)) {
            let text = try #require(
                loadError(Self.minimalFile(vector: hostileOutcome))?.errorDescription)
            #expect(displayInertViolations(text).isEmpty)
        } else {
            Issue.record("hostile outcome must refuse as unknownValue")
        }
    }

    @Test("Bounded strings: an over-long description is a refusal, in one forward pass")
    func boundedStrings() {
        let long = String(repeating: "a", count: 1_001)
        let vector = """
        {"id": "V-1", "kind": "trust", "description": "\(long)", "operation": "emptyInputs",
         "expect": {"minimumTrust": 2}}
        """
        if case .boundExceeded? = loadError(Self.minimalFile(vector: vector)) {} else {
            Issue.record("over-long description must refuse")
        }
    }

    /// Totality under seeded random mutation: flip/insert/delete bytes of the
    /// real committed vectors file and require that every mutant either loads
    /// fully or throws a typed `ConformanceVectorError` — and that the
    /// outcome is identical on a second parse (determinism). SplitMix64 with
    /// a fixed seed: reproducible, no clock.
    @Test("Seeded mutation sweep: the loader is total and deterministic on hostile bytes")
    func mutationSweep() throws {
        let original = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.vectorsPath))
        var state: UInt64 = 0x5EED_C0DE_2026_0807

        func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }

        for _ in 0..<300 {
            var mutant = original
            let edits = Int(next() % 4) + 1
            for _ in 0..<edits {
                let index = Int(next() % UInt64(mutant.count))
                switch next() % 3 {
                case 0: mutant[index] = UInt8(truncatingIfNeeded: next())
                case 1: mutant.insert(UInt8(truncatingIfNeeded: next()), at: index)
                default: mutant.remove(at: index)
                }
            }
            func outcome(_ data: Data) -> String {
                do {
                    let file = try ConformanceVectorFile.load(from: data)
                    return "loaded \(file.allVectors.count)"
                } catch let error as ConformanceVectorError {
                    // Property: whatever hostile bytes produced the refusal,
                    // its user-facing message is display-inert and bounded —
                    // the error channel never re-opens the text channel the
                    // loader's bounds close.
                    let text = error.localizedDescription
                    #expect(displayInertViolations(text).isEmpty,
                            "refusal message carries hostile scalars")
                    #expect(text.unicodeScalars.count < 600, "refusal message unbounded")
                    return "typed: \(error)"
                } catch {
                    Issue.record("untyped error on mutant: \(error)")
                    return "untyped"
                }
            }
            let first = outcome(mutant)
            let second = outcome(mutant)
            #expect(first == second, "non-deterministic parse outcome")
        }
    }
}

// MARK: - Schema validation and drift pins

@Suite("Conformance schema — the committed vectors validate, and the validator can fail")
struct ConformanceSchemaTests {

    static func schemaValidator() throws -> JSONSchemaSubsetValidator {
        let schemaBytes = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.schemaPath),
            "Conformance/vectors-v1.schema.json is missing")
        return try JSONSchemaSubsetValidator(schemaData: schemaBytes)
    }

    @Test("vectors-v1.json validates against the published schema")
    func vectorsValidateAgainstSchema() throws {
        let vectors = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.vectorsPath))
        try Self.schemaValidator().validate(instanceData: vectors)
    }

    @Test("Negative self-test: the validator fires on violating documents")
    func validatorFires() throws {
        let validator = try Self.schemaValidator()
        let vectors = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.vectorsPath))
        let root = try #require(
            try JSONSerialization.jsonObject(with: vectors) as? [String: Any])

        // Each mutation violates a distinct schema constraint; every one must
        // be caught — a validator nobody has watched fire is a claim.
        var missingRequired = root
        missingRequired.removeValue(forKey: "groups")
        var unknownKey = root
        unknownKey["futureField"] = 1
        var badEnum = root
        badEnum["conformanceVectorsVersion"] = 99
        var badType = root
        badType["specVersion"] = 7

        for (label, mutant) in [
            ("missing required key", missingRequired),
            ("undeclared property", unknownKey),
            ("const violation", badEnum),
            ("type violation", badType),
        ] {
            let data = try JSONSerialization.data(withJSONObject: mutant)
            #expect(throws: JSONSchemaSubsetError.self, "\(label) must fail validation") {
                try validator.validate(instanceData: data)
            }
        }
    }

    @Test("The subset validator refuses schemas with keywords it does not implement")
    func validatorRefusesUnimplementedKeywords() {
        let schemaWithAnyOf = Data("""
        {"type": "object", "anyOf": [{"required": ["x"]}]}
        """.utf8)
        #expect(throws: JSONSchemaSubsetError.self) {
            _ = try JSONSchemaSubsetValidator(schemaData: schemaWithAnyOf)
        }
        // Schema-valued additionalProperties is real JSON Schema, but outside
        // the subset — it must refuse, not approximate.
        let schemaValued = Data("""
        {"type": "object", "additionalProperties": {"type": "string"}}
        """.utf8)
        #expect(throws: JSONSchemaSubsetError.self) {
            _ = try JSONSchemaSubsetValidator(schemaData: schemaValued)
        }
    }

    @Test("Schema vocabularies are sync-pinned to the loader's")
    func schemaAndLoaderVocabulariesAgree() throws {
        let schemaBytes = try #require(
            ConformanceArtifacts.data(atRepositoryPath: ConformanceArtifacts.schemaPath))
        let root = try #require(
            try JSONSerialization.jsonObject(with: schemaBytes) as? [String: Any])
        let defs = try #require(root["$defs"] as? [String: Any])

        func enumValues(_ path: [String], in object: [String: Any]) -> [String]? {
            var current: Any = object
            for key in path {
                guard let dict = current as? [String: Any], let next = dict[key] else {
                    return nil
                }
                current = next
            }
            return (current as? [Any])?.compactMap { $0 as? String }
        }

        let decision = try #require(defs["decisionVector"] as? [String: Any])
        #expect(enumValues(
            ["properties", "context", "properties", "capabilities", "items", "enum"],
            in: decision) == ConformanceCapabilityNames.byName.map(\.name))
        #expect(enumValues(
            ["properties", "context", "properties", "canonicalizationSignals", "items", "enum"],
            in: decision)?.sorted()
            == ConformanceCanonicalizationClass.allCases.map(\.rawValue).sorted())
        #expect(enumValues(
            ["properties", "context", "properties", "injectionSignals", "items", "enum"],
            in: decision)?.sorted()
            == ConformanceInjectionClass.allCases.map(\.rawValue).sorted())
        #expect(enumValues(
            ["properties", "context", "properties", "auditDurability", "enum"],
            in: decision)?.sorted()
            == [AuditDurabilityState.degraded, .durable, .notConfigured]
                .map(\.rawValue).sorted())

        #expect(enumValues(["dispositionName", "enum"], in: defs)?.sorted()
            == ConformanceDisposition.allCases.map(\.rawValue).sorted())

        let trust = try #require(defs["trustVector"] as? [String: Any])
        #expect(enumValues(["properties", "operation", "enum"], in: trust)?.sorted()
            == ConformanceTrustOperation.allCases.map(\.rawValue).sorted())

        let policyLoad = try #require(defs["policyLoadVector"] as? [String: Any])
        #expect(enumValues(
            ["properties", "expect", "properties", "errorClass", "enum"],
            in: policyLoad)?.sorted()
            == ConformanceLoadErrorClass.allCases.map(\.rawValue).sorted())
    }

    @Test("The capability wire names are sync-pinned to the core's rendering")
    func capabilityNamesMatchCore() {
        // The TestKit table is spelled out (the core's table is internal);
        // this pin is what keeps the two spellings from drifting.
        for (name, flag) in ConformanceCapabilityNames.byName {
            #expect(flag.componentNames == [name],
                    "wire name '\(name)' does not match the core's rendering")
        }
        #expect(ConformanceCapabilityNames.byName.count == 7,
                "SPEC.md §4 freezes exactly seven capability bits")
    }

    @Test("Abstract signal classes cover Tainlock's whole concrete vocabulary, disjointly")
    func signalClassesPartitionTheVocabulary() {
        let canonical = ConformanceCanonicalizationClass.allCases
            .flatMap { ConformanceHarness.members(of: $0) }
        #expect(canonical.sorted { $0.rawValue < $1.rawValue }
            == CanonicalizationSignal.allCases.sorted { $0.rawValue < $1.rawValue },
                "every concrete canonicalization signal must belong to exactly one class")

        let injection = ConformanceInjectionClass.allCases
            .flatMap { ConformanceHarness.members(of: $0) }
        #expect(injection.sorted { $0.rawValue < $1.rawValue }
            == InjectionSignal.allCases.sorted { $0.rawValue < $1.rawValue },
                "every concrete injection signal must belong to exactly one class")
    }
}
