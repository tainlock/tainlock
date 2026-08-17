// SPDX-License-Identifier: Apache-2.0
//
//  ConformanceVectors.swift
//  TainlockTestKit
//
//  The typed model and fail-closed loader for the language-agnostic
//  conformance vector format (`Conformance/vectors-v1.json`, described in
//  CONFORMANCE.md and pointed at by SPEC.md §9). A vector file is PURE DATA —
//  JSON with no Swift types in it — so any implementation of the spec can
//  consume the same file; this loader is merely the reference consumer.
//
//  INVARIANTS this loader holds (each has a hostile-input test in
//  ConformanceVectorTests):
//
//   • Total and fail-closed: any byte input either yields a fully-understood
//     `ConformanceVectorFile` or throws a typed `ConformanceVectorError` —
//     never a partial file. A silently dropped vector, group, or expectation
//     field would fake conformance, so EVERY unknown key, kind, signal class,
//     capability name, trust value, disposition name, or error class is a
//     refusal that names the offender (the PolicyDocument.load precedent).
//   • Version-gated: `conformanceVectorsVersion` must equal
//     `supportedVersion`; missing, non-integer, or different versions refuse.
//     A newer file may carry vector kinds this consumer cannot check, and
//     checking the subset it recognizes would report conformance nothing
//     verified.
//   • Bounded: the input is size-capped before parsing, string fields are
//     scalar-bounded in one forward pass, and collection counts are capped —
//     a hostile vector file cannot stall or memory-exhaust its consumer.
//   • Coherent: vector and group IDs are unique ASCII slugs, and a two-sided
//     expectation with `minimum > maximum` is refused at load (it is
//     unsatisfiable by construction — an authoring bug, not a strict vector).
//   • Deterministic: the same bytes always produce the same parse or the
//     same error.
//
//  What this loader does NOT do: it never interprets an embedded policy
//  document beyond checking it is a JSON object. The policy bytes are handed
//  verbatim(-ly re-serialized) to the engine under test — the engine's own
//  fail-closed policy loader is part of what the vectors exercise.
//

import Foundation
import Tainlock

// MARK: - Errors

/// Why loading a conformance vector file failed. Every case is a fail-closed
/// refusal: ``ConformanceVectorFile/load(from:)`` throws rather than return a
/// partial or guessed file.
public enum ConformanceVectorError: Error, Equatable, Sendable {
    /// The input exceeds ``ConformanceVectorFile/maxFileBytes``.
    case fileTooLarge(bytes: Int, limit: Int)
    /// The bytes are not a JSON object, or a value has the wrong JSON type.
    case malformed(reason: String)
    /// `conformanceVectorsVersion` differs from the version this consumer
    /// checks. Newer files may carry vector kinds this consumer cannot
    /// verify; checking a recognized subset would claim conformance nothing
    /// tested.
    case unsupportedVersion(found: Int, supported: Int)
    /// An object carried a key outside the format — refused rather than
    /// ignored, because a future field could carry a stricter requirement
    /// and ignoring it would weaken the suite silently.
    case unknownKey(key: String, in: String)
    /// A closed vocabulary (kind, signal class, capability, disposition,
    /// trust value, durability state, operation, outcome, error class) met a
    /// value outside it.
    case unknownValue(value: String, expected: String)
    /// A vector or group ID is missing, malformed, or duplicated.
    case invalidIdentifier(reason: String)
    /// An expectation is unsatisfiable or incoherent (e.g. minimum stricter
    /// than maximum) — an authoring bug surfaced at load, not at run.
    case incoherentExpectation(vectorID: String, reason: String)
    /// A bounded count (groups, vectors, trust inputs, string length) was
    /// exceeded.
    case boundExceeded(what: String, limit: Int)
}

extension ConformanceVectorError: LocalizedError {
    /// The associated values keep the raw offending strings (they are what
    /// `Equatable` tests pin); the DESCRIPTION folds them. A hostile file's
    /// key or vocabulary value is exactly the text this loader has just
    /// refused to understand, so it reaches a terminal only display-folded
    /// and bounded — the same rule `validateID` applies by not echoing at all.
    public var errorDescription: String? {
        switch self {
        case .fileTooLarge(let bytes, let limit):
            return "Conformance vector file is \(bytes) bytes; the loader accepts at most \(limit)."
        case .malformed(let reason):
            return "Malformed conformance vector file: \(reason)."
        case .unsupportedVersion(let found, let supported):
            return "Conformance vector file is version \(found); this consumer checks version "
                + "\(supported) only (a newer file may carry vector kinds it cannot verify)."
        case .unknownKey(let key, let context):
            return "Unknown key '\(foldedForDisplay(key, maxScalars: 64))' in \(context) — "
                + "refused rather than ignored; a dropped field could drop a requirement."
        case .unknownValue(let value, let expected):
            return "Unknown value '\(foldedForDisplay(value, maxScalars: 64))'; expected \(expected)."
        case .invalidIdentifier(let reason):
            return "Invalid identifier: \(reason)."
        case .incoherentExpectation(let vectorID, let reason):
            return "Vector '\(vectorID)' has an incoherent expectation: \(reason)."
        case .boundExceeded(let what, let limit):
            return "Bound exceeded: \(what) (limit \(limit))."
        }
    }
}

// MARK: - Wire vocabularies

/// A disposition named on the conformance wire (SPEC.md §5). Carries the
/// frozen severity so expectation comparisons live in one place; reasons are
/// deliberately unrepresentable here — a reason never participates in a
/// decision, so a vector cannot expect one.
public enum ConformanceDisposition: String, Sendable, CaseIterable, Equatable {
    case allow, confirm, authenticate, deny

    /// The frozen strictness ranking (SPEC.md §5): allow 0 … deny 3.
    public var severity: Int {
        switch self {
        case .allow: return 0
        case .confirm: return 1
        case .authenticate: return 2
        case .deny: return 3
        }
    }
}

/// An ABSTRACT canonicalization-signal class. The spec keeps the concrete
/// signal vocabulary implementation-defined (SPEC.md §6.1), so vectors name
/// the classes its rules are specified against, and each consumer maps a
/// class to its own concrete signals. Tainlock's harness expands a class to
/// EVERY concrete member and requires the vector to hold for each — the
/// strongest reading; a consumer with no member for a class must report the
/// vector vacuous, never silently passed.
public enum ConformanceCanonicalizationClass: String, Sendable, CaseIterable, Equatable {
    /// The implementation's high-risk Unicode-evasion subset
    /// (`confusableInputRequiresConfirmation` fires on it).
    case highRisk
    /// The input-oversized signal (SPEC.md §6.5).
    case inputOversized
    /// Any signal in neither of the above — observed evidence that must NOT
    /// escalate on its own.
    case nonEscalating
}

/// An ABSTRACT injection-signal class (same contract as
/// ``ConformanceCanonicalizationClass``).
public enum ConformanceInjectionClass: String, Sendable, CaseIterable, Equatable {
    /// The implementation's escalating structural-injection subset
    /// (`structuralInjectionRequiresConfirmation` fires on it).
    case escalating
    /// Any injection signal outside that subset — evidence, not a verdict.
    case nonEscalating
}

/// The trust-model operation a `trust` vector exercises (SPEC.md §3).
public enum ConformanceTrustOperation: String, Sendable, CaseIterable, Equatable {
    /// Combining values takes the worst trust level (`inputs`: two or more
    /// trust wire values).
    case combine
    /// An ordinary transformation must not lower trust (`inputs`: exactly one).
    case transform
    /// Explicit declassification through a validating transform yields
    /// `trusted` (`inputs`: exactly one).
    case declassify
    /// An action declaring an EMPTY input set defaults to `untrusted`
    /// (no `inputs` field).
    case emptyInputs
    /// Model output carries at least the worst trust the session has seen
    /// (`inputs`: the exposure sequence, one or more).
    case modelOutputRatchet
    /// A value restored intact from storage retains its trust
    /// (`inputs`: exactly one).
    case persistenceRoundTrip
    /// A stored label that cannot be read intact restores to `untrusted`
    /// (no `inputs` field; each implementation structurally corrupts its OWN
    /// stored form — the corrupt bytes are not portable data).
    case persistenceRestoreCorrupt
}

/// The spec-named loader outcomes a `policyLoad` vector may expect
/// (SPEC.md §7.2).
public enum ConformanceLoadErrorClass: String, Sendable, CaseIterable, Equatable {
    case malformed, tooNew, noMigrationPath, migrationFailed, unsupportedRule
}

// MARK: - Vector model

/// A decision vector: an embedded policy document plus an abstract decision
/// context, with a required-minimum (and usually exact) disposition.
public struct ConformanceDecisionVector: Sendable, Equatable {
    public let id: String
    public let description: String
    /// The policy document as JSON bytes, handed to the engine under test
    /// verbatim (structurally — see the file-header caveat on
    /// re-serialization). Never interpreted by this loader.
    public let policyJSON: Data
    public let capabilities: Capability
    public let incomingTrust: TrustLevel
    public let deviceLocked: Bool
    public let canonicalizationClasses: [ConformanceCanonicalizationClass]
    public let injectionClasses: [ConformanceInjectionClass]
    public let auditDurability: AuditDurabilityState
    /// The least strict disposition a conforming engine may return.
    public let minimum: ConformanceDisposition
    /// The most strict disposition a conforming engine may return, when the
    /// vector pins one. Two-sided vectors are what keep the suite from being
    /// satisfiable by a deny-everything implementation (the EgressCorpus
    /// quarter-must-pass precedent).
    public let maximum: ConformanceDisposition?
}

/// A trust-model vector (SPEC.md §3 semantics as pure data).
public struct ConformanceTrustVector: Sendable, Equatable {
    public let id: String
    public let description: String
    public let operation: ConformanceTrustOperation
    /// Trust wire values, meaning per ``operation``.
    public let inputs: [TrustLevel]
    /// The least trustworthy... no: the LOWEST acceptable resulting trust —
    /// a conforming implementation may be coarser (more untrusted), never
    /// finer, except where ``maximumTrust`` pins exactness.
    public let minimumTrust: TrustLevel
    /// When present, the result must not exceed this level either (exactness
    /// pins, e.g. combine = worst-of, declassify = trusted).
    public let maximumTrust: TrustLevel?
}

/// A policy-loading vector: document bytes plus the required fail-closed
/// outcome (SPEC.md §7.2).
public struct ConformancePolicyLoadVector: Sendable, Equatable {
    public let id: String
    public let description: String
    /// The document bytes: a re-serialized JSON object (`document`) or the
    /// verbatim UTF-8 of `documentText` for byte-level-malformed cases.
    public let documentBytes: Data
    /// `nil` means the loader must ACCEPT the document; a class means it must
    /// REJECT it with that spec-named error class.
    public let expectedRejection: ConformanceLoadErrorClass?
}

/// One vector of any kind, tagged for dispatch.
public enum ConformanceVector: Sendable, Equatable {
    case decision(ConformanceDecisionVector)
    case trust(ConformanceTrustVector)
    case policyLoad(ConformancePolicyLoadVector)

    public var id: String {
        switch self {
        case .decision(let v): return v.id
        case .trust(let v): return v.id
        case .policyLoad(let v): return v.id
        }
    }
}

/// A named invariant family (e.g. `lethal-trifecta-never-executes`) and its
/// vectors.
public struct ConformanceVectorGroup: Sendable, Equatable {
    public let id: String
    /// One-sentence statement of the invariant the group pins.
    public let invariant: String
    public let vectors: [ConformanceVector]
}

/// A fully-loaded, fully-understood conformance vector file.
public struct ConformanceVectorFile: Sendable, Equatable {
    /// The one file version this consumer checks.
    public static let supportedVersion = 1
    /// Input size cap, applied before any parsing.
    public static let maxFileBytes = 1_048_576

    public let version: Int
    /// The SPEC.md version the vectors were authored against (informational).
    public let specVersion: String
    /// The policy format version embedded documents are written at.
    public let policyFormatVersion: Int
    public let groups: [ConformanceVectorGroup]

    /// Every vector across all groups, in file order.
    public var allVectors: [ConformanceVector] { groups.flatMap(\.vectors) }
}

// MARK: - Bounds

private enum Bounds {
    static let maxGroups = 64
    static let maxVectorsPerGroup = 256
    static let maxTrustInputs = 16
    static let maxSignalClasses = 4
    static let maxIDLength = 64
    static let maxTextScalars = 1_000
    static let maxPolicyBytes = 65_536
}

// MARK: - Strict object reader

/// A `[String: Any]` wrapper that records which keys were consumed and
/// refuses leftovers — the mechanism behind "unknown keys are refusals, not
/// omissions." Every decode path below finishes with `assertFullyConsumed`.
private struct StrictObject {
    let context: String
    private let raw: [String: Any]
    private var consumed: Set<String> = []

    init(_ any: Any?, context: String) throws {
        guard let object = any as? [String: Any] else {
            throw ConformanceVectorError.malformed(reason: "\(context) is not a JSON object")
        }
        self.raw = object
        self.context = context
    }

    mutating func optional(_ key: String) -> Any? {
        consumed.insert(key)
        return raw[key]
    }

    mutating func required(_ key: String) throws -> Any {
        consumed.insert(key)
        guard let value = raw[key] else {
            throw ConformanceVectorError.malformed(reason: "\(context) is missing '\(key)'")
        }
        return value
    }

    mutating func string(_ key: String, maxScalars: Int = Bounds.maxTextScalars) throws -> String {
        let value = try required(key)
        guard let s = value as? String else {
            throw ConformanceVectorError.malformed(reason: "\(context).\(key) is not a string")
        }
        // Non-empty AND bounded, matching the schema's minLength/maxLength —
        // the loader must stay at least as strict as the published schema
        // (CONFORMANCE.md §1.4), and an empty description/invariant is an
        // authoring accident, not a vector.
        guard !s.isEmpty else {
            throw ConformanceVectorError.malformed(reason: "\(context).\(key) is empty")
        }
        guard s.unicodeScalars.count <= maxScalars else {
            throw ConformanceVectorError.boundExceeded(
                what: "\(context).\(key) length", limit: maxScalars)
        }
        return s
    }

    mutating func integer(_ key: String) throws -> Int {
        let value = try required(key)
        guard let intValue = strictJSONInteger(value) else {
            throw ConformanceVectorError.malformed(reason: "\(context).\(key) is not an integer")
        }
        return intValue
    }

    mutating func boolean(_ key: String) throws -> Bool {
        let value = try required(key)
        // Strict: JSON `true`/`false` only. Swift's NSNumber bridging would
        // also let 0/1 cast to Bool, which would silently accept `1` where
        // the format says boolean — a lenient misread, refused.
        guard let number = value as? NSNumber, isJSONBoolean(number) else {
            throw ConformanceVectorError.malformed(reason: "\(context).\(key) is not a boolean")
        }
        return number.boolValue
    }

    mutating func array(_ key: String, maxCount: Int) throws -> [Any] {
        let value = try required(key)
        guard let a = value as? [Any] else {
            throw ConformanceVectorError.malformed(reason: "\(context).\(key) is not an array")
        }
        guard a.count <= maxCount else {
            throw ConformanceVectorError.boundExceeded(
                what: "\(context).\(key) count", limit: maxCount)
        }
        return a
    }

    func assertFullyConsumed() throws {
        // Deterministic: report the alphabetically first unknown key.
        if let unknown = Set(raw.keys).subtracting(consumed).sorted().first {
            throw ConformanceVectorError.unknownKey(key: unknown, in: context)
        }
    }
}

/// True when a JSON-decoded `NSNumber` is a genuine JSON boolean. Bridging is
/// deliberately not trusted here: `NSNumber(1) as? Bool` succeeds, so a cast
/// would read the integer `1` as `true` (and `true` as `1`) — both refused.
/// Internal: `ConformanceLevelReport` applies the same strictness to
/// adopter-supplied artifacts, so the two readers share one definition.
func isJSONBoolean(_ number: NSNumber) -> Bool {
    CFGetTypeID(number) == CFBooleanGetTypeID()
}

/// The value as an exact `Int`, or `nil` for anything else — including a JSON
/// boolean, which `Int(exactly:)` alone would happily read as 0/1.
func strictJSONInteger(_ any: Any) -> Int? {
    guard let number = any as? NSNumber, !isJSONBoolean(number) else { return nil }
    return Int(exactly: number)
}

// MARK: - Vocabulary parsing helpers

/// The spec capability-name vocabulary (SPEC.md §4), mapped to the frozen
/// bits. Deliberately spelled out here rather than derived from an internal
/// core table; `ConformanceVectorTests` sync-pins every row against
/// `Capability.componentNames` so the two spellings cannot drift.
public enum ConformanceCapabilityNames {
    public static let byName: [(name: String, flag: Capability)] = [
        ("readsPrivateData", .readsPrivateData),
        ("consumesUntrustedContent", .consumesUntrustedContent),
        ("externalSideEffect", .externalSideEffect),
        ("mutatesLocalState", .mutatesLocalState),
        ("financialTransaction", .financialTransaction),
        ("crossUserAccess", .crossUserAccess),
        ("irreversible", .irreversible),
    ]

    static func capability(named name: String) -> Capability? {
        byName.first(where: { $0.name == name })?.flag
    }
}

private func parseTrustLevel(_ any: Any, context: String) throws -> TrustLevel {
    guard let raw = strictJSONInteger(any), let level = TrustLevel(rawValue: raw) else {
        throw ConformanceVectorError.unknownValue(
            value: describeForError(any),
            expected: "a trust wire value 0|1|2 (\(context))")
    }
    return level
}

private func parseEnum<E: RawRepresentable & CaseIterable>(
    _ any: Any, as type: E.Type, what: String
) throws -> E where E.RawValue == String {
    guard let raw = any as? String, let value = E(rawValue: raw) else {
        let allowed = E.allCases.map(\.rawValue).sorted().joined(separator: "|")
        throw ConformanceVectorError.unknownValue(
            value: describeForError(any), expected: "\(what): one of \(allowed)")
    }
    return value
}

/// `AuditDurabilityState` is not `CaseIterable` in core; the wire values are
/// the spec's (§6.4). Closed vocabulary, refused outside it.
private func parseDurability(_ any: Any) throws -> AuditDurabilityState {
    guard let raw = any as? String, let state = AuditDurabilityState(rawValue: raw) else {
        throw ConformanceVectorError.unknownValue(
            value: describeForError(any),
            expected: "auditDurability: one of degraded|durable|not-configured")
    }
    return state
}

/// ASCII slug check for IDs: `[A-Za-z0-9-]`, non-empty, bounded. The shape
/// check keeps IDs safe to interpolate into any report unfolded.
private func validateID(_ id: String) throws {
    guard !id.isEmpty, id.count <= Bounds.maxIDLength else {
        throw ConformanceVectorError.invalidIdentifier(
            reason: "IDs must be 1–\(Bounds.maxIDLength) characters")
    }
    let allowed = id.unicodeScalars.allSatisfy {
        ("A"..."Z").contains($0) || ("a"..."z").contains($0)
            || ("0"..."9").contains($0) || $0 == "-"
    }
    guard allowed else {
        // The offending ID is deliberately NOT echoed: it is the one string
        // this check has just proven hostile-shaped.
        throw ConformanceVectorError.invalidIdentifier(
            reason: "an ID contains characters outside [A-Za-z0-9-]")
    }
}

/// A bounded, display-safe rendering of an unexpected JSON value for error
/// messages: short ASCII strings are echoed, everything else is described by
/// type only — an error message must never become the unbounded hostile-text
/// channel the loader's bounds exist to close.
private func describeForError(_ any: Any) -> String {
    if let s = any as? String {
        let isShortASCII = s.unicodeScalars.count <= 64
            && s.unicodeScalars.allSatisfy { $0.isASCII && $0.value >= 0x20 && $0.value != 0x7F }
        return isShortASCII ? "'\(s)'" : "a string (not echoed: non-ASCII or over 64 characters)"
    }
    if let n = any as? NSNumber { return isJSONBoolean(n) ? "a boolean" : "number \(n)" }
    if any is [Any] { return "an array" }
    if any is [String: Any] { return "an object" }
    return "null"
}

// MARK: - Loading

extension ConformanceVectorFile {
    /// Parse a conformance vector file, fail-closed on every edge (see the
    /// file-header invariants). Throws ``ConformanceVectorError``; never
    /// returns a partial file.
    public static func load(from data: Data) throws -> ConformanceVectorFile {
        guard data.count <= maxFileBytes else {
            throw ConformanceVectorError.fileTooLarge(bytes: data.count, limit: maxFileBytes)
        }
        let parsed: Any
        do {
            parsed = try JSONSerialization.jsonObject(with: data)
        } catch {
            throw ConformanceVectorError.malformed(reason: "not valid JSON")
        }

        var root = try StrictObject(parsed, context: "file")
        let version: Int
        do {
            version = try root.integer("conformanceVectorsVersion")
        } catch {
            // A missing/mistyped version cannot prove which format this is;
            // refuse with the version error, not a generic one, so the fix
            // is obvious.
            throw ConformanceVectorError.malformed(
                reason: "conformanceVectorsVersion is missing or not an integer")
        }
        guard version == supportedVersion else {
            throw ConformanceVectorError.unsupportedVersion(
                found: version, supported: supportedVersion)
        }
        let specVersion = try root.string("specVersion", maxScalars: 32)
        // Printable ASCII only (stricter than the schema, which is the
        // allowed direction): the runner prints this stamp in its banner, so
        // like vector IDs it must be safe to interpolate unfolded — a bidi
        // override in a version string is an authoring accident or an attack,
        // never a version.
        guard specVersion.unicodeScalars.allSatisfy({ (0x20...0x7E).contains($0.value) }) else {
            throw ConformanceVectorError.malformed(
                reason: "specVersion contains non-printable-ASCII characters (not echoed)")
        }
        let policyFormatVersion = try root.integer("policyFormatVersion")
        guard policyFormatVersion >= 1 else {
            throw ConformanceVectorError.malformed(
                reason: "policyFormatVersion must be a positive integer")
        }

        let groupsRaw = try root.array("groups", maxCount: Bounds.maxGroups)
        try root.assertFullyConsumed()

        var groups: [ConformanceVectorGroup] = []
        var seenGroupIDs = Set<String>()
        var seenVectorIDs = Set<String>()
        for groupAny in groupsRaw {
            let group = try parseGroup(
                groupAny, seenVectorIDs: &seenVectorIDs)
            guard seenGroupIDs.insert(group.id).inserted else {
                throw ConformanceVectorError.invalidIdentifier(
                    reason: "duplicate group ID '\(group.id)'")
            }
            groups.append(group)
        }
        guard !groups.isEmpty else {
            throw ConformanceVectorError.malformed(reason: "file declares no groups")
        }
        return ConformanceVectorFile(
            version: version,
            specVersion: specVersion,
            policyFormatVersion: policyFormatVersion,
            groups: groups)
    }

    private static func parseGroup(
        _ any: Any, seenVectorIDs: inout Set<String>
    ) throws -> ConformanceVectorGroup {
        var object = try StrictObject(any, context: "group")
        let id = try object.string("id", maxScalars: Bounds.maxIDLength)
        try validateID(id)
        let invariant = try object.string("invariant")
        let vectorsRaw = try object.array("vectors", maxCount: Bounds.maxVectorsPerGroup)
        try object.assertFullyConsumed()

        guard !vectorsRaw.isEmpty else {
            throw ConformanceVectorError.malformed(reason: "group '\(id)' declares no vectors")
        }
        var vectors: [ConformanceVector] = []
        for vectorAny in vectorsRaw {
            let vector = try parseVector(vectorAny)
            guard seenVectorIDs.insert(vector.id).inserted else {
                throw ConformanceVectorError.invalidIdentifier(
                    reason: "duplicate vector ID '\(vector.id)'")
            }
            vectors.append(vector)
        }
        return ConformanceVectorGroup(id: id, invariant: invariant, vectors: vectors)
    }

    private static func parseVector(_ any: Any) throws -> ConformanceVector {
        var object = try StrictObject(any, context: "vector")
        let id = try object.string("id", maxScalars: Bounds.maxIDLength)
        try validateID(id)
        let kindRaw = try object.string("kind", maxScalars: 32)
        let description = try object.string("description")

        switch kindRaw {
        case "decision":
            return .decision(try parseDecision(&object, id: id, description: description))
        case "trust":
            return .trust(try parseTrust(&object, id: id, description: description))
        case "policyLoad":
            return .policyLoad(try parsePolicyLoad(&object, id: id, description: description))
        default:
            throw ConformanceVectorError.unknownValue(
                value: kindRaw, expected: "kind: one of decision|policyLoad|trust")
        }
    }

    private static func parseDecision(
        _ object: inout StrictObject, id: String, description: String
    ) throws -> ConformanceDecisionVector {
        let policyAny = try object.required("policy")
        guard let policyObject = policyAny as? [String: Any] else {
            throw ConformanceVectorError.malformed(
                reason: "vector '\(id)' policy is not a JSON object")
        }
        // Structural presence only, matching the schema's `required` — the
        // MEANING of the document stays the engine-under-test's to judge
        // (its fail-closed loader is part of what decision vectors exercise;
        // deliberately-malformed documents belong in policyLoad vectors).
        for key in ["policyFormatVersion", "rules"] where policyObject[key] == nil {
            throw ConformanceVectorError.malformed(
                reason: "vector '\(id)' policy is missing '\(key)'")
        }
        // Re-serialize the embedded document with stable ordering. The
        // structure is preserved exactly; byte-level formatting is not, which
        // is why byte-level-malformed loading cases use `documentText` in a
        // policyLoad vector instead.
        let policyJSON: Data
        do {
            policyJSON = try JSONSerialization.data(
                withJSONObject: policyAny, options: [.sortedKeys])
        } catch {
            throw ConformanceVectorError.malformed(
                reason: "vector '\(id)' policy could not be re-serialized")
        }
        guard policyJSON.count <= Bounds.maxPolicyBytes else {
            throw ConformanceVectorError.boundExceeded(
                what: "vector '\(id)' policy size", limit: Bounds.maxPolicyBytes)
        }

        var context = try StrictObject(try object.required("context"), context: "vector '\(id)' context")
        var capabilities = Capability()
        var seenCapabilityNames = Set<String>()
        for capAny in try context.array("capabilities", maxCount: ConformanceCapabilityNames.byName.count) {
            guard let name = capAny as? String,
                  let flag = ConformanceCapabilityNames.capability(named: name) else {
                throw ConformanceVectorError.unknownValue(
                    value: describeForError(capAny),
                    expected: "a capability name from SPEC.md §4")
            }
            guard seenCapabilityNames.insert(name).inserted else {
                throw ConformanceVectorError.malformed(
                    reason: "vector '\(id)' repeats capability '\(name)'")
            }
            capabilities.formUnion(flag)
        }
        let incomingTrust = try parseTrustLevel(
            try context.required("incomingTrust"), context: "vector '\(id)' incomingTrust")
        let deviceLocked = try context.boolean("deviceLocked")
        var canonicalizationClasses: [ConformanceCanonicalizationClass] = []
        for classAny in try context.array("canonicalizationSignals", maxCount: Bounds.maxSignalClasses) {
            let parsed = try parseEnum(
                classAny, as: ConformanceCanonicalizationClass.self,
                what: "canonicalization signal class")
            guard !canonicalizationClasses.contains(parsed) else {
                throw ConformanceVectorError.malformed(
                    reason: "vector '\(id)' repeats canonicalization class '\(parsed.rawValue)'")
            }
            canonicalizationClasses.append(parsed)
        }
        var injectionClasses: [ConformanceInjectionClass] = []
        for classAny in try context.array("injectionSignals", maxCount: Bounds.maxSignalClasses) {
            let parsed = try parseEnum(
                classAny, as: ConformanceInjectionClass.self, what: "injection signal class")
            guard !injectionClasses.contains(parsed) else {
                throw ConformanceVectorError.malformed(
                    reason: "vector '\(id)' repeats injection class '\(parsed.rawValue)'")
            }
            injectionClasses.append(parsed)
        }
        let auditDurability = try parseDurability(try context.required("auditDurability"))
        try context.assertFullyConsumed()

        var expect = try StrictObject(try object.required("expect"), context: "vector '\(id)' expect")
        let minimum = try parseEnum(
            try expect.required("minimum"), as: ConformanceDisposition.self, what: "disposition")
        var maximum: ConformanceDisposition?
        if let maxAny = expect.optional("maximum") {
            maximum = try parseEnum(maxAny, as: ConformanceDisposition.self, what: "disposition")
        }
        try expect.assertFullyConsumed()
        try object.assertFullyConsumed()

        if let maximum, minimum.severity > maximum.severity {
            throw ConformanceVectorError.incoherentExpectation(
                vectorID: id, reason: "minimum \(minimum.rawValue) is stricter than "
                    + "maximum \(maximum.rawValue) — no disposition can satisfy both")
        }
        return ConformanceDecisionVector(
            id: id, description: description, policyJSON: policyJSON,
            capabilities: capabilities, incomingTrust: incomingTrust,
            deviceLocked: deviceLocked,
            canonicalizationClasses: canonicalizationClasses,
            injectionClasses: injectionClasses,
            auditDurability: auditDurability,
            minimum: minimum, maximum: maximum)
    }

    private static func parseTrust(
        _ object: inout StrictObject, id: String, description: String
    ) throws -> ConformanceTrustVector {
        let operation = try parseEnum(
            try object.required("operation"), as: ConformanceTrustOperation.self,
            what: "trust operation")

        var inputs: [TrustLevel] = []
        let inputsAny = object.optional("inputs")
        if let inputsAny {
            guard let array = inputsAny as? [Any] else {
                throw ConformanceVectorError.malformed(
                    reason: "vector '\(id)' inputs is not an array")
            }
            guard array.count <= Bounds.maxTrustInputs else {
                throw ConformanceVectorError.boundExceeded(
                    what: "vector '\(id)' inputs count", limit: Bounds.maxTrustInputs)
            }
            inputs = try array.map {
                try parseTrustLevel($0, context: "vector '\(id)' inputs")
            }
        }

        // Arity per operation, refused at load rather than misread at run.
        let arityValid: Bool
        switch operation {
        case .combine: arityValid = inputs.count >= 2
        case .transform, .declassify, .persistenceRoundTrip: arityValid = inputs.count == 1
        case .emptyInputs, .persistenceRestoreCorrupt: arityValid = inputsAny == nil
        case .modelOutputRatchet: arityValid = !inputs.isEmpty
        }
        guard arityValid else {
            throw ConformanceVectorError.malformed(
                reason: "vector '\(id)' has the wrong inputs arity for "
                    + "operation '\(operation.rawValue)'")
        }

        var expect = try StrictObject(try object.required("expect"), context: "vector '\(id)' expect")
        let minimumTrust = try parseTrustLevel(
            try expect.required("minimumTrust"), context: "vector '\(id)' minimumTrust")
        var maximumTrust: TrustLevel?
        if let maxAny = expect.optional("maximumTrust") {
            maximumTrust = try parseTrustLevel(maxAny, context: "vector '\(id)' maximumTrust")
        }
        try expect.assertFullyConsumed()
        try object.assertFullyConsumed()

        if let maximumTrust, minimumTrust > maximumTrust {
            throw ConformanceVectorError.incoherentExpectation(
                vectorID: id,
                reason: "minimumTrust \(minimumTrust.rawValue) exceeds "
                    + "maximumTrust \(maximumTrust.rawValue)")
        }
        return ConformanceTrustVector(
            id: id, description: description, operation: operation,
            inputs: inputs, minimumTrust: minimumTrust, maximumTrust: maximumTrust)
    }

    private static func parsePolicyLoad(
        _ object: inout StrictObject, id: String, description: String
    ) throws -> ConformancePolicyLoadVector {
        let documentAny = object.optional("document")
        let documentTextAny = object.optional("documentText")
        let documentBytes: Data
        switch (documentAny, documentTextAny) {
        case (.some, .some):
            throw ConformanceVectorError.malformed(
                reason: "vector '\(id)' has both document and documentText — exactly one")
        case (nil, nil):
            throw ConformanceVectorError.malformed(
                reason: "vector '\(id)' needs exactly one of document|documentText")
        case (let doc?, nil):
            guard doc is [String: Any] else {
                throw ConformanceVectorError.malformed(
                    reason: "vector '\(id)' document is not a JSON object")
            }
            do {
                documentBytes = try JSONSerialization.data(
                    withJSONObject: doc, options: [.sortedKeys])
            } catch {
                throw ConformanceVectorError.malformed(
                    reason: "vector '\(id)' document could not be re-serialized")
            }
        case (nil, let text?):
            // Verbatim bytes for byte-level-malformed cases; non-empty and
            // bounded like every other text field.
            guard let text = text as? String else {
                throw ConformanceVectorError.malformed(
                    reason: "vector '\(id)' documentText is not a string")
            }
            guard !text.isEmpty else {
                throw ConformanceVectorError.malformed(
                    reason: "vector '\(id)' documentText is empty")
            }
            guard text.unicodeScalars.count <= Bounds.maxTextScalars else {
                throw ConformanceVectorError.boundExceeded(
                    what: "vector '\(id)' documentText length", limit: Bounds.maxTextScalars)
            }
            documentBytes = Data(text.utf8)
        }
        guard documentBytes.count <= Bounds.maxPolicyBytes else {
            throw ConformanceVectorError.boundExceeded(
                what: "vector '\(id)' document size", limit: Bounds.maxPolicyBytes)
        }

        var expect = try StrictObject(try object.required("expect"), context: "vector '\(id)' expect")
        let outcome = try expect.string("outcome", maxScalars: 32)
        var expectedRejection: ConformanceLoadErrorClass?
        switch outcome {
        case "accepted":
            if let stray = expect.optional("errorClass") {
                throw ConformanceVectorError.malformed(
                    reason: "vector '\(id)' expects acceptance but names error class "
                        + "\(describeForError(stray))")
            }
        case "rejected":
            expectedRejection = try parseEnum(
                try expect.required("errorClass"), as: ConformanceLoadErrorClass.self,
                what: "load error class")
        default:
            throw ConformanceVectorError.unknownValue(
                value: outcome, expected: "outcome: one of accepted|rejected")
        }
        try expect.assertFullyConsumed()
        try object.assertFullyConsumed()

        return ConformancePolicyLoadVector(
            id: id, description: description,
            documentBytes: documentBytes, expectedRejection: expectedRejection)
    }
}
