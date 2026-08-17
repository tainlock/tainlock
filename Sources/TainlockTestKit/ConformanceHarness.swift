// SPDX-License-Identifier: Apache-2.0
//
//  ConformanceHarness.swift
//  TainlockTestKit
//
//  Replays a loaded conformance vector file (ConformanceVectors.swift)
//  against an implementation and reports every violation. For Tainlock this
//  is how "we conform to our own spec" becomes a measured statement: the
//  default ``ConformanceDecisionEngine/tainlock`` engine is the REAL
//  `PolicyDocument.load` + `compiled().decide` path, and the trust-model
//  vectors run against the real `Tainted` / `PersistedTaint` /
//  `ModelSessionTaint` / `Tainlock.explain` seams — never a reimplementation
//  of their semantics.
//
//  HARNESS INVARIANTS (tested in ConformanceVectorTests):
//   • Severity-only comparison: a disposition's `reason` never participates
//     in a verdict (SPEC.md §5) — the harness compares `severity` and
//     nothing else.
//   • Abstract classes expand to EVERY concrete member: a decision vector
//     naming `highRisk` runs once per member of
//     `CanonicalizationSignal.highRisk` (cartesian across classes), and must
//     hold for each. A class with no concrete member makes the vector
//     VACUOUS — counted and named in the report, never silently passed.
//   • Fail-visible: an engine that throws on a decision vector fails that
//     vector; totals always add up (`vectorsRun == failures-or-passes +
//     vacuous`).
//   • Deterministic: same file + same engine → byte-identical report.
//
//  What a clean run does NOT claim: vectors exercise the pure decision fold,
//  the fail-closed policy loader, and the trust-model operations. They do
//  not exercise gate-level behavior — checkpoints, budgets, egress
//  screening, audit durability commits, or the gate's mandatory
//  oversized-input floor (SPEC.md §6.5), which lives in `guardAction` and is
//  covered by the gate's own tests. CONFORMANCE.md states this scope.
//

import Foundation
import Tainlock

// MARK: - Engine seam

/// The outcome an engine's policy loader reported for a `policyLoad` vector.
public enum ConformanceLoadOutcome: Sendable, Equatable {
    case accepted
    case rejected(ConformanceLoadErrorClass)
    /// The loader failed in a way that maps to no spec-named class — always
    /// a vector failure (a conforming loader's refusals are classified).
    case unclassified(String)
}

/// The implementation under test, as two pure functions. The default is
/// Tainlock's real engine; tests inject deliberately broken engines to prove
/// the vectors can fail (an oracle nobody has watched fire is a claim).
public struct ConformanceDecisionEngine: Sendable {
    /// Load a policy document from bytes and decide the given context.
    public let decide: @Sendable (Data, PolicyContext) throws -> Disposition
    /// Load a policy document from bytes, classifying any refusal.
    public let loadPolicy: @Sendable (Data) -> ConformanceLoadOutcome

    public init(
        decide: @escaping @Sendable (Data, PolicyContext) throws -> Disposition,
        loadPolicy: @escaping @Sendable (Data) -> ConformanceLoadOutcome
    ) {
        self.decide = decide
        self.loadPolicy = loadPolicy
    }

    /// Tainlock's real engine: `PolicyDocument.load(from:)` then
    /// `compiled().decide(_:)`, with load refusals classified by the
    /// `PolicyFormatError` case that raised them.
    public static let tainlock = ConformanceDecisionEngine(
        decide: { bytes, context in
            try PolicyDocument.load(from: bytes).compiled().decide(context)
        },
        loadPolicy: { bytes in
            do {
                _ = try PolicyDocument.load(from: bytes)
                return .accepted
            } catch let error as PolicyFormatError {
                switch error {
                case .malformed: return .rejected(.malformed)
                case .tooNew: return .rejected(.tooNew)
                case .noMigrationPath: return .rejected(.noMigrationPath)
                case .migrationFailed: return .rejected(.migrationFailed)
                case .unsupportedRule: return .rejected(.unsupportedRule)
                case .unsupportedFormatVersion:
                    // Raised only by DIRECT decodes; `load(from:)` routes
                    // version handling itself. Reaching it here would mean
                    // the loader changed shape — surface it, don't map it.
                    return .unclassified("unsupportedFormatVersion")
                }
            } catch {
                return .unclassified(String(describing: type(of: error)))
            }
        })
}

// MARK: - Report

/// The result of replaying a vector file. Failures carry the group and
/// vector IDs so a violation names the invariant family it broke.
public struct ConformanceRunReport: Sendable, Equatable {
    public struct Failure: Sendable, Equatable {
        public let groupID: String
        public let vectorID: String
        /// What went wrong, including the concrete signal expansion when one
        /// was in play. Built from vector data and engine labels only.
        public let detail: String
    }

    /// Vectors evaluated (vacuous ones included).
    public let vectorsRun: Int
    /// Individual engine consultations (signal-class expansion multiplies).
    public let expansionsRun: Int
    public let failures: [Failure]
    /// Vectors that could not be exercised because an abstract signal class
    /// had no concrete member in this implementation. Named, never silently
    /// passed; Tainlock's own suite requires this list to be empty.
    public let vacuousVectorIDs: [String]

    /// True when nothing failed. A run with vacuous vectors can still
    /// "pass" — callers claiming full conformance must ALSO check
    /// ``vacuousVectorIDs`` is empty, and Tainlock's suite does.
    public var passed: Bool { failures.isEmpty }

    /// The distinct group IDs that had at least one failure, sorted.
    public var failedGroupIDs: [String] {
        Set(failures.map(\.groupID)).sorted()
    }
}

// MARK: - Harness

/// Replays conformance vectors against an engine. See the file header for
/// the invariants and for what a clean run does not claim.
public struct ConformanceHarness: Sendable {
    public let engine: ConformanceDecisionEngine

    public init(engine: ConformanceDecisionEngine = .tainlock) {
        self.engine = engine
    }

    /// Run every vector in the file. `async` because the model-output
    /// ratchet vectors consult the real `ModelSessionTaint` actor.
    public func run(_ file: ConformanceVectorFile) async -> ConformanceRunReport {
        var failures: [ConformanceRunReport.Failure] = []
        var vacuous: [String] = []
        var vectorsRun = 0
        var expansionsRun = 0

        for group in file.groups {
            for vector in group.vectors {
                vectorsRun += 1
                switch vector {
                case .decision(let v):
                    let outcome = runDecision(v)
                    expansionsRun += outcome.expansions
                    if outcome.vacuous { vacuous.append(v.id) }
                    failures.append(contentsOf: outcome.details.map {
                        .init(groupID: group.id, vectorID: v.id, detail: $0)
                    })
                case .policyLoad(let v):
                    expansionsRun += 1
                    if let detail = runPolicyLoad(v) {
                        failures.append(.init(groupID: group.id, vectorID: v.id, detail: detail))
                    }
                case .trust(let v):
                    expansionsRun += 1
                    if let detail = await runTrust(v) {
                        failures.append(.init(groupID: group.id, vectorID: v.id, detail: detail))
                    }
                }
            }
        }
        return ConformanceRunReport(
            vectorsRun: vectorsRun,
            expansionsRun: expansionsRun,
            failures: failures,
            vacuousVectorIDs: vacuous)
    }

    // MARK: Decision vectors

    /// Tainlock's concrete members for each abstract class, in stable
    /// (rawValue-sorted) order. `nonEscalating` is derived by subtraction
    /// from `allCases`, so a signal added to the vocabulary later lands in a
    /// class automatically — in the non-escalating one unless it is added to
    /// the escalating set, which is the conservative default for the SUITE:
    /// a new escalating signal that kept a non-escalating classification here
    /// would FAIL the must-not-escalate vectors loudly rather than pass
    /// anything silently.
    public static func members(of clazz: ConformanceCanonicalizationClass) -> [CanonicalizationSignal] {
        switch clazz {
        case .highRisk:
            return CanonicalizationSignal.highRisk.sorted { $0.rawValue < $1.rawValue }
        case .inputOversized:
            return [.inputOversized]
        case .nonEscalating:
            return CanonicalizationSignal.allCases
                .filter { !CanonicalizationSignal.policyRelevant.contains($0) }
                .sorted { $0.rawValue < $1.rawValue }
        }
    }

    public static func members(of clazz: ConformanceInjectionClass) -> [InjectionSignal] {
        switch clazz {
        case .escalating:
            return InjectionSignal.escalating.sorted { $0.rawValue < $1.rawValue }
        case .nonEscalating:
            return InjectionSignal.allCases
                .filter { !InjectionSignal.escalating.contains($0) }
                .sorted { $0.rawValue < $1.rawValue }
        }
    }

    private struct DecisionOutcome {
        var expansions = 0
        var vacuous = false
        var details: [String] = []
    }

    private func runDecision(_ vector: ConformanceDecisionVector) -> DecisionOutcome {
        var outcome = DecisionOutcome()

        // Expand each named class to its concrete members; the vector must
        // hold for every combination (one member per named class).
        let canonicalChoices = vector.canonicalizationClasses.map(Self.members(of:))
        let injectionChoices = vector.injectionClasses.map(Self.members(of:))
        if canonicalChoices.contains(where: \.isEmpty)
            || injectionChoices.contains(where: \.isEmpty) {
            outcome.vacuous = true
            return outcome
        }

        for canonical in cartesian(canonicalChoices) {
            for injection in cartesian(injectionChoices) {
                outcome.expansions += 1
                let context = PolicyContext(
                    capabilities: vector.capabilities,
                    incomingTrust: vector.incomingTrust,
                    intentName: "conformance-\(vector.id)",
                    isDeviceLocked: vector.deviceLocked,
                    canonicalizationSignals: Set(canonical),
                    injectionSignals: Set(injection),
                    auditDurability: vector.auditDurability)
                let label = expansionLabel(canonical: canonical, injection: injection)
                do {
                    let disposition = try engine.decide(vector.policyJSON, context)
                    let severity = disposition.severity
                    if severity < vector.minimum.severity {
                        outcome.details.append(
                            "returned \(disposition.description) (severity \(severity)) — "
                                + "below the required minimum \(vector.minimum.rawValue)\(label)")
                    }
                    if let maximum = vector.maximum, severity > maximum.severity {
                        outcome.details.append(
                            "returned \(disposition.description) (severity \(severity)) — "
                                + "above the pinned maximum \(maximum.rawValue)\(label)")
                    }
                } catch {
                    outcome.details.append(
                        "engine threw \(String(describing: type(of: error))) on a decision "
                            + "vector — a decision must be total\(label)")
                }
            }
        }
        return outcome
    }

    private func expansionLabel(
        canonical: [CanonicalizationSignal], injection: [InjectionSignal]
    ) -> String {
        guard !canonical.isEmpty || !injection.isEmpty else { return "" }
        var parts: [String] = []
        if !canonical.isEmpty {
            parts.append("canonicalization: " + canonical.map(\.rawValue).joined(separator: "+"))
        }
        if !injection.isEmpty {
            parts.append("injection: " + injection.map(\.rawValue).joined(separator: "+"))
        }
        return " [expansion — " + parts.joined(separator: "; ") + "]"
    }

    /// All combinations picking one element from each list, in stable order.
    /// Bounded by construction: ≤ 4 classes per vector (loader bound) and
    /// single-digit members per class.
    private func cartesian<T>(_ choices: [[T]]) -> [[T]] {
        var combos: [[T]] = [[]]
        for choice in choices {
            combos = combos.flatMap { prefix in choice.map { prefix + [$0] } }
        }
        return combos
    }

    // MARK: Policy-load vectors

    private func runPolicyLoad(_ vector: ConformancePolicyLoadVector) -> String? {
        let outcome = engine.loadPolicy(vector.documentBytes)
        switch (vector.expectedRejection, outcome) {
        case (nil, .accepted):
            return nil
        case (nil, .rejected(let got)):
            return "loader rejected (\(got.rawValue)) a document the spec requires it to accept"
        case (nil, .unclassified(let label)):
            return "loader failed unclassified (\(label)) on a document it must accept"
        case (let expected?, .accepted):
            return "loader ACCEPTED a document the spec requires it to reject "
                + "(\(expected.rawValue)) — the fail-open direction"
        case (let expected?, .rejected(let got)):
            return expected == got ? nil
                : "loader rejected with \(got.rawValue); the spec names \(expected.rawValue)"
        case (let expected?, .unclassified(let label)):
            return "loader failed unclassified (\(label)); the spec names \(expected.rawValue)"
        }
    }

    // MARK: Trust vectors (real-API bindings)

    /// A minimal host for the `emptyInputs` binding: `Tainlock.explain` is
    /// read-only and never presents, so the checkpoint answers are inert
    /// (`false` — the refusing direction, should that ever change).
    private struct InertHost: TainlockHost {
        func requestConfirmation(summary: String) async -> Bool { false }
        func authenticate(reason: String) async -> Bool { false }
        var isDeviceLocked: Bool { false }
    }

    private func runTrust(_ vector: ConformanceTrustVector) async -> String? {
        let resultTrust: TrustLevel
        switch vector.operation {
        case .combine:
            // Fold through the real contagion API.
            var combined = Tainted("v0", trust: vector.inputs[0], origin: "conformance")
            for (index, level) in vector.inputs.dropFirst().enumerated() {
                let next = Tainted("v\(index + 1)", trust: level, origin: "conformance")
                combined = combined.combined(with: next) { a, _ in a }
            }
            resultTrust = combined.trust

        case .transform:
            resultTrust = Tainted("value", trust: vector.inputs[0], origin: "conformance")
                .map { $0 }.trust

        case .declassify:
            let input = Tainted("42", trust: vector.inputs[0], origin: "conformance")
            resultTrust = declassify(input, reason: "conformance vector", via: { Int($0) ?? 0 }).trust

        case .emptyInputs:
            // The gate's fail-closed reading of an empty input declaration,
            // through the read-only trace that provably mirrors it.
            let tainlock = Tainlock(host: InertHost())
            resultTrust = tainlock.explain(
                intent: "conformance-empty-inputs",
                capabilities: [.externalSideEffect],
                inputs: []).declaredTrust

        case .modelOutputRatchet:
            // Floor at `.trusted` so the measured exposure is what the
            // recorded inputs raised, not what the floor presupposed.
            let session = ModelSessionTaint(label: "conformance", floor: .trusted)
            for (index, level) in vector.inputs.enumerated() {
                await session.expose(
                    Tainted("input-\(index)", trust: level, origin: "conformance"))
            }
            resultTrust = await session.tagOutput("model output").trust

        case .persistenceRoundTrip:
            let input = Tainted("value", trust: vector.inputs[0], origin: "conformance")
            do {
                let encoded = try JSONEncoder().encode(PersistedTaint(input, store: "conformance"))
                let decoded = try JSONDecoder().decode(
                    PersistedTaint<String>.self, from: encoded)
                resultTrust = decoded.restored().trust
            } catch {
                return "persistence round-trip threw \(String(describing: type(of: error)))"
            }

        case .persistenceRestoreCorrupt:
            // Tainlock's structural corruption of ITS OWN stored form (the
            // format doc says each implementation mangles its own): a trust
            // label outside the vocabulary. The fail-closed decoder must
            // restore `.untrusted`.
            do {
                let intact = try JSONEncoder().encode(PersistedTaint(
                    Tainted("value", trust: .trusted, origin: "conformance"),
                    store: "conformance"))
                guard var object = try JSONSerialization.jsonObject(with: intact)
                        as? [String: Any] else {
                    return "could not stage the corrupt-envelope fixture"
                }
                object["trust"] = 99
                let corrupt = try JSONSerialization.data(withJSONObject: object)
                let decoded = try JSONDecoder().decode(PersistedTaint<String>.self, from: corrupt)
                resultTrust = decoded.restored().trust
            } catch {
                // The decoder degrading is conformant only as a REFUSAL-free
                // restore; Tainlock's decoder does not throw on label
                // anomalies, so a throw here is a harness-visible change.
                return "corrupt-envelope decode threw "
                    + "\(String(describing: type(of: error))) instead of restoring fail-closed"
            }
        }

        if resultTrust < vector.minimumTrust {
            return "resulted in trust \(resultTrust.rawValue) (\(resultTrust)) — below the "
                + "required minimum \(vector.minimumTrust.rawValue)"
        }
        if let maximum = vector.maximumTrust, resultTrust > maximum {
            return "resulted in trust \(resultTrust.rawValue) (\(resultTrust)) — above the "
                + "pinned maximum \(maximum.rawValue)"
        }
        return nil
    }
}
