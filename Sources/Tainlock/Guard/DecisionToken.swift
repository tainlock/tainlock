// SPDX-License-Identifier: Apache-2.0
//
//  DecisionToken.swift
//  Tainlock
//
//  Shrinks and instruments the in-process TOCTOU (time-of-check-to-time-of-
//  use) window between the gate's policy DECISION and the action's EXECUTION.
//  `guardAction` decides, then waits — possibly a long time — on a human
//  confirmation or Face ID, then runs the body. Anything the decision relied
//  on that lives in mutable state (parameters the body will re-read, a custom
//  rule's flag, the device lock, a pin registry) can change during that wait,
//  so without re-verification the gate can be made to authorize one action
//  and execute another.
//
//  The mechanism is deterministic, like everything on the security path: the
//  decision is computed over an immutable snapshot captured by value — the
//  generation vector of every registered ``DecisionDependency``, then a
//  SHA-256 digest of the bound inputs — sealed into a single-use token.
//  Before the side effect, execution re-validates the generation vector and
//  re-verifies the digest (plus the exact confirmed sheet, the policy on
//  fresh device state, and the budget), and re-runs all of it after the last
//  suspension point (the admission audit append) so no `await` separates the
//  final check from the body dispatch. Any divergence fails closed. No model
//  is consulted at any step.
//
//  HONEST LIMIT — read this before trusting it further than it goes: this is
//  DETECTION of intervening mutation with a fail-closed refusal, not
//  atomicity and not "TOCTOU-proof". In Swift's concurrency model every
//  `await` is a suspension point, so decision→execution can never be one
//  atomic step across a human checkpoint; what the gate guarantees is that
//  the validated snapshot is immutable and by-value, that validation re-runs
//  synchronously after the final suspension, and that any observed divergence
//  refuses execution with distinct evidence (`.invalidatedBeforeExecution` /
//  `.staleDecision`). A genuinely parallel thread can still mutate developer
//  state between the last check and the body's own reads, and an attacker
//  with in-process code execution can patch memory or forge generations —
//  both out of scope (see THREAT_MODEL.md).
//
//  CryptoKit is an Apple system framework available on every platform this
//  package declares (iOS 17+/macOS 14+/visionOS 1+/watchOS 10+); this is its
//  first use in the core target, chosen over a hand-rolled digest because the
//  fingerprint is evidence-grade (it is recorded in the audit trail) and
//  hand-rolling crypto is never the answer.
//

import CryptoKit
import Foundation

/// Re-readable access to the RESOLVED parameters a guarded action will
/// execute with, so the gate can snapshot them at decision time and re-verify
/// them immediately before the side effect.
///
/// The closure must be a pure, fast read of the SAME live sources the body
/// uses — typically the mutable fields the body captures — rendered to
/// stable strings. It is called several times per guarded action (once when
/// the decision is made, and again in each pre-execution re-verification
/// pass), so it must be side-effect-free and must not itself mutate what it
/// reads.
///
/// **Guarantees:** if any value the closure reports changes between the
/// decision (what the user saw and approved) and execution, the gate fails
/// closed with ``TainlockError/decisionInvalidated(reason:)`` and audits the
/// refusal; if any listed ``DecisionDependency``'s generation advances in
/// that window — even for a mutation that restored the original value, which
/// the parameter digest alone can never see — the gate fails closed the same
/// way, with the distinct audit outcome `.staleDecision`. **Does not
/// guarantee:** anything about state the closure does not read or a
/// dependency not listed — the developer is part of the threat model (see
/// `THREAT_MODEL.md`): a binding that omits a parameter the body reads
/// leaves that parameter unverified. Bind everything the body will use.
///
/// The parameters closure is NOT required to be `@Sendable`: `guardAction`
/// runs in the caller's isolation (`nonisolated(nonsending)`), so a binding
/// created on the main actor may read main-actor state directly — which is
/// where an app's live resolved parameters usually live. The type is
/// consequently not `Sendable`; create it where you call the gate.
public struct DecisionBinding {
    let readParameters: () -> [String: String]
    /// Generation-tracked mutable state this decision depends on. Captured
    /// at decision time, re-validated in both pre-execution passes.
    let dependencies: [DecisionDependency]

    /// - Parameters:
    ///   - parameters: reads the live resolved parameters as
    ///     `name → stable string rendering`. Keep it total: every value the
    ///     body will read belongs in the dictionary. Defaults to no
    ///     parameters, for dependency-only bindings.
    ///   - dependencies: generation counters for decision-relevant mutable
    ///     state (a pin registry, a session-taint ratchet). Any advance
    ///     between decision and execution fails closed as `.staleDecision`.
    public init(
        parameters: @escaping () -> [String: String] = { [:] },
        dependencies: [DecisionDependency] = []
    ) {
        self.readParameters = parameters
        self.dependencies = dependencies
    }
}

/// The single-use proof that one gate decision authorized one execution.
///
/// `guardAction` mints a token when the policy is satisfied, binding a
/// SHA-256 digest of the decision's immutable snapshot (intent, capabilities,
/// incoming trust, and the ``DecisionBinding``'s resolved parameters) and —
/// when a human checkpoint fired — a digest of the EXACT sheet text the user
/// confirmed or authenticated. Immediately before the side effect the gate
/// recomputes both digests from live state and refuses to run the body on any
/// mismatch. The token is handed to the body (in the token-receiving
/// `guardAction` overload) as a receipt: log its digests alongside the side
/// effect to bind the audit trail to what actually ran.
///
/// **Guarantees:** the token is consumed exactly once — copies share one
/// claim, so no two executions can ride one decision — and its digests are
/// deterministic functions of the snapshot (length-prefixed fields, so field
/// boundaries cannot be forged). **Does not guarantee:** atomicity of
/// decision→execution — the mechanism DETECTS intervening mutation of bound,
/// re-read, generation-tracked, or policy-read state and fails closed; it is
/// not "TOCTOU-proof", and it is no defense against an attacker who already
/// has in-process code execution and can patch memory or forge generations
/// between the final check and the use. `issuedAt` is informational: the gate
/// enforces no maximum decision age — an approval left resolved can execute
/// arbitrarily later if every re-verified input is unchanged (attach a
/// ``BudgetCheck`` with a wall-clock cap to bound the session instead). See
/// the TOCTOU row in `THREAT_MODEL.md`.
public struct DecisionToken: Sendable {
    /// The guarded intent's name, as passed to the gate.
    public let intent: String
    /// Identifies THIS decision — this one gate consultation — and nothing
    /// else. Fresh on every mint.
    ///
    /// Deliberately separate from ``snapshotDigest``, because the two answer
    /// different questions and conflating them was a defect. The digest asks
    /// "is the bound state still what it was?", so it must be a deterministic
    /// function of that state and nothing more — a nonce inside it would be
    /// meaningless to re-validate against. This asks "which decision?", which
    /// no function of the state can answer: with no ``DecisionBinding`` the
    /// digest reduces to intent + capabilities + trust, so every invocation of
    /// one intent, in every session, on every device, produced the SAME value.
    ///
    /// What that cost, before this existed: `GateNesting` used the digest as
    /// the parent's identity, so an intent loop invoking `SummarizeInbox` 200
    /// times gave all 200 audit trees the identical `parent-decision:` note —
    /// an auditor could not attribute a child to a parent, or tell 200 parents
    /// from one, which is precisely what the linkage is for. Two concurrent
    /// siblings were equally indistinguishable. And the gate's own
    /// post-admission refusal entries could not be tied to the admission entry
    /// they supersede.
    ///
    /// NOT a secret and never a security input: it is a correlation key. It is
    /// random rather than a counter only so that it needs no overflow rule and
    /// no shared state (see the "counters never wrap" rule in ARCHITECTURE.md).
    public let decisionID: String
    /// When the token was minted — just after the policy decision, before
    /// any human checkpoint wait. Informational: no maximum age is enforced.
    public let issuedAt: Date
    /// Stable label of the satisfied disposition (`"allow"`, `"confirm"`,
    /// `"authenticate"`) — the same label the audit entry records.
    public let disposition: String
    /// Hex SHA-256 over the decision snapshot: intent, capabilities, incoming
    /// trust, and the bound resolved parameters (empty when no
    /// ``DecisionBinding`` was supplied — the static fields still bind).
    public let snapshotDigest: String
    /// Hex SHA-256 of the exact sheet text the user confirmed (or that rode
    /// the authentication reason). `nil` on the frictionless `.allow` path,
    /// where no sheet was shown.
    public let confirmedSheetDigest: String?

    /// The generation of every ``DecisionDependency`` the binding listed, as
    /// captured at decision time (same order as the binding's array; read
    /// BEFORE the parameter digest — version before data, the classic
    /// optimistic-concurrency order). Internal: staleness evidence lives in
    /// the audit trail's `stale-decision:` notes, not on the token surface.
    let dependencyGenerations: [CapturedGeneration]

    /// Shared across copies: one decision, at most one execution.
    private let claim: ExecutionClaim

    init(
        intent: String,
        issuedAt: Date,
        disposition: String,
        snapshotDigest: String,
        confirmedSheetDigest: String?,
        dependencyGenerations: [CapturedGeneration] = []
    ) {
        self.intent = intent
        // 122 random bits from the system CSPRNG behind `UUID`. Collisions are
        // not a security failure here (the id correlates entries, it does not
        // authorize anything) but they would be an evidence failure, and at
        // this width they do not happen.
        self.decisionID = UUID().uuidString.lowercased()
        self.issuedAt = issuedAt
        self.disposition = disposition
        self.snapshotDigest = snapshotDigest
        self.confirmedSheetDigest = confirmedSheetDigest
        self.dependencyGenerations = dependencyGenerations
        self.claim = ExecutionClaim()
    }

    /// Atomically claim the one execution this token authorizes. `true`
    /// exactly once across all copies; every later call returns `false`.
    func consumeForExecution() -> Bool {
        claim.claim()
    }
}

/// One-shot flag shared by every copy of a token. A final class guarded by a
/// lock rather than an actor, deliberately: the gate consumes the claim in
/// the synchronous tail between the last re-verification and the body, and an
/// actor hop there would add a suspension point inside the very window this
/// file exists to shrink.
///
/// @unchecked Sendable is justified (per the project rule requiring the
/// justification in a comment): the only mutable state is a single Bool and
/// every access is inside `lock`.
private final class ExecutionClaim: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if claimed { return false }
        claimed = true
        return true
    }
}

/// Deterministic, injective encoding of a decision snapshot, and the digests
/// bound into a ``DecisionToken``. Injective because every field is
/// length-prefixed (8-byte big-endian UTF-8 byte count) and parameter pairs
/// are sorted by key — `["ab": "c"]` and `["a": "bc"]` can never encode to
/// the same bytes, so equal digests mean equal snapshots (up to SHA-256
/// collision resistance). Domain-separation prefixes keep a snapshot digest
/// from ever colliding with a sheet digest.
enum DecisionSnapshot {
    /// Hex SHA-256 over the decision's bound inputs.
    static func digest(
        intent: String,
        capabilities: Capability,
        incomingTrust: TrustLevel,
        parameters: [String: String]
    ) -> String {
        var data = Data()
        appendField("tainlock.decision-snapshot.v1", to: &data)
        appendField(intent, to: &data)
        appendField(String(capabilities.rawValue), to: &data)
        appendField(String(incomingTrust.rawValue), to: &data)
        appendField(String(parameters.count), to: &data)
        for key in parameters.keys.sorted() {
            appendField(key, to: &data)
            // Sorted iteration over a dictionary's own keys: the subscript
            // cannot miss, but the security path still spells the fallback.
            appendField(parameters[key] ?? "", to: &data)
        }
        return hexSHA256(data)
    }

    /// Hex SHA-256 of the exact human-checkpoint sheet text.
    static func sheetDigest(_ sheet: String) -> String {
        var data = Data()
        appendField("tainlock.confirmed-sheet.v1", to: &data)
        appendField(sheet, to: &data)
        return hexSHA256(data)
    }

    /// A short, log-friendly form for audit provenance (16 hex chars — 64
    /// bits, ample for correlating entries; the token holds the full digest).
    static func provenancePrefix(_ hexDigest: String) -> String {
        "sha256:\(hexDigest.prefix(16))…"
    }

    private static func appendField(_ field: String, to data: inout Data) {
        let bytes = Data(field.utf8)
        var length = UInt64(bytes.count).bigEndian
        withUnsafeBytes(of: &length) { data.append(contentsOf: $0) }
        data.append(bytes)
    }

    private static func hexSHA256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
