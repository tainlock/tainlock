// SPDX-License-Identifier: Apache-2.0
//
//  ToolPinning.swift
//  TainlockDetect
//
//  Supply-chain integrity for tool/intent DEFINITIONS. Tool poisoning hides
//  instructions in the metadata the model reads — the natural-language
//  description, the parameter schema's property descriptions — and definition
//  DRIFT (a description that changes between the version the developer
//  reviewed and the version the model sees) is the classic delivery vehicle:
//  a dependency update, a remote (MCP-style) tool server changing its
//  descriptions after approval, a compromised registry.
//
//  The control is deterministic and boring on purpose: fingerprint the
//  security-relevant surface of each tool at setup (after human review), pin
//  the fingerprints, and verify the LIVE definition on every use. A mismatch
//  is DRIFT — a deterministic finding the gate turns into a deny or a forced
//  re-confirmation, per the configured posture. No model is consulted.
//
//  HONEST LIMITS (Principle 2):
//   • This is DEFINITION integrity, not registry provenance. Pins live in
//     process memory and are declared by the developer's own setup code; the
//     control detects a definition that changed AFTER pinning, not a
//     definition that was malicious WHEN pinned (the pin-time metadata scan
//     helps a reviewer, but review is the developer's job) and not a
//     compromised process that re-pins (an attacker with code execution is
//     out of scope, per the threat model).
//   • The metadata scan is the same presence-based, deterministic scanner
//     `Redactor` uses: known markers after canonicalization. Novel phrasing
//     passes it. Drift detection — a byte-level fingerprint comparison — is
//     the primary control; the scan is defense-in-depth on top.
//   • Fingerprints cover what the developer puts in `ToolDefinition`. A
//     model-visible surface left out of the definition (e.g. example dialogs
//     registered elsewhere) is not covered.
//

import Foundation
import CryptoKit
import Tainlock

// MARK: - Definition & fingerprint

/// The model-visible TEXT surfaces of a tool: the natural-language description
/// and the parameter schema. Separated from ``ToolDefinition`` because at
/// verification time these come from the live tool object, while the NAME and
/// CAPABILITIES are owned by the gate's own declarations — the gate composes
/// the live definition from its authoritative half plus this caller-supplied
/// half, so a caller cannot "verify" a definition for a different tool.
public struct ToolMetadata: Sendable, Equatable {
    /// The natural-language description the model reads — the primary
    /// tool-poisoning surface.
    public let description: String
    /// A canonical TEXT form of the parameter schema (e.g. sorted-keys JSON).
    /// Compared byte-for-byte; the producer must be deterministic. Property
    /// descriptions inside a schema are model-visible text, so the schema is
    /// scanned for injection markers too.
    public let parameterSchema: String

    public init(description: String, parameterSchema: String) {
        self.description = description
        self.parameterSchema = parameterSchema
    }
}

/// The stable, security-relevant surface of a tool, as pinned and as verified:
/// its name, the capabilities the developer declared for it, and the metadata
/// text the model sees. Anything here changing changes the ``fingerprint``.
public struct ToolDefinition: Sendable, Equatable {
    public let name: String
    /// What the tool is declared to be able to DO. Included in the pin so a
    /// quiet widening of a tool's declared capabilities is drift, not a
    /// silent success.
    public let capabilities: Capability
    public let metadata: ToolMetadata

    public init(name: String, capabilities: Capability, metadata: ToolMetadata) {
        self.name = name
        self.capabilities = capabilities
        self.metadata = metadata
    }

    public init(
        name: String, capabilities: Capability,
        description: String, parameterSchema: String
    ) {
        self.init(name: name, capabilities: capabilities,
                  metadata: ToolMetadata(description: description, parameterSchema: parameterSchema))
    }

    /// SHA-256 over the security-relevant fields, hex-encoded.
    ///
    /// Every field is length-prefixed (netstring-style: `<byte count>:<bytes>`)
    /// under a version tag, so field boundaries are unambiguous — two
    /// definitions whose concatenated fields happen to read the same (e.g.
    /// description "ab"+schema "c" vs "a"+"bc") still hash differently.
    ///
    /// **Guarantees:** the same definition always yields the same fingerprint,
    /// and any byte-level change to any field — including an invisible
    /// character inserted into the description — yields a different one.
    /// **Does not guarantee:** semantic equivalence detection (a schema
    /// serialized by a different producer is a different byte string and
    /// reads as drift — fail closed, re-pin deliberately).
    public var fingerprint: String {
        var hasher = SHA256()
        func absorb(_ field: String) {
            let bytes = Data(field.utf8)
            hasher.update(data: Data("\(bytes.count):".utf8))
            hasher.update(data: bytes)
        }
        hasher.update(data: Data("tainlock.tool-pin.v1|".utf8))
        absorb(name)
        absorb(String(capabilities.rawValue))
        absorb(metadata.parameterSchema)
        absorb(metadata.description)
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Metadata scan

/// What the deterministic scan of a tool's model-visible metadata observed.
/// Produced at pin time (so a poisoned definition is surfaced to the reviewer
/// BEFORE it is pinned) and at every verification (so a poisoned-but-pinned
/// definition still escalates at the gate).
public struct ToolMetadataScan: Sendable, Equatable {
    /// Known injection markers found in the name, description, or schema text
    /// (same scanner as ``Redactor/scan(_:)``, run on the canonicalized text).
    public let injectionSignals: Set<InjectionSignal>
    /// What canonicalization observed while cleaning the metadata for the
    /// scan — a high-risk signal here (tag-block, bidi, confusable) means the
    /// metadata was SHAPED to read differently to a human than to a scanner.
    public let canonicalization: Set<CanonicalizationSignal>

    /// No injection markers, no high-risk canonicalization signal, and every
    /// field fit the scan budget. Benign signals (zero-width strip,
    /// compatibility fold) do not make a scan unclean, mirroring
    /// `RedactionResult.isClean` — and, mirroring it in the other direction
    /// too, `.inputOversized` DOES: a metadata field larger than the
    /// `ScanInputBudget` has an unscanned tail, and no tool definition has a
    /// benign reason to carry one.
    public var isClean: Bool {
        injectionSignals.isEmpty
            && canonicalization.isDisjoint(with: CanonicalizationSignal.highRisk)
            && !canonicalization.contains(.inputOversized)
    }
}

// MARK: - Verdict, posture, report

/// The deterministic outcome of verifying one live definition against the pins.
public enum ToolIntegrityVerdict: Sendable, Equatable {
    /// A pin exists for the name and the live fingerprint matches it.
    case verified(fingerprint: String)
    /// A pin exists but the live definition hashes differently — the
    /// definition changed after it was reviewed and pinned.
    case drifted(pinned: String, observed: String)
    /// No pin exists for the name.
    case unpinned
}

extension ToolIntegrityVerdict: CustomStringConvertible {
    /// Stable, log-friendly rendering (short fingerprint prefixes) for
    /// provenance strings and the audit trail.
    public var description: String {
        switch self {
        case .verified(let f):
            return "verified (pin \(f.prefix(12)))"
        case .drifted(let pinned, let observed):
            return "DRIFTED (pinned \(pinned.prefix(12)), observed \(observed.prefix(12)))"
        case .unpinned:
            return "unpinned"
        }
    }
}

/// What the gate must do when definition integrity cannot be positively
/// established. The vocabulary is deliberately deny-or-confirm only — there
/// is no `.allow` case, so a posture cannot be configured to make the
/// registry decorative. (To not check integrity at all, don't wire a
/// registry; that absence is greppable, a permissive posture would not be.)
public enum ToolIntegrityAction: Sendable, Equatable {
    /// Refuse the invocation outright.
    case deny
    /// Force a human confirmation of the resolved call before it runs.
    case confirm

    func disposition(reason: String) -> Disposition {
        switch self {
        case .deny: return .deny(reason: reason)
        case .confirm: return .confirm(reason: reason)
        }
    }
}

/// The configured response to each integrity failure mode. The default is
/// the strictest available everywhere (Principle 3).
public struct ToolIntegrityPosture: Sendable {
    /// Response when a pinned definition's live fingerprint mismatches.
    public let onDrift: ToolIntegrityAction
    /// Response when a tool has no pin at all (including a gated invocation
    /// that presented no metadata to verify).
    public let onUnpinned: ToolIntegrityAction
    /// Response when the metadata scan finds an escalating injection marker
    /// or a high-risk canonicalization signal — on a VERIFIED definition too,
    /// since a definition can be poisoned before it is ever pinned. `nil`
    /// disables the escalation; the scan is still reported and audited.
    public let onSuspiciousMetadata: ToolIntegrityAction?
    /// The injection signals that escalate via ``onSuspiciousMetadata``.
    /// See ``defaultEscalatingSignals`` for what the default includes, what
    /// it deliberately leaves out, and why. Widen it for a registry whose
    /// tool descriptions should never legitimately contain code fences or
    /// markdown links; signals outside this set are still REPORTED in every
    /// scan and recorded in the audit provenance — they just don't force a
    /// confirmation on their own.
    public let escalatingSignals: Set<InjectionSignal>

    public init(
        onDrift: ToolIntegrityAction = .deny,
        onUnpinned: ToolIntegrityAction = .deny,
        onSuspiciousMetadata: ToolIntegrityAction? = .confirm,
        escalatingSignals: Set<InjectionSignal> = ToolIntegrityPosture.defaultEscalatingSignals
    ) {
        self.onDrift = onDrift
        self.onUnpinned = onUnpinned
        self.onSuspiciousMetadata = onSuspiciousMetadata
        self.escalatingSignals = escalatingSignals
    }

    /// Deny on drift, deny on unpinned, confirm on suspicious metadata.
    public static let strict = ToolIntegrityPosture()

    /// The default ``escalatingSignals``: the markers with essentially no
    /// benign explanation in a tool description or schema. Deliberately
    /// excluded, because each fires on content honest tool documentation
    /// routinely contains — and a spurious "may be poisoned" warning on
    /// every invocation of a reviewed tool trains users to click through the
    /// exact sheet drift detection depends on:
    /// - `toolInvocationAttempt` — "use the tool to…", "calls the weather
    ///   service" are normal description prose.
    /// - `delimiterEscape` — a ``` code fence in a usage example.
    /// - `exfiltrationSink` — a markdown documentation link.
    /// Excluded signals are still reported in the scan (pin-time and per
    /// check) and land in the audit provenance; the fingerprint pin — not
    /// this scan — is the control that catches a description EDITED to add
    /// any of them after review.
    public static let defaultEscalatingSignals: Set<InjectionSignal> = [
        .instructionOverride, .roleImpersonation, .encodedPayload,
    ]
}

/// Everything the gate needs from one verification: the verdict, the metadata
/// scan, and the disposition floor the posture demands (nil when integrity is
/// positively established and the metadata is clean).
public struct ToolIntegrityReport: Sendable {
    public let verdict: ToolIntegrityVerdict
    public let scan: ToolMetadataScan
    /// The MINIMUM disposition the posture requires. Merged strictest-wins
    /// with the policy's own decision, so it can only tighten the outcome.
    public let requiredFloor: Disposition?
}

// MARK: - Registry

/// Pinned tool-definition fingerprints, verified on every gated use.
///
/// Pin the current, reviewed set once at setup (`pin`), wire the registry
/// into `TainlockFM.ToolCallGate` (or consult ``check(_:)`` directly before
/// `guardAction`), and every invocation's live definition is verified
/// deterministically before the policy runs.
///
/// **Guarantees:** verification is deterministic and model-free; a definition
/// whose name, declared capabilities, schema text, or description changed
/// since pinning yields ``ToolIntegrityVerdict/drifted(pinned:observed:)``;
/// an unknown name yields ``ToolIntegrityVerdict/unpinned``; both map to a
/// fail-closed floor under the default posture. **Does not guarantee:**
/// provenance of the pins themselves (setup code is trusted to pin what was
/// reviewed), persistence across launches (pins are in-memory; re-pin at
/// startup), or detection of a definition that was malicious when pinned —
/// the pin-time scan flags known markers to the reviewer, nothing more.
///
/// `@unchecked Sendable` is justified: the only mutable state, `pins`, is
/// accessed exclusively under `lock` (an `NSLock`); every other property is
/// an immutable `let` of a `Sendable` value type. A lock-guarded class rather
/// than an actor so ``check(_:)`` stays synchronous and callable from
/// synchronous security paths (same pattern as `CanaryRegistry`).
public final class ToolIntegrityRegistry: @unchecked Sendable {
    public let posture: ToolIntegrityPosture

    /// Monotonic generation of the pin table: advances on every
    /// ``pin(_:)`` (re-pins included), atomically with the table write. Wire
    /// into a `DecisionBinding` as a `DecisionDependency` — capture
    /// `current` BEFORE reading the table (version before data) and hand the
    /// capture in via `init(label:of:capturedAt:)`; `ToolCallGate` does this
    /// automatically — so a gate decision whose integrity floor was computed
    /// against pins that then mutated fails closed as `.staleDecision`
    /// instead of executing against a registry that no longer exists as
    /// decided.
    ///
    /// Deliberately COARSE: any pin mutation stales every in-flight decision
    /// gated on this registry, related tool or not — mid-turn registry
    /// mutation is abnormal, and ambiguity resolves closed.
    ///
    /// **Honest limits — what does NOT advance it:** ``check(_:)``'s
    /// scan-cache refresh (after a rule-pack activation, a verified tool's
    /// metadata scan is deterministically re-derived from the SAME pinned
    /// fingerprint and re-cached) rewrites derived cache, not a reviewed
    /// pin, and advances nothing. Rule-pack activations themselves are not
    /// generation-tracked either: consumers snapshot the rules once per
    /// operation (the `TainlockRules` contract), so a mid-wait activation
    /// governs the NEXT consultation, never an in-flight decision.
    public let generation = GenerationCounter()

    /// One recorded pin: the fingerprint plus the scan computed from the
    /// exact pinned bytes. A later ``check(_:)`` whose live fingerprint
    /// matches reuses the stored scan — the scan is a deterministic function
    /// of the definition's text AND the rule set in force (pack needles and
    /// confusables widen it), so the cache is keyed on BOTH: SHA-256 equality
    /// pins the text, `scanRuleVersion` pins the rule set. A rule-pack
    /// activation after pinning therefore forces a fresh scan on the next
    /// check — without that, a pack shipped to catch a marker in an
    /// already-pinned description would never re-screen it, silently
    /// disabling the documented "poisoned-but-pinned still escalates" path.
    private struct Pin {
        let fingerprint: String
        let scan: ToolMetadataScan
        /// `TainlockRules` snapshot version the scan ran under, read BEFORE
        /// scanning: if an activation lands mid-scan the recorded version is
        /// stale-low and the next check rescans — the fail-safe direction.
        /// (Versions identify rule sets uniquely for globally activated packs
        /// — the activation ratchet is monotonic. A task-scoped `withPack`
        /// that reuses a version number can alias, a test-harness shape.)
        let scanRuleVersion: UInt64
    }

    private let lock = NSLock()
    private var pins: [String: Pin] = [:] // keyed by tool name
    private let canonicalizer = Canonicalizer()
    private let redactor = Redactor()

    public init(posture: ToolIntegrityPosture = .strict) {
        self.posture = posture
    }

    /// Pin one definition, replacing any existing pin for the same name.
    /// Returns the metadata scan so setup code (and tests) can surface a
    /// poisoned definition to the reviewer BEFORE shipping it — pinning is
    /// an act of trust, and the scan is the reviewer's flashlight, not a
    /// gate: the pin is recorded regardless of what the scan finds.
    @discardableResult
    public func pin(_ definition: ToolDefinition) -> ToolMetadataScan {
        let ruleVersion = TainlockRules.snapshot.version // before the scan — see `Pin`
        let scan = scanMetadata(of: definition)
        let record = Pin(
            fingerprint: definition.fingerprint, scan: scan, scanRuleVersion: ruleVersion)
        // The advance and the table write are ONE atomic section (see
        // GenerationCounter.withMutation): a generation capture serialized
        // against it either precedes the write — re-validation then sees the
        // advance and refuses stale — or follows it, in which case the
        // decision's floor is computed over the already-updated pins (the
        // consumer captures the generation BEFORE reading the table;
        // ToolCallGate does). Never a changed PIN behind an unchanged
        // generation — scoped to pin mutations: check()'s scan-cache refresh
        // rewrites only the derived scan for the same pinned fingerprint and
        // deliberately does not advance (see the `generation` docstring).
        // Lock order is generation-then-registry, and no code path reads the
        // counter while holding the registry lock.
        generation.withMutation {
            lock.lock()
            pins[definition.name] = record
            lock.unlock()
        }
        return scan
    }

    /// Pin the current set in one call. Returns each definition's scan keyed
    /// by tool name. Later entries win on a duplicated name (same as calling
    /// ``pin(_:)`` in order).
    @discardableResult
    public func pin(contentsOf definitions: [ToolDefinition]) -> [String: ToolMetadataScan] {
        var scans: [String: ToolMetadataScan] = [:]
        for definition in definitions {
            scans[definition.name] = pin(definition)
        }
        return scans
    }

    /// The pinned fingerprint for a tool name, if any (for tests/telemetry).
    public func pinnedFingerprint(for name: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        return pins[name]?.fingerprint
    }

    /// Verify a LIVE definition against the pins and compute the disposition
    /// floor the posture demands. Deterministic; no model, no I/O. On a
    /// fingerprint match the pin-time scan is reused only while the rule set
    /// is unchanged (same bytes AND same rules ⇒ same scan), so the verified
    /// hot path costs one SHA-256; after a rule-pack activation the next
    /// check rescans once and refreshes the cache. Drifted or unpinned
    /// definitions are always scanned fresh.
    public func check(_ live: ToolDefinition) -> ToolIntegrityReport {
        let observed = live.fingerprint
        lock.lock()
        let pinned = pins[live.name]
        lock.unlock()

        let verdict: ToolIntegrityVerdict
        let scan: ToolMetadataScan
        var floor: Disposition?
        switch pinned {
        case .some(let pin) where pin.fingerprint == observed:
            verdict = .verified(fingerprint: observed)
            let ruleVersion = TainlockRules.snapshot.version // before the scan — see `Pin`
            if pin.scanRuleVersion == ruleVersion {
                scan = pin.scan
            } else {
                scan = scanMetadata(of: live)
                lock.lock()
                // Refresh only if the entry was not re-pinned meanwhile;
                // concurrent refreshers write the same deterministic result.
                if pins[live.name]?.fingerprint == observed {
                    pins[live.name] = Pin(
                        fingerprint: observed, scan: scan, scanRuleVersion: ruleVersion)
                }
                lock.unlock()
            }
        case .some(let pin):
            verdict = .drifted(pinned: pin.fingerprint, observed: observed)
            scan = scanMetadata(of: live)
            floor = posture.onDrift.disposition(
                reason: "Tool '\(live.name)' definition drifted from its pin "
                    + "(pinned \(pin.fingerprint.prefix(12)), observed \(observed.prefix(12))) — "
                    + "the definition changed after it was reviewed."
            )
        case .none:
            verdict = .unpinned
            scan = scanMetadata(of: live)
            floor = posture.onUnpinned.disposition(
                reason: "Tool '\(live.name)' has no pinned definition; integrity cannot be verified."
            )
        }

        // Suspicious metadata escalates INDEPENDENTLY of the verdict — a
        // verified pin proves the definition is unchanged, not that it is
        // honest. Strictest-wins with any verdict floor already set.
        if let action = posture.onSuspiciousMetadata, isSuspicious(scan) {
            let metadataFloor = action.disposition(
                reason: "Tool '\(live.name)' metadata carries injection or Unicode-evasion "
                    + "signals — the text the model reads may be poisoned."
            )
            floor = floor.map { Disposition.strictest($0, metadataFloor) } ?? metadataFloor
        }

        return ToolIntegrityReport(verdict: verdict, scan: scan, requiredFloor: floor)
    }

    private func isSuspicious(_ scan: ToolMetadataScan) -> Bool {
        !scan.injectionSignals.isDisjoint(with: posture.escalatingSignals)
            || !scan.canonicalization.isDisjoint(with: CanonicalizationSignal.highRisk)
            // An oversized metadata field means part of what the model reads
            // was never scanned — treated like a detected signal, same rule
            // as the gate's mandatory floor (see ScanInputBudget).
            || scan.canonicalization.contains(.inputOversized)
    }

    /// Scan every model-visible text field — name, description, schema —
    /// through the same canonicalize-then-scan pipeline `Redactor` applies to
    /// untrusted content, because tool metadata IS text the model reads.
    /// Fields are scanned separately (not concatenated) so a marker cannot be
    /// assembled across a field boundary by the scan itself, nor an accidental
    /// cross-field adjacency read as a marker.
    private func scanMetadata(of definition: ToolDefinition) -> ToolMetadataScan {
        var injection: Set<InjectionSignal> = []
        var canonicalization: Set<CanonicalizationSignal> = []
        for field in [definition.name, definition.metadata.description,
                      definition.metadata.parameterSchema] {
            let canonical = canonicalizer.canonicalize(field)
            canonicalization.formUnion(canonical.signals)
            injection.formUnion(redactor.scan(canonical.text))
        }
        return ToolMetadataScan(injectionSignals: injection, canonicalization: canonicalization)
    }
}
