// SPDX-License-Identifier: Apache-2.0
//
//  AgentBoundary.swift
//  TainlockDetect
//
//  The trust boundary between THIS app and external agents / MCP-style tool
//  servers. Everything that crosses it — tool results, definitions, metadata —
//  is attributed to a `SourceIdentity` and handled deterministically:
//
//    • RESULTS ingest at the source's declared trust (never better than
//      `.userProvided`, `.untrusted` for anything undeclared), canonicalized,
//      scanned for injection markers, and screened for PII/secrets — with the
//      source identity stamped into the value's provenance so every downstream
//      gate decision can name where the data came from.
//    • DEFINITIONS are pinned per source (`ToolIntegrityRegistry`, one per
//      source). A server that changes a tool's description or schema between
//      calls — the classic MCP "rug pull" — hashes differently and fails
//      closed per the posture. Pins are namespaced by source identity, so two
//      servers exposing the same tool NAME can never verify against each
//      other's pins.
//    • CAPABILITIES are the developer's declaration, made at pin time after
//      human review. `ToolMetadata` (the server-supplied surface) contains no
//      capability field, and no code path derives a `Capability` from server
//      text — a description claiming broader powers, or instructing the model
//      about OTHER tools ("line jumping"), can raise scan signals and trip the
//      metadata posture, but it cannot change what the gate believes the tool
//      can do. Escalation via server-supplied metadata is unrepresentable,
//      not merely detected.
//
//  HONEST LIMITS (Principle 2):
//   • Tainlock governs the boundary at THIS device/app. It cannot vouch for
//     what a remote agent or server does internally — what it stores, whom it
//     forwards content to, what its own model does with a payload. Vetting a
//     source is a statement about its operator, not a verified property.
//   • Source identities are attribution labels assigned by the integrating
//     code; there is no cryptographic peer authentication (see
//     `SourceIdentity`). Authenticate the transport first if identity matters.
//   • The injection scan and PII detector are presence-based and deterministic;
//     novel phrasing and obfuscated PII pass them (see `Redactor` and
//     `SensitiveDataDetector` for each tier's limits). Drift pinning — a
//     byte-level fingerprint — is the primary definition control; the scans
//     are defense-in-depth.
//   • Pinning detects a definition that CHANGED after review, not one that
//     was malicious when reviewed — reviewing before pinning is the
//     developer's job (the pin-time scan is the reviewer's flashlight).
//
//  Typical wiring:
//
//      let weather = SourceIdentity(kind: .mcpServer, identifier: "weather.example")
//      let boundary = AgentBoundary(
//          sources: SourceTrustRegistry([weather: .unvetted]))
//      // At setup, after reviewing each tool the server offers:
//      boundary.pin(ToolDefinition(name: "forecast", capabilities: [.consumesUntrustedContent],
//                                  description: desc, parameterSchema: schema),
//                   from: weather)
//      // Per call:
//      let ingested = boundary.ingest(
//          result: rawText, of: "forecast", from: weather,
//          liveMetadata: ToolMetadata(description: liveDesc, parameterSchema: liveSchema))
//      try await tainlock.guardAction(
//          intent: "summarizeForecast",
//          capabilities: boundary.declaredCapabilities(of: "forecast", from: weather) ?? [],
//          inputs: [ingested.value.trust],
//          provenance: ingested.provenance,
//          canonicalization: ingested.canonicalization,
//          injectionSignals: ingested.injectionSignals,
//          floor: ingested.requiredFloor,
//          summary: "Summarize the forecast?"
//      ) { … }
//

import Foundation
import Tainlock

/// One external tool result, after the boundary has processed it.
///
/// Everything here is a deterministic function of the raw result, the source
/// identity, and the boundary's configuration — no model, no I/O.
public struct IngestedToolResult: Sendable {
    /// The result text, canonicalized, tainted at the source's declared trust
    /// (see `SourceTrustRegistry.trust(of:)` — never `.trusted`, `.untrusted`
    /// for undeclared or spoof-shaped sources), with the source identity and
    /// the canonicalization evidence in its provenance chain.
    public let value: Tainted<String>

    /// Who the result came from — the data-origin identity. Record the party
    /// that INITIATED any resulting action separately (its `initiatorNote`);
    /// keeping the two distinct is the confused-deputy defense.
    public let source: SourceIdentity

    /// The tool name in DISPLAY form (canonicalized, control characters
    /// flattened, bounded) — safe to put in a `guardAction` intent, a sheet
    /// line, or a log.
    ///
    /// A LABEL, never a key. Pins, capability lookups, and fingerprints are
    /// keyed on the name's exact bytes, because that is what a dispatcher
    /// routes on; this rendering is many-to-one and deliberately so. Feeding
    /// it back into `declaredCapabilities(of:from:)` resolves nothing for any
    /// name the fold actually changed — the fail-closed direction, but not a
    /// round trip to rely on. Pass the name you pinned.
    public let toolName: String

    /// Signals for policy escalation: what canonicalization observed in the
    /// RESULT text, unioned — mirroring `TainlockFM.ToolCallGate` — with any
    /// high-risk Unicode signal found in the live tool METADATA (unless the
    /// posture's `onSuspiciousMetadata` is `nil`, the documented opt-out).
    /// Pass to `guardAction(canonicalization:)`.
    public let canonicalization: Set<CanonicalizationSignal>

    /// Injection markers the deterministic scanner found in the canonicalized
    /// RESULT text. Pass to `guardAction(injectionSignals:)` — the escalating
    /// subset can raise the disposition; the rest are recorded evidence.
    public let injectionSignals: Set<InjectionSignal>

    /// PII/secrets found in the canonicalized result text (spans index
    /// `value.unsafeValue`). Detection, not prevention: nothing here blocks
    /// on its own — feed egress through `OutputGuard` for enforcement.
    public let sensitiveFindings: [SensitiveSpan]

    /// The definition-integrity report, when live metadata was presented and
    /// verified against this source's pins. `nil` when no live check ran —
    /// ``requiredFloor`` still carries the fail-closed floor for the
    /// "pins exist but nothing was presented" case.
    public let integrity: ToolIntegrityReport?

    /// The MINIMUM disposition the boundary demands for any action driven by
    /// this result — drift, an unpinned tool, suspicious metadata, or pinned
    /// tools with no metadata presented, per the posture. Pass to
    /// `guardAction(floor:)`; merged strictest-wins there, so it can only
    /// tighten the policy's decision. `nil` when integrity is positively
    /// established (or pinning is not in use for this source).
    public let requiredFloor: Disposition?

    /// The full provenance chain of ``value`` — source attribution first.
    public var provenance: [String] { value.provenance }
}

/// Deterministic ingestion + per-source definition pinning for external
/// agents and MCP servers. See the file header for the full contract, the
/// wiring example, and the honest limits.
///
/// **Guarantees:** results ingest at the source's registry trust (never
/// `.trusted`); every processing step is deterministic and model-free; pins
/// are namespaced by source identity — a definition pinned for source A can
/// never verify a presentation from source B; a pinned definition whose live
/// metadata hashes differently yields a fail-closed floor per the posture;
/// capabilities flow only from `pin`-time declarations. **Does not
/// guarantee:** anything about content that bypasses `ingest`, the remote
/// party's actual identity or internal behavior, or detection of novel
/// injection phrasing / obfuscated PII (presence-based tiers — see each
/// component's limits).
///
/// `@unchecked Sendable` is justified: the only mutable state, `states`, is
/// accessed exclusively under `lock` (an `NSLock`); every other property is
/// an immutable `let` of a `Sendable` type, and the per-source
/// `ToolIntegrityRegistry` values are themselves thread-safe. A lock-guarded
/// class rather than an actor so `ingest`/`checkDefinition` stay synchronous
/// and callable from synchronous security paths (same pattern as
/// `ToolIntegrityRegistry`).
public final class AgentBoundary: @unchecked Sendable {
    /// Declared trust per source; undeclared sources are `.untrusted`.
    public let sources: SourceTrustRegistry
    /// The response to each definition-integrity failure mode, applied
    /// uniformly to every source's registry. Strict by default.
    public let posture: ToolIntegrityPosture

    /// Per-source pinning state: the registry holding the pins, plus the
    /// capabilities the developer declared at pin time (keyed by the tool
    /// name's exact bytes — the ONLY place a capability for an external tool
    /// can come from).
    private struct SourceState {
        let registry: ToolIntegrityRegistry
        var capabilities: [String: Capability]
    }

    private let lock = NSLock()
    private var states: [SourceIdentity: SourceState] = [:]
    private let canonicalizer = Canonicalizer()
    private let redactor = Redactor()
    private let detector: SensitiveDataDetector

    /// - Parameters:
    ///   - sources: the declared external sources and their trust.
    ///   - posture: the integrity posture (default: deny on drift, deny on
    ///     unpinned, confirm on suspicious metadata).
    ///   - detector: the PII/secrets detector configuration to screen results
    ///     with.
    public init(
        sources: SourceTrustRegistry,
        posture: ToolIntegrityPosture = .strict,
        detector: SensitiveDataDetector = SensitiveDataDetector()
    ) {
        self.sources = sources
        self.posture = posture
        self.detector = detector
    }

    // MARK: - Pinning (setup, after human review)

    /// Pin one tool definition as offered by `source`, replacing any existing
    /// pin for the same (source, tool-name) pair. The definition's
    /// `capabilities` are the developer's reviewed declaration and become the
    /// ONLY capability authority for this tool — later verification composes
    /// the live definition from these pinned capabilities plus the
    /// server-supplied metadata, so server text can never widen them.
    ///
    /// The pin is keyed on the name's EXACT BYTES, because those are the bytes
    /// the caller will dispatch on. A tool name is not free text to be tidied:
    /// it is an identifier that this boundary and the MCP/A2A client must
    /// resolve the same way. Folding it here would make the fold many-to-one
    /// while the client stayed byte-exact, and two names that collapse together
    /// — `forecast` and `forecast\u{200B}`, or two names differing only past a
    /// length cap — would share one pin, so a call the client routes to the
    /// second tool would clear against the first tool's reviewed capabilities.
    /// Any re-spelling is therefore a different name and fails closed as
    /// unpinned; ``displayToolName(_:canonicalizer:)`` renders names for
    /// provenance notes and sheet lines, and is used nowhere else.
    ///
    /// Returns the pin-time metadata scan — the reviewer's flashlight, not a
    /// gate: surface a non-clean scan to a human BEFORE shipping the pin.
    @discardableResult
    public func pin(_ definition: ToolDefinition, from source: SourceIdentity) -> ToolMetadataScan {
        lock.lock()
        var state = states[source]
            ?? SourceState(registry: ToolIntegrityRegistry(posture: posture), capabilities: [:])
        state.capabilities[definition.name] = definition.capabilities
        states[source] = state
        let registry = state.registry
        lock.unlock()
        // `registry` is the instance just stored under the lock (create and
        // store are one critical section, so concurrent first pins for the
        // same source serialize onto ONE registry — never an orphaned one).
        // Pinning outside our lock keeps the scope minimal and cannot race
        // `check` into an unsafe pair: capabilities are stored first, so a
        // concurrent check sees either no pin (unpinned, fail closed) or the
        // complete pin.
        return registry.pin(definition)
    }

    /// The capabilities the developer declared for `toolName` when pinning it
    /// for `source`, or `nil` if no such pin exists. This — not anything the
    /// server sends — is what a gated action for this tool should declare.
    public func declaredCapabilities(of toolName: String, from source: SourceIdentity) -> Capability? {
        lock.lock(); defer { lock.unlock() }
        return states[source]?.capabilities[toolName]
    }

    // MARK: - Verification (every call)

    /// Verify a live tool presentation from `source` against its pins — the
    /// rug-pull check. The live definition is composed from the PINNED
    /// capabilities (empty for an unpinned name, whose verdict is fail-closed
    /// anyway) plus the server-supplied metadata, so the caller cannot
    /// accidentally launder server-claimed capabilities into the comparison.
    ///
    /// A source with no pins at all yields `.unpinned` (fail closed per the
    /// posture) — including a spoof-spelled `SourceIdentity` that fails to
    /// match the declared one, which is exactly the intended direction.
    public func checkDefinition(
        of toolName: String, metadata: ToolMetadata, from source: SourceIdentity
    ) -> ToolIntegrityReport {
        lock.lock()
        let state = states[source]
        let declared = state?.capabilities[toolName] ?? Capability()
        lock.unlock()
        let live = ToolDefinition(name: toolName, capabilities: declared, metadata: metadata)
        guard let state else {
            // Never-pinned source: a transient registry with the same posture
            // renders the same `.unpinned` verdict and floor a registered
            // source's registry would, without letting attacker-minted
            // identities grow this boundary's state.
            return ToolIntegrityRegistry(posture: posture).check(live)
        }
        return state.registry.check(live)
    }

    // MARK: - Ingestion (every result)

    /// Process one tool result from an external source. Deterministic, in
    /// order: sanitize the tool name, canonicalize the result text, scan it
    /// for injection markers, screen it for PII/secrets, resolve the source's
    /// trust, and — when `liveMetadata` is presented — verify the definition
    /// against this source's pins (the rug-pull check).
    ///
    /// Presenting no `liveMetadata` while the source HAS pins fails closed:
    /// integrity that cannot be checked is not assumed, so the unpinned
    /// posture's floor applies (mirroring `TainlockFM.ToolCallGate`). A
    /// source with no pins and no metadata gets no integrity floor — pinning
    /// not being in use for a source is a greppable configuration choice,
    /// like not wiring a `ToolIntegrityRegistry`.
    ///
    /// The returned value's trust comes from the source registry alone —
    /// nothing in the result's CONTENT can raise it, and an undeclared or
    /// spoof-spelled source is `.untrusted` (fail closed).
    public func ingest(
        result raw: String,
        of toolName: String,
        from source: SourceIdentity,
        liveMetadata: ToolMetadata? = nil
    ) -> IngestedToolResult {
        // Two readings of the name, deliberately: `toolName` — the exact bytes
        // the caller dispatches on — keys every pin and capability lookup, and
        // `display` is the only form that reaches a note, a reason, or a sheet.
        let display = Self.displayToolName(toolName, canonicalizer: canonicalizer)
        let canonical = canonicalizer.canonicalize(raw)
        var signals = canonical.signals
        var injection = Set(redactor.scan(canonical.text))
        let findings = detector.detect(canonical.text)
        let trust = sources.trust(of: source)

        var integrity: ToolIntegrityReport?
        var floor: Disposition?
        var integrityNote: String?
        if let liveMetadata {
            let report = checkDefinition(of: toolName, metadata: liveMetadata, from: source)
            integrity = report
            floor = report.requiredFloor
            // Evasion found in the METADATA joins the policy signal sets,
            // honoring the posture's documented opt-out — the same rule, for
            // the same reasons, as ToolCallGate.
            //
            // Two corrections here, both from external review:
            //
            //  • Only the HIGH-RISK canonicalization signals join. The union
            //    used to be unconditional while the docstring on
            //    `IngestedToolResult.canonicalization` said "any high-risk
            //    Unicode signal", so a benign compatibility fold from an emoji
            //    in a tool description entered the RESULT's policy signal set on
            //    every call. Over-strict rather than a bypass, but it is exactly
            //    the confirm fatigue `defaultEscalatingSignals` argues against —
            //    and fatigue trains users through the sheet that drift
            //    detection depends on. `ToolIntegrityRegistry.check()` already
            //    intersects; this path did not.
            //
            //  • INJECTION signals join too. They were derived from the result
            //    TEXT only, so a poisoned tool DESCRIPTION contributed nothing
            //    to the set `structuralInjectionRequiresConfirmation` reads —
            //    it reached the verdict only through
            //    `posture.onSuspiciousMetadata`, which the docs invite hosts to
            //    disable, and which by default excludes the three structural
            //    signals outright. Canonicalization signals propagating while
            //    injection signals did not was an asymmetry with no argument
            //    behind it.
            if posture.onSuspiciousMetadata != nil {
                // `policyRelevant`, not `highRisk`: the oversized-input signal
                // must reach the gate too (it drives the mandatory floor), and
                // filtering through `highRisk` alone would silently drop it.
                signals.formUnion(
                    report.scan.canonicalization.intersection(
                        CanonicalizationSignal.policyRelevant))
            }
            var scanNote = report.scan.injectionSignals.isEmpty
                ? ""
                : "; metadata signals: \(report.scan.injectionSignals.map(\.rawValue).sorted().joined(separator: ","))"
            let unicode = report.scan.canonicalization
                .intersection(CanonicalizationSignal.highRisk)
            if !unicode.isEmpty {
                scanNote += "; metadata unicode: \(unicode.map(\.rawValue).sorted().joined(separator: ","))"
            }
            if posture.onSuspiciousMetadata != nil {
                injection.formUnion(report.scan.injectionSignals)
            }
            integrityNote = "tool-integrity: \(report.verdict)\(scanNote)"
        } else {
            let hasPins: Bool
            lock.lock()
            hasPins = !(states[source]?.capabilities.isEmpty ?? true)
            lock.unlock()
            if hasPins {
                floor = posture.onUnpinned.disposition(
                    reason: "Tool '\(display)' presented no definition metadata; "
                        + "integrity cannot be verified against this source's pins.")
                integrityNote = "tool-integrity: no metadata presented (treated as unpinned)"
            }
        }

        var provenance = [
            "tool '\(display)' result from \(source.provenanceLabel)",
            source.dataOriginNote,
            canonical.signals.isEmpty
                ? "canonicalized: clean"
                : "canonicalized: \(canonical.signals.map(\.rawValue).sorted().joined(separator: ", "))",
        ]
        if let integrityNote { provenance.append(integrityNote) }

        return IngestedToolResult(
            value: Tainted(
                canonical.text,
                trust: trust,
                provenance: provenance,
                canonicalizationSignals: canonical.signals),
            source: source,
            toolName: display,
            canonicalization: signals,
            injectionSignals: injection,
            sensitiveFindings: findings,
            integrity: integrity,
            requiredFloor: floor)
    }

    // MARK: - Name rendering

    /// Render a tool name for HUMAN CONSUMPTION — a provenance note, a denial
    /// reason, a confirmation sheet: canonicalize (invisibles stripped, tag
    /// block decoded, NFKC), flatten control characters and line/paragraph
    /// separators to spaces (a name must not forge a note or a sheet line),
    /// and bound the length in graphemes AND scalars (a server must not flood
    /// an audit trail through its tool names).
    ///
    /// **Display only.** This fold is MANY-TO-ONE — `forecast\u{200B}` and
    /// `forecast` render alike, as do two names differing only past the cap —
    /// so using it as a lookup key would collapse tools a dispatcher keeps
    /// apart and clear one tool's call against another's reviewed pin. Pins,
    /// capability lookups, and fingerprints key on the raw bytes for exactly
    /// that reason; nothing here participates in a decision.
    ///
    /// IDEMPOTENT by construction — `display(display(x)) == display(x)` — so a
    /// name that has already been rendered survives a second pass unchanged.
    /// Two details carry that property: the truncation marker is ASCII `"..."`
    /// (the typographic `…` U+2026 would NFKC-fold to `...` on the second
    /// pass), and the cut leaves room for the marker so the bounded output
    /// re-enters UNDER the caps rather than being cut again.
    static func displayToolName(_ raw: String, canonicalizer: Canonicalizer) -> String {
        let canonical = canonicalizer.canonicalize(raw).text
        let flattened = String(String.UnicodeScalarView(
            canonical.unicodeScalars.map { (scalar: Unicode.Scalar) -> Unicode.Scalar in
                // Neutralize the ASCII quote delimiters too: every consumer wraps
                // this name in `'…'` (AgentBoundary and MediaBoundary provenance
                // notes, sheet lines), so a name carrying a `'` could close the
                // quote and forge the trailing attribution ("search' result from
                // spoofed-source"). Flattening the delimiter keeps the hostile
                // text contained inside the quotes.
                if scalar == "'" || scalar == "\"" { return " " }
                switch scalar.properties.generalCategory {
                case .control, .lineSeparator, .paragraphSeparator: return " "
                default: return scalar
                }
            }
        ))
        let maxGraphemes = 100, maxScalars = 300
        guard flattened.count > maxGraphemes || flattened.unicodeScalars.count > maxScalars else {
            return flattened
        }
        let marker = "..." // 3 graphemes, 3 scalars — reserved below
        var out = ""
        for ch in flattened {
            if out.count >= maxGraphemes - marker.count { break }
            if out.unicodeScalars.count + ch.unicodeScalars.count
                > maxScalars - marker.unicodeScalars.count { break }
            out.append(ch)
        }
        return out + marker
    }
}
