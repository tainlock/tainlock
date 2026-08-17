// SPDX-License-Identifier: Apache-2.0
//
//  EvidenceReplay.swift
//  TainlockExport
//
//  Incident forensics over an exported evidence packet: verify first, then
//  reconstruct the full decision timeline with every event labelled by how
//  far the verification actually vouches for it. Verification-before-
//  narration is the point — a timeline built from an unverified packet is a
//  story, not evidence.
//
//  Read-only by design: this utility never gates, never mutates a chain, and
//  is not a dependency of any core target.
//

import Foundation
import Tainlock
import TainlockDetect

/// The reconstructed, integrity-labelled decision timeline of one evidence
/// packet.
///
/// **Guarantees:** deterministic — the same packet (and the same optional
/// anchor/pinned-key inputs) always reconstructs the same timeline; every
/// entry in the packet appears as exactly one event, in chain order; each
/// event's `integrity` reflects the hash-chain verification (events at and
/// after a break, or an entire chain whose head diverges from the external
/// anchor, are marked `.suspect`, never silently included as good).
///
/// **Does not guarantee:** that a `verified` chain is the TRUE history. It
/// inherits `SecureAuditLog`'s documented limit — an attacker with code
/// execution can rewrite the whole chain forward and recompute every hash;
/// only comparison against an externally anchored head (pass `anchorHead`)
/// catches that. Likewise `signature: .selfConsistent` proves internal
/// consistency with the packet's own SELF-ASSERTED key, not who signed; pin
/// a key (`trustedPublicKey`/`expectedBackend`) for `.verifiedAgainstPinnedKey`.
public struct DecisionTimeline: Sendable {

    /// How far verification vouches for an individual event.
    public enum Integrity: Sendable, Equatable {
        /// The hash-chain prefix recomputes through this event. When the
        /// whole-chain verdict is `.valid` and an anchor was supplied, this
        /// is also the anchored history; in a `.broken` chain WITHOUT an
        /// anchor it means only that this event PRECEDES the break and its
        /// hashes recompute. When an anchor IS supplied, a broken chain
        /// marks every event suspect — the anchor cannot vouch for a chain
        /// that does not terminate at it, and a rewriter must not be able to
        /// keep a fabricated prefix `verified` by corrupting their own tail.
        case verified
        /// This event sits at or after a verification failure, or in a chain
        /// whose head diverges from the external anchor. Its contents may
        /// have been altered; treat as claims, not evidence.
        case suspect(reason: String)
    }

    /// The head-signature assessment, strictest applicable check wins.
    public enum SignatureAssessment: Sendable, Equatable {
        /// The packet carries no signature.
        case absent
        /// The signature verifies over the head with the packet's OWN
        /// embedded key — an integrity/format check only; the key and
        /// backend label are self-asserted by whoever built the packet.
        case selfConsistent(backend: SigningBackend)
        /// The signature verifies against the caller-pinned key and backend —
        /// the check that makes forged keys and backend downgrades visible.
        case verifiedAgainstPinnedKey(backend: SigningBackend)
        /// A signature is present but fails the strictest applicable check
        /// (or a pinned key was supplied and did not match). Fail closed:
        /// with a pinned key, even a self-consistent signature lands here.
        case invalid
    }

    /// One gate decision, replayed with derived fields for the analyst.
    public struct Event: Sendable, Equatable {
        /// Where this event actually sits in the packet (0-based array index).
        /// This — not ``sequence`` — is the coordinate to cite: a tampered
        /// entry can renumber itself, but it cannot lie about its position in
        /// the array, and `ChainVerification` reports its break by position too.
        public let position: Int
        /// The chain position the entry REPORTS for itself. Hash-covered, and
        /// an honest `SecureAuditLog` appends CONSECUTIVE sequences — starting
        /// at 0 for a genesis chain, or at the first retained entry's number
        /// for a packet exported from a rotation-pruned persistent log — so a
        /// divergence (see ``sequenceIsInconsistent``) is itself a tamper
        /// signal rather than a coordinate to navigate by.
        public let sequence: UInt64
        /// What ``sequence`` should read if the packet is honest: the first
        /// entry's sequence plus this event's position. Derived from the
        /// first entry's own (hash-covered) claim — a packet whose FIRST
        /// entry renumbers itself shifts this whole baseline, but that edit
        /// breaks the chain at position 0 unless the attacker re-hashed
        /// everything, which is the full-rewrite case the anchor exists for.
        public let expectedSequence: UInt64
        /// When the gate made the decision (the payload's own clock).
        public let timestamp: Date
        /// When the link was appended to the chain (the log's clock). Both
        /// timestamps are hash-covered; a large gap between them is itself
        /// a signal worth an analyst's attention.
        public let appendedAt: Date
        public let intentName: String
        /// Decoded capability names; unknown bits are preserved as
        /// `unknown(0x…)`, never dropped.
        public let capabilities: [String]
        public let capabilitiesRaw: Int
        /// Whether the declared capabilities span all three trifecta legs.
        public let isLethalTrifecta: Bool
        public let incomingTrust: TrustLevel
        public let disposition: String
        public let outcome: AuditEntry.Outcome
        public let injectionSignals: [String]
        public let provenance: [String]
        /// This link's chain hash — quote it when citing the event.
        public let hash: String
        public let integrity: Integrity
        /// True for the synthetic `.sinkOverflow` loss marker: entries were
        /// shed UPSTREAM of this record and the gap precedes it.
        public var isEvidenceGap: Bool { outcome == .sinkOverflow }

        /// This decision's identity, from the gate's `decision:` provenance
        /// note. `nil` for entries the gate wrote outside a decision (security
        /// events, sink-overflow markers) and for chains written before the
        /// note existed.
        public var decisionID: String? {
            provenance.first { $0.hasPrefix("decision: ") }
                .map { String($0.dropFirst("decision: ".count)) }
        }

        /// This entry states that it OVERRIDES an earlier admission for the
        /// same decision: the gate admitted, then refused before the body ran.
        public var supersedesAdmission: Bool {
            provenance.contains { $0.hasPrefix("supersedes-admission: ") }
        }

        /// An admission record (`.allowed`/`.confirmed`/`.authenticated`/
        /// `.confirmedByGrant`) that a LATER entry for the same decision
        /// overrode. The body did not run.
        ///
        /// Set by ``EvidenceReplay`` after the whole chain is read, because
        /// nothing in the entry itself can know: an append-only chain cannot
        /// retract a record, so the correction necessarily arrives afterwards.
        /// This is why the flag exists rather than the admission simply not
        /// being written — the gate must commit the admission BEFORE the body
        /// so a crash inside the body cannot lose the decision, which means
        /// there is always a window in which an admission is on record and the
        /// action has not yet been refused.
        public internal(set) var wasSuperseded: Bool = false

        /// What actually happened, after supersession is applied. Read THIS,
        /// not ``outcome``, when asking whether an action executed.
        public var effectiveOutcome: AuditEntry.Outcome {
            wasSuperseded ? .invalidatedBeforeExecution : outcome
        }

        /// Did the guarded body run? False for a superseded admission.
        public var didExecute: Bool {
            switch effectiveOutcome {
            // `.confirmedByGrant` is an admission exactly like the other
            // three — a low-tier confirmation satisfied by standing consent
            // rather than a fresh prompt. Omitting it here would under-report
            // execution, which for an evidence layer is the wrong direction.
            case .allowed, .confirmed, .authenticated, .confirmedByGrant: return true
            default: return false
            }
        }
        /// The entry reports a `sequence` other than ``expectedSequence``. An
        /// honest chain never does this, so treat it as evidence of
        /// renumbering — it does not by itself imply the hash chain broke (a
        /// full rewrite can renumber and re-hash), so read it alongside
        /// `integrity`.
        public var sequenceIsInconsistent: Bool { sequence != expectedSequence }
    }

    /// Aggregate counts an incident report opens with.
    ///
    /// Counts aggregate ALL events, including `.suspect` ones — a tampered
    /// chain can therefore inflate or deflate any of them. Read every count
    /// alongside `suspectEvents` and the timeline's `verification` verdict;
    /// only when `suspectEvents == 0` are these vouched-for by the hash chain.
    public struct Summary: Sendable, Equatable {
        public let totalEvents: Int
        public let byOutcome: [String: Int]
        public let byDisposition: [String: Int]
        /// Events whose declared capabilities spanned the lethal trifecta and
        /// whose body never ran. Not all of these are the GATE's doing: the
        /// arm also counts the user declining a confirmation and device
        /// authentication failing.
        public let refusedLethalTrifecta: Int
        public let distinctIntents: [String]
        /// Number of in-band `.sinkOverflow` loss markers (evidence WAS shed
        /// upstream; the packet is honest about being incomplete there).
        public let evidenceGaps: Int
        public let suspectEvents: Int
        /// Decision timestamp of the first event in CHAIN order — not
        /// necessarily the earliest clock time: payload clocks are not
        /// guaranteed monotonic across a clock adjustment.
        public let firstTimestamp: Date?
        /// Decision timestamp of the last event in CHAIN order (same caveat
        /// as ``firstTimestamp``).
        public let lastTimestamp: Date?
    }

    /// Whole-chain verification verdict (link hashes + packet head + the
    /// external anchor when one was supplied).
    public let verification: ChainVerification
    public let signature: SignatureAssessment
    /// Every packet entry, in chain order, integrity-labelled.
    public let events: [Event]

    /// Events for one intent, order preserved.
    public func events(forIntent intentName: String) -> [Event] {
        events.filter { $0.intentName == intentName }
    }

    /// Events whose timestamps fall inside the interval (inclusive bounds).
    public func events(in interval: DateInterval) -> [Event] {
        events.filter { interval.contains($0.timestamp) }
    }

    public var summary: Summary {
        var byOutcome: [String: Int] = [:]
        var byDisposition: [String: Int] = [:]
        var intents = Set<String>()
        var refusedTrifecta = 0
        var gaps = 0
        var suspect = 0
        for event in events {
            // EFFECTIVE outcome, not the recorded one. An admission a later
            // entry superseded must not be counted as an execution — it used to
            // be counted twice over: once as `confirmed` in `byOutcome`, and
            // once by NOT being counted in `refusedLethalTrifecta`, so a
            // trifecta action the gate refused after admission read as executed
            // and not refused. For an evidence layer that is the worst possible
            // direction to be wrong in.
            byOutcome[event.effectiveOutcome.rawValue, default: 0] += 1
            byDisposition[event.disposition, default: 0] += 1
            intents.insert(event.intentName)
            if event.isEvidenceGap { gaps += 1 }
            if case .suspect = event.integrity { suspect += 1 }
            switch event.effectiveOutcome {
            case .denied, .blockedByUser, .blockedByEgress, .deniedByBudget, .failed,
                 .invalidatedBeforeExecution, .staleDecision:
                if event.isLethalTrifecta { refusedTrifecta += 1 }
            case .allowed, .confirmed, .authenticated, .confirmedByGrant,
                 .sinkOverflow, .securityEvent:
                // `.securityEvent` is a runtime transition, not a gate refusal
                // — it never counts toward refusedLethalTrifecta.
                break
            }
        }
        return Summary(
            totalEvents: events.count,
            byOutcome: byOutcome,
            byDisposition: byDisposition,
            refusedLethalTrifecta: refusedTrifecta,
            distinctIntents: intents.sorted(),
            evidenceGaps: gaps,
            suspectEvents: suspect,
            firstTimestamp: events.first?.timestamp,
            lastTimestamp: events.last?.timestamp)
    }

    /// A deterministic plain-text incident report: verification status first,
    /// then the summary, then the event-by-event timeline (suspect events are
    /// prefixed `!!`). Purely a rendering of `events` — include the packet
    /// itself alongside this in any incident record.
    /// - Parameter maxEvents: cap on rendered timeline lines; when exceeded,
    ///   the report says how many were omitted rather than truncating silently.
    public func report(maxEvents: Int = 500) -> String {
        let s = summary
        var lines: [String] = []
        lines.append("TAINLOCK EVIDENCE REPLAY")
        lines.append("========================")
        switch verification {
        case .valid(let count):
            if count == 0 {
                // A packet may honestly claim its whole window was pruned by
                // rotation (`priorHead` set, no entries) — and a stripped
                // packet can claim exactly the same thing. Either way there
                // is nothing here to vouch for; say so instead of printing
                // the same "VALID" a full packet earns.
                lines.append("Chain verification: VALID (0 entries — the packet claims a fully")
                lines.append("  pruned window; treat this as evidence ABSENCE, not evidence. The")
                lines.append("  claim is self-asserted; only the anchor backend can confirm coverage.")
            } else {
                lines.append("Chain verification: VALID (\(count) entries)")
            }
        case .broken(let atSequence, let reason):
            // ChainVerification reports the EXPECTED absolute sequence at
            // the failing position (first entry's hash-covered claim + array
            // index — never the failing entry's own self-reported number,
            // which under tampering is exactly the field that lies). The
            // timeline below renders POSITIONS, so convert back against the
            // same baseline: pointing the analyst at "sequence 3" when no
            // line reads #3 — or two do — is a free win for whoever edited
            // the packet.
            let base = events.first?.expectedSequence ?? 0
            let position = atSequence >= base ? atSequence - base : 0
            lines.append("Chain verification: BROKEN at position \(position) — \(reason)")
            // Render the boundary the events actually carry, not a
            // recomputation: when an anchor was supplied at replay, the
            // whole chain is suspect, not just the tail from the break.
            let firstEventIsSuspect: Bool
            if case .suspect = events.first?.integrity { firstEventIsSuspect = true }
            else { firstEventIsSuspect = false }
            if firstEventIsSuspect && position > 0 {
                lines.append("  ALL events are SUSPECT: an external anchor was supplied, and a broken")
                lines.append("  chain cannot be checked against it — the pre-break prefix may be a rewrite.")
            } else {
                lines.append("  Events from position \(position) onward are SUSPECT.")
            }
        case .divergedFromAnchor:
            // Reached two ways: the entries don't terminate at the packet's
            // own claimed head (a truncated/edited packet), or they do but
            // that head differs from a caller-supplied external anchor. Both
            // mean this is not the anchored history.
            lines.append("Chain verification: DIVERGED FROM ANCHORED HEAD (\(events.count) events)")
            lines.append("  Internally consistent but does not terminate at the packet's claimed head")
            lines.append("  or the supplied external anchor — ALL events are SUSPECT.")
        }
        // A chain that starts mid-history is a load-bearing fact the analyst
        // must see: a prefix-stripped packet whose `priorHead` claims the
        // pruned entries verifies VALID and still terminates at the genuine
        // head, so this line is the one place the data's own start coordinate
        // surfaces. The base is the first entry's hash-covered claim.
        if let base = events.first?.expectedSequence, base > 0 {
            lines.append("Chain begins at sequence \(base) — the packet claims \(base) earlier")
            lines.append("  entries were pruned by rotation. The claim is self-asserted; only the")
            lines.append("  anchor backend can confirm the pruned prefix ever existed as claimed.")
        }
        switch signature {
        case .absent:
            lines.append("Head signature: absent (unsigned packet)")
        case .selfConsistent(let backend):
            lines.append("Head signature: self-consistent (\(backend.rawValue) — key is self-asserted, not pinned)")
        case .verifiedAgainstPinnedKey(let backend):
            lines.append("Head signature: verified against pinned key (\(backend.rawValue))")
        case .invalid:
            lines.append("Head signature: INVALID (fails the strictest applicable check)")
        }
        lines.append("")
        lines.append("Events: \(s.totalEvents)  |  suspect: \(s.suspectEvents)  |  evidence gaps: \(s.evidenceGaps)")
        lines.append("Refused lethal-trifecta attempts: \(s.refusedLethalTrifecta)")
        // Min/max sweep, not first/last in chain order: payload clocks are
        // not guaranteed monotonic, and a "window" that runs backwards would
        // misstate the evidence.
        let stamps = events.map(\.timestamp)
        if let earliest = stamps.min(), let latest = stamps.max() {
            lines.append("Window: \(Self.iso(earliest)) — \(Self.iso(latest))")
        }
        lines.append("Outcomes: \(Self.countLine(s.byOutcome))")
        lines.append("Dispositions: \(Self.countLine(s.byDisposition))")
        lines.append("")
        lines.append("TIMELINE")
        lines.append("--------")
        let rendered = max(0, maxEvents)
        for event in events.prefix(rendered) {
            let flag: String
            if case .suspect = event.integrity { flag = "!! " } else { flag = "   " }
            // Free-form strings ride in from the packet (intent names,
            // dispositions, signals), so they are rendered through `quoted(_:)`
            // — not merely `safe(_:)`. Capability names, trust levels and
            // outcomes are library-authored enums and need no quoting.
            var line = "\(flag)#\(event.position) \(Self.iso(event.timestamp)) "
                + "\(Self.quoted(event.intentName)) [\(event.capabilities.joined(separator: ","))] "
                + "trust=\(event.incomingTrust.description) \(Self.quoted(event.disposition))"
                + " → \(event.outcome.rawValue)"
            if event.isLethalTrifecta { line += " TRIFECTA" }
            if event.isEvidenceGap { line += " EVIDENCE-GAP" }
            if event.sequenceIsInconsistent { line += " SEQ-RENUMBERED(claims \(event.sequence))" }
            if !event.injectionSignals.isEmpty {
                line += " signals=[\(event.injectionSignals.map(Self.quoted).joined(separator: ","))]"
            }
            lines.append(line)
        }
        if events.count > rendered {
            lines.append("… \(events.count - rendered) further events omitted (raise maxEvents to render all)")
        }
        return lines.joined(separator: "\n")
    }

    /// Replaces control characters and line/paragraph separators with U+FFFD
    /// so packet-supplied strings cannot inject report lines or reorder text
    /// (a bidi override in an intent name, say). Display hardening only — the
    /// `events` array keeps the original bytes for programmatic analysis.
    private static func safe(_ value: String) -> String {
        String(value.map { char in
            char.unicodeScalars.contains { scalar in
                switch scalar.properties.generalCategory {
                case .control, .lineSeparator, .paragraphSeparator, .format:
                    return true
                default:
                    return false
                }
            } ? "\u{FFFD}" : char
        })
    }

    /// Renders a packet-supplied string as a quoted, escaped literal.
    /// `safe(_:)` alone stops a crafted value from forging report LINES, but
    /// not from forging fields within one: the report's own `=`, `,` and `[]`
    /// are ordinary characters that pass straight through it. A disposition of
    /// `allow=500, deny` would otherwise render two summary entries that never
    /// happened — and `disposition` is legitimately free-form, so that needs no
    /// chain break and carries no `!!`.
    private static func quoted(_ value: String) -> String {
        var out = "\""
        for character in safe(value) {
            if character == "\"" || character == "\\" { out.append("\\") }
            out.append(character)
        }
        out.append("\"")
        return out
    }

    private static func iso(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = TimeZone(identifier: "UTC")
        return formatter.string(from: date)
    }

    private static func countLine(_ counts: [String: Int]) -> String {
        counts.isEmpty
            ? "none"
            : counts.sorted { $0.key < $1.key }.map { "\(quoted($0.key))=\($0.value)" }
                .joined(separator: ", ")
    }
}

/// Reconstructs a `DecisionTimeline` from an exported evidence packet.
///
/// > Experimental: the `DecisionTimeline` model and this replay API may evolve
/// > between MINOR releases without a MAJOR bump (see API_STABILITY.md). The
/// > integrity verdict it is built on — the verified `EvidencePacket` — is
/// > stable; the narrated timeline is a convenience over it.
public enum EvidenceReplay {

    /// Decode `exportEvidence()` bytes and replay them.
    /// - Throws: decoding errors for bytes that are not an evidence packet.
    public static func replay(
        _ packetData: Data,
        anchorHead: String? = nil,
        trustedPublicKey: Data? = nil,
        expectedBackend: SigningBackend? = nil
    ) throws -> DecisionTimeline {
        replay(try SecureAuditLog.decodeEvidence(packetData),
               anchorHead: anchorHead,
               trustedPublicKey: trustedPublicKey,
               expectedBackend: expectedBackend)
    }

    /// Replay an already-decoded packet.
    ///
    /// - Parameters:
    ///   - anchorHead: a chain head previously shipped off-device. Supplying
    ///     it enables the ONLY check that catches a full forward rewrite; a
    ///     mismatch marks every event suspect, and a BROKEN chain marks every
    ///     event suspect too — a chain that does not recompute cannot be
    ///     checked against any anchor (fail closed both ways). Head equality
    ///     does NOT confirm the packet holds the full anchored history: a
    ///     prefix-stripped packet whose `priorHead` claims the pruned entries
    ///     still terminates at the genuine head. The report renders the
    ///     claimed start coordinate; programmatically, read
    ///     `events.first?.expectedSequence`.
    ///   - trustedPublicKey / expectedBackend: a key + backend pinned
    ///     out-of-band. Supply BOTH to get `.verifiedAgainstPinnedKey`; with
    ///     them present, a signature that only matches the packet's embedded
    ///     key is reported `.invalid`, not `.selfConsistent` (fail closed).
    ///     Supplying only one of the two is treated the same as supplying
    ///     both with a mismatch: `.invalid` for any signed packet.
    public static func replay(
        _ packet: SecureAuditLog.EvidencePacket,
        anchorHead: String? = nil,
        trustedPublicKey: Data? = nil,
        expectedBackend: SigningBackend? = nil
    ) -> DecisionTimeline {
        // `firstSequence` is self-asserted by the packet; saturate so a hostile
        // near-max value yields a clamped (and still visibly inconsistent)
        // expectation instead of an arithmetic trap mid-replay.
        let firstSequence = packet.entries.first?.sequence ?? 0
        func expectedSequence(at index: Int) -> UInt64 {
            let (sum, overflow) = firstSequence.addingReportingOverflow(UInt64(index))
            return overflow ? .max : sum
        }

        // 1. Verify the chain against the packet's own head, then against the
        //    external anchor. An anchor mismatch dominates a valid local
        //    verdict; an internal break is reported as the break (the anchor
        //    can't vouch for a chain that doesn't even recompute).
        var verification = packet.verifyChain()
        if case .valid = verification, let anchor = anchorHead {
            // Same fail-closed convention as SecureAuditLog.verify: an empty
            // chain compares as its starting head (the claimed priorHead, ""
            // at genesis) so truncation-to-zero cannot pass — and the same
            // coordinate convention too: `atSequence` is ABSOLUTE (one past
            // the last entry's sequence), so a rotation-pruned packet names
            // the same coordinate here as `verifyChain()` would.
            if anchor != (packet.entries.last?.hash ?? (packet.priorHead ?? "")) {
                verification = .divergedFromAnchor(
                    atSequence: expectedSequence(at: packet.entries.count))
            }
        }

        // 2. Assess the head signature, strictest applicable check first.
        let signature = assessSignature(
            packet, trustedPublicKey: trustedPublicKey, expectedBackend: expectedBackend)

        // 3. Label each event by how far verification vouches for it.
        //    `ChainVerification` reports ABSOLUTE sequences (offset by the
        //    first entry's hash-covered claim, so rotated packets name real
        //    coordinates); events are addressed by array position, so convert
        //    back against the same base — the two are built from the same
        //    baseline and cannot drift apart.
        let suspectFromIndex: Int
        let suspectReason: String
        switch verification {
        case .valid:
            suspectFromIndex = packet.entries.count
            suspectReason = ""
        case .broken(let atSequence, let reason):
            // A break below the base or at/past the end is incoherent — the
            // verdict and the array disagree about the chain's extent.
            // Resolve either to 0 (whole chain suspect), never to `count`
            // (nothing suspect): ambiguity goes the strict way. Unreachable
            // while `verify` walks this same array with this same base,
            // which is exactly why the direction is free.
            let index = atSequence >= firstSequence ? atSequence - firstSequence : UInt64(packet.entries.count)
            let breakIndex = index < UInt64(packet.entries.count) ? Int(index) : 0
            if anchorHead != nil {
                // A broken chain cannot terminate at ANY anchored head, so
                // the anchor can vouch for none of it — pre-break prefix
                // included. Without this, an attacker who rewrites history
                // and then deliberately corrupts their own tail would earn a
                // `verified` prefix that the intact rewrite (caught by the
                // anchor mismatch) never gets: supplying MORE evidence must
                // only ever widen suspicion, never narrow it.
                suspectFromIndex = 0
                suspectReason = "chain broken at position \(breakIndex) (\(reason)); "
                    + "an external anchor was supplied but cannot vouch for any prefix "
                    + "of a broken chain — the pre-break prefix may be a rewrite"
            } else {
                suspectFromIndex = breakIndex
                suspectReason = "chain broken at position \(breakIndex): \(reason)"
            }
        case .divergedFromAnchor:
            suspectFromIndex = 0
            suspectReason = "chain head diverges from the external anchor; the whole history may be a rewrite"
        }

        let events = packet.entries.enumerated().map { index, entry -> DecisionTimeline.Event in
            let payload = entry.payload
            return DecisionTimeline.Event(
                position: index,
                sequence: entry.sequence,
                expectedSequence: expectedSequence(at: index),
                timestamp: payload.timestamp,
                appendedAt: entry.timestamp,
                intentName: payload.intentName,
                capabilities: CapabilityNames.decode(payload.capabilities),
                capabilitiesRaw: payload.capabilities,
                isLethalTrifecta: Capability(rawValue: payload.capabilities).isLethalTrifecta,
                incomingTrust: payload.incomingTrust,
                disposition: payload.disposition,
                outcome: payload.outcome,
                injectionSignals: payload.injectionSignals,
                provenance: payload.provenance,
                hash: entry.hash,
                integrity: index >= suspectFromIndex
                    ? .suspect(reason: suspectReason)
                    : .verified)
        }

        return DecisionTimeline(
            verification: verification, signature: signature,
            events: markSupersededAdmissions(events))
    }

    /// Flag every admission that a LATER entry for the same decision overrode.
    ///
    /// Strictly forward-looking: only an entry appearing AFTER the admission,
    /// carrying the same `decision:` id and an explicit `supersedes-admission:`
    /// note, can override it. A chain with no such note is unaffected, so
    /// packets written before the note existed replay exactly as before.
    ///
    /// Honest limit: this reads provenance notes the GATE wrote. It is a
    /// faithful rendering of an honest chain, not a defense — an adversary who
    /// can forge chain entries can forge these notes too, which is what the
    /// hash chain and the pinned head signature are for. Events already marked
    /// `.suspect` stay suspect regardless.
    private static func markSupersededAdmissions(
        _ events: [DecisionTimeline.Event]
    ) -> [DecisionTimeline.Event] {
        var supersededDecisions: Set<String> = []
        for event in events where event.supersedesAdmission {
            if let id = event.decisionID { supersededDecisions.insert(id) }
        }
        guard !supersededDecisions.isEmpty else { return events }
        var out = events
        for index in out.indices {
            guard let id = out[index].decisionID, supersededDecisions.contains(id) else { continue }
            switch out[index].outcome {
            case .allowed, .confirmed, .authenticated, .confirmedByGrant:
                out[index].wasSuperseded = true
            default: break
            }
        }
        return out
    }

    private static func assessSignature(
        _ packet: SecureAuditLog.EvidencePacket,
        trustedPublicKey: Data?,
        expectedBackend: SigningBackend?
    ) -> DecisionTimeline.SignatureAssessment {
        let pinningRequested = trustedPublicKey != nil || expectedBackend != nil
        if packet.signature == nil {
            // Unsigned: honest absence — unless the caller pinned a key, in
            // which case an unsigned packet FAILS the expectation (fail closed).
            return pinningRequested ? .invalid : .absent
        }
        if let key = trustedPublicKey, let backend = expectedBackend {
            return packet.hasValidHeadSignature(trustedPublicKey: key, expectedBackend: backend)
                ? .verifiedAgainstPinnedKey(backend: backend)
                : .invalid
        }
        if pinningRequested {
            // Half a pin is not a pin: refusing to fall back to the weaker
            // self-consistency check keeps a typo from silently downgrading
            // the verification the caller thinks they are running.
            return .invalid
        }
        guard packet.hasValidHeadSignature(), let backend = packet.signingBackend else {
            return .invalid
        }
        return .selfConsistent(backend: backend)
    }
}
