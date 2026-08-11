// SPDX-License-Identifier: Apache-2.0
//
//  ConsentIssuance.swift
//  Sentinel
//
//  Minting a grant: the one path by which standing consent comes into
//  existence. It runs through the gate's OWN host and audit log, so a grant is
//  approved on the same checkpoint surface an action is, and appears in the
//  same evidence stream — an auditor reads one chain, not two.
//

import Foundation

extension Sentinel {
    /// Ask the user to approve standing consent for a bounded set of future
    /// low-tier actions, and register the resulting grant.
    ///
    /// The flow, in order, with every step fail-closed:
    ///  1. refuse outright if the host cannot present a checkpoint — consent is
    ///     never assumed, and the host is not even asked;
    ///  2. capture the session's exposure generation, THEN read its exposure
    ///     (version before data) — and refuse WITHOUT ASKING if that exposure
    ///     is already above the scope's ceiling, since exposure only rises and
    ///     step 4 would then refuse with certainty;
    ///  3. render the scope through ``ConsentGrantSheet`` — the one composition
    ///     rule — and present exactly that text;
    ///  4. on approval, re-read the session: if its exposure rose above the
    ///     reviewed ceiling, or its generation advanced at all, REFUSE TO MINT.
    ///     The user approved a description of a session that no longer exists,
    ///     and a grant is not the place to resolve that ambiguity;
    ///  5. mint, binding a digest of the exact sheet text shown, and record the
    ///     issuance in the audit chain.
    ///
    /// **Guarantees:** no grant exists unless a human approved the exact text
    /// ``ConsentGrantSheet/render(scope:)`` produced for this scope, on a
    /// presentable checkpoint, over a session that did not move during the
    /// approval; every outcome — issued, declined, unpresentable, raced — is
    /// recorded in the audit chain. **Does not guarantee:** that the user read
    /// the sheet. This layer makes standing consent explicit, bounded, revocable
    /// and logged; it cannot make anyone read. Nor does it guarantee the scope
    /// is honest — `approvedCapabilities` is a declaration, in the same threat
    /// position as any declared ``Capability`` (Principle 4).
    ///
    /// - Parameters:
    ///   - scope: the bounds to approve. Construct it first; construction
    ///     refuses a scope that could not be displayed exactly as it is
    ///     enforced.
    ///   - registry: where the grant is registered, and which
    ///     ``ConsentCheck`` must then reference for it to have any effect.
    ///   - session: the model session whose exposure the ceiling describes.
    ///     Strongly recommended: without it the mid-approval taint check has no
    ///     session to watch, and the grant's ceiling is only ever tested
    ///     against per-action incoming trust.
    /// - Returns: the registered grant.
    /// - Throws: ``ConsentError``. Never returns a grant with narrower or wider
    ///   bounds than the scope passed in.
    @discardableResult
    public func requestConsentGrant(
        _ scope: ConsentGrantScope,
        in registry: ConsentGrantRegistry,
        session: ModelSessionTaint? = nil
    ) async throws -> ConsentGrant {
        let sheet = ConsentGrantSheet.render(scope: scope)

        // 1. Availability first: a checkpoint that cannot be shown is one that
        //    FAILED. Deliberate v1 scope cut — unlike an ACTION's checkpoint,
        //    no resumable pending record is written for a grant. A deferred
        //    standing approval is a UX affordance nobody has asked for yet, and
        //    the action-level pending path already covers the actions
        //    themselves.
        if case .unavailable(let why) = host.checkpointAvailability {
            await recordConsentEvent(
                outcome: .denied,
                intent: scope.intentName,
                capabilities: scope.approvedCapabilities,
                trust: scope.taintCeiling,
                notes: ["consent-grant-refused: no checkpoint can be presented (\(why))"])
            throw ConsentError.checkpointUnavailable(reason: why)
        }

        // 2. Version before data: capture the generation, then read what it
        //    versions, so a raise landing during our own read is observable.
        let capturedGeneration = session?.exposureGeneration.current
        let exposureBefore = await session?.exposure

        // 2a. Refuse BEFORE asking if the session is already above the ceiling.
        //     `ModelSessionTaint.exposure` only ever rises, so step 4's
        //     re-check would refuse this mint with certainty. Presenting the
        //     sheet anyway would spend the user's attention — and a slot in the
        //     anti-fatigue window — on a question whose answer cannot change the
        //     outcome, which is precisely the fatigue this layer exists to
        //     prevent. Nothing is presented here, so nothing is counted.
        if let exposureBefore, exposureBefore > scope.taintCeiling {
            let detail = "session exposure is already \(exposureBefore.description), above the "
                + "requested ceiling of \(scope.taintCeiling.description)"
            await recordConsentEvent(
                outcome: .denied,
                intent: scope.intentName,
                capabilities: scope.approvedCapabilities,
                trust: exposureBefore,
                notes: ["consent-grant-refused: \(detail) — the scope could never have covered "
                    + "this session, so no sheet was presented"])
            throw ConsentError.taintRoseDuringApproval(reason: detail)
        }

        // 3. Present exactly the composed text. The grant sheet is a human
        //    checkpoint like any other, so it counts toward the anti-fatigue
        //    window: an adversary who could drive a user through a stream of
        //    grant requests would be exhausting exactly the attention this
        //    layer exists to conserve, and a flood must escalate whichever
        //    checkpoint produced it.
        registry.recordCheckpointPresented()
        guard await host.requestConfirmation(summary: sheet) else {
            await recordConsentEvent(
                outcome: .blockedByUser,
                intent: scope.intentName,
                capabilities: scope.approvedCapabilities,
                trust: scope.taintCeiling,
                notes: ["consent-grant-refused: the user declined the standing approval"])
            throw ConsentError.declined
        }

        // 4. The mid-approval window. The sheet described a session at
        //    `exposureBefore`; if the session moved AT ALL while the user was
        //    looking, the description they approved is stale. A rise past the
        //    ceiling is the dangerous case, but ANY generation advance is
        //    refused: the generation also advances on a new injection marker,
        //    which is exactly the event that must not be laundered into
        //    standing consent.
        if let session {
            let exposureAfter = await session.exposure
            let liveGeneration = session.exposureGeneration.current
            if exposureAfter > scope.taintCeiling || liveGeneration != capturedGeneration {
                let detail = exposureAfter > scope.taintCeiling
                    ? "exposure rose to \(exposureAfter.description), above the reviewed "
                        + "ceiling of \(scope.taintCeiling.description)"
                    : "the session recorded new exposure evidence while the sheet was up "
                        + "(generation \(capturedGeneration.map(String.init) ?? "?") → \(liveGeneration))"
                await recordConsentEvent(
                    outcome: .staleDecision,
                    intent: scope.intentName,
                    capabilities: scope.approvedCapabilities,
                    trust: exposureAfter,
                    notes: ["consent-grant-refused: \(detail) — the reviewed scope no longer "
                        + "describes this session, so no grant was minted"])
                throw ConsentError.taintRoseDuringApproval(reason: detail)
            }
        }

        // 5. Mint, binding the exact text shown.
        let digest = ConsentGrantSheet.digest(of: sheet)
        let grant = registry.makeGrant(scope: scope, displayedScopeDigest: digest)
        registry.register(grant)
        await recordConsentEvent(
            outcome: .securityEvent,
            intent: scope.intentName,
            capabilities: scope.approvedCapabilities,
            trust: scope.taintCeiling,
            notes: [
                "consent-grant-issued: \(grant.id)",
                "consent-scope: capabilities="
                    + "\(scope.approvedCapabilities.componentNames.joined(separator: "+"))"
                    + " ceiling=\(scope.taintCeiling.description)"
                    + " ttl=\(scope.ttl.components.seconds)s"
                    + " max-uses=\(scope.maxUses)",
                "displayed-scope: \(consentDigestPrefix(digest))",
            ])
        return grant
    }

    /// Record a consent-lifecycle event into the gate's own audit log.
    ///
    /// Redaction-safe by construction: the fields are the scope's own
    /// declarations (an intent NAME, capability labels, a trust label, counts)
    /// and library-authored text. No action payload, no summary, and no user
    /// content can reach here — the sheet is represented by its DIGEST, never
    /// its text.
    private func recordConsentEvent(
        outcome: AuditEntry.Outcome,
        intent: String,
        capabilities: Capability,
        trust: TrustLevel,
        notes: [String]
    ) async {
        await audit.appendDurably(AuditEntry(
            timestamp: Date(),
            intentName: intent,
            capabilities: capabilities.rawValue,
            incomingTrust: trust,
            disposition: "consent-grant",
            injectionSignals: [],
            provenance: notes,
            outcome: outcome))
    }
}

/// A short, log-friendly form of a sheet digest, matching the gate's own
/// `DecisionSnapshot.provenancePrefix` convention (16 hex chars — 64 bits,
/// ample for correlating entries).
func consentDigestPrefix(_ hexDigest: String) -> String {
    "sha256:\(hexDigest.prefix(16))…"
}
