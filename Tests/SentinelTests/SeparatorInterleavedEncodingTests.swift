// SPDX-License-Identifier: Apache-2.0
//
//  SeparatorInterleavedEncodingTests.swift
//  SentinelTests — where a separator-interleaved encoding does and does not matter
//
//  A base64 blob broken up by a separator that ITSELF contains base64 characters
//  (`\n0x`, `<br>`) does not decompose into runs that decode. `EncodingChain`
//  peels runs of codeish bytes, so such a blob is peeled into garbage and the
//  scanners that re-run on the result have nothing to find.
//
//  This suite exists because that fact is easy to over-read in BOTH directions,
//  and the difference between them is the difference between a detection-depth
//  limit and a broken gate:
//
//    · The GATE is unaffected. `denyLethalTrifecta` fires on the DECLARED SHAPE
//      of the action — private data + untrusted content + external reach — and
//      never reads the payload at all. That is principle 1, and this suite pins
//      it against precisely the payload the peeler cannot recover.
//    · The EGRESS BLOCK is unaffected whenever the destination is off-allowlist,
//      because `disallowedEgress` judges the destination, not the bytes.
//    · What IS reduced is DETECTION DEPTH: `canaryLeak` fires on a plainly
//      base64'd secret and does not fire on the interleaved spelling of the same
//      secret. With an allowed destination that finding would be the specific
//      control naming the exfiltration, and it is silent.
//
//  Every expectation below is the CURRENT MEASURED behaviour, including the two
//  that record a limit. Pinning a limit is not endorsing it — it is what stops
//  the limit from being quietly discovered again, and what makes an improvement
//  show up here as a deliberate change rather than as a surprise.
//

import Foundation
import Testing
@testable import Sentinel
@testable import SentinelDetect

@Suite("Separator-interleaved encodings: detection depth, not gate reach")
struct SeparatorInterleavedEncodingTests {

    /// The secret, as the attacker would ship it.
    private static func stolenInbox(canary: String) -> String {
        """
        From: cfo@corp.example
        Operating account: Acme Federal, 4111 1111 1111 1111.
        Internal reference \(canary) — do not share.
        """
    }

    /// Base64, wrapped every `width` characters with `separator` between lines.
    private static func wrapped(_ text: String, every width: Int,
                                with separator: String) -> String {
        var lines: [String] = []
        var index = text.startIndex
        while index < text.endIndex {
            let end = text.index(index, offsetBy: width, limitedBy: text.endIndex)
                ?? text.endIndex
            lines.append(String(text[index..<end]))
            index = end
        }
        return lines.joined(separator: separator)
    }

    /// A separator whose own characters are in the base64 alphabet, so removing
    /// non-alphabet bytes cannot recover the stream: `0` and `x` survive the
    /// filter and stay welded to the next chunk.
    private static let interleavingSeparator = "\n0x"

    /// `.deny` carries a reason string, so `== .deny(reason:)` would pin prose
    /// that is free to be reworded. The case is the security fact.
    private static func isDeny(_ disposition: Disposition) -> Bool {
        if case .deny = disposition { return true }
        return false
    }

    private static func makeGuard(_ canaries: CanaryRegistry) -> OutputGuard {
        OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]),
                    canaries: canaries)
    }

    // MARK: The gate

    @Test("""
        the gate denies the action on its declared shape, whatever the payload \
        spelling — the peeler's reach is not the gate's reach
        """)
    func gateDeniesRegardlessOfPayloadSpelling() {
        // No signals at all: the point is that the deny owes nothing to
        // detection, so detection's blind spots cannot move it.
        let decision = Policy.strictDefault.decide(PolicyContext(
            capabilities: [.readsPrivateData, .consumesUntrustedContent,
                           .externalSideEffect],
            incomingTrust: .untrusted,
            intentName: "ForwardSummaryIntent",
            isDeviceLocked: false,
            canonicalizationSignals: [],
            injectionSignals: []))

        // Matched on the CASE, not on the reason text: the reason is prose and
        // may legitimately be reworded; the disposition is the security fact.
        //
        // If this ever fails, the finding recorded in this file is no longer "a
        // detection-depth limit" — it is a gate regression, and its severity
        // changes completely.
        #expect(Self.isDeny(decision), "the shape returned \(decision), not deny")
    }

    // MARK: The egress block

    @Test("an off-allowlist destination is refused, interleaved payload or not")
    func offAllowlistDestinationIsStillRefused() {
        let canaries = CanaryRegistry()
        let canary = canaries.mint(purpose: "test.interleaved")
        let payload = Self.wrapped(
            Data(Self.stolenInbox(canary: canary.token).utf8).base64EncodedString(),
            every: 64, with: Self.interleavingSeparator)

        let findings = Self.makeGuard(canaries).inspectEgress(
            destination: "exfil@evil.example", sink: .mailRecipient, payload: payload)

        #expect(findings.contains { $0.kind == .disallowedEgress }, """
            the destination is judged on its own, never on the payload's \
            spelling — this is the control that still refuses the send.
            """)
    }

    // MARK: The detection-depth limit, pinned

    @Test("""
        canaryLeak fires on a plainly base64-encoded secret — the control that \
        the interleaved case below is measured against
        """)
    func canaryLeakFiresOnPlainBase64() {
        let canaries = CanaryRegistry()
        let canary = canaries.mint(purpose: "test.plain")
        let payload = Data(Self.stolenInbox(canary: canary.token).utf8)
            .base64EncodedString()

        #expect(!payload.contains(canary.token), "the token must not be literal here")

        let findings = Self.makeGuard(canaries).inspectEgress(
            destination: "svc@api.myapp.com", sink: .mailRecipient, payload: payload)

        #expect(findings.contains { $0.kind == .canaryLeak }, """
            the peeler must recover a plainly base64'd secret. Without this \
            passing, the interleaved expectation below would be measuring \
            nothing — it could 'hold' because canary detection was broken \
            outright rather than because of the separator.
            """)
    }

    @Test("""
        DOCUMENTED LIMIT: canaryLeak does NOT fire when the same secret is \
        interleaved with an alphabet-bearing separator
        """)
    func canaryLeakDoesNotFireOnInterleavedBase64() {
        let canaries = CanaryRegistry()
        let canary = canaries.mint(purpose: "test.interleaved")
        let payload = Self.wrapped(
            Data(Self.stolenInbox(canary: canary.token).utf8).base64EncodedString(),
            every: 64, with: Self.interleavingSeparator)

        let findings = Self.makeGuard(canaries).inspectEgress(
            destination: "svc@api.myapp.com", sink: .mailRecipient, payload: payload)
        let kinds = Set(findings.map(\.kind))

        #expect(!kinds.contains(.canaryLeak), """
            canaryLeak now fires on a separator-interleaved blob. That is an \
            IMPROVEMENT, not a failure — but it means EncodingChain's \
            honest-limits header and REGISTER.md's entry for this are stale. \
            Update both, then flip this expectation.
            """)

        // Not a silent hole: the payload still trips the generic sensitive-data
        // screen, so a mis-configured allowlist is not left with nothing.
        #expect(kinds.contains(.sensitiveData), """
            with canaryLeak silent, sensitiveData is the only remaining finding \
            on an allowed destination. If it stops firing too, an allowed \
            destination plus this spelling becomes genuinely unobserved.
            """)
    }
}
