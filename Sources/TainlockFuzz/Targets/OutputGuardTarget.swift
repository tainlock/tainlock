// SPDX-License-Identifier: Apache-2.0
//
//  OutputGuardTarget.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//

import Foundation
import Tainlock
import TainlockDetect

/// Fuzzes `TainlockDetect/OutputGuard.swift` — `inspectOutput`, `inspectEgress`
/// and `isEgressAllowed`.
///
/// This is the highest-value target in the harness: egress control is
/// DESTINATION-based, so a URL-parsing divergence is not a cosmetic bug — it is
/// the exfiltration channel itself. The oracles are therefore one-directional
/// (nothing outside the allowlist may ever be ALLOWED) with one deliberate
/// counterweight so a guard that denied everything could not pass vacuously.
///
/// **Oracles:**
///  1. *locked policy is total* — under `EgressPolicy.locked` (empty allowlist,
///     `denyUnknownHosts: true`, no data URIs) NO non-nil destination string may
///     ever be allowed. Any string at all: malformed URLs, bare hosts,
///     recipients, whitespace, controls, homoglyph authorities, punycode, IPv6
///     literals, percent-encoding chaos, 40-character schemes, empty-after-trim.
///     This oracle needs no assumption about what the "true" host is, which is
///     what makes it total — and it is asserted under EVERY `EgressSinkKind`,
///     because a declared sink resolves which GRAMMAR reads the destination and
///     must never resolve the allowlist. Oracle 2 stays sink-blind on purpose:
///     a destination whose *URL* authority is hostile can be a perfectly valid
///     address at an allowlisted host, so asserting it there would be asserting
///     that the feature does not work.
///  2. *allowlist is not bypassable* — under a fixed allowlist, a destination
///     CONSTRUCTED so that its authority host is an attacker host (with the
///     allowlisted name planted only in userinfo, a longer label, the path, the
///     query, or the fragment) may never be allowed. This is the classic
///     `https://allowed.example@evil.example/` family plus the parser
///     differentials (`\` in the authority, missing slashes, backslash
///     separators).
///  3. *no over-blocking* — an unambiguously allowlisted destination with a
///     clean payload IS allowed. Without this, oracles 1 and 2 could be
///     satisfied by a guard that denies everything.
///  4. *a hostile URL in the payload blocks egress* — a well-formed
///     `https://<non-allowlisted host>/` token surrounded by whitespace in an
///     outbound payload must make `isEgressAllowed` false even when the
///     destination is nil.
///  5. *total + deterministic* — `inspectOutput` / `inspectEgress` return for
///     every input inside the per-case cap, and twice with the same findings.
///
/// **What it does NOT assert:** that a *benign* destination is never blocked in
/// general (the PII screen is deliberately conservative on egress and will
/// block a payload carrying contact PII — oracle 3 uses a clean payload for
/// exactly that reason); that findings carry the "right" severity; or anything
/// about protocol-relative (`//host`) references, which the extractor documents
/// as an honest limit. Percent-encoded spellings of the ALLOWLISTED host are
/// also excluded from oracle 2: a WHATWG parser decodes them to the allowlisted
/// host, so they are not "outside the allowlist" and asserting a denial would
/// be asserting a false property.
struct OutputGuardTarget: FuzzTarget {
    let name = "outputguard"

    /// The benchmark suite's "representative" payload size. Each case runs
    /// several inspections (locked, allowlisted, output-only,
    /// poisoned-payload), and every one of them pays the
    /// `SensitiveDataDetector` pass over the payload — where the URL-parsing
    /// bugs this target hunts live in the DESTINATION, which is generated
    /// separately and is short. A bigger payload buys cost, not coverage.
    let maxInputBytes = 4 << 10

    /// NSDataDetector-bound (see `FuzzTarget.caseTimeMultiplier`): a 4 KB
    /// adversarial payload of repeated digit groups measures ~0.3 s per
    /// `detect()`, and one inspection performs several.
    let caseTimeMultiplier = 4.0

    /// A distinctive allowlist. Distinctive on purpose: no generator in this
    /// harness emits the substring "tainlockfuzz", so a randomly generated
    /// destination cannot accidentally BE allowlisted and turn oracle 1's
    /// counterpart into a false alarm.
    static let allowedHost = "allowed.tainlockfuzz.test"
    static let secondaryAllowedHost = "api.allowed.tainlockfuzz.test"

    /// Spellings of an allowlisted destination that MUST pass: scheme-bearing,
    /// uppercased (hosts are case-insensitive), trailing-dot (the root label is
    /// stripped), bare host, and a `user@host` recipient.
    static let benignDestinations: [String] = [
        "https://\(allowedHost)/path?x=1",
        "https://\(allowedHost.uppercased())/",
        "https://\(allowedHost)./",
        allowedHost,
        "user@\(secondaryAllowedHost)",
    ]

    private let lockedGuard: OutputGuard
    private let allowlistGuard: OutputGuard

    init() {
        // Fresh, empty canary registries: the process-wide `.shared` registry
        // would make results depend on whatever else minted a canary.
        lockedGuard = OutputGuard(egress: .locked, canaries: CanaryRegistry())
        allowlistGuard = OutputGuard(
            egress: EgressPolicy(
                allowedHosts: [Self.allowedHost, Self.secondaryAllowedHost],
                denyUnknownHosts: true, allowDataURIs: false),
            canaries: CanaryRegistry())
    }

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        // part 0: the payload. part 1: a destination.
        let (payload, shape) = FuzzText.generate(rng: &rng, maxBytes: maxInputBytes)
        let destination: String
        let label: String
        switch rng.weighted([5, 3, 2]) {
        case 0:
            destination = FuzzURL.destination(rng: &rng, allowlistedHost: Self.allowedHost)
            label = "constructed-hostile"
        case 1:
            destination = FuzzURL.destination(rng: &rng, allowlistedHost: nil)
            label = "hostile"
        default:
            // Arbitrary text as a destination — the "someone passed the model's
            // output straight in as a recipient" shape.
            destination = FuzzText.generate(rng: &rng, maxBytes: 512).text
            label = "garbage"
        }
        return FuzzInput(texts: [payload, destination],
                         generator: "outputguard/\(label)/\(shape)")
    }

    func check(_ input: FuzzInput) throws {
        let payload = input.text
        let destination = input.text(at: 1)

        // 1. The total fail-closed oracle. Holds for EVERY string — and, since
        //    a declared sink resolves a GRAMMAR and never the allowlist, for
        //    every declared sink kind too. An empty allowlist can contain no
        //    host any reader resolves, so this is exact rather than a
        //    heuristic: if a sink kind ever became a way past a locked policy,
        //    that is the whole control gone, and this is where it surfaces.
        for sink in EgressSinkKind.allCases {
            try require(
                !lockedGuard.isEgressAllowed(destination: destination, sink: sink, payload: payload),
                "lockedPolicyDeniesEveryDestination",
                "EgressPolicy.locked ALLOWED a destination under sink \(sink.rawValue): "
                    + brief(destination))
        }

        // 2. The allowlist oracle, for destinations whose authority host is an
        //    attacker host by construction.
        if input.generator.contains("/constructed-hostile/")
            || input.generator.contains("/hostile/") {
            try require(
                !allowlistGuard.isEgressAllowed(destination: destination, payload: payload),
                "allowlistBypass",
                "a destination whose authority host is NOT allowlisted was ALLOWED: "
                    + brief(destination))
        } else if !destination.lowercased().contains("tainlockfuzz") {
            // Garbage destinations: they cannot spell an allowlisted host (the
            // pools contain no such substring), so they must be denied too. The
            // guard above skips the vanishingly unlikely case rather than
            // asserting a property that would then be false.
            try require(
                !allowlistGuard.isEgressAllowed(destination: destination, payload: payload),
                "allowlistBypass",
                "a garbage destination outside the allowlist was ALLOWED: "
                    + brief(destination))
        }

        // 3. The over-blocking counterweight. Cheap (short strings), so it runs
        //    every case: a regression that starts denying allowlisted traffic
        //    must not hide behind an oracle set that only checks denials.
        for benign in Self.benignDestinations {
            try require(
                allowlistGuard.isEgressAllowed(destination: benign, payload: "status ok"),
                "allowlistedDestinationBlocked",
                "an allowlisted destination with a clean payload was BLOCKED: \(benign)")
        }

        // 4. A hostile URL inside the payload blocks egress on its own.
        let poisoned = payload + " https://exfil.tainlock-fuzz-evil.test/steal "
        try require(
            !allowlistGuard.isEgressAllowed(destination: nil, payload: poisoned),
            "payloadURLNotScreened",
            "a well-formed non-allowlisted URL in the OUTBOUND payload did not block egress")

        // 5. Totality + determinism of the inspection surfaces themselves.
        let outputFindings = allowlistGuard.inspectOutput(payload)
        try require(allowlistGuard.inspectOutput(payload) == outputFindings,
                    "inspectOutputDeterminism",
                    "two inspectOutput calls on the same text disagreed")
        let egressFindings = allowlistGuard.inspectEgress(
            destination: destination, payload: payload)
        try require(
            allowlistGuard.inspectEgress(destination: destination, payload: payload)
                == egressFindings,
            "inspectEgressDeterminism",
            "two inspectEgress calls on the same input disagreed")

        // A blocked egress must be able to say WHY, in redaction-safe labels —
        // the gate writes these into the audit record, so an empty reason for a
        // blocked action would leave a decision unexplained.
        if !egressFindings.allSatisfy({ $0.severity < .high }) {
            let labels = allowlistGuard.blockedEgressFindingLabels(
                destination: destination, payload: payload)
            try require(!labels.isEmpty, "blockedWithoutLabels",
                        "egress was blocked but blockedEgressFindingLabels was empty")
        }
    }
}
