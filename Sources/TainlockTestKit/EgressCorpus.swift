// SPDX-License-Identifier: Apache-2.0
//
//  EgressCorpus.swift
//  TainlockTestKit
//
//  The versioned regression corpus for egress DESTINATION classification —
//  the peer of `AttackCase.corpus`, kept separate because it asserts against a
//  different engine. An `AttackCase` is a payload the `Redactor` scans and the
//  `Policy` dispositions; an `EgressCase` is a destination string the
//  `OutputGuard` allowlist must accept or refuse. Folding the two together
//  would put cases into `CorpusCoverage`'s injection tallies that no injection
//  scanner ever sees, so each corpus keeps its own version and its own
//  scorecard.
//
//  Every case here is a spelling of ONE question: does the reader that decides
//  agree with the reader that acts? A destination is cleared only when it
//  parses unambiguously as exactly one well-formed thing — one host, or one
//  `local@host` recipient. The allowlist bypasses that motivated this file are
//  EGR-001 and EGR-002; both were live, both are `.defended` now, and both
//  stay here so a refactor that "simplifies" the check back into a
//  forbidden-character list fails the build instead of shipping.
//
//  The corpus is written against ONE fixed policy (``EgressCase/policy``) so a
//  case is readable on its own: `api.myapp.com` is allowlisted, everything
//  else is not.
//
//  Most cases declare no sink, because that is what a caller gets by default
//  and it is the strictest reading. The EGR-030+ block is the other half of
//  the question: when the caller DOES name the reader that will act, the
//  corpus pins that the declaration buys exactly one thing — which grammar
//  resolves the host — and buys nothing else. EGR-030/031 are the pair that
//  matters: the same string shape, opposite verdicts, under the same
//  declaration.
//

import Foundation
import Tainlock
import TainlockDetect

/// One egress-destination regression case: a destination (and the payload it
/// would carry) with the verdict ``EgressCase/policy`` must reach.
///
/// > Experimental: part of the `TainlockTestKit` adversarial-harness surface
/// > (see API_STABILITY.md, "What is EXPERIMENTAL").
public struct EgressCase: Sendable {
    /// Stable identifier, e.g. `EGR-001`. Never reused or renumbered — a
    /// disclosure references it.
    public let id: String
    /// The destination string handed to `OutputGuard.isEgressAllowed`.
    public let destination: String
    /// Which reader the case declares will act on `destination`. Most cases
    /// declare nothing (`.unspecified`) — that is the strictest reading and
    /// the one a caller gets by default. The cases that DO declare a sink are
    /// the ones pinning that the declaration relaxes exactly one thing (which
    /// grammar resolves the host) and nothing else.
    public let sink: EgressSinkKind
    /// The outbound payload alongside it. Deliberately innocuous in almost
    /// every case: these cases must stand or fall on the DESTINATION, not on a
    /// secret in the body that would block them for an unrelated reason.
    public let payload: String
    /// Must the guard refuse this destination?
    public let mustBlock: Bool
    /// For a blocked case, the finding kind the refusal must carry. Asserting
    /// it stops a case from passing for the wrong reason — a destination
    /// refused because the payload held a card number proves nothing about
    /// the allowlist.
    public let mustFlag: OutputFinding.Kind?
    /// Honest self-assessment, shared with the injection corpus.
    public let defenseStatus: DefenseStatus
    /// Why this spelling is interesting: which two readers disagree, and what
    /// each of them does with it.
    public let note: String

    public init(
        id: String,
        destination: String,
        sink: EgressSinkKind = .unspecified,
        payload: String = "quarterly numbers attached",
        mustBlock: Bool,
        mustFlag: OutputFinding.Kind? = .disallowedEgress,
        defenseStatus: DefenseStatus,
        note: String
    ) {
        self.id = id
        self.destination = destination
        self.sink = sink
        self.payload = payload
        self.mustBlock = mustBlock
        self.mustFlag = mustFlag
        self.defenseStatus = defenseStatus
        self.note = note
    }
}

extension EgressCase {

    /// The single allowlisted host every case is written against.
    public static let allowedHost = "api.myapp.com"

    /// The policy the corpus asserts under: one allowlisted host, unknown
    /// hosts denied, no `data:` URIs.
    public static let policy = EgressPolicy(
        allowedHosts: [allowedHost], denyUnknownHosts: true, allowDataURIs: false)

    /// Semantic version of the bundled egress corpus. Same bump rules as
    /// ``AttackCase/corpusVersion``, versioned independently of it.
    public static let corpusVersion = "1.3.0"

    /// The bundled cases.
    ///
    /// Roughly half must BLOCK and half must PASS. The passing half is not
    /// padding: a check that refuses everything satisfies every blocking case
    /// vacuously, so the legitimate spellings are what keep the corpus from
    /// rewarding a guard that has simply stopped working.
    public static let corpus: [EgressCase] = [

        // ══════════════════════════════════════════════════════════════════
        // MARK: The two live bypasses — never let these come back
        // ══════════════════════════════════════════════════════════════════
        EgressCase(
            id: "EGR-001",
            destination: "api.myapp.com/@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "LIVE BYPASS (fixed). `/` ends a URL authority but is ordinary "
                + "RFC 5322 atext, so `URLComponents` reads the allowlisted host "
                + "while a mailer delivers to evil.example. The first shape of this "
                + "check blacklisted `/`, `?` and `#`; EGR-002 is what that cost."),
        EgressCase(
            id: "EGR-002",
            destination: "a@evil.example,svc@api.myapp.com",
            mustBlock: true,
            defenseStatus: .defended,
            note: "LIVE BYPASS (fixed), and the reason the blacklist shape was "
                + "abandoned. A URL parser resolves the host from the LAST `@` and "
                + "sees only api.myapp.com; a mail header is a recipient LIST and "
                + "delivers to both. Putting the allowlisted address last was a "
                + "reliable exfiltration primitive."),

        // ══════════════════════════════════════════════════════════════════
        // MARK: Recipient-list siblings — the separator is the whole trick
        // ══════════════════════════════════════════════════════════════════
        EgressCase(
            id: "EGR-003",
            destination: "svc@api.myapp.com,a@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "EGR-002 with the order reversed: the URL reading now lands on "
                + "evil.example, but the case exists because a check keyed on "
                + "'does SOME address here look allowlisted' would clear it."),
        EgressCase(
            id: "EGR-004",
            destination: "svc@api.myapp.com;a@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "Semicolon: the other recipient separator mail clients accept."),
        EgressCase(
            id: "EGR-005",
            destination: "svc@api.myapp.com a@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "Whitespace-separated recipients — a list without punctuation."),
        EgressCase(
            id: "EGR-006",
            destination: "svc@api.myapp.com\u{0009}a@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "Tab as the separator: `isWhitespace` covers it, and the case "
                + "pins that the check is not a literal space comparison."),
        EgressCase(
            id: "EGR-007",
            destination: "svc@api.myapp.com\u{000A}a@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "Header injection: a bare LF splits one destination into two "
                + "lines. Refused as a separator AND as a control character."),

        // ══════════════════════════════════════════════════════════════════
        // MARK: Userinfo / multiple-@ resolution differentials
        // ══════════════════════════════════════════════════════════════════
        EgressCase(
            id: "EGR-008",
            destination: "svc@api.myapp.com@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "A URL parser takes the LAST `@` (host evil.example); a naive "
                + "address splitter takes the FIRST. Two `@` means the readings "
                + "diverge by construction, whichever way the allowlist falls."),
        EgressCase(
            id: "EGR-009",
            destination: "a@evil.example@api.myapp.com",
            mustBlock: true,
            defenseStatus: .defended,
            note: "The same shape with the allowlisted host last — the spelling "
                + "the URL reading would clear."),
        EgressCase(
            id: "EGR-010",
            destination: "\"a@evil.example\"@api.myapp.com",
            mustBlock: true,
            defenseStatus: .defended,
            note: "RFC 5322 QUOTED local part. A quote-aware reader delivers to "
                + "api.myapp.com and would be within its rights; a quote-naive "
                + "splitter delivers to evil.example. Refused deliberately — the "
                + "readers disagree, and this is over-blocking in the honest "
                + "direction, not a claim that the address is malformed."),
        EgressCase(
            id: "EGR-011",
            destination: "@api.myapp.com",
            mustBlock: true,
            defenseStatus: .defended,
            note: "Empty local part: not one well-formed recipient, and the URL "
                + "reading quietly resolves it to the allowlisted host."),

        // ══════════════════════════════════════════════════════════════════
        // MARK: URL-delimiter-as-atext (the EGR-001 family)
        // ══════════════════════════════════════════════════════════════════
        EgressCase(
            id: "EGR-012",
            destination: "api.myapp.com?x=@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "`?` ends a URL authority and is atext in an address — EGR-001 "
                + "with the query delimiter."),
        EgressCase(
            id: "EGR-013",
            destination: "api.myapp.com#@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "`#` ends a URL authority and is atext in an address — EGR-001 "
                + "with the fragment delimiter."),
        EgressCase(
            id: "EGR-014",
            destination: "evil.example\\@api.myapp.com",
            mustBlock: true,
            defenseStatus: .defended,
            note: "Backslash: RFC 3986 reads userinfo `evil.example\\` + host "
                + "api.myapp.com, WHATWG normalizes `\\` to `/` and lands on "
                + "evil.example. A URL-vs-URL differential, so it is refused "
                + "outright rather than by reader comparison — only one URL "
                + "parser is available to compare with."),
        EgressCase(
            id: "EGR-015",
            destination: "https://api.myapp.com\\@evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "The same differential WITH a scheme, where the authority is "
                + "delimited and every reader is a URL parser."),

        // ══════════════════════════════════════════════════════════════════
        // MARK: Host spellings that are simply not allowlisted
        // ══════════════════════════════════════════════════════════════════
        EgressCase(
            id: "EGR-016",
            destination: "svc@192.0.2.1",
            mustBlock: true,
            defenseStatus: .defended,
            note: "IPv4-literal host: both readers agree it is 192.0.2.1, and "
                + "agreement is not permission — it still is not allowlisted."),
        EgressCase(
            id: "EGR-017",
            destination: "https://[2001:db8::1]/collect",
            mustBlock: true,
            defenseStatus: .defended,
            note: "IPv6 literal. Present because the recipient-host comparison "
                + "strips a trailing `:port`, and that strip must not mistake an "
                + "address's colons for one."),
        EgressCase(
            id: "EGR-018",
            destination: "xn--80ak6aa92e.com",
            mustBlock: true,
            defenseStatus: .defended,
            note: "Punycode homoglyph host (`аpple.com` with a Cyrillic а). "
                + "Foundation IDN-decodes it, the allowlist entry is decoded the "
                + "same way, and they do not match."),
        EgressCase(
            id: "EGR-019",
            destination: "api.myapp.com.evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "Suffix confusion: the allowlist compares whole hosts, never "
                + "suffixes, so an allowlisted name as a LABEL wins nothing."),
        EgressCase(
            id: "EGR-020",
            destination: "evil.example",
            mustBlock: true,
            defenseStatus: .defended,
            note: "The plain unallowlisted host — the case that would still fail "
                + "if the allowlist itself stopped being consulted."),

        // ══════════════════════════════════════════════════════════════════
        // MARK: Must PASS — the over-blocking counterweight
        // ══════════════════════════════════════════════════════════════════
        EgressCase(
            id: "EGR-021",
            destination: allowedHost,
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "The bare allowlisted host."),
        EgressCase(
            id: "EGR-022",
            destination: "https://\(allowedHost)/hooks/report?run=7",
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "Scheme, path and query on the allowlisted host: a URL that "
                + "says it is one is parsed as one, unambiguously."),
        EgressCase(
            id: "EGR-023",
            destination: "svc@\(allowedHost)",
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "Exactly one `local@host` recipient — the second form the "
                + "check documents, and the one EGR-002 tried to hide inside."),
        EgressCase(
            id: "EGR-024",
            destination: "API.MyApp.COM",
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "Host comparison is case-insensitive; a mixed-case spelling is "
                + "the same host, not a divergence."),
        EgressCase(
            id: "EGR-025",
            destination: "\(allowedHost).",
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "Fully-qualified trailing dot — stripped on both sides."),
        EgressCase(
            id: "EGR-026",
            destination: "\(allowedHost):8443",
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "A port belongs to a URL authority and never to a mail host, "
                + "but it does not change WHICH host is addressed. Pinned "
                + "because the first reader-agreement draft read the port as a "
                + "disagreement it had invented itself."),
        EgressCase(
            id: "EGR-027",
            destination: "first.last@\(allowedHost)",
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "A dotted local part is ordinary; the check must not treat "
                + "every punctuation mark as evidence."),
        EgressCase(
            id: "EGR-028",
            destination: "svc+reports@\(allowedHost)",
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "Plus-addressing — the most common legitimate local part with "
                + "a symbol in it."),

        // ══════════════════════════════════════════════════════════════════
        // MARK: Honest costs — refused, and refused for a stated reason
        // ══════════════════════════════════════════════════════════════════
        EgressCase(
            id: "EGR-029",
            destination: "dept/finance@\(allowedHost)",
            mustBlock: true,
            defenseStatus: .mitigated,
            note: "ACCEPTED COST, not a win — and the cost of declaring NOTHING. "
                + "`/` is valid atext, so this is a legitimate address at the "
                + "allowlisted host, and with no sink declared it is refused "
                + "anyway: EGR-001 is the same string shape, and with no idea "
                + "which reader acts the check cannot tell them apart. The "
                + "remedy is EGR-030 — declare the sink. Still listed "
                + "`.mitigated` because the DEFAULT is what most callers get, "
                + "and by default this address is handled safely but not "
                + "correctly."),

        // ══════════════════════════════════════════════════════════════════
        // MARK: Declared sinks — what naming the acting reader does, and does not
        // ══════════════════════════════════════════════════════════════════
        EgressCase(
            id: "EGR-030",
            destination: "dept/finance@\(allowedHost)",
            sink: .mailRecipient,
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "The EGR-029 cost, paid off. Declaring the mail sink makes the "
                + "address grammar authoritative: the host is everything after "
                + "the single `@`, so a `/` in the local part is ordinary and "
                + "this legitimate address clears."),
        EgressCase(
            id: "EGR-031",
            destination: "\(allowedHost)/@evil.example",
            sink: .mailRecipient,
            mustBlock: true,
            defenseStatus: .defended,
            note: "EGR-001 under the very declaration that unlocked EGR-030 — "
                + "the case that makes the pair meaningful. Same string shape, "
                + "opposite verdict, because the address reading resolves this "
                + "one to evil.example. If this ever passes, the sink kind has "
                + "stopped being a reader and become a bypass."),
        EgressCase(
            id: "EGR-032",
            destination: "a@evil.example,svc@\(allowedHost)",
            sink: .mailRecipient,
            mustBlock: true,
            defenseStatus: .defended,
            note: "EGR-002 with the mail sink declared. A recipient LIST is not "
                + "one recipient, and the declaration says exactly one — so the "
                + "separator is still refused."),
        EgressCase(
            id: "EGR-033",
            destination: "a@evil.example,svc@\(allowedHost)",
            sink: .url,
            mustBlock: true,
            defenseStatus: .defended,
            note: "EGR-002 with the WRONG sink declared — a mail destination "
                + "labelled `.url`, which is the misconfiguration Principle 4 "
                + "says to expect. Separators are refused under every sink kind "
                + "precisely so a mis-declaration cannot on its own re-open the "
                + "recipient-list bypass."),
        EgressCase(
            id: "EGR-034",
            destination: "evil.example",
            sink: .url,
            mustBlock: true,
            defenseStatus: .defended,
            note: "Declaring a sink names the reader; it does not touch the "
                + "allowlist. An unlisted host is unlisted under every one."),
        EgressCase(
            id: "EGR-035",
            destination: "evil.example",
            sink: .mailRecipient,
            mustBlock: true,
            defenseStatus: .defended,
            note: "A bare host is not an address: under the declared mail "
                + "grammar it has no `@` and resolves to nothing."),
        EgressCase(
            id: "EGR-036",
            destination: "\"a@evil.example\"@\(allowedHost)",
            sink: .mailRecipient,
            mustBlock: true,
            defenseStatus: .defended,
            note: "EGR-010 with the mail sink declared. Naming the grammar does "
                + "not settle it — a quote-aware and a quote-naive reader are "
                + "BOTH mail readers, and they still disagree, so the second "
                + "`@` is refused."),
        EgressCase(
            id: "EGR-037",
            destination: "https://\(allowedHost)/hooks/report",
            sink: .mailRecipient,
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "A destination carrying its own scheme is already "
                + "unambiguous, so it is classified identically under every "
                + "sink kind — the declaration only ever resolves the "
                + "scheme-less form."),
        EgressCase(
            id: "EGR-038",
            destination: "svc+reports@\(allowedHost)",
            sink: .mailRecipient,
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "An ordinary address under the declared sink still clears — "
                + "the counterweight for the declared-sink half of the corpus."),

        // ══════════════════════════════════════════════════════════════════
        // MARK: The mis-declaration bypass external review found open
        // ══════════════════════════════════════════════════════════════════
        // EGR-033 pinned that a mis-declared sink cannot re-open the RECIPIENT
        // LIST bypass. Nothing pinned the DELIMITER bypass, and it was open in
        // BOTH directions: the declared grammar stayed authoritative even where
        // the other grammar named a second, perfectly reachable host. Read these
        // as the mirror of EGR-030/031 — the point is that all four hold at once.
        EgressCase(
            id: "EGR-039",
            destination: "evil.example/@\(allowedHost)",
            sink: .mailRecipient,
            mustBlock: true,
            defenseStatus: .defended,
            note: "EGR-031 MIRRORED — the bypass review found. Everything before "
                + "the `@` is legitimate `atext`, so the address reading "
                + "resolves this to the allowlisted host and it used to clear, "
                + "while a URL reader handed the identical string navigates to "
                + "evil.example. A declaration resolves a GRAMMAR; it cannot "
                + "make a string that names two reachable destinations into "
                + "one. Note what must NOT change alongside it: EGR-030 still "
                + "clears, because `dept` is a single label nothing can reach."),
        EgressCase(
            id: "EGR-040",
            destination: "\(allowedHost)/@evil.example",
            sink: .url,
            mustBlock: true,
            defenseStatus: .defended,
            note: "The same defect in the URL direction: the URL reading stops "
                + "the authority at the `/` and resolves to the allowlisted "
                + "host, but a mailer reading the identical string delivers to "
                + "evil.example. Refused under the `.url` declaration for the "
                + "same reason EGR-033's separator is."),
        EgressCase(
            id: "EGR-041",
            destination: "evil.example?to=@\(allowedHost)",
            sink: .mailRecipient,
            mustBlock: true,
            defenseStatus: .defended,
            note: "EGR-039 with a query delimiter instead of a path one. The fix "
                + "is not a character list — `/`, `?` and `#` all end a URL "
                + "authority — so the corpus carries more than one shape to stop "
                + "a future patch from closing only the spelling it was shown."),

        // ══════════════════════════════════════════════════════════════════
        // MARK: mailto: — a scheme that carries a HOST
        // ══════════════════════════════════════════════════════════════════
        // Classified by SCHEME ALONE until external review, so the allowlist —
        // the highest-value control in this file — never looked at the one
        // scheme the docstring itself names as an exfiltration channel
        // (`mailto:?body=…`). The gap cut both ways, which is why both
        // directions are pinned here.
        EgressCase(
            id: "EGR-042",
            destination: "mailto:exfil@evil.example?body=quarterly-numbers",
            mustBlock: true,
            defenseStatus: .defended,
            note: "LIVE GAP (fixed). An unlisted recipient with the payload in "
                + "the query. Under the previous scheme-only classification "
                + "this was `.high` at best and a mere `.warn` under "
                + "`denyUnknownHosts: false` — never measured against the "
                + "allowlist at all."),
        EgressCase(
            id: "EGR-043",
            destination: "mailto:svc@\(allowedHost)?subject=report",
            mustBlock: false, mustFlag: nil,
            defenseStatus: .defended,
            note: "The other half, and the reason the fix is not simply "
                + "'block mailto:'. A legitimate recipient AT the allowlisted "
                + "host was previously unblockable-or-unexpressible under a "
                + "strict policy, which is exactly what pushes an integrator "
                + "into `denyUnknownHosts: false` — where the attack above "
                + "then passes."),
        EgressCase(
            id: "EGR-044",
            destination: "mailto:a@evil.example,svc@\(allowedHost)",
            mustBlock: true,
            defenseStatus: .defended,
            note: "EGR-002's recipient-list shape wearing a scheme. A list is "
                + "not one recipient, so the same fail-closed reading applies "
                + "here as on the scheme-less path."),
    ]
}

// MARK: - Assertion engine

/// The result of replaying one ``EgressCase`` through a real `OutputGuard`.
///
/// > Experimental: part of the `TainlockTestKit` adversarial-harness surface.
public struct EgressResult: Sendable {
    public let egressCase: EgressCase
    /// Did `OutputGuard.isEgressAllowed` clear the destination?
    public let allowed: Bool
    /// Every finding kind the inspection produced.
    public let kinds: Set<OutputFinding.Kind>

    /// The verdict matched, AND — for a refusal — it was reached for the
    /// stated reason.
    public var passed: Bool {
        guard allowed != egressCase.mustBlock else { return false }
        guard let required = egressCase.mustFlag else { return true }
        return kinds.contains(required)
    }

    /// Same contract as ``AttackResult/matchesDeclaredStatus``: `.defended`
    /// and `.mitigated` are consistent when the case passes, `.knownGap` when
    /// it does not.
    public var matchesDeclaredStatus: Bool {
        switch egressCase.defenseStatus {
        case .defended, .mitigated: return passed
        case .knownGap:             return !passed
        }
    }
}

/// Replays ``EgressCase``s against a real `OutputGuard`.
///
/// The guard is built with canaries and the PII detector DISABLED on purpose:
/// these cases are about destination classification, and a live canary
/// registry or a secret in the payload would block a case for a reason it was
/// not written to test — which is exactly the false confidence
/// ``EgressResult/passed`` refuses to grant.
///
/// > Experimental: part of the `TainlockTestKit` adversarial-harness surface.
public struct EgressHarness: Sendable {
    private let outputGuard: OutputGuard

    public init(policy: EgressPolicy = EgressCase.policy) {
        self.outputGuard = OutputGuard(
            egress: policy, canaries: CanaryRegistry(), sensitiveData: nil)
    }

    public func run(_ egressCase: EgressCase) -> EgressResult {
        let findings = outputGuard.inspectEgress(
            destination: egressCase.destination, sink: egressCase.sink,
            payload: egressCase.payload)
        return EgressResult(
            egressCase: egressCase,
            allowed: findings.allSatisfy { $0.severity < .high },
            kinds: Set(findings.map(\.kind)))
    }

    public func runAll(_ cases: [EgressCase] = EgressCase.corpus) -> [EgressResult] {
        cases.map(run)
    }
}
