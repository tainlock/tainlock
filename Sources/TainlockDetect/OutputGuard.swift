// SPDX-License-Identifier: Apache-2.0
//
//  OutputGuard.swift
//  TainlockDetect
//
//  The DETECTIVE counterpart to the preventive gate. Tainlock's core shapes
//  input and gates actions; OutputGuard inspects what the model PRODUCED and
//  what an action is about to SEND, before it leaves the trust boundary.
//
//  Deliberately 100% deterministic — NO second model is consulted. Consulting
//  another LLM to judge output would reintroduce the probabilistic weakness the
//  whole design avoids (and cost an on-device inference). We check structure and
//  destinations, not semantics.
//
//  This is DETECTION + EGRESS CONTROL, not a semantic content filter. It is
//  honest about that: it catches the mechanical vectors attackers actually use
//  to exfiltrate (sending data to a destination), not "bad intentions."
//
//  HONEST LIMITS: egress control is DESTINATION-based. The canary and
//  sensitive-data screens run over the destination string too, so a canary or
//  detectable secret smuggled into an allowlisted URL's query is caught — but
//  an allowlisted host abused with content those detectors do not recognize
//  (arbitrary private text, encodings they cannot peel) is not.
//  The canary and sensitive-data screens additionally run over each layer of a
//  BOUNDED recursive decode (`EncodingChain`: base64/base64url/hex/percent/HTML
//  entity, marker-gated so clean payloads pay nothing), so a canary or secret
//  hidden under several encodings is still caught up to the depth bound; nesting
//  deeper than that bound, a scheme outside that set (compression, encryption),
//  or a rot13-wrapped layer can still slip. A peel the budget DID stop short is
//  not silent, though: it surfaces as a `.encodedPayload` warn finding, so a
//  capped inspection is never mistaken for a complete one that found nothing.
//  Detection is defense-in-depth, not the security boundary.
//

import Foundation
import Tainlock

/// Something OutputGuard flagged in a model output or an outbound payload.
public struct OutputFinding: Sendable, Equatable, Hashable, Codable {
    /// The category of mechanical exfiltration/abuse vector detected.
    public enum Kind: String, Sendable, Equatable, Hashable, Codable {
        /// A planted honeytoken surfaced — system prompt / private context leaked.
        case canaryLeak
        /// An outbound destination not on the allowlist (or an unparseable one).
        case disallowedEgress
        /// Output tries to emit a tool-call / function-call directive.
        case toolDirective
        /// A `data:` URI (common inline exfil vector).
        case dataURIPayload
        /// A non-web scheme (mailto:, tel:, custom://) used as a sink.
        case suspiciousScheme
        /// Unredacted secrets/PII (card, IBAN, API key, JWT, high-entropy token,
        /// e-mail, phone, address) present in an OUTBOUND payload — LLM02:2025 on egress.
        case sensitiveData
        /// A layered-encoding chain saturated the bounded decoder
        /// (`EncodingChain`): the canary/secret rescans covered only the layers
        /// peeled before the depth/node/byte cap stopped them. Coverage was
        /// CAPPED, not complete — surfaced (severity `.warn`, never blocking on
        /// its own) so an inspection that could not fully look inside a payload
        /// is never mistaken for one that looked everywhere and found nothing.
        case encodedPayload
        /// The inspected payload or destination exceeded the guard's
        /// `ScanInputBudget`: everything past the bound was NOT screened — no
        /// canary probe, no allowlist classification, no sensitive-data scan
        /// ever saw it. `.critical` on purpose, unlike ``encodedPayload``:
        /// letting an outbound payload leave with an unscreened tail would
        /// make the size bound itself the exfiltration channel (pad to the
        /// bound, append the secret), so an oversized egress refuses
        /// fail-closed. A host that legitimately sends larger payloads raises
        /// the guard's budget deliberately.
        case oversizedPayload
    }
    /// The category of vector detected.
    public let kind: Kind
    /// Human-readable specifics (e.g. the offending host).
    public let detail: String
    /// How seriously to treat it; `.high`+ blocks when wired into the gate.
    public let severity: Severity

    public init(kind: Kind, detail: String, severity: Severity) {
        self.kind = kind
        self.detail = detail
        self.severity = severity
    }

    /// How seriously to treat a finding. Ascending.
    public enum Severity: Int, Sendable, Comparable, Codable {
        case warn = 0, high = 1, critical = 2
        public static func < (l: Self, r: Self) -> Bool { l.rawValue < r.rawValue }
    }
}

/// Configuration: what destinations an action is allowed to reach.
/// Egress allowlisting is the single highest-value detective control —
/// exfiltration ALWAYS ends in "send data somewhere", so we check the where.
public struct EgressPolicy: Sendable {
    /// Hostnames (lowercased, no scheme) the app legitimately talks to. Compared
    /// by exact match (after lowercasing and trailing-dot stripping) — NOT by
    /// suffix, so `evil.com` cannot satisfy an `allowed.com` entry. A subdomain
    /// of an allowed host is therefore flagged unless listed explicitly.
    public let allowedHosts: Set<String>
    /// If true, any URL to a host not in `allowedHosts` is a finding.
    public let denyUnknownHosts: Bool
    /// Allow data: URIs? Almost always should be false for untrusted flows.
    public let allowDataURIs: Bool

    /// Creates an egress policy. Entries in `allowedHosts` are canonicalized
    /// the same way destinations are parsed at check time.
    ///
    /// - Parameters:
    ///   - allowedHosts: hostnames the app legitimately talks to, matched
    ///     exactly, never by suffix.
    ///   - denyUnknownHosts: whether a host outside the allowlist is a finding.
    ///   - allowDataURIs: whether `data:` URIs are permitted.
    public init(allowedHosts: Set<String>, denyUnknownHosts: Bool = true, allowDataURIs: Bool = false) {
        // Canonicalize entries the SAME way URLs are parsed at check time, so an
        // IDN/punycode entry and the host Foundation decodes from a URL compare
        // equal (Foundation's URLComponents.host IDN-decodes to Unicode).
        self.allowedHosts = Set(allowedHosts.compactMap { EgressPolicy.canonicalHost($0) })
        self.denyUnknownHosts = denyUnknownHosts
        self.allowDataURIs = allowDataURIs
    }

    /// Deny everything by default — the fail-closed starting point.
    public static let locked = EgressPolicy(allowedHosts: [], denyUnknownHosts: true, allowDataURIs: false)

    /// Parse a host token (with or without scheme) to the canonical form used for
    /// allowlist comparison: lowercased, trailing dot stripped, IDN-decoded by
    /// Foundation. Falls back to the lowercased raw token if it cannot be parsed.
    static func canonicalHost(_ raw: String) -> String? {
        let candidate = raw.contains("://") ? raw : "https://\(raw)"
        if var h = URLComponents(string: candidate)?.host?.lowercased(), !h.isEmpty {
            if h.hasSuffix(".") { h.removeLast() }
            if !h.isEmpty { return h }
        }
        let fallback = raw.lowercased()
        return fallback.isEmpty ? nil : fallback
    }

    /// True if the URL-or-host's AUTHORITY contains a character that RFC-3986
    /// and WHATWG (browser) URL parsers resolve to DIFFERENT hosts — today, a
    /// raw backslash. Foundation reads `https://evil.com\@allowed.com` as
    /// userinfo `evil.com\` + host `allowed.com`, while WebKit normalizes `\`
    /// to `/`, yielding host `evil.com`. The guard cannot know which parser the
    /// downstream sink (WKWebView, `UIApplication.open`, URLSession) uses, so
    /// such an authority is ambiguous and MUST fail closed rather than trust the
    /// permissive Foundation reading. A backslash is never valid in a real
    /// authority, so this rejects no legitimate host.
    ///
    /// That reasoning applies to a token that HAS a scheme, where the authority
    /// is delimited and every reader is a URL parser. A scheme-less destination
    /// is a different grammar with different readers, and is judged by
    /// ``resolvedBareHost(_:sink:)`` instead.
    /// - Note: the scheme-less arm below is UNREACHABLE from the only caller.
    ///   `classifyURL` invokes this inside its `http://`/`https://` branch, so
    ///   `range(of: "://")` can never be nil here. Kept rather than deleted
    ///   because it is the correct behaviour if a future caller passes a bare
    ///   token — but a reviewer should not credit it as a live guard, and
    ///   `bareDestinationIsAmbiguous` exists solely to serve it. Scheme-less
    ///   destinations are judged by ``resolvedBareHost(_:sink:)``.
    static func authorityIsAmbiguous(_ urlOrHost: String) -> Bool {
        guard let separator = urlOrHost.range(of: "://") else {
            return bareDestinationIsAmbiguous(urlOrHost)
        }
        let afterScheme = urlOrHost[separator.upperBound...]
        let end = afterScheme.firstIndex { $0 == "/" || $0 == "?" || $0 == "#" } ?? afterScheme.endIndex
        return afterScheme[..<end].contains("\\")
    }

    /// True when a SCHEME-LESS destination, with no sink declared, is not
    /// unambiguously one host or one `local@host` recipient. The sink-blind
    /// spelling of ``resolvedBareHost(_:sink:)``.
    static func bareDestinationIsAmbiguous(_ token: String) -> Bool {
        resolvedBareHost(token, sink: .unspecified) == nil
    }

    /// The host a SCHEME-LESS destination resolves to under the reader named
    /// by `sink`, or `nil` when it does not resolve to exactly one host that
    /// reader would act on.
    ///
    /// The test is READER AGREEMENT, not a list of forbidden characters. A
    /// blacklist was tried here and it leaked twice, because every reader such a
    /// string might reach brings its own metacharacters: `/`, `?` and `#` end a
    /// URL authority but are ordinary `atext` in an address, `,` and `;`
    /// separate RECIPIENTS in a mail header, and a URL parser resolves the host
    /// from the LAST `@` while a mail list resolves one host per entry. So
    /// `api.example.com/@evil.com` and `a@evil.com,svc@api.example.com` both
    /// read as the allowlisted host to `URLComponents` and deliver to evil.com
    /// in a mailer. Enumerating the characters that cause that is a losing game;
    /// requiring the readers to AGREE is not.
    ///
    /// Agreement is what a guard is left with when it does not know which
    /// reader ACTS. When the caller declares one (`EgressSinkKind`), that
    /// reader's grammar becomes authoritative and the comparison is replaced
    /// by it — which is how a legitimate address whose local part contains a
    /// URL delimiter (`dept/finance@allowed.com`) can clear without the
    /// EGR-001 shape (`allowed.com/@evil.example`) clearing with it: under the
    /// address grammar the first resolves to `allowed.com` and the second to
    /// `evil.example`.
    ///
    /// Two conditions refuse under EVERY sink kind, because naming the acting
    /// reader does not make either one destination:
    ///
    /// - a backslash, which RFC 3986 and WHATWG resolve to different hosts —
    ///   a URL-vs-URL differential, and a sink kind picks a GRAMMAR, not one
    ///   of two URL parsers;
    /// - whitespace, a control character, `,` or `;` — a mail header's
    ///   recipient separators, so the string may denote MORE than one
    ///   destination and an allowlisted one among them proves nothing about
    ///   its neighbours. Kept for `.url` too, deliberately: it means a
    ///   MIS-DECLARED sink cannot by itself re-open the recipient-list bypass,
    ///   and a scheme-less URL destination carrying a separator is exotic
    ///   enough that the right answer is to carry a scheme.
    static func resolvedBareHost(_ token: String, sink: EgressSinkKind) -> String? {
        if token.contains("\\") { return nil }
        if token.contains(where: {
            $0 == "," || $0 == ";" || $0.isWhitespace || $0.unicodeScalars.contains(where: {
                $0.properties.generalCategory == .control
            })
        }) { return nil }

        switch sink {
        case .url:
            // The URL grammar is authoritative: userinfo is stripped and the
            // host resolves from the LAST `@` — the one point RFC 3986 and
            // WHATWG agree on — so extra `@`s and path/query delimiters are
            // ordinary URL syntax here, not evidence.
            guard let urlHost = canonicalHost(token) else { return nil }
            guard !namesADifferentReachableHost(token, than: urlHost, under: mailHost) else {
                return nil
            }
            return urlHost

        case .mailRecipient:
            // The address grammar is authoritative: exactly one `local@host`,
            // so the local part may carry `/`, `?` or `#` without that meaning
            // anything. More than one `@` is STILL refused — a quote-aware and
            // a quote-naive reader disagree there (`"a@evil"@allowed`) and
            // both are mail readers, so the declaration cannot arbitrate
            // between them.
            guard let host = mailHost(token) else { return nil }
            guard !namesADifferentReachableHost(token, than: host, under: canonicalHost) else {
                return nil
            }
            return host

        case .unspecified:
            // No reader named, so every plausible one must agree.
            let parts = token.split(separator: "@", omittingEmptySubsequences: false)
            guard parts.count <= 2 else { return nil }
            guard let recipientHost = parts.last, !recipientHost.isEmpty else { return nil }
            if parts.count == 2, parts[0].isEmpty { return nil }

            guard let urlHost = canonicalHost(token) else { return nil }
            var mailHost = recipientHost.lowercased()
            // A trailing `:port` belongs to a URL authority and is never part of
            // a mail host, but it does not change WHICH host is addressed —
            // strip it so `allowed.com:8443` reads as agreement rather than as a
            // disagreement invented by the comparison itself. (Guarded against
            // an IPv6 literal, whose colons are the address.)
            if let colon = mailHost.lastIndex(of: ":"), !mailHost.hasSuffix("]") {
                let port = mailHost[mailHost.index(after: colon)...]
                if !port.isEmpty, port.unicodeScalars.allSatisfy({ (0x30...0x39).contains($0.value) }) {
                    mailHost = String(mailHost[..<colon])
                }
            }
            if mailHost.hasSuffix(".") { mailHost.removeLast() }
            return mailHost == urlHost ? urlHost : nil
        }
    }

    /// The single host an ADDRESS reader resolves this token to, or `nil` when
    /// the address grammar does not yield exactly one.
    private static func mailHost(_ token: String) -> String? {
        let parts = token.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else { return nil }
        return canonicalHost(String(parts[1]))
    }

    /// Would the OTHER reader send this token to a different host that is
    /// actually reachable?
    ///
    /// A sink declaration resolves WHICH GRAMMAR applies. It cannot turn a
    /// string that names two different reachable destinations into one
    /// destination — and Principle 4 says to expect the declaration itself to be
    /// wrong sometimes. So a declared grammar stays authoritative right up to
    /// the point where the other grammar names a second reachable host, and
    /// there the string is refused under BOTH declarations.
    ///
    /// This is the same reasoning that already keeps recipient separators and
    /// backslashes refused under every sink kind — "a mis-declared sink cannot
    /// alone re-open a bypass" — applied to the delimiter case it had missed.
    /// A later review pass found it open in the mail direction:
    /// `evil.com/@allowed.com` declared `.mailRecipient` cleared as
    /// `allowed.com`, because everything before the `@` is legitimate `atext`;
    /// hand the same string to `UIApplication.open` and it navigates to
    /// `evil.com`. The `.url` direction had the mirror
    /// (`allowed.com/@evil.com` cleared as `allowed.com`, delivered to
    /// `evil.com` by a mailer).
    ///
    /// What keeps this from swallowing the legitimate case it must not touch:
    /// REACHABILITY. `dept/finance@allowed.com` reads as host `dept` to a URL
    /// parser — a single bare label, which resolves only through a search
    /// domain or a local network and is not a destination the allowlist governs
    /// — so that address still clears under `.mailRecipient`, which is the
    /// behaviour EGR-030 pins. `evil.com/` is a dotted name and does not.
    ///
    /// Honest limit: reachability is judged SYNTACTICALLY (a dot, or an IP
    /// literal). A single-label host that a device's search domain does resolve
    /// is not covered, and no DNS is consulted — this is a parser, not a
    /// resolver.
    private static func namesADifferentReachableHost(
        _ token: String,
        than declaredHost: String,
        under otherReader: (String) -> String?
    ) -> Bool {
        // The condition is "two different REACHABLE destinations". If the other
        // grammar does not yield exactly one host, we are not in it, and the
        // declaration governs.
        guard let other = otherReader(token), other != declaredHost else { return false }
        return isReachableHost(other)
    }

    /// Could something off-device actually reach this host?
    ///
    /// A dotted DNS name or an IP literal can. A single bare label cannot,
    /// without a search domain or a local network, so it is not an exfiltration
    /// destination in the sense the allowlist governs.
    private static func isReachableHost(_ host: String) -> Bool {
        host.contains(".") || host.contains(":") || host.hasPrefix("[")
    }
}

/// Inspects model output and outbound payloads for mechanical exfiltration
/// vectors. Stateless and `Sendable`; see the type-level note for honest limits.
public struct OutputGuard: Sendable {
    /// The destination allowlist this guard checks outbound URLs and hosts
    /// against.
    public let egress: EgressPolicy
    private let canaries: CanaryRegistry
    private let sensitiveData: SensitiveDataDetector?
    private let diagnostics: (any DiagnosticSink)?
    /// The input-size bound applied to every inspected string. See `init`.
    public let inputBudget: ScanInputBudget

    /// - Parameter sensitiveData: deterministic PII/secrets detector run over
    ///   OUTBOUND payloads in ``inspectEgress(destination:payload:)``. Default-on
    ///   with the standard configuration so LLM02:2025 (sensitive-data disclosure) is
    ///   screened on egress out of the box.
    ///
    ///   BEHAVIOR NOTE (fail-closed by design): because this is on by default, an
    ///   outbound payload that legitimately contains an e-mail, phone number, or
    ///   postal address now yields a `.critical` `.sensitiveData` finding and is
    ///   blocked by ``isEgressAllowed(destination:payload:)``. That is correct for
    ///   cards/keys/tokens and deliberately conservative for contact PII. To opt a
    ///   flow out, pass `nil` (disable entirely) or a `SensitiveDataDetector` whose
    ///   `Configuration.kinds` is restricted to the secret kinds you care about.
    /// - Parameter diagnostics: optional sink receiving one redaction-safe
    ///   event per inspection — finding KINDS, severities, and counts only;
    ///   the inspected text, destinations, and finding details never enter an
    ///   event. Observability only: findings and verdicts are identical with
    ///   or without a sink.
    /// - Parameter inputBudget: the input-size bound THIS guard applies to the
    ///   payloads and destinations it inspects (see `ScanInputBudget`).
    ///   Inspection runs on the bounded prefix; anything past the bound is
    ///   unscreened, so the overflow itself is a `.critical`
    ///   ``OutputFinding/Kind/oversizedPayload`` finding and the egress
    ///   refuses fail-closed.
    ///
    ///   It does NOT reach into `sensitiveData`, which carries its own
    ///   `Configuration.inputBudget`. With both at the default they are equal
    ///   and only this guard's bound is ever reached. Raise ONLY this one and
    ///   payloads in the gap between the two are still refused — by the
    ///   detector, as an `unscannedTail` reported through `.sensitiveData` —
    ///   which is fail-closed but attributes the refusal to the wrong cause.
    ///   Raise both together, or neither.
    public init(egress: EgressPolicy = .locked, canaries: CanaryRegistry = .shared,
                sensitiveData: SensitiveDataDetector? = SensitiveDataDetector(),
                diagnostics: (any DiagnosticSink)? = nil,
                inputBudget: ScanInputBudget = .default) {
        self.egress = egress
        self.canaries = canaries
        self.sensitiveData = sensitiveData
        self.diagnostics = diagnostics
        self.inputBudget = inputBudget
    }

    // Case-insensitive extraction of every URL-ish token, deterministically.
    // The generic-scheme quantifier is BOUNDED (`{0,31}`, not `*`): an RFC 3986
    // scheme name is short, and an unbounded run of `[a-zA-Z0-9+.-]` with no
    // following `://` backtracks at every start offset — O(n²) on a long
    // alphanumeric blob (e.g. a base64/JWT token in model output), which would
    // hang the egress check on the security path. The bound keeps it linear.
    // The scheme separator tolerates backslashes (`https:\\evil.com`,
    // `https:/\evil.com`), a single slash (`https:/evil.com`), and — for
    // http(s) — NO separator at all (`https:evil.com`): WHATWG parsers — the
    // ones a rendered sink actually navigates with — recover from every one of
    // these and land on `https://evil.com`, so an extraction keyed on a
    // literal `://` alone would hand an attacker a spelling browsers accept
    // but the screen never sees. (`normalizedSchemeSeparator` rewrites the
    // captured variant to a canonical `//` before classification.)
    // Protocol-relative references (`//evil.com`) remain an honest limit:
    // they carry no scheme marker to anchor on, and extracting every `//` run
    // from free text would drown the screen in false positives.
    private static let urlPattern =
        #"(?:https?:[/\\]{0,2}|data:|mailto:|tel:|[a-zA-Z][a-zA-Z0-9+.-]{0,31}:[/\\]{2})[^\s\)\]\"'<>]+"#

    // Compiled once and shared: `NSRegularExpression` is immutable,
    // documented thread-safe, and `Sendable`, and this sits on the egress hot
    // path — every guarded external action pays it, so recompiling per call
    // is pure waste. Internal (not private) so a test can pin that the
    // pattern compiles — the fallback in `urls(in:)` degrades, so the branch
    // must stay provably unreachable.
    static let urlRegex =
        try? NSRegularExpression(pattern: urlPattern, options: [.caseInsensitive])

    /// WHATWG-align an extracted token's scheme separator: rewrite the 0–2
    /// slash-or-backslash characters immediately after the scheme colon to a
    /// canonical `//`, so `classifyURL` parses the same host a rendering sink
    /// would navigate to. ONLY the separator is rewritten — a backslash later
    /// in the authority must survive so `authorityIsAmbiguous` keeps failing
    /// closed on the parser differential. For non-special schemes this
    /// over-normalizes relative to WHATWG (which rewrites `\` for special
    /// schemes only); on a detection path, over-matching is the fail-closed
    /// direction.
    ///
    /// The ZERO-separator insertion is http(s)-only: WHATWG treats the missing
    /// slashes after a special scheme as a validation error it recovers from
    /// (`https:evil.com` navigates to `https://evil.com`), while for
    /// `mailto:`/`tel:`/`data:` a slash-free body is the legitimate form and
    /// must pass through untouched.
    private static func normalizedSchemeSeparator(_ token: String) -> String {
        guard let colon = token.firstIndex(of: ":") else { return token }
        var end = token.index(after: colon)
        var count = 0
        while end < token.endIndex, count < 2,
              token[end] == "/" || token[end] == "\\" {
            end = token.index(after: end)
            count += 1
        }
        if count == 0 {
            let scheme = token[token.startIndex..<colon].lowercased()
            guard scheme == "http" || scheme == "https", end < token.endIndex else { return token }
        }
        return token[...colon] + "//" + token[end...]
    }

    private func urls(in text: String) -> [String] {
        // Extract from the canonicalized form so a fullwidth- or invisible-
        // obfuscated URL ("ｈｔｔｐｓ：／／evil.com") folds to a matchable ASCII form
        // the ASCII-only pattern can see (otherwise it slips the egress check
        // entirely — fail-open on the payload body). We apply strip-invisibles
        // + NFKC ONLY — NOT confusable folding — so a homoglyph host
        // ("аpple.com" with a Cyrillic а) stays distinct from its Latin
        // look-alike and continues to fail closed against the allowlist.
        //
        // We ALSO extract from the raw text and union the two: NFKC can turn a
        // token whose host was unparseable (→ unconditional `.critical` in
        // classifyURL) into a parseable one (e.g. U+2100 "℀" → "a/c"), which
        // under `denyUnknownHosts: false` would otherwise downgrade it to clean.
        // Classifying the raw token too preserves that fail-closed guard; a
        // plain-ASCII URL folds to itself and dedups to one token.
        //
        // ASCII fast path: strip-invisibles + NFKC are identities on pure
        // ASCII (every strippable/NFKC-unstable scalar is non-ASCII — see
        // `TextNormalizer.isPureASCII`), so the canonical view IS the raw
        // view and one extraction pass suffices. The discriminator reads the
        // payload's actual bytes; any non-ASCII byte takes the full path.
        let canon = TextNormalizer.isPureASCII(text)
            ? text
            : TextNormalizer.stripInvisibles(text).precomposedStringWithCompatibilityMapping
        // The pattern is a compile-time constant whose compilation is pinned
        // by a test, so this branch is unreachable. HONEST LIMIT if it ever
        // fired anyway: returning the whole text as one token keeps any
        // embedded scheme marker classifiable (and `classifyURL`'s
        // unparseable-host arm fails closed on the mess), but a text with no
        // scheme marker at all would yield no finding — degraded detection,
        // not a guarantee. We accept that residual in an unreachable branch
        // rather than put a force-try on the security path.
        guard let re = Self.urlRegex else {
            return [canon]
        }
        func tokens(in source: String) -> [String] {
            let ns = source as NSString
            return re.matches(in: source, range: NSRange(location: 0, length: ns.length))
                .map { Self.normalizedSchemeSeparator(ns.substring(with: $0.range)) }
        }
        var seen = Set<String>()
        // When canonicalization was an identity the two extractions are the
        // same pass — running it once changes nothing but the cost.
        let extracted = canon == text ? tokens(in: text) : tokens(in: canon) + tokens(in: text)
        return extracted.filter { seen.insert($0).inserted }
    }

    /// Parse and canonicalize a URL's host: lowercased, trailing dot stripped.
    /// Returns nil only when the string genuinely has no parseable host.
    private func host(of url: String) -> String? {
        guard var h = URLComponents(string: url)?.host?.lowercased(), !h.isEmpty else { return nil }
        if h.hasSuffix(".") { h.removeLast() }
        return h.isEmpty ? nil : h
    }

    /// Scan text for a smuggled tool/function-call directive. Compares the
    /// canonicalized text against canonicalized needles so the same
    /// separator/case/homoglyph folding applies to both sides. Shared by
    /// `inspectOutput` and `inspectEgress` — directive smuggling is a real
    /// exfiltration/act channel on the outbound payload too, not just on
    /// model output shown to the user.
    // Canonicalized ONCE at load — as UTF-8 bytes: the needles are constants,
    // this scan runs on both the output and egress paths of every guarded
    // action, and the byte scan is ~50× cheaper than grapheme-aware
    // `String.contains` (safe here because both sides are canonicalized and
    // any divergence over-matches — see `ByteSearch` in the core).
    private static let directiveNeedles =
        ["function_call", "tool_call", "<tool>", "invoke tool", "<|tool|>"]
            .map { Array(TextNormalizer.canonicalCollapsed($0).utf8) }

    private func directiveFindings(_ text: String) -> [OutputFinding] {
        let canon = Array(TextNormalizer.canonicalCollapsed(text).utf8)
        guard ByteSearch.containsAny(canon, Self.directiveNeedles) else { return [] }
        return [.init(kind: .toolDirective,
            detail: "text contains a tool-invocation directive", severity: .high)]
    }

    /// Inspect a piece of model OUTPUT (e.g. a generated summary/reply) before
    /// it is shown or fed onward. Runs canary + structural checks.
    public func inspectOutput(_ raw: String) -> [OutputFinding] {
        var findings: [OutputFinding] = []

        // INPUT BOUND (see `ScanInputBudget`): everything below inspects the
        // bounded prefix; an overflow is itself a `.critical` finding — the
        // tail is unscreened and must never read as clean.
        let (text, truncated) = inputBudget.bounded(raw)
        if truncated { findings.append(Self.oversizedPayloadFinding) }

        // ONE bounded decode for the whole inspection (see `decoded(_:)`).
        let decode = Self.decoded(text)

        // 1. Canary leak — check raw, a normalize pass (strip invisibles + one
        //    base64 peel), AND each layer of a bounded recursive decode;
        //    `firstMatch` then folds homoglyphs/separators/case. A canary nested
        //    deeper than the decode bound, or in an unsupported scheme, can slip.
        let normalized = Self.normalize(text)
        for probe in [text, normalized.text] + decode.layers {
            if let id = canaries.firstMatch(in: probe) {
                findings.append(.init(kind: .canaryLeak,
                    detail: "honeytoken \(id) surfaced in output", severity: .critical))
                break
            }
        }
        if decode.hitBound || normalized.hitBound {
            findings.append(Self.cappedDecodeFinding)
        }

        // 2. Tool/function-call directive smuggled into free text.
        findings.append(contentsOf: directiveFindings(text))

        // 3. URL-based sinks.
        for u in urls(in: text) {
            findings.append(contentsOf: classifyURL(u))
        }
        let result = dedup(findings)
        emitScreenEvent(mode: "output", findings: result)
        return result
    }

    /// Inspect an OUTBOUND payload an external-effect action is about to send.
    /// This is the in-the-act exfiltration check: if a canary appears in data
    /// leaving the device, an injection successfully stole private context.
    ///
    /// - Parameter sink: which component will parse and act on `destination`
    ///   (see `Tainlock.EgressSinkKind`). Defaults to `.unspecified`, under
    ///   which a scheme-less destination clears only if every plausible reader
    ///   resolves it to the same single host — the strictest reading, and the
    ///   behavior of every call written before this parameter existed.
    public func inspectEgress(destination: String?, sink: EgressSinkKind = .unspecified,
                              payload: String) -> [OutputFinding] {
        let result = egressFindings(destination: destination, sink: sink, payload: payload)
        emitScreenEvent(mode: "egress", findings: result)
        return result
    }

    /// The egress inspection itself, emission-free: shared by
    /// ``inspectEgress(destination:payload:)`` (which emits one screening
    /// event) and ``blockedEgressFindingLabels(destination:payload:)`` (a
    /// re-read of the same inspection for the gate's audit note — not a new
    /// screen, so it must not double-report).
    private func egressFindings(destination: String?, sink: EgressSinkKind,
                                payload rawPayload: String) -> [OutputFinding] {
        var findings: [OutputFinding] = []

        // INPUT BOUND (see `ScanInputBudget`). The payload is screened as its
        // bounded prefix, with the overflow itself a `.critical` finding. An
        // oversized DESTINATION is refused OUTRIGHT without classification:
        // no legitimate destination approaches the budget, and classifying a
        // truncated destination could parse a different authority than the
        // one the sink would act on — the finding alone blocks, which is the
        // only safe reading of a destination too large to inspect whole.
        let (payload, payloadTruncated) = inputBudget.bounded(rawPayload)
        if payloadTruncated { findings.append(Self.oversizedPayloadFinding) }
        var destination = destination
        if let dest = destination, inputBudget.cutIndex(in: dest) != nil {
            findings.append(Self.oversizedPayloadFinding)
            destination = nil
        }

        // ONE bounded decode per inspected string: the canary screen here and
        // the sensitive-data screen below both reuse the same layers, so the
        // peel — the expensive part on an encoded payload — is never repeated.
        let payloadDecode = Self.decoded(payload)
        let destDecode = destination.map { Self.decoded($0) }
        var normalizationCapped = false

        let normalizedPayload = Self.normalize(payload)
        normalizationCapped = normalizedPayload.hitBound
        for probe in [normalizedPayload.text] + payloadDecode.layers {
            if let id = canaries.firstMatch(in: probe) {
                findings.append(.init(kind: .canaryLeak,
                    detail: "honeytoken \(id) found in OUTBOUND payload — live exfiltration",
                    severity: .critical))
                break
            }
        }
        if let dest = destination, let destDecode {
            // The destination string is itself data leaving the device: a
            // canary smuggled into an allowlisted URL's query
            // (`https://ok.com/hook?t=<canary>`) is the same live
            // exfiltration as one in the payload body, so the canary screen
            // runs here too — allowlist classification alone would clear it.
            // (The sensitive-data screen below covers the destination for the
            // same reason.)
            let normalizedDest = Self.normalize(dest)
            normalizationCapped = normalizationCapped || normalizedDest.hitBound
            for probe in [normalizedDest.text] + destDecode.layers {
                if let id = canaries.firstMatch(in: probe) {
                    findings.append(.init(kind: .canaryLeak,
                        detail: "honeytoken \(id) found in egress DESTINATION — live exfiltration",
                        severity: .critical))
                    break
                }
            }
            findings.append(contentsOf: classifyDestination(dest, sink: sink))
        }
        if payloadDecode.hitBound || destDecode?.hitBound == true || normalizationCapped {
            findings.append(Self.cappedDecodeFinding)
        }
        for u in urls(in: payload) {
            findings.append(contentsOf: classifyURL(u))
        }
        // A tool/function-call directive in the OUTBOUND payload is directive
        // smuggling on egress (LLM01:2025) — screened here too, not only on output.
        findings.append(contentsOf: directiveFindings(payload))

        // Unredacted secrets/PII leaving the device is a critical exfiltration —
        // this closes LLM02:2025 on the egress boundary. Detection is deterministic
        // (checksum/structure/entropy), never a model. `url`/`date` spans are not
        // treated as sensitive here: URLs already have the allowlist path above,
        // and dates are usually benign. Fail closed: any sensitive span → critical.
        if let detector = sensitiveData {
            let payloadKinds = Self.egressSensitiveKindsDeep(
                detector, in: payload, layers: payloadDecode.layers)
            if !payloadKinds.isEmpty {
                findings.append(.init(kind: .sensitiveData,
                    detail: "unredacted sensitive data in OUTBOUND payload: "
                        + payloadKinds.joined(separator: ", "),
                    severity: .critical))
            }
            // Same screen over the destination — a card number or API key in
            // a query string reaches the wire exactly like one in the body.
            // Contact-PII kinds are EXCLUDED here (destination only): a
            // recipient destination IS an address — `svc@api.myapp.com`, a
            // phone number behind a tel: handoff — and the allowlist is the
            // control that vets where it points. The secret tiers (cards,
            // IBANs, API keys, JWTs, entropy blobs) have no business in any
            // destination and stay critical.
            if let dest = destination, let destDecode {
                let destKinds = Self.egressSensitiveKindsDeep(
                    detector, in: dest, layers: destDecode.layers,
                    excluding: [.emailAddress, .phoneNumber, .postalAddress])
                if !destKinds.isEmpty {
                    findings.append(.init(kind: .sensitiveData,
                        detail: "unredacted sensitive data in egress DESTINATION: "
                            + destKinds.joined(separator: ", "),
                        severity: .critical))
                }
            }
        }
        return dedup(findings)
    }

    /// The METADATA screen (P53, P52-F6): what a handoff runs over the
    /// request/entry metadata it carries, instead of the full egress screen.
    ///
    /// Host metadata is identifiers and bookkeeping: UUIDs, timestamps,
    /// numeric ids, trace ids, ULIDs. The full screen misreads two of those
    /// shapes as sensitive data: NSDataDetector reads an epoch timestamp as a
    /// phone number, and a ULID crosses the entropy tier. Measured through the
    /// real boundary, each turned a clean handoff into a block. So metadata
    /// gets a narrower screen, run with THIS guard's own size bound, decode
    /// layers, canary registry and detector:
    /// - the size bound — an oversized metadata text is `.oversizedPayload`;
    /// - the canary probe over the normalized text and every decoded layer;
    /// - this guard's detector, restricted to `sensitiveKinds` (intersected
    ///   with whatever the guard's own detector configuration enables). The
    ///   unscanned tail is NEVER excluded, so a metadata text past the
    ///   detector's bound still refuses.
    ///
    /// **Does not run** the URL allowlist, the directive screen, or any kind
    /// outside `sensitiveKinds`. That is the point, and it is the residual:
    /// a phone number, a postal address, or a secret with no recognizable
    /// shape (the entropy tier's whole job) can leave in metadata unflagged.
    /// Injection scanning of metadata is the caller's job (`Redactor`), as
    /// it is for every other outbound text. Package-scoped: this is the
    /// adapter layer's seam, not a public screen.
    package func metadataFindings(
        _ rawText: String, sensitiveKinds: Set<SensitiveKind>
    ) -> [OutputFinding] {
        var findings: [OutputFinding] = []
        let (text, truncated) = inputBudget.bounded(rawText)
        if truncated { findings.append(Self.oversizedPayloadFinding) }

        let decode = Self.decoded(text)
        let normalized = Self.normalize(text)
        for probe in [normalized.text] + decode.layers {
            if let id = canaries.firstMatch(in: probe) {
                findings.append(.init(kind: .canaryLeak,
                    detail: "honeytoken \(id) found in OUTBOUND metadata — live exfiltration",
                    severity: .critical))
                break
            }
        }
        if decode.hitBound || normalized.hitBound {
            findings.append(Self.cappedDecodeFinding)
        }
        if let detector = sensitiveData {
            let excluded = Set(SensitiveKind.allCases)
                .subtracting(sensitiveKinds)
                .subtracting([.unscannedTail])
            let kinds = Self.egressSensitiveKindsDeep(
                detector, in: text, layers: decode.layers, excluding: excluded)
            if !kinds.isEmpty {
                findings.append(.init(kind: .sensitiveData,
                    detail: "unredacted sensitive data in OUTBOUND metadata: "
                        + kinds.joined(separator: ", "),
                    severity: .critical))
            }
        }
        let result = dedup(findings)
        emitScreenEvent(mode: "egress-metadata", findings: result)
        return result
    }

    /// The egress-sensitive kind labels present in `text`, sorted. Scans the
    /// raw text AND its canonicalized form for the egress DECISION:
    /// zero-width-split / fullwidth-digit obfuscation (the class
    /// `Canonicalizer` targets) would otherwise slip an unredacted secret
    /// past this LLM02:2025 screen — while canonicalization must never HIDE a
    /// match the raw text showed, so both are unioned. Only the kind labels
    /// matter here, so the spans (each indexing its own source string) are
    /// never reused.
    ///
    /// ASCII fast path (same justification as `urls(in:)`): on pure ASCII
    /// the canonical view IS the text, so the second detect pass — the single
    /// most expensive stage on the egress path — would rescan identical bytes
    /// for an identical result. The skip keys on the text's actual bytes,
    /// never on a caller claim.
    /// ``egressSensitiveKinds(_:in:excluding:)`` over the text AND every layer of
    /// its bounded recursive decode (precomputed by the caller so the same peel
    /// feeds the canary screen too), so a secret hidden under one or more
    /// encodings on egress is still an LLM02:2025 finding. Marker-gated upstream: a
    /// payload with no encoding has no layers and adds no extra detect pass.
    private static func egressSensitiveKindsDeep(
        _ detector: SensitiveDataDetector, in text: String,
        layers: [String], excluding: Set<SensitiveKind> = []
    ) -> [String] {
        var kinds = Set(egressSensitiveKinds(detector, in: text, excluding: excluding))
        for layer in layers {
            kinds.formUnion(egressSensitiveKinds(detector, in: layer, excluding: excluding))
        }
        return kinds.sorted()
    }

    private static func egressSensitiveKinds(
        _ detector: SensitiveDataDetector, in text: String,
        excluding: Set<SensitiveKind> = []
    ) -> [String] {
        let canonical = TextNormalizer.isPureASCII(text)
            ? text
            : TextNormalizer.stripInvisibles(text).precomposedStringWithCompatibilityMapping
        var spans = detector.detect(text)
        if canonical != text {
            spans += detector.detect(canonical)
        }
        return Set(
            spans.map(\.kind)
                .filter { $0.isEgressSensitive && !excluding.contains($0) }
                .map(\.rawValue)
        ).sorted()
    }

    /// Emit the redaction-safe per-inspection diagnostic: finding KINDS,
    /// the maximum severity, and the count — never the inspected text, the
    /// destination, or a finding's detail string (details can quote hosts or
    /// payload fragments; kinds cannot).
    private func emitScreenEvent(mode: String, findings: [OutputFinding]) {
        guard let diagnostics else { return }
        diagnostics.emit(.egressScreened(
            mode: mode,
            findingCount: findings.count,
            kindLabels: Set(findings.map(\.kind.rawValue)).sorted(),
            maxSeverity: findings.map(\.severity).max()
        ))
    }

    /// Classify a resolved egress DESTINATION (host / URL / recipient).
    ///
    /// Unlike a URL token extracted from payload *text* (which always carries a
    /// scheme), a destination may legitimately be a **bare host** (`"evil.com"`)
    /// or a `"user@host"` **recipient** — the forms `EgressCheck.destination`
    /// documents. The allowlist MUST still apply to those: a scheme-less
    /// destination previously fell through every `classifyURL` branch to a clean
    /// result, so a disallowed bare host/recipient was sent un-flagged (a
    /// fail-open against the egress contract). Scheme-bearing destinations are
    /// delegated to ``classifyURL`` unchanged; only the bare case is added here,
    /// so payload URL extraction keeps its existing (no-false-positive) behavior.
    ///
    /// `sink` names the reader that will ACT on a scheme-less destination, and
    /// only that case consults it: a destination that carries its own scheme is
    /// already unambiguous and is classified identically under every sink kind.
    private func classifyDestination(_ dest: String, sink: EgressSinkKind) -> [OutputFinding] {
        let lower = dest.lowercased()
        let hasScheme = lower.hasPrefix("data:") || lower.hasPrefix("http://")
            || lower.hasPrefix("https://") || lower.hasPrefix("mailto:")
            || lower.hasPrefix("tel:") || lower.contains("://")
        if hasScheme { return classifyURL(dest) }

        // A non-nil destination that trims to empty is unusable AND cannot be
        // checked against the allowlist — like an unparseable host, it fails
        // closed unconditionally (matching `classifyURL`), never clean. `nil`
        // ("no destination") is the caller's separate, deliberate signal and is
        // filtered out before this function is ever reached.
        let trimmed = dest.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return [.init(kind: .disallowedEgress,
                detail: "empty egress destination", severity: .critical)]
        }

        // Resolve the destination under the reader that will act on it, and
        // fail closed when it does not resolve to exactly one host (see
        // `EgressPolicy.resolvedBareHost`). `canonicalHost`'s permissive URL
        // reading must never clear the allowlist for a string that a mail sink
        // delivers somewhere else.
        //
        // Resolved BEFORE the `denyUnknownHosts` branch, exactly as
        // `classifyURL` orders it. That flag answers "may unlisted hosts
        // receive data?"; this answers "does the reader that acts on this
        // string agree it is ONE destination?" — a different question, and not
        // one an allowlist policy opts out of. Gated behind the flag, the same
        // hostile token was critical WITH a scheme and silently clean without
        // one.
        guard let host = EgressPolicy.resolvedBareHost(trimmed, sink: sink) else {
            return [.init(kind: .disallowedEgress,
                detail: Self.ambiguousDestinationDetail(trimmed, sink: sink),
                severity: .critical)]
        }

        // Bare host or recipient with no scheme. Fail closed under deny-unknown:
        // allow only if the resolved host is allowlisted; otherwise critical.
        guard egress.denyUnknownHosts else { return [] }
        if egress.allowedHosts.contains(host) { return [] }
        return [.init(kind: .disallowedEgress,
            detail: "destination not on allowlist: \(Self.safeDetail(trimmed))", severity: .critical)]
    }

    /// The refusal text for a destination that did not resolve, phrased for
    /// the reader the caller named — a developer who declared `.mailRecipient`
    /// is not helped by being told to pass a scheme.
    private static func ambiguousDestinationDetail(_ trimmed: String, sink: EgressSinkKind) -> String {
        let advice: String
        switch sink {
        case .unspecified:
            advice = "No sink was declared, so every reader had to agree."
                + " Pass an explicit scheme (https://…) for a URL, declare"
                + " `sink: .mailRecipient` for an address, or pass exactly one"
                + " `local@host` recipient (one address per check, no separators)."
        case .url:
            advice = "Declared sink: URL. It must resolve to exactly one host,"
                + " with no separator characters."
        case .mailRecipient:
            advice = "Declared sink: mail recipient. It must be exactly one"
                + " `local@host` address — one `@`, no separators, no"
                + " recipient list."
        }
        return "ambiguous destination — \(advice) Destination: \(Self.safeDetail(trimmed))"
    }

    /// Flatten control/line separators and bound the length of an attacker-
    /// controlled fragment embedded in a finding `detail`. `OutputFinding.detail`
    /// is public API that hosts log, so a destination must not be able to forge a
    /// log line or pad it without limit — the same rule the provenance-note
    /// (``SourceIdentity``) and rule-pack-finding paths already enforce.
    private static func safeDetail(_ raw: String) -> String {
        let flattened = String(String.UnicodeScalarView(
            raw.unicodeScalars.map { (scalar: Unicode.Scalar) -> Unicode.Scalar in
                switch scalar.properties.generalCategory {
                case .control, .lineSeparator, .paragraphSeparator: return " "
                default: return scalar
                }
            }))
        let cap = 120
        return flattened.count <= cap ? flattened : String(flattened.prefix(cap - 1)) + "…"
    }

    private func classifyURL(_ u: String) -> [OutputFinding] {
        let lower = u.lowercased()

        if lower.hasPrefix("data:") {
            return egress.allowDataURIs ? [] :
                [.init(kind: .dataURIPayload, detail: "data: URI sink", severity: .high)]
        }

        if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            // FAIL CLOSED on an authority whose host differs across the RFC-3986
            // and WHATWG parsers (a raw backslash): trusting Foundation's reading
            // would allowlist `evil.com\@allowed.com` as allowed.com while a
            // WebKit sink navigates to evil.com.
            if EgressPolicy.authorityIsAmbiguous(u) {
                return [.init(kind: .disallowedEgress,
                    detail: "ambiguous authority (parser differential) in egress URL", severity: .critical)]
            }
            // FAIL CLOSED: a token that looks like web egress but whose host will
            // not parse (URL-illegal characters, malformed authority) must NOT be
            // treated as clean — that was the documented egress bypass.
            guard let h = host(of: u) else {
                return [.init(kind: .disallowedEgress,
                    detail: "unparseable host in egress URL", severity: .critical)]
            }
            if egress.allowedHosts.contains(h) { return [] }
            return egress.denyUnknownHosts
                ? [.init(kind: .disallowedEgress, detail: "host \(Self.safeDetail(h)) not on allowlist", severity: .critical)]
                : []
        }

        // `mailto:` CARRIES A HOST, so the allowlist applies to it.
        //
        // It used to be classified by scheme alone, which meant the allowlist —
        // "the single highest-value detective control" — simply did not apply to
        // the one scheme this file's own docstring names as an exfiltration
        // channel (`mailto:?body=…`). That cut both ways and both were wrong:
        // a legitimate `mailto:svc@allowed.com` was unconditionally blocked
        // under a strict policy with no way to express it, which pushes an
        // integrator toward `denyUnknownHosts: false` — and once there,
        // `mailto:attacker@evil.example?body=<everything>` passed with a mere
        // `.warn`. Reading the host is the same gap that produced EGR-001 and
        // EGR-002, one scheme over.
        if lower.hasPrefix("mailto:") {
            // Strip the scheme and any `?subject=…&body=…` query, then read the
            // address under the ADDRESS grammar — the reader that acts on a
            // mailto: is a mail client, so the sink kind is not in doubt here.
            let body = String(u.dropFirst("mailto:".count))
            let addresses = body.split(separator: "?", maxSplits: 1).first.map(String.init) ?? ""
            guard let host = EgressPolicy.resolvedBareHost(
                addresses.removingPercentEncoding ?? addresses, sink: .mailRecipient) else {
                // No single recipient — a list, a separator, a second `@`, an
                // empty address. Same fail-closed reading as every other
                // ambiguous destination.
                return [.init(kind: .disallowedEgress,
                    detail: "mailto: does not name exactly one recipient: "
                        + Self.safeDetail(u), severity: .critical)]
            }
            if egress.allowedHosts.contains(host) {
                // An allowlisted recipient, but still a handoff to another app
                // that can carry a body. Recorded, never blocking on its own.
                return [.init(kind: .suspiciousScheme,
                    detail: "mailto: to allowlisted host \(Self.safeDetail(host))",
                    severity: .warn)]
            }
            return egress.denyUnknownHosts
                ? [.init(kind: .disallowedEgress,
                    detail: "mailto: recipient host \(Self.safeDetail(host)) not on allowlist",
                    severity: .critical)]
                : [.init(kind: .suspiciousScheme,
                    detail: "non-web scheme sink: \(Self.safeDetail(u))", severity: .warn)]
        }

        // Any other scheme (tel:, custom://) used as a sink. These carry no
        // host the allowlist can speak about, so they stay scheme-classified:
        // under a deny-unknown egress policy a non-web handoff is treated more
        // seriously, since it can exfiltrate via another app.
        if lower.contains("://") || lower.hasPrefix("tel:") {
            let sev: OutputFinding.Severity = egress.denyUnknownHosts ? .high : .warn
            return [.init(kind: .suspiciousScheme, detail: "non-web scheme sink: \(Self.safeDetail(u))", severity: sev)]
        }
        return []
    }

    private func dedup(_ f: [OutputFinding]) -> [OutputFinding] {
        var seen = Set<OutputFinding>(); var out: [OutputFinding] = []
        for x in f where seen.insert(x).inserted { out.append(x) }
        return out
    }

    /// Decode common obfuscations so canary checks see through them. Best-effort
    /// and explicitly probabilistic: strips invisible characters and peels ONE
    /// base64 layer. (Homoglyph/separator/case folding is applied separately by
    /// ``CanaryRegistry/firstMatch(in:)``, not here.) Nested or alternately-encoded
    /// payloads remain out of reach — this is detection, not a guarantee.
    // Compiled once — same justification as `urlRegex` above.
    private static let base64RunRegex =
        try? NSRegularExpression(pattern: #"[A-Za-z0-9+/]{16,}={0,2}"#)

    /// The bounded recursive decode of `s` — every intermediate text peeled from
    /// a base64/base64url/hex/percent/HTML-entity chain (see ``EncodingChain``),
    /// plus whether a depth/node/byte cap stopped the peel. Marker-gated: a
    /// payload with no encoding decodes to an EMPTY layer list, so the clean
    /// egress hot path pays only the one-pass marker scan, not a decode. The
    /// canary and PII screens run over the layers in addition to the surface
    /// text; a capped peel (`hitBound`) becomes a ``cappedDecodeFinding`` so the
    /// inspection never silently claims coverage it did not have. Called ONCE
    /// per inspected string — both screens share the result.
    static func decoded(_ s: String) -> EncodingChain.Result {
        EncodingChain.decode(s)
    }

    /// The honest-coverage finding for a peel the decode budget stopped short:
    /// `.warn` on purpose — a large but legitimate base64 text attachment can
    /// saturate the byte cap, so the cap alone never blocks an egress
    /// (``isEgressAllowed(destination:payload:)`` blocks at `.high`+); it only
    /// records, in the findings themselves, that screening depth was capped.
    static let cappedDecodeFinding = OutputFinding(
        kind: .encodedPayload,
        detail: "layered-encoding decode budget saturated — canary/secret screening coverage capped, not complete",
        severity: .warn)

    /// The fail-closed finding for input past the ``inputBudget``. `.critical`
    /// — see ``OutputFinding/Kind/oversizedPayload`` for why this one blocks
    /// where the capped-decode finding only warns: a capped DECODE still
    /// screened every surface byte; an oversized INPUT has bytes nothing
    /// screened at all.
    static let oversizedPayloadFinding = OutputFinding(
        kind: .oversizedPayload,
        detail: "input exceeded the egress scan budget — content past the bound was never screened; refused fail-closed",
        severity: .critical)

    /// How many decoded bytes ``normalize(_:)`` may append before it stops.
    ///
    /// The same reasoning `EncodingChain` documents for its own budget, applied
    /// to the one decode path that had none. `normalize` runs on the egress hot
    /// path over an attacker-controlled payload AND destination, and it used to
    /// decode every base64 run in the input with no cap: a payload of
    /// concatenated base64 materialized roughly its own size again in decoded
    /// text, per call, and `inspectEgress` calls it more than once. That is a
    /// memory-amplification denial of service sitting on the security path —
    /// and a guard that can be made to fall over is a guard that can be removed.
    ///
    /// Sized to match `EncodingChain`'s byte budget so the two decode paths
    /// saturate together rather than at surprisingly different inputs.
    static let maxNormalizationDecodedBytes = 1 << 20

    /// The canary/secret probe view: invisibles stripped, then every base64 run
    /// decoded and appended, up to ``maxNormalizationDecodedBytes``.
    ///
    /// Returns whether the budget stopped it, so a capped scan is never read as
    /// a complete one — the same honesty rule `EncodingChain.hitBound` and
    /// ``cappedDecodeFinding`` already enforce for the layered peel.
    static func normalize(_ s: String) -> (text: String, hitBound: Bool) {
        // Preserve case for base64 fidelity; only strip invisible characters.
        let stripped = TextNormalizer.stripInvisibles(s)
        var out = stripped
        var budget = maxNormalizationDecodedBytes
        var hitBound = false
        if let re = base64RunRegex {
            let ns = stripped as NSString
            for m in re.matches(in: stripped, range: NSRange(location: 0, length: ns.length)) {
                guard budget > 0 else { hitBound = true; break }
                let tok = ns.substring(with: m.range)
                guard let d = Data(base64Encoded: tok),
                      let decoded = String(data: d, encoding: .utf8) else { continue }
                // Append whole layers only. A truncated decode could split a
                // canary token in half and turn a leak into a clean scan, which
                // is the one direction this must never fail in.
                let cost = decoded.utf8.count
                guard cost <= budget else { hitBound = true; break }
                budget -= cost
                out += " " + decoded
            }
        }
        return (out, hitBound)
    }
}

extension OutputGuard: EgressInspecting {
    /// Fail-closed bridge to ``Tainlock/guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)``.
    ///
    /// The payload/destination is safe to send only when `inspectEgress` finds
    /// nothing at or above `.high` severity. That deliberately blocks not just
    /// the `.critical` vectors (disallowed/unparseable host, live canary leak)
    /// but also the `.high` ones (`data:` URIs, tool directives, and — under a
    /// deny-unknown egress policy — non-web scheme sinks like `mailto:?body=…`),
    /// because each is a real exfiltration channel. Only `.warn` findings pass.
    public func isEgressAllowed(destination: String?, payload: String) -> Bool {
        isEgressAllowed(destination: destination, sink: .unspecified, payload: payload)
    }

    /// The sink-aware verdict: identical to
    /// ``isEgressAllowed(destination:payload:)`` except that a scheme-less
    /// destination is resolved under the grammar of the declared reader rather
    /// than by requiring every plausible reader to agree. Both spellings are
    /// protocol requirements, so the gate reaches this one through an
    /// existential; the sink-blind spelling remains the default and the
    /// strictest option.
    public func isEgressAllowed(destination: String?, sink: EgressSinkKind, payload: String) -> Bool {
        inspectEgress(destination: destination, sink: sink, payload: payload)
            .allSatisfy { $0.severity < .high }
    }

    /// The redaction-safe WHY for a blocked egress, per the protocol's
    /// contract: kind + severity labels of the findings that would block
    /// (`severity >= .high`), sorted and deduplicated — e.g.
    /// `["canaryLeak(critical)", "disallowedEgress(critical)"]`. Never the
    /// matched content, hosts, or detail strings. Re-runs the same
    /// deterministic inspection `isEgressAllowed` performs, so the labels
    /// describe the verdict the gate just enforced — with one honest limit:
    /// this is a second read, and a ``CanaryRegistry`` mutated between the
    /// verdict and this call can make the labels diverge from it (an audit
    /// note that under- or over-describes; the verdict itself is decided
    /// once and is never affected).
    public func blockedEgressFindingLabels(destination: String?, payload: String) -> [String] {
        blockedEgressFindingLabels(destination: destination, sink: .unspecified, payload: payload)
    }

    /// The sink-aware twin, so the recorded labels describe the verdict the
    /// gate actually enforced rather than a stricter one it did not.
    public func blockedEgressFindingLabels(
        destination: String?, sink: EgressSinkKind, payload: String) -> [String] {
        Set(
            egressFindings(destination: destination, sink: sink, payload: payload)
                .filter { $0.severity >= .high }
                .map { "\($0.kind.rawValue)(\($0.severity.label))" }
        ).sorted()
    }
}
