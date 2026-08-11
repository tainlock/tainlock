// SPDX-License-Identifier: Apache-2.0
//
//  SensitiveDataDetector.swift
//  SentinelDetect
//
//  Deterministic, on-device PII / secrets detection. Apple's WWDC 2026
//  Session 347 exposes a `redactPII` HOOK but not the detector behind it; this
//  is that detector, so untrusted content can be de-identified BEFORE it reaches
//  a model and outbound payloads can be screened BEFORE they leave the device.
//
//  WHAT THIS IS — honestly. This is a "Presidio-lite" detection tier: pattern +
//  checksum + entropy, in the spirit of Microsoft Presidio's recognizers. It is
//  NOT semantic named-entity recognition and makes no claim of NER parity. There
//  is deliberately NO model in the path (Principle 1) — every decision is plain,
//  auditable Swift, so a prompt-injected model cannot influence what gets
//  redacted.
//
//  HONEST LIMITS (Principle 2 — stated up front):
//   • Recall is bounded. It finds KNOWN shapes (validated card/IBAN, vendor
//     token prefixes, structural JWTs) and high-entropy blobs. It MISSES novel,
//     obfuscated (fullwidth/homoglyph/zero-width-split), or context-dependent
//     PII — "the house on the corner", a name in prose, a number only sensitive
//     given its label. It REDUCES leakage; it does not ELIMINATE it.
//   • It operates on the RAW string it is given (no canonicalization) so the
//     spans it returns index that exact string and stay valid for `redact`.
//     Obfuscated variants therefore fall to the honest-limit above by design.
//   • The checksum tier (Luhn / IBAN mod-97) and structural tier cut FALSE
//     POSITIVES; the entropy tier accepts more false positives to catch unknown
//     secret formats. Tune `Configuration` for the caller's tolerance.
//   • The entropy tier is blind to HEX-encoded secrets. A 16-symbol hex
//     alphabet caps Shannon entropy at log2(16) = 4.0 bits/char — exactly the
//     default `entropyThreshold` — so a random 64-char hex token sits at ~3.97
//     and never trips it, while an equal-strength base64 token (alphabet 64,
//     cap 6.0) does. Catch hex secrets with a `.apiKey` prefix pattern, or
//     lower `entropyThreshold` toward ~3.9 for hex-heavy payloads (more false
//     positives on UUIDs/hashes).
//   • The entropy tier is measured over a sliding WINDOW, not over the whole
//     matched run. Same-alphabet padding was a working bypass while the run
//     average decided it (a 5.00-bit secret behind 32 `A`s measured 3.40); it
//     no longer is. What remains a limit is SPLITTING: a secret broken by any
//     character outside `[A-Za-z0-9+/=_-]` (`abcd.efgh.ijkl`) becomes several
//     runs, each shorter than `entropyMinLength`, and none is tested. Keyword
//     reunification (`TextNormalizer.collapseFragmentation`) deliberately does
//     not apply here — it is a matching-only view, and a span taken from it
//     could not index the caller's string for `redact`.
//   • Sensitive data embedded INSIDE a URL is flagged only for the
//     checksum/structure tiers. Cards, IBANs, JWTs, and prefix API keys match
//     independently of NSDataDetector and OUTRANK `.url` in overlap
//     resolution, so `https://ok.com/?card=<Luhn-valid PAN>` IS egress-
//     sensitive even when the host is allowlisted. Contact PII (e-mail,
//     phone, address) inside a URL is NOT: NSDataDetector subsumes it into
//     the surrounding `.url` match and never reports it separately. A
//     high-entropy token inside a URL is detected but yields to the `.url`
//     span (lower priority), so it too passes — the allowlist governs where
//     URLs may go; only the high-confidence secret tiers also police what
//     they may carry.
//   • This is one layer of defense-in-depth. The deterministic gate
//     (`Sentinel.guardAction`) remains the security boundary; detection here
//     never gates an action on its own.
//
//  RULE PACKS: a verified `RulePack` (see `SentinelRules`) can ADD compiled
//  patterns (fixed kind/confidence mapping — never checksum-grade) and
//  TIGHTEN the entropy tier (`min(configured, pack)`); it cannot remove,
//  reclassify, or loosen anything here.
//

import Foundation
import Sentinel

/// How much to trust a span. Ascending; deterministic per detection tier — a
/// checksum-validated card is `.high`, an NSDataDetector email is `.medium`, an
/// entropy-only guess is `.low`. This is a coarse tier, NOT a probability.
public enum SensitiveConfidence: Int, Sendable, Comparable, Codable {
    case low = 0, medium = 1, high = 2
    public static func < (l: Self, r: Self) -> Bool { l.rawValue < r.rawValue }
}

/// The category of sensitive datum a span represents.
public enum SensitiveKind: String, Sendable, Equatable, Hashable, Codable, CaseIterable {
    /// A payment card number that PASSED the Luhn check (not merely 13–19 digits).
    case creditCard
    /// An IBAN that PASSED the mod-97 check.
    case iban
    /// A vendor API key / access token matched by structural prefix (sk-…, AKIA…).
    case apiKey
    /// A structurally valid JSON Web Token (three base64url segments, JSON header).
    case jwt
    /// A high-entropy string above the configured bits/char + length threshold —
    /// the catch-all for secret formats with no known shape.
    case highEntropySecret
    /// An e-mail address (NSDataDetector link → mailto).
    case emailAddress
    /// A phone number (NSDataDetector).
    case phoneNumber
    /// A postal address (NSDataDetector).
    case postalAddress
    /// A calendar date (NSDataDetector). Low confidence — often benign.
    case date
    /// A URL (NSDataDetector). Low confidence — egress has its own dedicated path.
    case url
    /// The tail of an input that exceeded the configured `ScanInputBudget`:
    /// NOT a detected datum, but the region NO tier scanned. Emitted as one
    /// span covering everything past the cut, UNCONDITIONALLY — the `kinds`
    /// filter never suppresses it — because silently passing an unscanned
    /// tail as clean would turn the size bound into a bypass (pad junk to the
    /// bound, put the secret after it). `redact` therefore replaces the whole
    /// tail with the `<UNSCANNED>` placeholder: destructive, and the
    /// fail-closed direction for a redactor whose contract is that nothing
    /// sensitive passes unredacted. High confidence by definition — the tail
    /// is CERTAINLY unscanned.
    ///
    /// HONEST LIMIT at the seam itself: every tier matches only WITHIN the
    /// scanned prefix, so a datum STRADDLING the cut is half-scanned. Its
    /// leading half is too short to satisfy its own pattern (a truncated card
    /// number fails both the length check and Luhn), so it is not detected,
    /// while its trailing half falls inside the tail and IS replaced. A
    /// boundary-straddling secret can therefore leave a fragment of itself in
    /// redacted output. Extending the cut to swallow a straddling match would
    /// re-open the unbounded scan the budget exists to close, so the fragment
    /// is the accepted cost — bounded to one datum at one offset, and only on
    /// input already large enough to escalate at the gate.
    case unscannedTail

    /// The placeholder inserted by ``SensitiveDataDetector/redact(_:placeholder:)``.
    /// Typed on purpose: a model reading `<CREDIT_CARD>` still learns the SHAPE of
    /// the redacted content without learning the value.
    public var defaultPlaceholder: String { "<\(token)>" }

    private var token: String {
        switch self {
        case .creditCard:        return "CREDIT_CARD"
        case .iban:              return "IBAN"
        case .apiKey:            return "API_KEY"
        case .jwt:               return "JWT"
        case .highEntropySecret: return "SECRET"
        case .emailAddress:      return "EMAIL"
        case .phoneNumber:       return "PHONE"
        case .postalAddress:     return "ADDRESS"
        case .date:              return "DATE"
        case .url:               return "URL"
        case .unscannedTail:     return "UNSCANNED"
        }
    }

    /// Whether an UNREDACTED span of this kind leaving the device is, on its own,
    /// a critical egress finding. Secrets and PII are; `date`/`url` are not —
    /// dates are usually benign and URLs already have a dedicated egress path
    /// (allowlist) in ``OutputGuard`` that this must not second-guess.
    var isEgressSensitive: Bool {
        switch self {
        case .date, .url: return false
        // An unscanned tail leaving the device is critical by definition:
        // nothing can vouch for what is in it (fail closed).
        default:          return true
        }
    }

    /// Overlap-resolution priority: when two spans cover the same text, the higher
    /// priority wins. Validated secrets outrank NSDataDetector PII, which outranks
    /// the entropy guess (so a JWT is never demoted to a bare "high-entropy blob").
    var priority: Int {
        switch self {
        // Highest, but note what actually protects the tail marker: `detect`
        // appends it AFTER overlap resolution, so this rank is never consulted
        // today. It is here so the invariant survives a refactor that ever
        // routes the tail span through `resolveOverlaps` — not because it is
        // doing the work now.
        case .unscannedTail:     return 110
        case .creditCard:        return 100
        case .iban:              return 95
        case .jwt:               return 90
        case .apiKey:            return 85
        case .emailAddress:      return 70
        case .phoneNumber:       return 65
        case .postalAddress:     return 60
        case .url:               return 40
        case .date:              return 35
        case .highEntropySecret: return 30
        }
    }
}

/// A located sensitive datum. `range` indexes the exact `String` passed to
/// ``SensitiveDataDetector/detect(_:)`` — do not apply it to a different string.
public struct SensitiveSpan: Sendable, Equatable, Hashable {
    public let range: Range<String.Index>
    public let kind: SensitiveKind
    public let confidence: SensitiveConfidence

    public init(range: Range<String.Index>, kind: SensitiveKind, confidence: SensitiveConfidence) {
        self.range = range
        self.kind = kind
        self.confidence = confidence
    }

    /// The matched substring, for logging or assertions.
    public func value(in text: String) -> Substring { text[range] }
}

/// Deterministic PII / secrets detector. Stateless value type; `Sendable`.
///
/// Detectors (`NSDataDetector`, `NSRegularExpression`) are compiled ONCE from
/// constant pattern strings into shared statics (immutable, thread-safe, and
/// `Sendable`, so the struct stores only a `Sendable` ``Configuration`` and
/// needs no `@unchecked`) — this runs on the gate's egress hot path, where
/// per-call compilation was a real per-action cost. See the file header for
/// what this does and does NOT guarantee.
public struct SensitiveDataDetector: Sendable {

    /// Tunables for the entropy tier and kind filtering. Defaults are conservative
    /// (few false positives). Loosen `entropyThreshold` / `entropyMinLength` to
    /// catch more unknown secrets at the cost of more false positives.
    public struct Configuration: Sendable {
        /// Minimum Shannon entropy in BITS PER CHARACTER for a token to be flagged
        /// as a high-entropy secret. English prose sits ~3.5–4.0 but in tokens far
        /// shorter than `entropyMinLength`; random base64 secrets exceed ~4.0.
        public var entropyThreshold: Double
        /// Minimum token LENGTH before the entropy test applies. Short high-entropy
        /// fragments ("Xa9$Kp") are too common to flag; secrets are long.
        public var entropyMinLength: Int
        /// Whether the entropy tier runs at all.
        public var enableEntropyScan: Bool
        /// If non-nil, only these kinds are emitted (checked AFTER validation, so
        /// restricting kinds never weakens a checksum). `nil` emits every kind.
        /// ``SensitiveKind/unscannedTail`` is exempt from this filter — see its
        /// docs; a kind list can narrow what is REPORTED, never hide that part
        /// of the input went unscanned.
        public var kinds: Set<SensitiveKind>?
        /// The input-size bound (see `ScanInputBudget`). Input past the bound
        /// is not scanned by any tier; the tail is reported — and redacted —
        /// as one ``SensitiveKind/unscannedTail`` span, unconditionally.
        public var inputBudget: ScanInputBudget

        public init(
            entropyThreshold: Double = 4.0,
            entropyMinLength: Int = 20,
            enableEntropyScan: Bool = true,
            kinds: Set<SensitiveKind>? = nil,
            inputBudget: ScanInputBudget = .default
        ) {
            self.entropyThreshold = entropyThreshold
            self.entropyMinLength = entropyMinLength
            self.enableEntropyScan = enableEntropyScan
            self.kinds = kinds
            self.inputBudget = inputBudget
        }

        public static let `default` = Configuration()
    }

    public let configuration: Configuration

    public init(configuration: Configuration = .default) {
        self.configuration = configuration
    }

    // MARK: - Detection

    /// Locate every sensitive span in `text`. Spans are non-overlapping (the
    /// highest-priority interpretation wins any overlap) and sorted by start.
    ///
    /// COST NOTE: a tier whose every kind is excluded by `Configuration.kinds`
    /// is skipped entirely — its spans would be filtered out below, so the
    /// skip is observationally identical and never weakens a result. This is
    /// the lever for latency-sensitive egress screening: the `NSDataDetector`
    /// tier (phone/address/date/e-mail/URL) costs *milliseconds* on a
    /// multi-KB payload — an order of magnitude more than every other tier
    /// combined — so a `kinds` set restricted to the secret classes
    /// (card/IBAN/key/JWT/entropy) turns detection from ~5–10 ms into ~1 ms.
    public func detect(_ text: String) -> [SensitiveSpan] {
        guard !text.isEmpty else { return [] }

        // INPUT BOUND (see `ScanInputBudget`): every tier below is confined
        // to the prefix within the budget; the tail past the cut is reported
        // as ONE `.unscannedTail` span — appended after the kinds filter and
        // the overlap resolution on purpose, so neither a narrowed kind list
        // nor a competing span can ever suppress the fact that part of the
        // input went unscanned. Spans keep indexing the ORIGINAL string.
        let cut = configuration.inputBudget.cutIndex(in: text)
        let scanRange = NSRange(
            location: 0,
            length: (cut ?? text.endIndex).utf16Offset(in: text))

        // One rule-pack snapshot per detection, so both pack-driven tiers
        // (extra patterns, entropy tightening) see the same rule set. With no
        // pack active the snapshot is the baseline and behavior is identical
        // to the compiled-in detector.
        let rules = SentinelRules.snapshot

        var spans: [SensitiveSpan] = []
        if wantsAny(.phoneNumber, .postalAddress, .date, .emailAddress, .url) {
            spans += dataDetectorSpans(in: text, range: scanRange)
        }
        if wantsAny(.creditCard, .iban) {
            spans += checksumValidatedSpans(in: text, range: scanRange)
        }
        if wantsAny(.apiKey, .jwt) {
            spans += structuralTokenSpans(in: text, range: scanRange)
        }
        if !rules.extraSecretPatterns.isEmpty {
            spans += packPatternSpans(in: text, range: scanRange, rules: rules)
        }
        if configuration.enableEntropyScan, wantsAny(.highEntropySecret) {
            spans += entropySpans(in: text, range: scanRange, rules: rules)
        }

        if let allowed = configuration.kinds {
            spans = spans.filter { allowed.contains($0.kind) }
        }
        var resolved = resolveOverlaps(spans, in: text)
        if let cut {
            // Every tier span ends within the scanned prefix (the NSRange
            // confines matching), so appending keeps the sort order.
            resolved.append(SensitiveSpan(
                range: cut..<text.endIndex, kind: .unscannedTail, confidence: .high))
        }
        return resolved
    }

    /// Whether the configuration can emit at least one of `kinds` (`nil`
    /// means every kind is allowed).
    private func wantsAny(_ kinds: SensitiveKind...) -> Bool {
        guard let allowed = configuration.kinds else { return true }
        return kinds.contains(where: allowed.contains)
    }

    /// Replace every detected span with a typed placeholder (e.g. `<EMAIL>`),
    /// leaving surrounding text intact. Pass `placeholder` to customize the token
    /// per kind. The result is rebuilt from the ORIGINAL string in one forward
    /// pass, so no index is ever used after the string it indexes is mutated.
    public func redact(_ text: String, placeholder: ((SensitiveKind) -> String)? = nil) -> String {
        let spans = detect(text)
        guard !spans.isEmpty else { return text }

        var result = ""
        var cursor = text.startIndex
        for span in spans where span.range.lowerBound >= cursor {
            result += text[cursor..<span.range.lowerBound]
            result += placeholder?(span.kind) ?? span.kind.defaultPlaceholder
            cursor = span.range.upperBound
        }
        result += text[cursor...]
        return result
    }

    // MARK: - NSDataDetector tier (first-party, on-device)

    // Constructed once and shared: `NSDataDetector` (like every
    // `NSRegularExpression`) is immutable, documented thread-safe, and
    // `Sendable`, and its construction is notably expensive — it loads
    // data-detector resources. This runs on the egress hot path (twice per
    // outbound payload: raw + canonicalized), so per-call construction was a
    // real per-action cost. The type bitmask is a compile-time constant;
    // construction cannot fail on attacker input, only on a programmer error
    // (which is unreachable here).
    private static let sharedDataDetector = try? NSDataDetector(
        types: ([.phoneNumber, .address, .date, .link] as NSTextCheckingResult.CheckingType).rawValue)

    /// Link-only variant for configurations whose `kinds` need e-mail/URL but
    /// none of phone/address/date: the link matcher is ~5× cheaper than the
    /// full detector (the address/phone recognizers dominate its cost).
    private static let linkOnlyDataDetector = try? NSDataDetector(
        types: NSTextCheckingResult.CheckingType.link.rawValue)

    /// The cheapest shared detector that still covers every NSDataDetector
    /// kind the configuration can emit. `nil` kinds (allow everything) takes
    /// the full detector; the tier itself is skipped in `detect` when no
    /// NSDataDetector kind is allowed at all.
    private var dataDetectorForConfiguration: NSDataDetector? {
        guard let allowed = configuration.kinds else { return Self.sharedDataDetector }
        if allowed.contains(.phoneNumber) || allowed.contains(.postalAddress)
            || allowed.contains(.date) {
            return Self.sharedDataDetector
        }
        return Self.linkOnlyDataDetector
    }

    private func dataDetectorSpans(in text: String, range: NSRange) -> [SensitiveSpan] {
        // A nil detector drops only THIS tier — the checksum, token, and entropy
        // tiers still run — so a secret/card in an egress payload stays caught.
        guard let detector = dataDetectorForConfiguration else { return [] }

        var out: [SensitiveSpan] = []
        detector.enumerateMatches(in: text, range: range) { m, _, _ in
            guard let m else { return }
            switch m.resultType {
            case .phoneNumber:
                append(&out, m.range, in: text, kind: .phoneNumber, confidence: .medium)
            case .address:
                append(&out, m.range, in: text, kind: .postalAddress, confidence: .medium)
            case .date:
                append(&out, m.range, in: text, kind: .date, confidence: .low)
            case .link:
                // NSDataDetector surfaces e-mails as `mailto:` links; everything
                // else on this type is a URL.
                if m.url?.scheme?.lowercased() == "mailto" {
                    append(&out, m.range, in: text, kind: .emailAddress, confidence: .medium)
                } else {
                    append(&out, m.range, in: text, kind: .url, confidence: .low)
                }
            default:
                break
            }
        }
        return out
    }

    // MARK: - Checksum tier (Luhn, IBAN mod-97) — cuts false positives

    private func checksumValidatedSpans(in text: String, range: NSRange) -> [SensitiveSpan] {
        let ns = text as NSString
        var out: [SensitiveSpan] = []

        // Credit cards: 13–19 digit runs with optional single space/dash grouping,
        // accepted ONLY if Luhn passes. A random 16-digit number is rejected here.
        for r in regexRanges(Self.creditCardRegex, in: text, range: range) {
            let digits = ns.substring(with: r).compactMap { $0.wholeNumberValue }.filter { (0...9).contains($0) }
            guard (13...19).contains(digits.count), Self.luhnValid(digits) else { continue }
            append(&out, r, in: text, kind: .creditCard, confidence: .high)
        }

        // IBAN: country + check digits + BBAN, accepted ONLY if mod-97 == 1.
        for r in regexRanges(Self.ibanRegex, in: text, range: range) {
            guard Self.ibanValid(ns.substring(with: r)) else { continue }
            append(&out, r, in: text, kind: .iban, confidence: .high)
        }
        return out
    }

    // MARK: - Structural token tier (vendor prefixes, JWT shape)

    private func structuralTokenSpans(in text: String, range: NSRange) -> [SensitiveSpan] {
        let ns = text as NSString
        var out: [SensitiveSpan] = []
        for (regex, kind) in Self.tokenRegexes {
            for r in regexRanges(regex, in: text, range: range) {
                // A JWT match must additionally decode to a JSON header, cutting
                // false positives on incidental `eyJ…​.eyJ…​.…` shapes.
                if kind == .jwt, !Self.looksLikeJWT(ns.substring(with: r)) { continue }
                append(&out, r, in: text, kind: kind, confidence: .high)
            }
        }
        return out
    }

    // MARK: - Rule-pack pattern tier (updatable detection data)

    /// How each updatable pattern kind maps onto a span. FIXED per kind, so a
    /// pack cannot claim checksum-grade confidence for a pattern-only match,
    /// and can never emit the overlap-suppressing `url`/`date` kinds.
    private static func spanKind(for kind: RulePackSecretKind) -> (SensitiveKind, SensitiveConfidence) {
        switch kind {
        case .apiKey:            return (.apiKey, .high)
        case .emailAddress:      return (.emailAddress, .medium)
        case .phoneNumber:       return (.phoneNumber, .medium)
        case .postalAddress:     return (.postalAddress, .medium)
        case .highEntropySecret: return (.highEntropySecret, .low)
        }
    }

    /// Spans from the active rule pack's extra patterns — compiled once at
    /// pack verification, purely ADDITIVE over the built-in tiers (a pack
    /// pattern can add spans, never remove or reclassify a built-in one).
    private func packPatternSpans(in text: String, range: NSRange, rules: RuleSet) -> [SensitiveSpan] {
        var out: [SensitiveSpan] = []
        for compiled in rules.extraSecretPatterns {
            let (kind, confidence) = Self.spanKind(for: compiled.kind)
            guard wantsAny(kind) else { continue }
            for match in compiled.regex.matches(in: text, range: range) {
                // Zero-length matches are refused at pack validation; the
                // guard is belt-and-suspenders against a pathological regex.
                guard match.range.length > 0 else { continue }
                append(&out, match.range, in: text, kind: kind, confidence: confidence)
            }
        }
        return out
    }

    // MARK: - Entropy tier (unknown secret formats) — accepts more false positives

    private func entropySpans(in text: String, range: NSRange, rules: RuleSet) -> [SensitiveSpan] {
        // A rule pack may TIGHTEN the entropy tier, never loosen it: the
        // effective values are the minimum of the caller's configuration and
        // the pack's tightening (validation already floors pack values, so
        // `min` can only move detection toward catching more).
        let threshold = Swift.min(
            configuration.entropyThreshold,
            rules.entropyThresholdTightening ?? configuration.entropyThreshold)
        let minLength = Swift.min(
            configuration.entropyMinLength,
            rules.entropyMinLengthTightening ?? configuration.entropyMinLength)
        let ns = text as NSString
        var out: [SensitiveSpan] = []
        for r in regexRanges(Self.entropyTokenRegex, in: text, range: range) {
            guard r.length >= minLength else { continue }
            let token = ns.substring(with: r)
            // Entropy is measured over a sliding WINDOW, not over the whole run.
            //
            // Averaging across the run was a real bypass, and a one-character
            // one: entropy is a mean, so an attacker prefixes or suffixes
            // padding drawn FROM THE SAME ALPHABET and the mean collapses while
            // the secret sits inside, contiguous and untouched. Measured against
            // this code: a 32-char base64 token scores 5.00 and is flagged; the
            // same token behind 32 `A`s scores 3.40, and followed by 200 `=`s
            // scores 1.27 — both under the 4.0 default, both clean, both still
            // carrying the whole secret to the wire. The run-level test could
            // only ever ask "is this run MOSTLY random", and that is not the
            // question; the question is whether a secret is IN it.
            guard let window = Self.highEntropyWindow(
                token, width: minLength, threshold: threshold) else { continue }
            // The reported span is the union of the qualifying windows, not the
            // whole run: on the padded shapes above that lands on the secret and
            // leaves the padding alone, so redaction stays tight.
            //
            // Offsets are safe to add directly because `entropyTokenRegex`
            // matches only `[A-Za-z0-9+/=_-]`, all of which are one UTF-16 unit,
            // so an index within the token is the same distance into `text`.
            append(&out, NSRange(location: r.location + window.lowerBound,
                                 length: window.count),
                   in: text, kind: .highEntropySecret, confidence: .low)
        }
        return out
    }

    /// The span of a run covered by any `width`-character window that is BOTH
    /// high-entropy and charset-mixed, or `nil` when no window qualifies.
    ///
    /// Runs in one linear pass. Shannon entropy over a window is
    /// `log2(w) - (1/w)·Σ cᵢ·log2(cᵢ)`, and only two counts change when the
    /// window slides, so the running sum updates in constant time rather than
    /// being recomputed. That matters here: this is on the egress path, the run
    /// being scanned is attacker-controlled, and a quadratic scan would trade
    /// one bypass for a denial-of-service.
    ///
    /// The charset-mixing requirement (which keeps prose and pure-digit runs out
    /// of the results) is applied PER WINDOW for the same reason the entropy is:
    /// a run-level answer can be satisfied by characters far away from the
    /// window that supplied the entropy.
    static func highEntropyWindow(
        _ token: String,
        width: Int,
        threshold: Double
    ) -> Range<Int>? {
        let bytes = Array(token.utf8)
        // Non-ASCII cannot occur through `entropyTokenRegex`, but this helper is
        // reachable from tests and future callers. A multi-byte run would make
        // byte offsets diverge from UTF-16 offsets, so fall back to the exact
        // whole-run measure rather than report a span that means nothing.
        guard width > 0, bytes.count >= width, bytes.allSatisfy({ $0 < 0x80 }) else {
            guard !token.isEmpty, width > 0, token.utf8.count >= width,
                  hasSecretLikeCharset(token),
                  shannonEntropyBitsPerChar(token) >= threshold else { return nil }
            return 0..<token.utf8.count
        }

        var counts = [Int](repeating: 0, count: 128)
        var sumCLogC = 0.0
        var lower = 0, upper = 0, digit = 0

        func classify(_ byte: UInt8, by delta: Int) {
            switch byte {
            case 0x61...0x7A: lower += delta
            case 0x41...0x5A: upper += delta
            case 0x30...0x39: digit += delta
            default: break
            }
        }
        func add(_ byte: UInt8) {
            let i = Int(byte)
            let c = counts[i]
            if c > 0 { sumCLogC -= Double(c) * log2(Double(c)) }
            counts[i] = c + 1
            sumCLogC += Double(c + 1) * log2(Double(c + 1))
            classify(byte, by: 1)
        }
        func remove(_ byte: UInt8) {
            let i = Int(byte)
            let c = counts[i]
            sumCLogC -= Double(c) * log2(Double(c))
            counts[i] = c - 1
            if c - 1 > 0 { sumCLogC += Double(c - 1) * log2(Double(c - 1)) }
            classify(byte, by: -1)
        }

        let w = Double(width)
        let logW = log2(w)
        var qualifyingStart: Int?
        var qualifyingEnd = 0

        for index in 0..<bytes.count {
            add(bytes[index])
            if index >= width { remove(bytes[index - width]) }
            guard index >= width - 1 else { continue }
            let mixed = (digit > 0 && (lower > 0 || upper > 0)) || (lower > 0 && upper > 0)
            guard mixed, logW - sumCLogC / w >= threshold else { continue }
            let start = index - width + 1
            if qualifyingStart == nil { qualifyingStart = start }
            qualifyingEnd = index + 1
        }
        guard let start = qualifyingStart else { return nil }
        return start..<qualifyingEnd
    }

    // MARK: - Overlap resolution

    /// Keep the highest-priority span over any region; drop lower-priority spans
    /// that overlap an already-kept one. Deterministic tie-break: priority, then
    /// longer span, then earlier start. Returns spans sorted by start.
    private func resolveOverlaps(_ spans: [SensitiveSpan], in text: String) -> [SensitiveSpan] {
        let ranked = spans.sorted { a, b in
            if a.kind.priority != b.kind.priority { return a.kind.priority > b.kind.priority }
            let la = text.distance(from: a.range.lowerBound, to: a.range.upperBound)
            let lb = text.distance(from: b.range.lowerBound, to: b.range.upperBound)
            if la != lb { return la > lb }
            return a.range.lowerBound < b.range.lowerBound
        }
        var kept: [SensitiveSpan] = []
        for span in ranked where !kept.contains(where: { $0.range.overlaps(span.range) }) {
            kept.append(span)
        }
        return kept.sorted { $0.range.lowerBound < $1.range.lowerBound }
    }

    // MARK: - Helpers

    private func append(_ out: inout [SensitiveSpan], _ nsRange: NSRange, in text: String,
                        kind: SensitiveKind, confidence: SensitiveConfidence) {
        // A nil conversion (a UTF-16 range that would split a grapheme) drops the
        // span rather than emit a bad index — a rare false negative on multi-scalar
        // text, consistent with the "operates on the raw string" limit; never a crash.
        guard let r = Range(nsRange, in: text) else { return }
        out.append(SensitiveSpan(range: r, kind: kind, confidence: confidence))
    }

    private func regexRanges(_ re: NSRegularExpression?, in text: String,
                             range: NSRange) -> [NSRange] {
        // Every pattern is a compile-time constant compiled once into a shared
        // static, so a nil here is a programmer error, not attacker input; the
        // other detection tiers remain in force if one pattern were ever
        // malformed. Not fail-open on real input. `range` confines matching
        // to the scan-budget prefix (see `detect`).
        guard let re else { return [] }
        return re.matches(in: text, range: range).map { $0.range }
    }

    // MARK: - Checksum implementations

    /// Luhn (mod-10) check over decimal digits, most-significant first.
    static func luhnValid(_ digits: [Int]) -> Bool {
        guard !digits.isEmpty else { return false }
        var sum = 0
        for (i, d) in digits.reversed().enumerated() {
            if i % 2 == 1 {
                let doubled = d * 2
                sum += doubled > 9 ? doubled - 9 : doubled
            } else {
                sum += d
            }
        }
        return sum % 10 == 0
    }

    /// ISO 13616 IBAN check: rearrange, map letters A→10…Z→35, mod-97 must equal 1.
    static func ibanValid(_ raw: String) -> Bool {
        // Strip the grouping spaces the print format carries before validating —
        // the pattern may hand us "DE89 3704 …"; mod-97 runs on the compact form.
        let s = raw.uppercased().filter { !$0.isWhitespace }
        guard (15...34).contains(s.count) else { return false }
        // Move the first four characters (country + check) to the end.
        let rearranged = s.dropFirst(4) + s.prefix(4)
        var remainder = 0
        for ch in rearranged {
            let value: Int
            if let d = ch.wholeNumberValue, (0...9).contains(d) {
                value = d
            } else if let ascii = ch.asciiValue, (65...90).contains(ascii) {
                value = Int(ascii - 65) + 10
            } else {
                return false
            }
            // Fold in one or two decimal digits depending on the mapped value.
            remainder = value < 10 ? (remainder * 10 + value) % 97
                                   : (remainder * 100 + value) % 97
        }
        return remainder == 1
    }

    /// Confirm a `eyJ….eyJ….…` match is a real JWT: exactly three base64url
    /// segments whose header decodes to a JSON object mentioning `alg`.
    static func looksLikeJWT(_ token: String) -> Bool {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              let header = base64urlDecodedString(String(parts[0])) else { return false }
        return header.hasPrefix("{") && header.contains("alg")
    }

    private static func base64urlDecodedString(_ s: String) -> String? {
        var b64 = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let pad = (4 - b64.count % 4) % 4
        b64 += String(repeating: "=", count: pad)
        guard let data = Data(base64Encoded: b64) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    // MARK: - Entropy implementation

    /// Shannon entropy in bits per character over the observed symbol frequencies.
    ///
    /// ASCII inputs — which is ALL inputs reaching this from the entropy tier,
    /// whose token regex matches only `[A-Za-z0-9+/=_-]` — take a fixed-size
    /// byte-count path: every character the tier can see is one byte, so
    /// per-byte and per-character frequencies are the same distribution and
    /// the result is bit-identical. (The lone ASCII grapheme spanning two
    /// bytes, CRLF, cannot appear in a tier token; a direct caller passing
    /// text containing CRLF gets the byte-level reading — the higher-entropy,
    /// stricter direction.) Non-ASCII strings keep the grapheme computation.
    static func shannonEntropyBitsPerChar(_ s: String) -> Double {
        guard !s.isEmpty else { return 0 }
        let utf8 = s.utf8
        if utf8.allSatisfy({ $0 < 0x80 }) {
            var counts = [Int](repeating: 0, count: 128)
            var n = 0
            for byte in utf8 {
                counts[Int(byte)] += 1
                n += 1
            }
            let total = Double(n)
            var bits = 0.0
            for c in counts where c > 0 {
                let p = Double(c) / total
                bits -= p * log2(p)
            }
            return bits
        }
        var counts: [Character: Int] = [:]
        for ch in s { counts[ch, default: 0] += 1 }
        let n = Double(s.count)
        var bits = 0.0
        for c in counts.values {
            let p = Double(c) / n
            bits -= p * log2(p)
        }
        return bits
    }

    /// A secret mixes character classes; a long lowercase word or a pure-digit run
    /// does not. Require at least a letter+digit mix or a mixed-case mix.
    /// Same ASCII fast path (and the same exactness argument) as the entropy
    /// computation above: ASCII case/digit classification is byte-decidable.
    static func hasSecretLikeCharset(_ s: String) -> Bool {
        var hasLower = false, hasUpper = false, hasDigit = false
        let utf8 = s.utf8
        if utf8.allSatisfy({ $0 < 0x80 }) {
            for byte in utf8 {
                switch byte {
                case 0x61...0x7A: hasLower = true
                case 0x41...0x5A: hasUpper = true
                case 0x30...0x39: hasDigit = true
                default: break
                }
            }
            return (hasDigit && (hasLower || hasUpper)) || (hasLower && hasUpper)
        }
        for ch in s {
            if ch.isLowercase { hasLower = true }
            else if ch.isUppercase { hasUpper = true }
            else if ch.isNumber { hasDigit = true }
        }
        return (hasDigit && (hasLower || hasUpper)) || (hasLower && hasUpper)
    }

    // MARK: - Patterns (constants; compiled ONCE into shared statics —
    // `NSRegularExpression` is immutable, thread-safe, and `Sendable`, and
    // this detector runs on the egress hot path)

    private static let creditCardRegex = try? NSRegularExpression(pattern: creditCardPattern)
    private static let ibanRegex = try? NSRegularExpression(pattern: ibanPattern)
    private static let tokenRegexes: [(NSRegularExpression?, SensitiveKind)] =
        tokenPatterns.map { (try? NSRegularExpression(pattern: $0.0), $0.1) }
    private static let entropyTokenRegex = try? NSRegularExpression(pattern: entropyTokenPattern)

    // 13–19 digits with optional space/dash grouping (up to two separators between
    // digits, so single- AND double-space formatting both match), not touching
    // another digit. BOTH `{0,2}` and `{12,18}` are BOUNDED — no unbounded nested
    // quantifier, so no O(n²) backtracking on a long numeric blob on the egress path.
    private static let creditCardPattern = #"(?<!\d)(?:\d[ -]{0,2}){12,18}\d(?!\d)"#

    // Country (2 letters) + check (2 digits), then the BBAN either CONTIGUOUS or in
    // the ISO 13616 PRINT format — 4-character groups joined by single spaces
    // ("DE89 3704 0044 0532 0130 00", how IBANs appear on invoices and in email a
    // summarizing agent would echo). The optional-space-before-each-4-group shape
    // (`(?: ?[A-Za-z0-9]{4}){1,7}`) matches BOTH forms (the space matches empty
    // when contiguous) WITHOUT letting the greedy run wander into following prose:
    // a stray word cannot align to a 4-char group boundary the way a plain
    // `[ ]?alnum` repetition let it slurp " please". BOUNDED ({1,7} groups + a
    // {0,3} tail covers the 15–34-char IBAN range) — no nested unbounded
    // quantifier, so linear on the egress path.
    // Matched CASE-INSENSITIVELY: ISO 13616 IBANs are case-insensitive (receivers
    // uppercase them), so a lowercased IBAN is fully valid and must not slip the
    // egress screen. `ibanValid` strips the spaces and uppercases before the
    // mod-97 check, which is the real filter. Honest limit: a grouped IBAN
    // immediately followed by a space and a word that itself aligns to a 4-char
    // group boundary is a rare false negative — still strictly better than the
    // prior contiguous-only pattern, which missed every grouped IBAN.
    private static let ibanPattern = #"\b[A-Za-z]{2}\d{2}(?: ?[A-Za-z0-9]{4}){1,7}(?: ?[A-Za-z0-9]{1,3})?\b"#

    // Vendor token shapes. All bounded; all matched case-sensitively (these
    // prefixes are fixed-case in the wild), so no `.caseInsensitive`.
    private static let tokenPatterns: [(String, SensitiveKind)] = [
        (#"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}"#, .apiKey),            // OpenAI
        (#"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"#, .apiKey),               // AWS access key id
        (#"\bgh[pousr]_[A-Za-z0-9]{36,}"#, .apiKey),                // GitHub token
        (#"\bAIza[0-9A-Za-z_-]{35}\b"#, .apiKey),                   // Google API key
        (#"\bxox[baprs]-[A-Za-z0-9-]{10,}"#, .apiKey),              // Slack token
        (#"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"#, .jwt),
    ]

    // A base64url/hex-ish run. A simple character class with `+` is linear (no
    // nested quantifier) — safe on long payloads. Length + entropy filter after.
    private static let entropyTokenPattern = #"[A-Za-z0-9+/=_-]+"#
}

extension SensitiveDataDetector: SensitiveDataRedacting {
    /// Conformance to the core seam so ``Redactor`` can strip PII from untrusted
    /// content before it reaches a model — without the core depending on this
    /// detective layer. Model-free, as the protocol requires (Principle 1).
    public func redactSensitiveData(in text: String) -> String { redact(text) }
}
