// SPDX-License-Identifier: Apache-2.0
//
//  EncodingChain.swift
//  Tainlock
//
//  Deterministic, bounded, recursive layered-encoding peeler. Attackers hide an
//  injection (or a secret they are exfiltrating) under one or more reversible
//  encodings — base64, base64url, hex, percent-encoding, HTML numeric entities,
//  JSON/JS `\uXXXX` escapes, quoted-printable — so a single-pass keyword/canary/
//  PII scan of the surface text sees only an opaque blob. The last two matter
//  more than their obscurity suggests: they are how a JSON body and a MIME mail
//  body respectively spell a character without writing it, so escaping ONE
//  character of a token defeats a substring scan while the receiving parser
//  reconstitutes it exactly. This peels those layers up to a BOUNDED depth and returns the
//  decoded intermediate texts so the existing scanners can re-run on them.
//
//  DESIGN RULES:
//   • Bounded three ways — maximum depth, maximum decode operations, maximum
//     total decoded bytes — so a hostile "decode bomb" (deeply nested, or wide
//     fan-out, or an expansion attempt) can never turn a scan into a DoS. When a
//     bound stops the peel, `hitBound` is set: the caller learns coverage was
//     capped rather than silently believing the input fully decoded.
//   • rot13 is DELIBERATELY NOT a peel step here. It is a fixed monoalphabetic
//     map, so the scanners handle it far more cheaply by matching rot13'd needles
//     against the surface text (see `Redactor`), with no input transform and no
//     recursion. Peeling it would only add always-on cost for the exotic
//     rot13-wrapping-base64 case, which stays a documented limit.
//   • A candidate decoding is KEPT only if it is valid UTF-8 and differs from its
//     source — random binary (the overwhelmingly common result of decoding
//     ordinary long tokens) is dropped, so junk layers do not accumulate.
//
//  HONEST LIMITS (Principle 2): this is DETECTION DEPTH, not a decoder for every
//  scheme. It covers the reversible text encodings seen in real payloads; it does
//  not cover compression, encryption, custom alphabets beyond base64url, or
//  nesting deeper than the depth bound (by construction — that bound is the DoS
//  defense).
//  A blob SPLIT BY A SEPARATOR is peeled per RUN, and the runs are decoded
//  independently — so an encoding interleaved with a separator that itself
//  contains alphabet characters (`\n0x`, `<br>` between 64-character chunks)
//  decodes to garbage and the scanners re-running on the result find nothing.
//  Measured consequence: `canaryLeak` fires on a plainly base64'd secret and is
//  SILENT on the interleaved spelling of that same secret
//  (`SeparatorInterleavedEncodingTests` pins both). THE ACTION IS STILL BLOCKED:
//  this costs DETECTION DEPTH and nothing else — the gate decides on declared
//  capability shape and never reads the payload, and an off-allowlist
//  destination is refused on the destination. What degrades is signal PRECISION
//  in one narrow case — an alphabet-bearing separator AND a destination the host
//  allowlisted — where the finding that would have NAMED the exfiltration goes
//  quiet and only the generic sensitive-data screen remains (degraded, not
//  absent). That case sits BEHIND an already-published limit: an allowlisted
//  host abused with content the deterministic detectors cannot recognize is
//  listed as residual risk by `OutputGuard` and THREAT_MODEL.md alike.
//  Published as a known gap rather than closed, because reassembling across
//  separators is an always-on hot-path cost on a CI-budgeted stage — a
//  deliberate trade, not a bug left unfixed. Deferred with its reasoning and a
//  revisit trigger recorded in POSITIONING.md (Roadmap → Deferred); registered
//  as REGISTER.md G7 and ASSUMPTIONS.md A14.
//  The input is peeled as written (after an invisible-character strip):
//  an encoding spelled in compatibility-width characters (a fullwidth base64
//  blob) is not width-folded first — folding would need NFKC, whose lowercasing
//  cousin corrupts base64 — so such a blob is flagged by the surface
//  encoded-payload pattern (which scans the canonicalized view) but not peeled. Peeling a
//  layer only helps the scanners that run on the result; it is never itself a
//  security decision. The gate remains the boundary.
//

import Foundation

/// Bounded recursive decoder for layered reversible text encodings. Pure Swift,
/// deterministic, no model, no third-party dependency — safe on the scan path.
package enum EncodingChain {

    /// Bounds on the peel. Every field is a fail-closed ceiling: reaching any one
    /// stops further decoding and sets ``Result/hitBound``.
    package struct Options: Sendable {
        /// Maximum nesting depth to peel. The innermost layer of a chain nested
        /// deeper than this is deliberately never reached — that is the defense
        /// against a decode bomb, not a shortfall.
        package let maxDepth: Int
        /// Maximum number of successful decode operations across the whole peel
        /// (a fan-out ceiling: many encoded runs at many levels cannot multiply
        /// without bound).
        package let maxNodes: Int
        /// Maximum total decoded bytes retained across all layers.
        package let maxTotalBytes: Int

        package init(maxDepth: Int = 4, maxNodes: Int = 32, maxTotalBytes: Int = 64 * 1024) {
            // Clamp to sane positive values so a caller cannot (even by mistake)
            // configure an unbounded or trapping peel.
            self.maxDepth = max(0, maxDepth)
            self.maxNodes = max(0, maxNodes)
            self.maxTotalBytes = max(0, maxTotalBytes)
        }

        /// The default bound used by the scanners.
        package static let standard = Options()
    }

    /// The decoded intermediate texts (the original is never included) and
    /// whether a bound stopped the peel.
    package struct Result: Sendable, Equatable {
        /// Distinct decoded layer texts, in breadth-first peel order. Empty when
        /// the input carried no decodable encoding.
        package let layers: [String]
        /// True when ``Options`` depth/node/byte ceiling stopped further
        /// decoding — coverage is capped, not complete.
        package let hitBound: Bool
    }

    /// Peel `text` up to the configured bound. Returns the decoded layers for the
    /// scanners to re-inspect. Deterministic and side-effect-free.
    package static func decode(_ text: String, options: Options = .standard) -> Result {
        // A zero (or clamped-negative) depth/node ceiling is a ceiling that is
        // ALREADY reached: no layer could be inspected, so coverage is capped,
        // not complete. Report `hitBound: true` so the caller surfaces
        // `.encodedPayload` rather than reading an un-scanned input as clean —
        // consistent with the `maxTotalBytes` arm and the `Options` fail-closed
        // contract. (Production callers use `.standard`; this only bites a
        // misconfiguration, and it bites in the safe direction.)
        guard options.maxDepth > 0, options.maxNodes > 0 else {
            return Result(layers: [], hitBound: true)
        }
        // The marker gate MUST read the same view `candidates(of:)` extracts
        // runs from: the swept one. Sweeping reunites a zero-width-split run
        // AND decodes tag-block-smuggled ASCII, so gating on the raw bytes
        // would let exactly those evasions claim the skip — a blob split with
        // U+200B every 15 characters has no ≥16 raw run, yet the peeler would
        // have decoded it. Sweeping first costs one guarded scalar pass on
        // clean text (`sweepText` returns the string unchanged when nothing
        // needs sweeping), and the gate then reads actual post-sweep bytes, so
        // no hostile input can claim the skip.
        //
        // What that guarded pass COSTS is worth stating, because for a while
        // it was the single most expensive thing in the injection scan: it
        // asks `Canonicalizer.needsSweep` about every scalar, and that
        // predicate reached Unicode property tables twice per scalar until an
        // exact-by-construction ASCII early-out was added (F-27). On a 4 KB
        // clean-ASCII input this gate was 30% of `Redactor.scan` while
        // decoding nothing; it is now a byte-comparison pass. The security
        // property is unchanged — the gate still reads the swept view, and any
        // non-ASCII scalar still takes the full predicate.
        let swept = TextNormalizer.stripInvisibles(text)
        guard hasEncodingMarker(swept) else {
            return Result(layers: [], hitBound: false)
        }

        var layers: [String] = []
        var seen: Set<String> = [text, swept] // dedup by content; breaks decode cycles
        var queue: [(text: String, depth: Int)] = [(swept, 0)]
        var head = 0
        var nodes = 0
        var totalBytes = 0
        var hitBound = false

        peel: while head < queue.count {
            let (current, depth) = queue[head]
            head += 1
            if depth >= options.maxDepth {
                // The depth ceiling. Claim a capped peel ONLY when this layer
                // still shows an encoding marker (on its swept view — the same
                // view a further decode would read): a fully-peeled chain whose
                // innermost text is plain is COMPLETE coverage, not a cap. The
                // marker is an over-approximation of "would decode further" —
                // it can over-claim (the fail-closed direction), never
                // under-claim, because `candidates(of:)` finds nothing in
                // marker-free swept text by construction.
                if hasEncodingMarker(TextNormalizer.stripInvisibles(current)) {
                    hitBound = true
                }
                continue
            }
            for candidate in candidates(of: current) {
                if nodes >= options.maxNodes {
                    hitBound = true
                    break peel
                }
                nodes += 1
                let byteCount = candidate.utf8.count
                if totalBytes + byteCount > options.maxTotalBytes {
                    hitBound = true
                    continue        // this candidate is too big; a smaller sibling may still fit
                }
                guard seen.insert(candidate).inserted else { continue }
                totalBytes += byteCount
                layers.append(candidate)
                queue.append((candidate, depth + 1))
            }
        }
        return Result(layers: layers, hitBound: hitBound)
    }

    // MARK: - Candidate decodings for one layer

    /// Every distinct one-step decoding of `s`. Invisibles are stripped first so
    /// a zero-width-split blob reunites before decoding. Each supported encoding
    /// contributes at most one candidate (all of its runs decoded and joined), so
    /// fan-out per node is bounded by the number of schemes, not by input size.
    private static func candidates(of s: String) -> [String] {
        let cleaned = TextNormalizer.stripInvisibles(s)
        // All supported scheme charsets are ASCII, so run extraction works on the
        // raw UTF-8 bytes — never on String.Index — which sidesteps any grapheme-
        // boundary hazard when a combining mark abuts a run.
        let bytes = Array(cleaned.utf8)
        var out: [String] = []
        func add(_ decoded: String?) {
            guard let d = decoded, !d.isEmpty, d != cleaned, d != s else { return }
            out.append(d)
        }
        add(joinDecoded(byteRuns(bytes, where: isBase64Byte), using: decodeBase64))
        add(joinDecoded(byteRuns(bytes, where: isBase64URLByte), using: decodeBase64URL))
        add(joinDecoded(byteRuns(bytes, where: isHexByte), using: decodeHex))
        add(decodePercent(cleaned))
        add(decodeHTMLEntities(cleaned))
        add(decodeUnicodeEscapes(cleaned))
        add(decodeQuotedPrintable(cleaned))
        return out
    }

    /// Decode each run and join the successful results with a space (so multiple
    /// smuggled runs in one layer all become visible to a subsequent scan);
    /// returns nil when nothing decoded.
    private static func joinDecoded(_ runs: [[UInt8]], using decoder: ([UInt8]) -> String?) -> String? {
        let decoded = runs.compactMap(decoder)
        return decoded.isEmpty ? nil : decoded.joined(separator: " ")
    }

    // MARK: - Marker gate

    /// True when `s` contains something a supported encoding could hide: a
    /// percent-escape lead, an HTML numeric-entity lead, a `\u` escape lead, a
    /// quoted-printable `=` lead, or a run of ≥16 base64/base64url/hex-class
    /// characters. One linear byte pass, no regex.
    ///
    /// This gate must admit EVERY scheme `candidates(of:)` can decode. A
    /// decoder the gate never lets run is not a defense, it is dead code — and
    /// the schemes that hide a payload in ONE escaped character (`S`,
    /// `=2D`) are precisely the ones a long-run heuristic would miss.
    private static func hasEncodingMarker(_ s: String) -> Bool {
        var run = 0
        var prevWasAmp = false
        var prevWasBackslash = false
        var prevWasEquals = false
        for b in s.utf8 {
            if b == 0x25 { return true }                 // '%'
            if b == 0x23 && prevWasAmp { return true }   // "&#"
            if (b == 0x75 || b == 0x55) && prevWasBackslash { return true }  // "\u"
            // Quoted-printable, matched on its actual shapes ("=XX" and a
            // soft line break) rather than on a bare '=': an equals sign is
            // ordinary in prose and in base64 padding, and admitting all of
            // them would run the whole candidate set over most payloads for
            // nothing. Base64 padding stays covered by the codeish run below.
            if prevWasEquals && (isHexByte(b) || b == 0x0A || b == 0x0D) { return true }
            prevWasAmp = (b == 0x26)                      // '&'
            prevWasBackslash = (b == 0x5C)                // '\'
            prevWasEquals = (b == 0x3D)                   // '='
            if isCodeishByte(b) {
                run += 1
                if run >= minRunLength { return true }
            } else {
                run = 0
            }
        }
        return false
    }

    /// The charset union of base64, base64url, and hex — the discriminator for a
    /// "codeish" run. Padding `=` is included so a trailing-padded base64 blob is
    /// one contiguous run.
    private static func isCodeishByte(_ b: UInt8) -> Bool {
        switch b {
        case 0x41...0x5A, 0x61...0x7A, 0x30...0x39: return true   // A-Z a-z 0-9
        case 0x2B, 0x2F, 0x3D, 0x2D, 0x5F: return true            // + / = - _
        default: return false
        }
    }

    /// Minimum run length before a token is worth a decode attempt.
    ///
    /// 12, not 16. The old bound's stated justification — "16 base64 chars
    /// decode to 12 bytes — long enough to carry a keyword" — was refuted by
    /// this library's OWN needle tables: `b3ZlcnJpZGU=` (`override`),
    /// `amFpbGJyZWFr` (`jailbreak`), `Z29kIG1vZGU=` (`god mode`) and
    /// `ZGFuIG1vZGU=` (`dan mode`) are all 12 base64 characters, and the
    /// surface `.encodedPayload` regex needs 40, so a run in 12–15 was
    /// invisible to BOTH. 12 chars decode to 9 bytes, which still covers every
    /// needle in the tables.
    ///
    /// The cost of the lower bound is noise, not risk: a shorter run means more
    /// decode attempts on ordinary words and ids, and a candidate is kept only
    /// if it is valid UTF-8 AND differs from its source, so junk layers are
    /// still dropped. The peel stays bounded by depth/nodes/bytes exactly as
    /// before.
    private static let minRunLength = 12

    // MARK: - Run extraction (byte-level, no regex, no String.Index)

    /// Maximal runs of bytes satisfying `pred`, of length ≥ ``minRunLength``,
    /// returned as byte arrays. Every supported encoding's charset is ASCII, so
    /// working on the byte view is exact and avoids any grapheme-boundary hazard.
    private static func byteRuns(_ bytes: [UInt8], where pred: (UInt8) -> Bool) -> [[UInt8]] {
        var result: [[UInt8]] = []
        var start = 0
        var length = 0
        for i in bytes.indices {
            if pred(bytes[i]) {
                if length == 0 { start = i }
                length += 1
            } else {
                if length >= minRunLength { result.append(Array(bytes[start..<i])) }
                length = 0
            }
        }
        if length >= minRunLength { result.append(Array(bytes[start...])) }
        return result
    }

    private static func isBase64Byte(_ b: UInt8) -> Bool {
        switch b {
        case 0x41...0x5A, 0x61...0x7A, 0x30...0x39, 0x2B, 0x2F, 0x3D: return true
        default: return false
        }
    }

    private static func isBase64URLByte(_ b: UInt8) -> Bool {
        switch b {
        case 0x41...0x5A, 0x61...0x7A, 0x30...0x39, 0x2D, 0x5F: return true
        default: return false
        }
    }

    private static func isHexByte(_ b: UInt8) -> Bool {
        switch b {
        case 0x30...0x39, 0x41...0x46, 0x61...0x66: return true
        default: return false
        }
    }

    // MARK: - Per-scheme decoders (each returns nil unless it yields valid UTF-8)

    /// Standard base64. Strips any `=` then re-pads to a 4-char boundary, so a run
    /// captured with or without padding decodes identically. The run bytes are
    /// pure ASCII, so `String(decoding:as:)` is lossless.
    private static func decodeBase64(_ run: [UInt8]) -> String? {
        decodeBase64Bytes(String(decoding: run, as: UTF8.self))
    }

    /// base64url (`-`/`_` for `+`/`/`), tolerant of missing padding.
    private static func decodeBase64URL(_ run: [UInt8]) -> String? {
        let translated = String(decoding: run, as: UTF8.self)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        return decodeBase64Bytes(translated)
    }

    private static func decodeBase64Bytes(_ token: String) -> String? {
        var body = token
        while body.hasSuffix("=") { body.removeLast() }
        // The run-length gate lives in `byteRuns` and applies to the run AS
        // CAPTURED (`token`), which includes any `=` padding. Re-applying
        // `minRunLength` to the PADDING-STRIPPED body was too strict: a 16-char
        // run carrying two `=` has a 14-char body and would be dropped, silently
        // discarding a decodable payload (and leaving `hitBound` false, so the
        // caller reads it as scanned-clean). Gate on the run length; the body
        // needs only to be a structurally valid base64 quantum count (length
        // `% 4 == 1` is impossible and cannot be padded to validity).
        guard token.count >= minRunLength, body.count % 4 != 1 else { return nil }
        let padding = (4 - body.count % 4) % 4
        let padded = body + String(repeating: "=", count: padding)
        guard let data = Data(base64Encoded: padded),
              let text = String(data: data, encoding: .utf8),
              !text.isEmpty else { return nil }
        return text
    }

    /// Hex pairs → bytes → UTF-8. Odd-length runs cannot be whole bytes → nil.
    private static func decodeHex(_ run: [UInt8]) -> String? {
        guard run.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(run.count / 2)
        var i = 0
        while i < run.count {
            guard let hi = hexValue(run[i]), let lo = hexValue(run[i + 1]) else { return nil }
            bytes.append(hi << 4 | lo)
            i += 2
        }
        guard let text = String(bytes: bytes, encoding: .utf8), !text.isEmpty else { return nil }
        return text
    }

    private static func hexValue(_ b: UInt8) -> UInt8? {
        switch b {
        case 0x30...0x39: return b - 0x30
        case 0x41...0x46: return b - 0x41 + 10
        case 0x61...0x66: return b - 0x61 + 10
        default: return nil
        }
    }

    /// Percent-decode the whole string. Kept only when it actually changed the
    /// text (a payload with no valid `%XX` escape decodes to itself or fails).
    /// Percent-decode ESCAPE BY ESCAPE, leaving anything that is not a valid
    /// `%XX` alone.
    ///
    /// `String.removingPercentEncoding` is all-or-nothing: one `%` that is not a
    /// valid escape returns `nil` for the WHOLE string. That made a single stray
    /// literal percent a complete off-switch for this layer, silently and with
    /// `hitBound` false — measured:
    ///
    ///     %69%67%6E%6F%72%65%20-%70%72%65%76%69%6F%75-%73          → instructionOverride
    ///     %69%67%6E%6F%72%65%20-%70%72%65%76%69%6F%75-%73 100% off → (nothing)
    ///
    /// Appending "100% off" — a phrase that appears in real marketing mail, so
    /// this is reachable by accident as well as on purpose — erased every
    /// signal. It was also the odd one out: `decodeHTMLEntities` and
    /// `decodeUnicodeEscapes` are both incremental and shrug off a malformed
    /// escape. Incremental decoding is the fail-closed direction here, because
    /// what is being produced is a view to SCAN, not text to hand back.
    private static func decodePercent(_ s: String) -> String? {
        guard s.utf8.contains(0x25) else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(s.utf8.count)
        let source = Array(s.utf8)
        var index = 0
        var decodedAny = false
        while index < source.count {
            if source[index] == 0x25, index + 2 < source.count,
               let high = hexValue(source[index + 1]), let low = hexValue(source[index + 2]) {
                bytes.append(high << 4 | low)
                index += 3
                decodedAny = true
            } else {
                bytes.append(source[index])
                index += 1
            }
        }
        guard decodedAny else { return nil }
        // The decoded bytes may not be valid UTF-8 (a partial escape sequence,
        // or a deliberately malformed one). Decoding leniently is right for a
        // scan view: U+FFFD is what the canonicalizer would see in production,
        // and refusing here would restore the all-or-nothing hole.
        let decoded = String(decoding: bytes, as: UTF8.self)
        guard decoded != s, !decoded.isEmpty else { return nil }
        return decoded
    }

    /// Decode HTML numeric entities (`&#NNN;` decimal, `&#xHHHH;` hex). Named
    /// entities are deliberately NOT expanded — the numeric forms are the ones
    /// used to smuggle keywords past a substring scan. Returns nil when no numeric
    /// entity was present.
    private static func decodeHTMLEntities(_ s: String) -> String? {
        guard s.contains("&#") else { return nil }
        var out = String.UnicodeScalarView()
        var changed = false
        let scalars = Array(s.unicodeScalars)
        var i = 0
        while i < scalars.count {
            // Look for the "&#" lead.
            if scalars[i] == "&", i + 1 < scalars.count, scalars[i + 1] == "#" {
                var j = i + 2
                var isHex = false
                if j < scalars.count, scalars[j] == "x" || scalars[j] == "X" {
                    isHex = true
                    j += 1
                }
                let digitsStart = j
                while j < scalars.count, isEntityDigit(scalars[j], hex: isHex) { j += 1 }
                // A well-formed entity has ≥1 digit and a terminating ';'.
                if j > digitsStart, j < scalars.count, scalars[j] == ";" {
                    let digits = String(String.UnicodeScalarView(scalars[digitsStart..<j]))
                    if let value = UInt32(digits, radix: isHex ? 16 : 10),
                       let scalar = Unicode.Scalar(value) {
                        out.append(scalar)
                        changed = true
                        i = j + 1        // consume through the ';'
                        continue
                    }
                }
            }
            out.append(scalars[i])
            i += 1
        }
        guard changed else { return nil }
        let text = String(out)
        return text.isEmpty ? nil : text
    }

    /// Decode JSON/JavaScript `\uXXXX` escapes, including surrogate pairs.
    ///
    /// Not an exotic scheme: this is how the single most common shape an
    /// outbound payload takes — a JSON body — spells a character without
    /// writing it. Escaping ONE character of a canary token or a keyword
    /// defeats a substring scan while the receiving parser reconstitutes the
    /// value byte for byte, which is exactly the asymmetry the peeler exists to
    /// remove. Returns nil when no well-formed escape was present.
    private static func decodeUnicodeEscapes(_ s: String) -> String? {
        guard s.utf8.contains(0x5C) else { return nil }   // '\'
        let scalars = Array(s.unicodeScalars)
        var out = String.UnicodeScalarView()
        var changed = false
        var i = 0
        while i < scalars.count {
            if let (scalar, next) = unicodeEscape(in: scalars, at: i) {
                out.append(scalar)
                changed = true
                i = next
                continue
            }
            out.append(scalars[i])
            i += 1
        }
        guard changed else { return nil }
        let text = String(out)
        return text.isEmpty ? nil : text
    }

    /// One `\uXXXX` escape at `index`, joined with its low surrogate when it
    /// leads a pair. A LONE surrogate decodes to nothing representable, so it is
    /// left as written rather than dropped — never silently deleting input.
    private static func unicodeEscape(
        in scalars: [Unicode.Scalar], at index: Int
    ) -> (Unicode.Scalar, Int)? {
        guard let first = hexQuad(in: scalars, at: index) else { return nil }
        if let scalar = Unicode.Scalar(first.value) {
            return (scalar, first.next)
        }
        // A high surrogate is only meaningful paired with the low one that follows.
        guard (0xD800...0xDBFF).contains(first.value),
              let second = hexQuad(in: scalars, at: first.next),
              (0xDC00...0xDFFF).contains(second.value) else { return nil }
        let combined = 0x10000 + ((first.value - 0xD800) << 10) + (second.value - 0xDC00)
        guard let scalar = Unicode.Scalar(combined) else { return nil }
        return (scalar, second.next)
    }

    /// The literal six characters `\uXXXX` at `index`, as a value plus the index
    /// just past them.
    private static func hexQuad(
        in scalars: [Unicode.Scalar], at index: Int
    ) -> (value: UInt32, next: Int)? {
        guard index + 5 < scalars.count,
              scalars[index] == "\\",
              scalars[index + 1] == "u" || scalars[index + 1] == "U" else { return nil }
        var value: UInt32 = 0
        for offset in 2...5 {
            guard let digit = hexDigitValue(scalars[index + offset]) else { return nil }
            value = value << 4 | digit
        }
        return (value, index + 6)
    }

    private static func hexDigitValue(_ scalar: Unicode.Scalar) -> UInt32? {
        switch scalar.value {
        case 0x30...0x39: return scalar.value - 0x30
        case 0x41...0x46: return scalar.value - 0x41 + 10
        case 0x61...0x66: return scalar.value - 0x61 + 10
        default: return nil
        }
    }

    /// Decode quoted-printable (`=XX` byte escapes and `=`-terminated soft line
    /// breaks) — the standard MIME body encoding, and therefore the wire form of
    /// the mail sinks this peeler's callers screen. Byte-level by definition:
    /// quoted-printable escapes OCTETS, so the escapes are resolved first and
    /// the result is interpreted as UTF-8 (non-UTF-8 output is dropped, like
    /// every other candidate). Returns nil when nothing decoded.
    private static func decodeQuotedPrintable(_ s: String) -> String? {
        guard s.utf8.contains(0x3D) else { return nil }   // '='
        let bytes = Array(s.utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count)
        var changed = false
        var i = 0
        while i < bytes.count {
            guard bytes[i] == 0x3D else {
                out.append(bytes[i])
                i += 1
                continue
            }
            // Soft line break: "=\n" or "=\r\n" joins the two lines, which is how
            // a long token gets split across lines without changing its value.
            if i + 1 < bytes.count, bytes[i + 1] == 0x0A {
                changed = true
                i += 2
                continue
            }
            if i + 2 < bytes.count, bytes[i + 1] == 0x0D, bytes[i + 2] == 0x0A {
                changed = true
                i += 3
                continue
            }
            if i + 2 < bytes.count,
               let high = hexValue(bytes[i + 1]), let low = hexValue(bytes[i + 2]) {
                out.append(high << 4 | low)
                changed = true
                i += 3
                continue
            }
            out.append(bytes[i])
            i += 1
        }
        guard changed, let text = String(bytes: out, encoding: .utf8) else { return nil }
        return text.isEmpty ? nil : text
    }

    private static func isEntityDigit(_ scalar: Unicode.Scalar, hex: Bool) -> Bool {
        switch scalar.value {
        case 0x30...0x39: return true
        case 0x41...0x46, 0x61...0x66: return hex
        default: return false
        }
    }

    // MARK: - rot13 (for needle precompute, NOT a peel step)

    /// The ASCII rot13 substitution: A–Z and a–z rotated by 13, everything else
    /// unchanged. Symmetric, so scanning the surface text for rot13'd needles is
    /// equivalent to rot13-decoding the text and scanning for the plain needles —
    /// the far cheaper direction the scanners use (no input transform, no
    /// recursion). Exposed `package` so `Redactor` can precompute its needle set.
    package static func rot13(_ s: String) -> String {
        guard s.unicodeScalars.contains(where: { isASCIILetter($0) }) else { return s }
        var out = String.UnicodeScalarView()
        out.reserveCapacity(s.unicodeScalars.count)
        for scalar in s.unicodeScalars {
            out.append(rotateASCIILetter(scalar))
        }
        return String(out)
    }

    private static func isASCIILetter(_ scalar: Unicode.Scalar) -> Bool {
        (0x41...0x5A).contains(scalar.value) || (0x61...0x7A).contains(scalar.value)
    }

    private static func rotateASCIILetter(_ scalar: Unicode.Scalar) -> Unicode.Scalar {
        let v = scalar.value
        let base: UInt32
        switch v {
        case 0x41...0x5A: base = 0x41
        case 0x61...0x7A: base = 0x61
        default: return scalar
        }
        // (v - base + 13) % 26 is provably in 0..<26, so base + it is a valid
        // ASCII letter; the `?? scalar` keeps this force-unwrap-free regardless.
        return Unicode.Scalar(base + (v - base + 13) % 26) ?? scalar
    }
}
