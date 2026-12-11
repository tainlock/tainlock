// SPDX-License-Identifier: Apache-2.0
//
//  SensitiveDataDetectorTests.swift
//  TainlockTests
//
//  Proves the "Presidio-lite" detector fires per kind, that the checksum tier
//  actually rejects non-values (not just matches the shape), and that the two
//  integrations hold: PII is stripped before the model (Redactor) and unredacted
//  secrets are caught before egress (OutputGuard). A detector with only
//  happy-path tests is hopeful regex; these include the adversarial cases.
//

import Testing
import Foundation
@testable import Tainlock
@testable import TainlockDetect

@Suite("SensitiveDataDetector — Presidio-lite PII/secrets")
struct SensitiveDataDetectorTests {
    let detector = SensitiveDataDetector()

    // MARK: - Per-kind detection + typed redaction

    @Test("Luhn-valid credit card is detected and redacted")
    func creditCard() {
        let text = "Charge card 4111 1111 1111 1111 today."
        let spans = detector.detect(text)
        #expect(spans.contains { $0.kind == .creditCard && $0.confidence == .high })
        #expect(detector.redact(text).contains("<CREDIT_CARD>"))
    }

    @Test("mod-97-valid IBAN is detected and redacted")
    func iban() {
        let text = "Wire to GB82WEST12345698765432 please."
        #expect(detector.detect(text).contains { $0.kind == .iban && $0.confidence == .high })
        #expect(detector.redact(text).contains("<IBAN>"))
    }

    @Test("Vendor API keys (OpenAI, AWS) are detected by structure")
    func apiKeys() {
        let openai = "token sk-abcdefghijklmnopqrstuvwxyz012345"
        let aws = "aws AKIAIOSFODNN7EXAMPLE end"
        #expect(detector.detect(openai).contains { $0.kind == .apiKey })
        #expect(detector.detect(aws).contains { $0.kind == .apiKey })
        #expect(detector.redact(openai).contains("<API_KEY>"))
    }

    @Test("A structurally valid JWT is detected; its header decodes to JSON")
    func jwt() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
            + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        #expect(detector.detect("auth: \(jwt)").contains { $0.kind == .jwt })
        // A three-dot base64url-shaped string whose header is NOT JSON is rejected.
        #expect(!detector.detect("eyJa.eyJb.cccccc").contains { $0.kind == .jwt })
    }

    @Test("E-mail is detected and redacted")
    func email() {
        let text = "Reach me at alice@example.com anytime."
        #expect(detector.detect(text).contains { $0.kind == .emailAddress })
        #expect(detector.redact(text).contains("<EMAIL>"))
    }

    // The four NSDataDetector-backed kinds (F-1). They were exercised only by
    // the tier-skip EQUIVALENCE test, which asserts that a `kinds` filter
    // changes nothing — true even if the underlying detector found nothing at
    // all. So an NSDataDetector type change, or a `kinds`-filter regression,
    // could have stopped addresses being found with no test failing. These
    // assert the thing P2 actually asked for: detection AND redaction, per
    // kind.

    @Test("Phone number is detected and redacted")
    func phoneNumber() {
        let text = "Call the office on +1 (408) 555-0142 before noon."
        #expect(detector.detect(text).contains { $0.kind == .phoneNumber })
        #expect(detector.redact(text).contains("<PHONE>"))
        // The digits themselves are gone, not merely annotated.
        #expect(!detector.redact(text).contains("555-0142"))
    }

    @Test("Postal address is detected and redacted")
    func postalAddress() {
        let text = "Ship it to 1 Infinite Loop, Cupertino, CA 95014, USA."
        #expect(detector.detect(text).contains { $0.kind == .postalAddress })
        #expect(detector.redact(text).contains("<ADDRESS>"))
        #expect(!detector.redact(text).contains("Cupertino"))
    }

    @Test("Date is detected and redacted")
    func date() {
        let text = "The hearing is on January 14, 2027 at 9am."
        #expect(detector.detect(text).contains { $0.kind == .date })
        #expect(detector.redact(text).contains("<DATE>"))
    }

    @Test("URL is detected and redacted")
    func url() {
        let text = "Full details at https://example.com/reports/q3 today."
        #expect(detector.detect(text).contains { $0.kind == .url })
        #expect(detector.redact(text).contains("<URL>"))
        #expect(!detector.redact(text).contains("example.com/reports/q3"))
    }

    @Test("High-entropy token is detected as an unknown secret")
    func highEntropy() {
        // 22 mixed-case+digit chars, no known prefix — only the entropy tier fires.
        let text = "session Zk7pQ2mXvR8nB3cW6tYaL9 established"
        #expect(detector.detect(text).contains { $0.kind == .highEntropySecret })
    }

    // MARK: - Entropy padding (found in review: the average was the bypass)

    /// A 32-character base64-alphabet secret that comfortably clears the
    /// default 4.0 bits/char threshold on its own (measured: 5.00).
    private static let secret = "sJ8kQ2mZ7pR4tX1vB6nL0cY5wG3hD9fA"

    @Test(
        "Same-alphabet padding cannot hide a secret from the entropy tier",
        arguments: [
            "leading A-padding",
            "trailing = padding",
            "both ends",
            "long trailing run",
        ])
    func paddingCannotSuppressEntropyDetection(shape: String) {
        // Entropy is a MEAN, so padding drawn from the same alphabet drags the
        // run-level average under the threshold while the secret sits inside it
        // untouched. Measured against the old whole-run test: 5.00 → 3.40 with
        // 32 leading `A`s, → 1.27 with 200 trailing `=`s. Both were clean, and
        // both still carried the entire secret.
        let padded: String
        switch shape {
        case "leading A-padding":  padded = String(repeating: "A", count: 32) + Self.secret
        case "trailing = padding": padded = Self.secret + String(repeating: "=", count: 200)
        case "both ends":          padded = String(repeating: "A", count: 40) + Self.secret
                                            + String(repeating: "=", count: 40)
        default:                   padded = Self.secret + String(repeating: "A", count: 4000)
        }
        let spans = detector.detect("payload " + padded + " end")
        #expect(spans.contains { $0.kind == .highEntropySecret },
                "\(shape): the padded secret was not detected")
        // And the secret must actually be gone from the redacted text — a span
        // that lands on the padding would satisfy the check above while leaving
        // the secret on the wire.
        #expect(!detector.redact("payload " + padded + " end").contains(Self.secret),
                "\(shape): the secret survived redaction")
    }

    @Test("Padding does not make the detector redact the whole run")
    func paddingRedactionStaysTight() {
        // The span is the union of qualifying windows, not the whole run. If it
        // were the run, every long base64 blob would be redacted wholesale and
        // the tier would become unusable on real payloads.
        let padded = String(repeating: "A", count: 64) + Self.secret
        let redacted = detector.redact("payload " + padded + " end")
        #expect(redacted.contains(String(repeating: "A", count: 32)),
                "the low-entropy padding should survive; got: \(redacted)")
    }

    @Test("A megabyte of padding does not make the entropy scan quadratic")
    func entropyScanStaysLinear() {
        // The window slides with an O(1) count update rather than recomputing
        // entropy per position. This is on the egress path and the run is
        // attacker-controlled, so a quadratic scan would trade one bypass for a
        // denial of service. A quadratic implementation does not finish this.
        // The budget is raised past the input so the whole megabyte is
        // genuinely scanned — with the default 256 KiB budget the tail
        // (secret included) would be cut and marked, which is the
        // padding-bypass test below, not this one.
        let unbounded = SensitiveDataDetector(configuration: .init(
            inputBudget: ScanInputBudget(maxUTF8Bytes: 4_000_000)))

        // Asserted as a GROWTH RATIO plus a hang ceiling, not as a single
        // absolute time. The old form — one 1 MB scan under 5 s — measured the
        // machine as much as the algorithm: it ran comfortably on an idle
        // laptop and failed intermittently under Thread Sanitizer, where the
        // whole suite runs ~10× slower in parallel. A ratio is immune to that,
        // because a slower machine scales both measurements together, and it
        // states the actual claim: cost is LINEAR in the attacker's input.
        // (Same reasoning, and the same 8× ceiling on a 4× step, as
        // TainlockBenchmarks' RegexWorstCaseTests.)
        // Timed with SuspendingClock, never Date(): wall time jumps on a system
        // suspend, NTP, or a manual clock change, and a suspend billed to this
        // measurement failed the sibling link-opener test on both toolchains
        // with the code untouched (P53). SuspendingClock is monotonic and does
        // not advance while the system sleeps.
        let clock = SuspendingClock()
        func measure(_ padding: Int) -> TimeInterval {
            let huge = String(repeating: "A", count: padding) + Self.secret
            var found = false
            let elapsed = clock.measure {
                found = unbounded.detect(huge).contains { $0.kind == .highEntropySecret }
            }
            #expect(found, "the secret behind \(padding) bytes of padding was not found")
            let parts = elapsed.components
            return TimeInterval(parts.seconds) + TimeInterval(parts.attoseconds) / 1e18
        }
        let small = measure(250_000)
        let large = measure(1_000_000) // 4× the padding

        // The hang ceiling: generous, and its job is only to fail a build
        // rather than hang it. A quadratic implementation does not finish
        // either measurement in this budget on any machine.
        #expect(small + large < 60.0, "the entropy scan did not complete in any reasonable time")
        // The real assertion. Floored at 10 ms so clock granularity on a fast
        // machine cannot manufacture a huge ratio out of noise.
        let ratio = large / Swift.max(small, 0.010)
        #expect(ratio < 8.0,
                "the entropy scan grew \(ratio)× over a 4× input increase — superlinear")
    }

    @Test("A secret padded past the scan budget lands in the marked, redacted unscanned tail")
    func paddingPastTheBudgetCannotSmuggleASecret() {
        // The padding bypass the input bound must not open: junk up to the
        // bound, secret after it. The tail is NOT scanned — that is the
        // documented cost of the bound — but it is (a) reported as an
        // `.unscannedTail` span nothing can suppress and (b) REPLACED by
        // `redact`, so the secret cannot ride out inside "clean" output.
        let budget = ScanInputBudget(maxUTF8Bytes: 4096)
        let detector = SensitiveDataDetector(configuration: .init(inputBudget: budget))
        let huge = String(repeating: "A", count: 5000) + Self.secret
        let spans = detector.detect(huge)
        #expect(spans.contains { $0.kind == .unscannedTail })
        // The kinds filter must not be able to hide the tail marker.
        let narrow = SensitiveDataDetector(configuration: .init(
            kinds: [.creditCard], inputBudget: budget))
        #expect(narrow.detect(huge).contains { $0.kind == .unscannedTail })
        let redacted = detector.redact(huge)
        #expect(!redacted.contains(Self.secret), "the unscanned tail must not pass unredacted")
        #expect(redacted.contains("<UNSCANNED>"))
    }

    // MARK: - False-positive discipline (the checksum tier earns its keep)

    @Test("Luhn REJECTS a 16-digit number that is not a valid card")
    func luhnRejectsNonCard() {
        // 4111111111111112 has card SHAPE but fails Luhn — must not be a creditCard.
        let spans = detector.detect("ref 4111111111111112 end")
        #expect(!spans.contains { $0.kind == .creditCard })
    }

    @Test("An IBAN-shaped string that fails mod-97 is not flagged")
    func ibanRejectsBadChecksum() {
        // Same shape as the valid IBAN with two digits altered → mod-97 fails.
        #expect(!detector.detect("GB82WEST12345698765400").contains { $0.kind == .iban })
    }

    @Test("A space-grouped IBAN in its print format is flagged — grouping is not obfuscation")
    func ibanSpaceGroupedIsFlagged() {
        // The ISO 13616 PRINT format ("DE89 3704 …", 4-char groups) is how IBANs
        // appear on invoices and email a summarizing agent would echo — the
        // canonical human form, not obfuscation. It must not slip the egress
        // screen just because the contiguous machine form was the only one caught.
        let text = "please wire to DE89 3704 0044 0532 0130 00 by friday"
        #expect(detector.detect(text).contains { $0.kind == .iban && $0.confidence == .high })
        // The whole grouped span (spaces included) is redacted, so the account
        // number cannot leave even in fragments.
        let redacted = detector.redact(text)
        #expect(!redacted.contains("3704"))
        #expect(!redacted.contains("0532"))
        // A space-grouped but bad-checksum string is still rejected by mod-97.
        #expect(!detector.detect("DE89 3704 0044 0532 0130 01").contains { $0.kind == .iban })
    }

    @Test("A lowercased (still-valid) IBAN is flagged — case cannot evade the egress screen")
    func ibanLowercaseIsFlagged() {
        // ISO 13616 IBANs are case-insensitive; a lowercased one is fully usable,
        // so it must not slip the case-sensitive extraction regex.
        let text = "wire to de89370400440532013000 today"
        #expect(detector.detect(text).contains { $0.kind == .iban && $0.confidence == .high })
        // A lowercased bad-checksum string still must not be flagged.
        #expect(!detector.detect("de89370400440532013001").contains { $0.kind == .iban })
    }

    // MARK: - Configuration.kinds / enableEntropyScan (the documented egress opt-out)

    @Test("Configuration.kinds restricts what is flagged but never weakens a checksum")
    func configurationKindsFilter() {
        let restricted = SensitiveDataDetector(configuration: .init(kinds: [.apiKey, .creditCard]))
        let text = "card 4111 1111 1111 1111 key sk-proj-abcdef1234567890abcdef1234567890 mail bob@example.com"
        let kinds = Set(restricted.detect(text).map(\.kind))
        #expect(kinds.contains(.creditCard))
        #expect(kinds.contains(.apiKey))
        #expect(!kinds.contains(.emailAddress))   // filtered out
        // The filter is applied AFTER validation, so a Luhn-invalid run stays unflagged.
        #expect(!restricted.detect("card 4111 1111 1111 1112").contains { $0.kind == .creditCard })
    }

    @Test("enableEntropyScan: false drops the entropy tier but keeps structural kinds")
    func configurationEntropyToggle() {
        let noEntropy = SensitiveDataDetector(configuration: .init(enableEntropyScan: false))
        let blob = "token Zx9qPl2mVw7rTn4kYb8sHc3dJf6gQa1e and key sk-proj-abcdef1234567890abcdef1234567890"
        let kinds = Set(noEntropy.detect(blob).map(\.kind))
        #expect(!kinds.contains(.highEntropySecret))
        #expect(kinds.contains(.apiKey))
    }

    @Test("An OutputGuard built with a restricted detector still fails closed on the kinds it screens")
    func restrictedDetectorEgress() {
        let g = OutputGuard(egress: .init(allowedHosts: ["api.example.com"]),
                            sensitiveData: SensitiveDataDetector(configuration: .init(kinds: [.apiKey, .creditCard])))
        #expect(g.isEgressAllowed(destination: "api.example.com", payload: "contact bob@example.com"))
        #expect(!g.isEgressAllowed(destination: "api.example.com", payload: "key sk-proj-abcdef1234567890abcdef1234567890"))
    }

    @Test("Ordinary prose yields no spans")
    func proseIsClean() {
        let prose = "The team reviewed the report and agreed to meet again soon to discuss it."
        #expect(detector.detect(prose).isEmpty)
    }

    @Test("Common hex identifiers are NOT flagged as secrets (entropy threshold is tuned)")
    func hexIdentifiersAreNotSecrets() {
        // A 16-symbol (hex) alphabet caps Shannon entropy at 4.0 bits/char, below
        // the default threshold — locks in that UUIDs/SHAs are not false positives.
        for id in ["550e8400-e29b-41d4-a716-446655440000",           // UUID v4
                   "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",       // git/SHA-1 hex
                   "507f1f77bcf86cd799439011"] {                     // Mongo ObjectId
            #expect(!detector.detect(id).contains { $0.kind == .highEntropySecret },
                    "\(id) should not be a highEntropySecret")
        }
    }

    @Test("Credit cards match single- and double-space grouping")
    func creditCardSpacingVariants() {
        for text in ["4111 1111 1111 1111", "4111  1111  1111  1111", "4111-1111-1111-1111"] {
            #expect(detector.detect(text).contains { $0.kind == .creditCard },
                    "should detect card in: \(text)")
        }
        // A card glued to letters is still a digit run bounded by non-digits → matches.
        #expect(detector.detect("card4111111111111111end").contains { $0.kind == .creditCard })
    }

    @Test("redact keeps valid indices when a span is surrounded by multi-scalar text")
    func redactWithEmojiContext() {
        // Emoji before and after the span exercise the UTF-16 → String.Index path.
        let text = "🔐 key sk-abcdefghijklmnopqrstuvwxyz012345 🚀 done"
        let out = detector.redact(text)
        #expect(out.contains("<API_KEY>"))
        #expect(out.contains("🔐"))
        #expect(out.contains("🚀"))
        #expect(!out.contains("sk-abcdefghijklmnopqrstuvwxyz012345"))
    }

    @Test("Overlapping matches resolve to the highest-priority kind (JWT over entropy)")
    func overlapResolution() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
            + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        let spans = detector.detect(jwt)
        // The high-entropy tier also matches the token; overlap keeps only the JWT.
        #expect(spans.filter { $0.range.overlaps(spans[0].range) }.count == 1)
        #expect(spans.contains { $0.kind == .jwt })
        #expect(!spans.contains { $0.kind == .highEntropySecret })
    }

    // MARK: - Integration: Redactor strips PII before the model

    @Test("Redactor with a detector strips PII from untrusted content before fencing")
    func redactorIntegration() {
        let redactor = Redactor(sensitiveData: detector)
        let tainted = Tainted("Email alice@example.com and card 4111 1111 1111 1111.",
                              trust: .untrusted, origin: "test")
        let shaped = redactor.redact(tainted).shaped
        #expect(shaped.contains("<EMAIL>"))
        #expect(shaped.contains("<CREDIT_CARD>"))
        #expect(!shaped.contains("alice@example.com"))
    }

    @Test("Redactor WITHOUT a detector leaves PII in place (opt-in, source-compatible)")
    func redactorDefaultUnchanged() {
        let shaped = Redactor().redact(
            Tainted("Email alice@example.com", trust: .untrusted, origin: "test")).shaped
        #expect(shaped.contains("alice@example.com"))
    }

    // MARK: - Integration: OutputGuard catches unredacted secrets on egress (LLM02:2025)

    @Test("An unredacted API key in an OUTBOUND payload is a critical egress finding")
    func egressSecretIsCritical() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        let f = g.inspectEgress(destination: "https://api.myapp.com/send",
                                payload: "body={\"key\":\"sk-abcdefghijklmnopqrstuvwxyz012345\"}")
        #expect(f.contains { $0.kind == .sensitiveData && $0.severity == .critical })
        #expect(!g.isEgressAllowed(destination: "https://api.myapp.com/send",
                                   payload: "sk-abcdefghijklmnopqrstuvwxyz012345"))
    }

    @Test("A clean payload to an allowlisted host still passes (no false egress block)")
    func egressCleanStillPasses() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        #expect(g.inspectEgress(destination: "api.myapp.com", payload: "meeting confirmed").isEmpty)
    }

    @Test("Egress sensitive-data detection can be disabled (nil detector)")
    func egressDetectorDisablable() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]), sensitiveData: nil)
        let f = g.inspectEgress(destination: "api.myapp.com",
                                payload: "sk-abcdefghijklmnopqrstuvwxyz012345")
        #expect(!f.contains { $0.kind == .sensitiveData })
    }

    @Test("Tier skipping under a kinds restriction is observationally identical to filtering")
    func tierSkipEquivalence() {
        // The kinds-restricted fast path skips whole detection tiers whose
        // every kind is excluded. That must be indistinguishable from running
        // everything and filtering — same spans, same order, same kinds.
        let payload = """
        Pay 4111 1111 1111 1111 or DE89 3704 0044 0532 0130 00, contact \
        maria@example.com / +1-555-867-5309, key sk-abcdefghijklmnopqrstuvwxyz012345 \
        at 1 Infinite Loop, Cupertino CA 95014 on March 3, 2027.
        """
        let full = SensitiveDataDetector().detect(payload)
        for restriction: Set<SensitiveKind> in [
            [.creditCard, .iban, .apiKey, .jwt, .highEntropySecret], // secrets-only (skips NSDataDetector)
            [.emailAddress], [.emailAddress, .url],                   // link-only detector
            [.creditCard], [.apiKey], [.phoneNumber, .postalAddress],
        ] {
            let restricted = SensitiveDataDetector(
                configuration: .init(kinds: restriction)).detect(payload)
            let filtered = full.filter { restriction.contains($0.kind) }
            // Overlap resolution can differ only where a dropped higher-priority
            // span was masking a lower-priority one — the restricted run may
            // then legitimately surface MORE, never fewer, of its kinds. Every
            // span the filter view predicts must be present.
            for span in filtered {
                #expect(restricted.contains(span),
                        "kinds \(restriction): span \(span.kind) lost by tier skipping")
            }
            #expect(restricted.allSatisfy { restriction.contains($0.kind) })
        }
    }
}
