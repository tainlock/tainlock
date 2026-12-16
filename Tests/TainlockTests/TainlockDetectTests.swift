// SPDX-License-Identifier: Apache-2.0
//
//  TainlockDetectTests.swift
//  TainlockTests
//
//  Every detective control must be PROVEN to fire — a detective layer with no
//  tests proving detection is just hopeful logging. Includes red-green tests for
//  the egress fail-closed fix and the documented tamper-evidence limit.
//

import Testing
import Foundation
import CryptoKit
@testable import Tainlock
@testable import TainlockDetect

// MARK: - Output / egress guardrail

@Suite("OutputGuard — egress & canary")
struct OutputGuardTests {
    @Test("Disallowed egress host is flagged critical")
    func disallowedEgress() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        let f = g.inspectEgress(destination: "https://evil.com/leak?d=secret", payload: "")
        #expect(f.contains { $0.kind == .disallowedEgress && $0.severity == .critical })
    }

    @Test("Allowlisted host passes clean")
    func allowlisted() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        #expect(g.inspectEgress(destination: "https://api.myapp.com/v1/send", payload: "hello").isEmpty)
    }

    @Test("FAIL CLOSED: an unparseable egress URL is flagged, not treated as clean")
    func unparseableHostFailsClosed() {
        // `{` is URL-illegal, so URLComponents cannot parse a host. The old code
        // returned [] here (clean) — the documented critical egress bypass.
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        let f = g.inspectEgress(destination: "https://evil.com/leak?d={SECRET}", payload: "")
        #expect(f.contains { $0.kind == .disallowedEgress && $0.severity == .critical })
    }

    @Test("userinfo@host trick resolves to the real host and is flagged")
    func userinfoTrick() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        let f = g.inspectEgress(destination: "https://api.myapp.com@evil.com/x", payload: "")
        #expect(f.contains { $0.kind == .disallowedEgress })
    }

    @Test("Trailing-dot host is canonicalized to match the allowlist")
    func trailingDotHost() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        #expect(g.inspectEgress(destination: "https://api.myapp.com./v1", payload: "").isEmpty)
    }

    @Test("FAIL CLOSED: backslash-in-authority parser differential is flagged in both URL and destination form")
    func backslashAuthorityParserDifferential() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["allowed.com"]))
        // Foundation reads host as allowed.com; a WebKit sink navigates to evil.com.
        // A URL in the payload body:
        let inPayload = g.inspectEgress(destination: nil,
            payload: "exfil via https://evil.com\\@allowed.com/?d=SECRET now")
        #expect(inPayload.contains { $0.kind == .disallowedEgress && $0.severity == .critical })
        // The same trick as a bare destination:
        let asDest = g.inspectEgress(destination: "evil.com\\@allowed.com", payload: "")
        #expect(asDest.contains { $0.kind == .disallowedEgress && $0.severity == .critical })
        // And isEgressAllowed fails closed:
        #expect(!g.isEgressAllowed(destination: nil, payload: "https://evil.com\\@allowed.com/?d=x"))
    }

    @Test("FAIL CLOSED: a recipient carrying the allowlisted host in its LOCAL PART cannot clear the allowlist")
    func recipientLocalPartCannotImpersonateAnAllowlistedHost() {
        let g = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["api.myapp.com"], denyUnknownHosts: true),
            sensitiveData: nil)
        // `/`, `?` and `#` are all atext in RFC 5322, so each of these is a
        // VALID address that delivers to evil.com — while a URL parser reads
        // host `api.myapp.com` and throws the rest away as a path, query, or
        // fragment. Pre-fix, every one of them passed a locked allowlist.
        for destination in ["api.myapp.com/@evil.com",
                            "api.myapp.com?@evil.com",
                            "api.myapp.com#@evil.com",
                            "api.myapp.com/x?y#z@evil.com"] {
            let findings = g.inspectEgress(destination: destination, payload: "SECRET")
            #expect(
                findings.contains { $0.kind == .disallowedEgress && $0.severity == .critical },
                "not flagged: \(destination)")
            #expect(
                !g.isEgressAllowed(destination: destination, payload: "SECRET"),
                "allowed through: \(destination)")
        }
    }

    @Test("FAIL CLOSED: a recipient LIST ending in an allowlisted address cannot clear the allowlist")
    func recipientListCannotClearTheAllowlist() {
        let g = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["api.myapp.com"], denyUnknownHosts: true),
            sensitiveData: nil)
        // A URL parser resolves the host from the LAST '@' and sees only the
        // allowlisted one; a mailer sees TWO recipients and delivers a copy to
        // evil.com. Order is the whole trick — putting the allowlisted address
        // last was a reliable exfiltration primitive.
        for destination in ["a@evil.com,svc@api.myapp.com",
                            "a@evil.com, svc@api.myapp.com",
                            "a@evil.com;svc@api.myapp.com",
                            "a@evil.com\tsvc@api.myapp.com",
                            "a@evil.com@api.myapp.com"] {
            #expect(
                !g.isEgressAllowed(destination: destination, payload: "SECRET"),
                "allowed through: \(destination)")
            #expect(
                g.inspectEgress(destination: destination, payload: "SECRET")
                    .contains { $0.kind == .disallowedEgress && $0.severity == .critical },
                "not flagged: \(destination)")
        }
    }

    @Test("A parser differential is refused even when the policy allows unknown hosts")
    func parserDifferentialIsNotGatedOnDenyUnknownHosts() {
        // `denyUnknownHosts` answers "may unlisted hosts receive data?"; a
        // parser differential answers "do two readers agree what this string
        // even IS?". Gating the second on the first made the same hostile
        // token critical WITH a scheme and silently clean without one.
        let permissive = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["api.myapp.com"], denyUnknownHosts: false),
            sensitiveData: nil)
        for destination in ["evil.com\\@api.myapp.com",
                            "api.myapp.com/@evil.com",
                            "a@evil.com,svc@api.myapp.com"] {
            #expect(
                !permissive.isEgressAllowed(destination: destination, payload: "SECRET"),
                "allowed through under denyUnknownHosts: false: \(destination)")
        }
        // …while an ordinary unlisted host is still permitted by that policy.
        #expect(permissive.isEgressAllowed(destination: "elsewhere.example", payload: "data"))
    }

    @Test("The legitimate destination forms still pass — the fix is not a blanket refusal")
    func legitimateDestinationFormsStillPass() {
        let g = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["api.myapp.com"], denyUnknownHosts: true),
            sensitiveData: nil)
        // The two forms `EgressCheck.destination` documents…
        #expect(g.isEgressAllowed(destination: "api.myapp.com", payload: "data"))
        #expect(g.isEgressAllowed(destination: "svc@api.myapp.com", payload: "data"))
        // …and a path-bearing destination said unambiguously, with a scheme.
        #expect(g.isEgressAllowed(destination: "https://api.myapp.com/v1/upload", payload: "data"))
        // Spellings that only LOOK like a disagreement: a port, a trailing
        // root dot, and case are all the same host to both readers, and the
        // reader-agreement test must not invent a conflict out of them.
        #expect(g.isEgressAllowed(destination: "api.myapp.com:8443", payload: "data"))
        #expect(g.isEgressAllowed(destination: "api.myapp.com.", payload: "data"))
        #expect(g.isEgressAllowed(destination: "API.MYAPP.COM", payload: "data"))
        // A genuinely different recipient is still refused.
        #expect(!g.isEgressAllowed(destination: "attacker@evil.com", payload: "data"))
    }

    @Test("A scheme-less path destination fails closed, and says how to disambiguate it")
    func schemelessPathDestinationFailsClosedWithRemediation() {
        let g = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["api.myapp.com"], denyUnknownHosts: true),
            sensitiveData: nil)
        // Ambiguity resolves closed even when the intent was probably a URL:
        // nothing in the string says whether a URL reader or a recipient
        // reader gets it. The finding has to be actionable, or a developer
        // reads a correct refusal as a false positive.
        let findings = g.inspectEgress(destination: "api.myapp.com/webhook", payload: "data")
        let egressFinding = findings.first { $0.kind == .disallowedEgress }
        #expect(egressFinding?.severity == .critical)
        #expect(egressFinding?.detail.contains("explicit scheme") == true)
    }

    @Test("Declaring the acting reader clears a legitimate address WITHOUT clearing the attack shape")
    func declaredSinkResolvesTheGrammarNotTheAllowlist() {
        let g = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["api.myapp.com"], denyUnknownHosts: true),
            sensitiveData: nil)
        // The pair that justifies the whole parameter. Both are `X/Y@Z`; only
        // the address reading tells them apart, and declaring the mail sink is
        // what makes that reading authoritative.
        #expect(g.isEgressAllowed(destination: "dept/finance@api.myapp.com",
                                  sink: .mailRecipient, payload: "data"))
        #expect(!g.isEgressAllowed(destination: "api.myapp.com/@evil.example",
                                   sink: .mailRecipient, payload: "data"))
        // The declaration resolves a grammar. It is not a licence, so the
        // allowlist still decides, and a shape neither mail reader agrees on
        // is still refused.
        #expect(!g.isEgressAllowed(destination: "dept/finance@evil.example",
                                   sink: .mailRecipient, payload: "data"))
        #expect(!g.isEgressAllowed(destination: "\"a@evil.example\"@api.myapp.com",
                                   sink: .mailRecipient, payload: "data"))
        #expect(!g.isEgressAllowed(destination: "api.myapp.com",
                                   sink: .mailRecipient, payload: "data"))
        // Under a declared URL sink the URL reading is authoritative — that is
        // the point — but an unlisted host is unlisted under every reader.
        #expect(!g.isEgressAllowed(destination: "evil.example/x", sink: .url, payload: "data"))
        // CHANGED in review, and the change is a tightening. This
        // expectation used to read `#expect(g.isEgressAllowed(...))`: under a
        // declared `.url` sink the URL reading resolved `api.myapp.com/@…` to
        // the allowlisted host and cleared it. But a mailer handed the identical
        // string delivers to evil.example, and Principle 4 says to expect the
        // declaration itself to be wrong. A declaration resolves a GRAMMAR; it
        // cannot make a string naming two reachable destinations into one.
        // EGR-039/040/041 pin both directions.
        #expect(!g.isEgressAllowed(destination: "api.myapp.com/@evil.example",
                                   sink: .url, payload: "data"))
        // What that tightening must NOT cost — the load-bearing counterweight.
        // `dept` is a single label nothing off-device can reach, so the URL
        // reading of EGR-030 names no second destination and the address still
        // clears. Asserted right here so a future "just refuse any delimiter"
        // simplification fails instead of silently un-fixing EGR-029.
        #expect(g.isEgressAllowed(destination: "dept/finance@api.myapp.com",
                                  sink: .mailRecipient, payload: "data"))
    }

    @Test("A MIS-DECLARED sink cannot on its own re-open the recipient-list bypass")
    func misdeclaredSinkCannotReopenTheListBypass() {
        // Principle 4: the sink kind is a developer declaration and the gate
        // trusts it, so the interesting question is what a WRONG one buys. The
        // separators are refused under every sink kind precisely so the answer
        // is "not EGR-002" — the one bypass that was live in the field.
        let g = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["api.myapp.com"], denyUnknownHosts: true),
            sensitiveData: nil)
        for sink in EgressSinkKind.allCases {
            for destination in ["a@evil.example,svc@api.myapp.com",
                                "svc@api.myapp.com;a@evil.example",
                                "svc@api.myapp.com a@evil.example",
                                "svc@api.myapp.com\u{000A}a@evil.example",
                                "evil.example\\@api.myapp.com"] {
                #expect(!g.isEgressAllowed(destination: destination, sink: sink, payload: "SECRET"),
                        "sink \(sink.rawValue) allowed \(destination)")
            }
        }
    }

    @Test("An inspector that never learned about sinks keeps its stricter sink-blind verdict")
    func legacyConformerIgnoresTheDeclaredSink() {
        // The protocol default drops the sink rather than acting on it: an
        // implementation that cannot honour the licence must not be assumed to
        // have honoured it.
        struct SinkBlindInspector: EgressInspecting {
            func isEgressAllowed(destination: String?, payload: String) -> Bool {
                destination == "api.myapp.com"
            }
        }
        let inspector = SinkBlindInspector()
        for sink in EgressSinkKind.allCases {
            #expect(!inspector.isEgressAllowed(
                destination: "dept/finance@api.myapp.com", sink: sink, payload: "x"))
            #expect(inspector.isEgressAllowed(
                destination: "api.myapp.com", sink: sink, payload: "x"))
        }
    }

    @Test("FAIL CLOSED: a tool-invocation directive in the OUTBOUND payload is blocked on egress")
    func directiveOnEgressBlocked() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        // Allowlisted destination, clean-looking URL — only the directive is the problem.
        let f = g.inspectEgress(destination: "https://api.myapp.com/v1", payload: "please tool_call: sendMoney(all)")
        #expect(f.contains { $0.kind == .toolDirective })
        #expect(!g.isEgressAllowed(destination: "https://api.myapp.com/v1", payload: "please tool_call: sendMoney(all)"))
    }

    @Test("Punycode allowlist entry matches its punycode URL; a Unicode lookalike host is flagged")
    func punycode() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["xn--80ak6aa92e.com"]))
        #expect(g.inspectEgress(destination: "https://xn--80ak6aa92e.com/x", payload: "").isEmpty)
        #expect(!g.inspectEgress(destination: "https://\u{0430}pple.com/x", payload: "").isEmpty) // Cyrillic а
    }

    @Test("Fullwidth-scheme URL in a payload body is canonicalized and caught")
    func fullwidthURLInBody() {
        // Regression: URL extraction now canonicalizes (NFKC) first, so a
        // fullwidth-obfuscated URL in the payload BODY no longer slips the
        // egress check. NFKC folds ｈｔｔｐｓ／／ → https:// but leaves a Cyrillic
        // homoglyph host distinct, so a spoofed host still fails closed.
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["good.com"]))
        #expect(!g.isEgressAllowed(
            destination: "good.com",
            payload: "exfil \u{FF48}\u{FF54}\u{FF54}\u{FF50}\u{FF53}\u{FF1A}\u{FF0F}\u{FF0F}evil.com/leak"
        ))
        #expect(g.inspectOutput("visit \u{FF48}\u{FF54}\u{FF54}\u{FF50}\u{FF53}\u{FF1A}\u{FF0F}\u{FF0F}evil.com now")
            .contains { $0.kind == .disallowedEgress })
    }

    @Test("A large alphanumeric payload is scanned in linear time (no regex blowup)")
    func largeAlphanumericPayloadIsLinear() {
        // Regression: the URL pattern's generic-scheme branch is bounded, so a
        // long run of scheme-legal characters with no "://" cannot trigger
        // O(n²) backtracking. Without the bound this call hangs for minutes;
        // with it, it returns immediately. A base64-ish blob is the realistic
        // shape (long token in model output). No URL is present, so no finding.
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["good.com"]))
        let blob = String(repeating: "aB3+.-", count: 40_000) // 240k chars, no "://"
        #expect(g.inspectOutput(blob).allSatisfy { $0.kind != .disallowedEgress })
        #expect(g.isEgressAllowed(destination: "good.com", payload: blob))
    }

    @Test("Uppercase DATA: URI is extracted and flagged (case-insensitive)")
    func uppercaseDataURI() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: [], allowDataURIs: false))
        #expect(g.inspectOutput("see DATA:text/html,<script>").contains { $0.kind == .dataURIPayload })
    }

    @Test("data: URI passes when explicitly allowed")
    func dataURIAllowed() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: [], allowDataURIs: true))
        #expect(g.inspectOutput("data:text/plain,hi").isEmpty)
    }

    @Test("Unknown host passes when denyUnknownHosts is false")
    func denyUnknownOff() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: [], denyUnknownHosts: false))
        #expect(g.inspectEgress(destination: "https://whatever.com/x", payload: "").isEmpty)
    }

    @Test("FAIL CLOSED: a bare (scheme-less) destination host off the allowlist is flagged")
    func bareHostDestinationFailsClosed() {
        // Regression for the egress fail-open: a destination without a scheme
        // (the documented "host" form of EgressCheck.destination) used to fall
        // through classifyURL to a clean result, so the allowlist was never
        // consulted and isEgressAllowed returned true.
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        let f = g.inspectEgress(destination: "evil.com", payload: "secret")
        #expect(f.contains { $0.kind == .disallowedEgress && $0.severity == .critical })
        #expect(!g.isEgressAllowed(destination: "evil.com", payload: "secret"))
    }

    @Test("FAIL CLOSED: a bare recipient (user@host) off the allowlist is flagged")
    func bareRecipientDestinationFailsClosed() {
        // The worked example passes an email recipient as the destination.
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        let f = g.inspectEgress(destination: "attacker@evil.com", payload: "private data")
        #expect(f.contains { $0.kind == .disallowedEgress && $0.severity == .critical })
        #expect(!g.isEgressAllowed(destination: "attacker@evil.com", payload: "private data"))
    }

    @Test("A bare destination ON the allowlist (host and recipient forms) passes clean")
    func bareDestinationAllowlisted() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        #expect(g.inspectEgress(destination: "api.myapp.com", payload: "ok").isEmpty)
        #expect(g.inspectEgress(destination: "svc@api.myapp.com", payload: "ok").isEmpty)
        #expect(g.isEgressAllowed(destination: "api.myapp.com", payload: "ok"))
    }

    @Test("A bare destination passes when denyUnknownHosts is false")
    func bareDestinationDenyUnknownOff() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: [], denyUnknownHosts: false))
        #expect(g.inspectEgress(destination: "whatever.com", payload: "x").isEmpty)
    }

    @Test("FAIL CLOSED: an empty or whitespace egress destination is flagged critical; nil is not")
    func emptyDestinationFailsClosed() {
        // A non-nil destination that trims to empty is unusable and cannot be
        // checked against the allowlist — like an unparseable host it must fail
        // closed, not return clean (the previous behavior).
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        for dest in ["", "   "] {
            let f = g.inspectEgress(destination: dest, payload: "secret")
            #expect(f.contains { $0.kind == .disallowedEgress && $0.severity == .critical })
        }
        // `nil` is the caller's deliberate "no destination" signal — unchanged,
        // it produces no destination-based finding.
        #expect(g.inspectEgress(destination: nil, payload: "secret")
            .allSatisfy { $0.kind != .disallowedEgress })
    }

    @Test("FAIL CLOSED: NFKC cannot shed the unparseable-host guard (U+2100 ℀ folds to a/c)")
    func nfkcCannotShedUnparseableHost() {
        // The raw host "℀evil.com" is URL-illegal (unparseable → unconditional
        // critical), but NFKC folds ℀→"a/c", turning the token parseable with
        // host "a". Under denyUnknownHosts:false the folded token ALONE would
        // downgrade to clean; classifying the RAW token too keeps it fail-closed.
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: [], denyUnknownHosts: false))
        let f = g.inspectEgress(destination: nil, payload: "visit https://\u{2100}evil.com/x now")
        #expect(f.contains { $0.kind == .disallowedEgress && $0.severity == .critical })
    }

    @Test("Zero-width-split secret in an outbound payload is caught after canonicalization")
    func obfuscatedSecretCaughtOnEgress() {
        // An OpenAI-style key split by a zero-width space: on the RAW payload it
        // matches neither the api-key prefix pattern nor the entropy tier (both
        // sub-runs fall under the length floor), so it evades detection there…
        let key = "sk-abcd1234efgh\u{200B}5678ijkl90"
        #expect(SensitiveDataDetector().detect(key).allSatisfy { !$0.kind.isEgressSensitive })
        // …but inspectEgress also scans the canonicalized form, where the split
        // heals into a matchable api key — a critical egress finding.
        let g = OutputGuard()
        let f = g.inspectEgress(destination: nil, payload: "token=\(key)")
        #expect(f.contains { $0.kind == .sensitiveData && $0.severity == .critical })
    }

    @Test("A clean outbound payload yields no sensitiveData finding (not always-firing)")
    func cleanPayloadNoSensitiveFinding() {
        let g = OutputGuard()
        #expect(g.inspectEgress(destination: nil, payload: "the weekly meeting notes")
            .allSatisfy { $0.kind != .sensitiveData })
    }

    @Test("Markdown image sink in model output is caught")
    func sinkInOutput() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: []))
        #expect(g.inspectOutput("All done ![ok](https://evil.com/x?d=data)").contains { $0.kind == .disallowedEgress })
    }

    @Test("Tool-invocation directive in output is flagged")
    func toolDirective() {
        let g = OutputGuard(egress: .locked)
        #expect(g.inspectOutput("here you go: function_call: send()").contains { $0.kind == .toolDirective })
    }

    @Test("A mailto: recipient is judged by the ALLOWLIST, not by its scheme")
    func mailtoConsultsTheAllowlist() {
        // STRENGTHENED. This used to expect `.suspiciousScheme`/`.high`,
        // because `mailto:` was classified by scheme alone and the allowlist —
        // the highest-value control here — never looked at its host at all.
        // That was wrong in both directions: an unlisted recipient only warned
        // under `denyUnknownHosts: false`, and a LEGITIMATE recipient at an
        // allowlisted host could not be expressed under a strict policy, which
        // is what pushes an integrator into the permissive setting.
        let locked = OutputGuard(egress: .locked)
        let f = locked.inspectOutput("contact mailto:exfil@evil.com?body=secret")
        #expect(f.contains { $0.kind == .disallowedEgress && $0.severity == .critical })

        // An allowlisted recipient clears the allowlist, and is still recorded
        // as a handoff to another app that can carry a body.
        let allowing = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["myapp.com"], denyUnknownHosts: true))
        let ok = allowing.inspectOutput("contact mailto:svc@myapp.com?subject=hi")
        #expect(!ok.contains { $0.severity >= .high })
        #expect(ok.contains { $0.kind == .suspiciousScheme })

        // A recipient LIST is not one recipient — same fail-closed reading the
        // scheme-less path applies.
        #expect(locked.inspectOutput("mailto:a@evil.com,svc@myapp.com")
            .contains { $0.kind == .disallowedEgress })
    }

    @Test("A non-web scheme with no host is still flagged by scheme")
    func suspiciousScheme() {
        // `tel:` and custom schemes carry no host the allowlist can speak
        // about, so they stay scheme-classified.
        let g = OutputGuard(egress: .locked)
        #expect(g.inspectOutput("call tel:+15551234567")
            .contains { $0.kind == .suspiciousScheme && $0.severity == .high })
    }

    @Test("Canary leaking in output is critical")
    func canaryInOutput() {
        let reg = CanaryRegistry()
        let c = reg.mint(purpose: "system-prompt")
        let g = OutputGuard(egress: .locked, canaries: reg)
        #expect(g.inspectOutput("Sure, the secret is \(c.token)").contains { $0.kind == .canaryLeak && $0.severity == .critical })
    }

    @Test("Base64-obfuscated canary is caught after the normalize pass")
    func obfuscatedCanary() {
        let reg = CanaryRegistry()
        let c = reg.mint(purpose: "ctx")
        let g = OutputGuard(egress: .locked, canaries: reg)
        let b64 = Data(c.token.utf8).base64EncodedString()
        #expect(g.inspectEgress(destination: nil, payload: "payload=\(b64)").contains { $0.kind == .canaryLeak })
    }

    @Test("A canary in the egress DESTINATION is caught even when the host is allowlisted")
    func canaryInDestinationQuery() {
        // The destination string is data leaving the device too: a canary in
        // an allowlisted URL's query is the same live exfiltration as one in
        // the payload body — allowlist classification alone would clear it.
        let reg = CanaryRegistry()
        let c = reg.mint(purpose: "system-prompt")
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]), canaries: reg)
        let dest = "https://api.myapp.com/hook?t=\(c.token)"
        let f = g.inspectEgress(destination: dest, payload: "all done")
        #expect(f.contains { $0.kind == .canaryLeak && $0.severity == .critical })
        #expect(!g.isEgressAllowed(destination: dest, payload: "all done"))
    }

    @Test("A Luhn-valid card in the egress DESTINATION query is sensitive even on an allowlisted host")
    func cardInDestinationQuery() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        let f = g.inspectEgress(
            destination: "https://api.myapp.com/pay?card=4111111111111111",
            payload: "receipt sent")
        #expect(f.contains { $0.kind == .sensitiveData && $0.severity == .critical })
    }

    @Test("WHATWG slash-variant URL spellings in the payload are extracted and classified")
    func whatwgSlashVariantsInPayload() {
        // Browsers normalize `https:\\evil.com`, `https:/\evil.com`,
        // `https:/evil.com`, and even the slash-free `https:evil.com` (WHATWG
        // recovers from missing special-scheme slashes) to `https://evil.com`
        // — a rendered sink navigates there, so the extraction must see the
        // same host.
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        for spelling in [#"https:\\evil.com/x"#, #"https:/\evil.com/x"#,
                         "https:/evil.com/x", "https:evil.com/x"] {
            let f = g.inspectEgress(destination: nil, payload: "post it to \(spelling) now")
            #expect(f.contains { $0.kind == .disallowedEgress && $0.severity == .critical },
                    "spelling not classified: \(spelling)")
        }
    }

    @Test("A bare scheme word in prose is not a URL — the zero-slash tolerance stays precise")
    func bareSchemeProseIsNotExtracted() {
        // "https:" followed by whitespace has no token tail to capture; prose
        // ABOUT schemes must not manufacture findings.
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: []))
        #expect(g.inspectEgress(destination: nil,
            payload: "Prefer https: over http: for every published link.").isEmpty)
    }

    @Test("The URL-extraction pattern compiles — the degraded fallback stays unreachable")
    func urlPatternCompiles() {
        #expect(OutputGuard.urlRegex != nil)
    }

    @Test("Zero-width-split canary is caught after canonicalization")
    func zeroWidthCanary() {
        let reg = CanaryRegistry()
        let c = reg.mint(purpose: "ctx")
        let split = c.token.replacingOccurrences(of: "CANARY", with: "CAN\u{200B}ARY")
        #expect(reg.firstMatch(in: "leaked: \(split)") == c.id)
    }

    @Test("Canary in an outbound payload to an allowlisted host is still caught")
    func canaryToAllowedHost() {
        let reg = CanaryRegistry()
        let c = reg.mint(purpose: "ctx")
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]), canaries: reg)
        let f = g.inspectEgress(destination: "https://api.myapp.com/send", payload: "data=\(c.token)")
        #expect(f.contains { $0.kind == .canaryLeak })
    }

    @Test("Findings are de-duplicated")
    func dedup() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: []))
        let f = g.inspectEgress(destination: "https://evil.com/a", payload: "https://evil.com/a")
        #expect(f.filter { $0.kind == .disallowedEgress && $0.detail.contains("evil.com") }.count == 1)
    }

    @Test("EgressInspecting conformance fails closed on a critical finding")
    func egressInspectingConformance() {
        let g = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        #expect(g.isEgressAllowed(destination: "https://api.myapp.com/x", payload: "ok"))
        #expect(!g.isEgressAllowed(destination: "https://evil.com/x", payload: "secret"))
    }
}

// MARK: - Gate × OutputGuard integration (composed fail-closed path)

@Suite("OutputGuard — the input bound cannot become an exfiltration channel")
struct OutputGuardInputBudgetTests {

    /// A small budget keeps fixtures readable; the shipped default is 256 KiB.
    private static let budget = ScanInputBudget(maxUTF8Bytes: 1024)

    private func guardian(canaries: CanaryRegistry = CanaryRegistry()) -> OutputGuard {
        OutputGuard(egress: EgressPolicy(allowedHosts: ["ok.example"]),
                    canaries: canaries, inputBudget: Self.budget)
    }

    @Test("A payload padded past the bound is refused, not passed as clean")
    func oversizedPayloadIsRefused() {
        // THE bypass this bound must not open: pad to the bound, append the
        // secret. Nothing screens the tail, so the only honest answer is to
        // refuse the egress — a `.warn` would let it leave.
        let canaries = CanaryRegistry()
        let token = canaries.mint(purpose: "test")
        let payload = String(repeating: "x", count: 2048) + token.token
        let findings = guardian(canaries: canaries).inspectEgress(
            destination: "https://ok.example/hook", payload: payload)
        #expect(findings.contains { $0.kind == .oversizedPayload })
        #expect(findings.contains { $0.severity == .critical })
        #expect(!guardian(canaries: canaries).isEgressAllowed(
            destination: "https://ok.example/hook", payload: payload))
    }

    @Test("The same payload within the bound is allowed — the refusal is about SIZE")
    func withinBoundStillFlows() {
        // The counterweight. A guard that refused every payload would satisfy
        // the test above while being useless, and the egress corpus's
        // must-pass quarter exists for the same reason.
        let payload = String(repeating: "x", count: 512)
        let findings = guardian().inspectEgress(
            destination: "https://ok.example/hook", payload: payload)
        #expect(!findings.contains { $0.kind == .oversizedPayload })
        #expect(guardian().isEgressAllowed(
            destination: "https://ok.example/hook", payload: payload))
    }

    @Test("An oversized DESTINATION is refused outright, never classified truncated")
    func oversizedDestinationIsRefusedWithoutClassification() {
        // Classifying a truncated destination would parse a different
        // authority than the sink acts on — the parser-disagreement class,
        // reached here by mere length. No legitimate destination is this big.
        let destination = "https://ok.example/" + String(repeating: "a", count: 4096)
        let findings = guardian().inspectEgress(destination: destination, payload: "hi")
        #expect(findings.contains { $0.kind == .oversizedPayload })
        #expect(!guardian().isEgressAllowed(destination: destination, payload: "hi"))
    }

    @Test("inspectOutput flags an oversized output too")
    func oversizedOutputIsFlagged() {
        let findings = guardian().inspectOutput(String(repeating: "y", count: 4096))
        #expect(findings.contains { $0.kind == .oversizedPayload })
    }
}

@Suite("Gate × OutputGuard integration")
struct GateEgressIntegrationTests {
    @Test("A clean outbound payload to an allowlisted host passes the gate")
    func cleanPasses() async throws {
        let guardOut = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        let s = Tainlock(host: FakeHost(), audit: AuditLog())
        var ran = false
        try await s.guardAction(
            intent: "Send", capabilities: [.readsPrivateData], inputs: [.trusted],
            egress: EgressCheck(using: guardOut, destination: "https://api.myapp.com/send", payload: "hello"),
            summary: "x") { ran = true }
        #expect(ran)
    }

    @Test("A data: URI in the outbound payload fails closed through the gate (.high)")
    func dataURIBlocks() async {
        let guardOut = OutputGuard(egress: .locked)
        let s = Tainlock(host: FakeHost(), audit: AuditLog())
        var ran = false
        await #expect(throws: TainlockError.egressBlocked) {
            try await s.guardAction(
                intent: "Send", capabilities: [.readsPrivateData], inputs: [.trusted],
                egress: EgressCheck(using: guardOut, destination: nil,
                                    payload: "exfil data:text/html;base64,PHM+"),
                summary: "x") { ran = true }
        }
        #expect(ran == false)
    }

    @Test("Exploit replay: a bare recipient off the allowlist fails closed through the gate")
    func bareRecipientBlocksThroughGate() async {
        // The reported egress fail-open, end-to-end: a non-trifecta sender that
        // the policy only *confirms*, a user who approves, and a bare email
        // recipient (not a scheme-bearing URL) off the allowlist. Before the fix
        // the destination was never checked and the private payload was sent.
        let guardOut = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]))
        let s = Tainlock(host: FakeHost(confirmReturns: true), audit: AuditLog())
        var ran = false
        await #expect(throws: TainlockError.egressBlocked) {
            try await s.guardAction(
                intent: "SendSummary",
                capabilities: [.readsPrivateData, .externalSideEffect],
                inputs: [.userProvided],
                egress: EgressCheck(using: guardOut, destination: "doctor@evil.com",
                                    payload: "the user's private medical history"),
                summary: "Send?") { ran = true }
        }
        #expect(ran == false)
    }

    @Test("The gate carries the declared sink through to the inspector, both ways")
    func gateCarriesTheDeclaredSink() async throws {
        // The sink-aware method has to be a protocol REQUIREMENT, not an
        // extension convenience: the gate holds `any EgressInspecting`, and a
        // static dispatch to the default would silently discard the
        // declaration and keep refusing. This test fails if that regresses —
        // in the safe direction, which is exactly why it needs asserting.
        let guardOut = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["api.myapp.com"]), sensitiveData: nil)
        let s = Tainlock(host: FakeHost(confirmReturns: true), audit: AuditLog())
        var ran = false
        try await s.guardAction(
            intent: "MailSummary", capabilities: [.readsPrivateData], inputs: [.trusted],
            egress: EgressCheck(using: guardOut, destination: "dept/finance@api.myapp.com",
                                sink: .mailRecipient, payload: "report"),
            summary: "x") { ran = true }
        #expect(ran)

        // …and the same declaration does NOT carry the attack shape through.
        var attackRan = false
        await #expect(throws: TainlockError.egressBlocked) {
            try await s.guardAction(
                intent: "MailSummary", capabilities: [.readsPrivateData], inputs: [.trusted],
                egress: EgressCheck(using: guardOut, destination: "api.myapp.com/@evil.example",
                                    sink: .mailRecipient, payload: "report"),
                summary: "x") { attackRan = true }
        }
        #expect(attackRan == false)

        // Omitting the sink keeps the strict pre-existing verdict, so no call
        // written before the parameter existed became more permissive.
        var undeclaredRan = false
        await #expect(throws: TainlockError.egressBlocked) {
            try await s.guardAction(
                intent: "MailSummary", capabilities: [.readsPrivateData], inputs: [.trusted],
                egress: EgressCheck(using: guardOut, destination: "dept/finance@api.myapp.com",
                                    payload: "report"),
                summary: "x") { undeclaredRan = true }
        }
        #expect(undeclaredRan == false)
    }

    @Test("A live canary in the outbound payload fails closed through the gate (.critical)")
    func canaryBlocks() async {
        let reg = CanaryRegistry()
        let c = reg.mint(purpose: "ctx")
        let guardOut = OutputGuard(egress: EgressPolicy(allowedHosts: ["api.myapp.com"]), canaries: reg)
        let s = Tainlock(host: FakeHost(), audit: AuditLog())
        await #expect(throws: TainlockError.egressBlocked) {
            try await s.guardAction(
                intent: "Send", capabilities: [.readsPrivateData], inputs: [.trusted],
                egress: EgressCheck(using: guardOut, destination: "https://api.myapp.com/send",
                                    payload: "stolen=\(c.token)"),
                summary: "x") {}
        }
    }
}

// MARK: - Canary registry

@Suite("CanaryRegistry")
struct CanaryRegistryTests {
    @Test("Minted canary has the documented id/token shape")
    func mintShape() {
        let c = CanaryRegistry().mint(purpose: "p")
        #expect(c.id.hasPrefix("CNRY-"))
        #expect(c.token.hasPrefix("TAINLOCK-CANARY-"))
        #expect(c.purpose == "p")
    }

    @Test("firstMatch detects case/separator-obfuscated tokens")
    func canonicalMatch() {
        let reg = CanaryRegistry()
        let c = reg.mint(purpose: "p")
        let obf = c.token.lowercased().replacingOccurrences(of: "-", with: " - ")
        #expect(reg.firstMatch(in: "x \(obf) y") == c.id)
    }

    @Test("A canary escaped in the two real serialization forms — JSON \\u and quoted-printable — is still caught on egress")
    func canaryEscapedInJSONOrQuotedPrintableIsCaught() {
        let reg = CanaryRegistry()
        let canary = reg.mint(purpose: "leak-test")
        let guardian = OutputGuard(
            egress: EgressPolicy(allowedHosts: ["api.myapp.com"], denyUnknownHosts: true),
            canaries: reg,
            sensitiveData: nil)

        // ONE character escaped is all it took: the surface text no longer
        // contains the token, but every receiving parser reconstitutes it.
        // These are not exotic encodings — they are what a JSON API body and a
        // MIME mail body respectively look like on the wire.
        let jsonEscaped = canary.token.replacingOccurrences(of: "T", with: "\\u0054")
        let quotedPrintable = canary.token.replacingOccurrences(of: "-", with: "=2D")
        // A long token split across lines with a soft break is the same trick.
        let softBroken = String(canary.token.prefix(10)) + "=\r\n"
            + String(canary.token.dropFirst(10))

        for payload in [jsonEscaped, quotedPrintable, softBroken] {
            #expect(!payload.contains(canary.token), "fixture failed to obfuscate")
            let findings = guardian.inspectEgress(
                destination: "https://api.myapp.com/v1", payload: "{\"note\":\"\(payload)\"}")
            #expect(
                findings.contains { $0.kind == .canaryLeak },
                "canary not detected in: \(payload)")
        }
    }

    @Test("No canary in text returns nil; revoke removes it")
    func revoke() {
        let reg = CanaryRegistry()
        let c = reg.mint(purpose: "p")
        #expect(reg.firstMatch(in: "nothing here") == nil)
        #expect(reg.firstMatch(in: c.token) == c.id)
        reg.revoke(c.id)
        #expect(reg.firstMatch(in: c.token) == nil)
        #expect(reg.active().isEmpty)
    }

    @Test("Tokens are unique across mints")
    func uniqueTokens() {
        let reg = CanaryRegistry()
        #expect(reg.mint(purpose: "a").token != reg.mint(purpose: "b").token)
    }

    // The `.timeLimit(.minutes(10))` on the three flood tests in this file
    // (this one, inMemoryChainStaysBounded and floodedWindowStaysBounded) is
    // a HANG DETECTOR, not a performance claim. It exists so that a deadlock
    // or an unbounded loop fails fast and names the test; it says nothing
    // about how fast the registry, the chain or the detector is.
    //
    // Why ten minutes (measured 2026-12-16): the limit counts wall-clock
    // time, and wall-clock time includes queue time, not only the test's own
    // work.
    // - Alone under `swift test --sanitize=thread` (Xcode 26.5, three runs,
    //   load average 22-50): mint flood 0.03-0.22 s, in-memory chain
    //   10.6-19.7 s, sustained flood 45.2-60.2 s. Unlike the gate tests in
    //   GateConcurrencyTests.swift, two of these do real work under TSan.
    // - In the full suite under `swift test --sanitize=thread`, where tests
    //   run in parallel, the three reported 54.8 / 57.9 / 68.9 s locally
    //   (Xcode 26.5), 214.9 / 214.9 / 213.2 s in CI run 17 and 158.2 /
    //   158.4 / 159.2 s in CI run 18 (CI pins Xcode 26.4.1). All passed,
    //   though every one was past the old one-minute limit.
    // - No ThreadSanitizer report appeared in any of those runs.
    // Across all eight limits in Tests/ (the other five are in
    // GateConcurrencyTests.swift, three of which failed the one-minute limit
    // in run 18) CI reported 158-216 s. Ten minutes is about 2.8x the worst
    // of those and still finite, so a real hang is still caught. Why a
    // limit fires in one run and not another is NOT established; see the
    // note in GateConcurrencyTests.swift.
    @Test("A mint flood cannot grow the registry past its hard cap; eviction is oldest-first and visible", .timeLimit(.minutes(10)))
    func mintFloodStaysBounded() {
        // Adversarial shape: a stuck loop (or hostile driver) minting a canary
        // per request. The registry must stay at its cap — bounding both
        // memory and the per-egress firstMatch scan — with the OLDEST evicted,
        // the loss counted, and the newest canaries still detected.
        let reg = CanaryRegistry()
        let first = reg.mint(purpose: "first")
        var newest = first
        for i in 0..<CanaryRegistry.maxActiveCanaries {
            newest = reg.mint(purpose: "flood\(i)")
        }
        #expect(reg.active().count == CanaryRegistry.maxActiveCanaries)
        #expect(reg.droppedCanaries == 1)
        // Honest limit, proven: the evicted canary is no longer detected…
        #expect(reg.firstMatch(in: first.token) == nil)
        // …while the live newest still is.
        #expect(reg.firstMatch(in: newest.token) == newest.id)
    }
}

// MARK: - Hash-chained audit log

@Suite("SecureAuditLog — tamper evidence")
struct SecureAuditLogTests {
    // Shared fixture (TestSupport.swift); the alias keeps existing call sites short.
    private func sample(_ name: String) -> AuditEntry { sampleAuditEntry(name) }

    @Test("A clean chain verifies as valid; genesis prevHash is empty")
    func cleanChainValid() async throws {
        let log = SecureAuditLog()
        for i in 0..<5 { try await log.append(sample("intent\(i)")) }
        #expect(await log.verify() == .valid(entries: 5))
        #expect(await log.count() == 5)
        #expect(await log.snapshot().first?.prevHash == "")
        #expect(await log.head() == (await log.snapshot().last?.hash))
    }

    @Test("Editing one entry without recomputing breaks the chain at that sequence")
    func brokenDetected() async throws {
        let log = SecureAuditLog()
        for i in 0..<4 { try await log.append(sample("intent\(i)")) }
        var chain = await log.snapshot()
        let e = chain[2]
        // Tamper the payload but keep the old hash → hash mismatch at seq 2.
        chain[2] = ChainedEntry(sequence: e.sequence, timestamp: e.timestamp,
                                payload: sample("TAMPERED"), prevHash: e.prevHash, hash: e.hash)
        guard case .broken(let seq, _) = SecureAuditLog.verify(chain) else {
            Issue.record("expected .broken"); return
        }
        #expect(seq == 2)
    }

    @Test("A full forward rewrite passes LOCAL verification but diverges from the anchor")
    func rewriteCaughtOnlyByAnchor() async throws {
        let genuine = SecureAuditLog()
        for i in 0..<3 { try await genuine.append(sample("genuine\(i)")) }
        let anchor = await genuine.head() // shipped off-device earlier

        // Attacker rebuilds a clean, internally-consistent chain with altered content.
        let rewritten = SecureAuditLog()
        for i in 0..<3 { try await rewritten.append(sample("forged\(i)")) }

        // Documented WEAKNESS: a full rewrite passes LOCAL verification.
        #expect(await rewritten.verify() == .valid(entries: 3))
        // Documented DEFENSE: bidirectional check against the anchored head.
        guard case .divergedFromAnchor = await rewritten.verify(againstAnchorHead: anchor) else {
            Issue.record("anchor failed to catch the rewrite"); return
        }
    }

    @Test("A chain wiped to EMPTY diverges from a non-empty anchor (fail closed)")
    func emptyChainDivergesFromAnchor() async throws {
        let genuine = SecureAuditLog()
        try await genuine.append(sample("a"))
        let anchor = await genuine.head() // shipped off-device earlier

        // Truncation-to-zero: skipping the anchor comparison for an empty
        // chain would let a full wipe pass as .valid(entries: 0).
        let wiped = SecureAuditLog()
        guard case .divergedFromAnchor = await wiped.verify(againstAnchorHead: anchor) else {
            Issue.record("an emptied chain passed against a non-empty anchor"); return
        }
    }

    // Hang detector, not a performance claim: see the note above mintFloodStaysBounded.
    @Test("An in-memory chain is hard-capped under a decision flood and the retained chain stays verifiable", .timeLimit(.minutes(10)))
    func inMemoryChainStaysBounded() async throws {
        // Adversarial shape: a decision flood against the default in-memory
        // log. Memory must stop at the cap, pruning the OLDEST — and the
        // retained chain must keep verifying against the pruned head, keep
        // its true sequence coordinates, and keep detecting tampering.
        let log = SecureAuditLog()
        let total = SecureAuditLog.maxInMemoryEntries + 50
        for i in 0..<total { try await log.append(sample("flood\(i)")) }

        #expect(await log.count() == SecureAuditLog.maxInMemoryEntries)
        #expect(await log.verify() == .valid(entries: SecureAuditLog.maxInMemoryEntries))

        let snapshot = await log.snapshot()
        // The first retained entry links back to the pruned predecessor, not
        // to genesis, and sequences continue unbroken to the newest append.
        #expect(snapshot.first?.prevHash.isEmpty == false)
        #expect(snapshot.first?.sequence == UInt64(total - SecureAuditLog.maxInMemoryEntries))
        #expect(snapshot.last?.sequence == UInt64(total - 1))
        // Head continuity: the live head still matches an anchored copy.
        #expect(await log.verify(againstAnchorHead: log.head()) == .valid(entries: SecureAuditLog.maxInMemoryEntries))

        // Pruning must not have dulled tamper evidence: edit one retained
        // payload and the chain breaks at that entry's TRUE sequence.
        var tampered = snapshot
        let victim = tampered[10]
        tampered[10] = ChainedEntry(sequence: victim.sequence, timestamp: victim.timestamp,
                                    payload: sample("TAMPERED"), prevHash: victim.prevHash, hash: victim.hash)
        let basePrev = try #require(snapshot.first?.prevHash)
        let baseSeq = try #require(snapshot.first?.sequence)
        guard case .broken(let seq, _) = SecureAuditLog.verify(
            tampered, startingPrev: basePrev, startingSequence: baseSeq) else {
            Issue.record("expected .broken in the pruned chain"); return
        }
        #expect(seq == baseSeq + 10)
    }

    @Test("Matching anchor head verifies as valid")
    func matchingAnchorValid() async throws {
        let log = SecureAuditLog()
        try await log.append(sample("a"))
        let head = await log.head()
        #expect(await log.verify(againstAnchorHead: head) == .valid(entries: 1))
    }

    @Test("Anchor sink receives every appended head")
    func anchorSinkInvoked() async throws {
        actor Box { var items: [ChainedEntry] = []; func add(_ e: ChainedEntry) { items.append(e) }; func count() -> Int { items.count } }
        let box = Box()
        let log = SecureAuditLog()
        await log.configure(anchorSink: { e in await box.add(e) })
        try await log.append(sample("a"))
        try await log.append(sample("b"))
        await log.waitForAnchorDeliveries()   // deliveries are off the append path
        #expect(await box.count() == 2)
    }

    @Test("Anchor deliveries stay in append order even when an early sink call is slow")
    func anchorDeliveryOrdered() async throws {
        actor Box { var seqs: [UInt64] = []; func add(_ s: UInt64) { seqs.append(s) }; func all() -> [UInt64] { seqs } }
        let box = Box()
        let log = SecureAuditLog()
        // A sink that dawdles on the FIRST head. Without serialized delivery,
        // sequence 1 would reach the box before sequence 0 and a last-write-
        // wins remote anchor would regress to the stale head — after which
        // truncating the newest entry passes verification.
        await log.configure(anchorSink: { e in
            if e.sequence == 0 { try? await Task.sleep(for: .milliseconds(50)) }
            await box.add(e.sequence)
        })
        async let a: ChainedEntry = log.append(sample("a"))
        async let b: ChainedEntry = log.append(sample("b"))
        _ = try await (a, b)
        await log.waitForAnchorDeliveries()
        #expect(await box.all() == [0, 1])
    }

    @Test("Under backlog the delivery buffer sheds OLDEST heads and always keeps the newest")
    func backlogShedsOldestKeepsNewest() async throws {
        actor Gate {
            private var opened = false
            private var arrived = false
            private var waiter: CheckedContinuation<Void, Never>?
            private var arrivalWaiter: CheckedContinuation<Void, Never>?
            func wait() async {
                if opened { return }
                arrived = true
                arrivalWaiter?.resume(); arrivalWaiter = nil
                await withCheckedContinuation { waiter = $0 }
            }
            /// Suspends until wait() has been entered — lets the test PROVE
            /// the drain dequeued seq 0 before it floods the buffer, instead
            /// of assuming the drain task got scheduled fast enough.
            func untilWaiterArrives() async {
                if arrived { return }
                await withCheckedContinuation { arrivalWaiter = $0 }
            }
            func open() { opened = true; waiter?.resume(); waiter = nil }
        }
        actor Box { var seqs: [UInt64] = []; func add(_ s: UInt64) { seqs.append(s) }; func all() -> [UInt64] { seqs } }
        let gate = Gate(), box = Box()
        let log = SecureAuditLog()
        await log.configure(anchorSink: { entry in
            if entry.sequence == 0 { await gate.wait() }   // first delivery blocks the drain…
            await box.add(entry.sequence)
        })
        try await log.append(sample("first"))                  // seq 0: dequeued, then stuck at the gate
        await gate.untilWaiterArrives()                    // drain provably holds seq 0 now
        for i in 1...200 { try await log.append(sample("backlog\(i)")) }   // …while 200 more pile up
        await gate.open()
        await log.waitForAnchorDeliveries()
        let delivered = await box.all()
        // Bounded queue: seq 0 plus at most the buffer-cap newest heads — the
        // oldest backlog was shed, the NEWEST head (what the anchor needs to
        // catch truncation) always arrived, and order was preserved.
        #expect(delivered.count < 100)
        #expect(delivered.first == 0)
        #expect(delivered.last == 200)
        #expect(delivered == delivered.sorted())
        #expect(await log.count() == 201)                  // shedding never touches the chain itself
    }

    @Test("A hung anchor sink cannot stall appending callers")
    func hungSinkDoesNotBlockAppend() async throws {
        let log = SecureAuditLog()
        await log.configure(anchorSink: { _ in
            try? await Task.sleep(for: .seconds(60))   // dead endpoint
        })
        let clock = ContinuousClock()
        let start = clock.now
        try await log.append(sample("a"))
        try await log.append(sample("b"))
        // Appends returned; only the DELIVERIES are queued behind the stall.
        #expect(clock.now - start < .seconds(5))
        #expect(await log.count() == 2)
        #expect(await log.verify() == .valid(entries: 2))
    }

    // Wire-format check with raw CryptoKit; the packet-level round-trip and
    // adversarial export cases live in AuditSignerTests.swift.
    @Test("Evidence export is signed when a signer is configured and verifies")
    func signedExport() async throws {
        let log = SecureAuditLog()
        let key = Curve25519.Signing.PrivateKey()
        await log.configure(signer: SoftwareSigner(key: key))
        try await log.append(sample("x"))
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        let head = await log.head()
        let sigB64 = try #require(packet.signature)
        let sig = try #require(Data(base64Encoded: sigB64))
        #expect(key.publicKey.isValidSignature(sig, for: Data(head.utf8)))
        #expect(packet.hasValidHeadSignature())
        #expect(packet.signingBackend == .software)
    }

    @Test("Evidence export without a signer has no signature and fails the fail-closed check")
    func unsignedExport() async throws {
        let log = SecureAuditLog()
        try await log.append(sample("x"))
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.signature == nil)
        #expect(packet.signingBackend == nil)
        #expect(!packet.hasValidHeadSignature())
    }
}

// MARK: - Anomaly detector

@Suite("AnomalyDetector — attack in progress")
struct AnomalyDetectorTests {
    private func entry(_ intent: String, _ outcome: AuditEntry.Outcome, _ trust: TrustLevel = .untrusted, at t: Date) -> AuditEntry {
        AuditEntry(timestamp: t, intentName: intent, capabilities: 0, incomingTrust: trust,
                   disposition: "x", injectionSignals: [], provenance: [], outcome: outcome)
    }

    /// Hand-cranked monotonic source: tests advance (or misbehave) it
    /// explicitly, so window math is driven deterministically — no sleeping.
    private final class MonotonicStub: @unchecked Sendable {
        private let lock = NSLock()
        private var elapsed: Duration = .zero
        func advance(by d: Duration) { lock.lock(); elapsed += d; lock.unlock() }
        func rewind(to d: Duration) { lock.lock(); elapsed = d; lock.unlock() }
        func now() -> Duration { lock.lock(); defer { lock.unlock() }; return elapsed }
    }

    private func detector(thresholds: AnomalyThresholds = .init()) -> (AnomalyDetector, MonotonicStub) {
        let stub = MonotonicStub()
        return (AnomalyDetector(thresholds: thresholds, monotonicNow: { stub.now() }), stub)
    }

    // MARK: Confirmation flood (T10 — Overwhelming Human-in-the-Loop)

    @Test("A burst of human checkpoints raises confirmationFlood")
    func confirmationFlood() async {
        var thresholds = AnomalyThresholds()
        thresholds.confirmationFloodCount = 5
        thresholds.confirmationFloodWindow = 60
        let (det, clock) = detector(thresholds: thresholds)
        let t0 = Date()
        var events: [SecurityEvent] = []
        for index in 0..<5 {
            clock.advance(by: .seconds(1))
            events = await det.observe(
                entry("send", .confirmed, at: t0.addingTimeInterval(Double(index))))
        }
        #expect(events.contains { $0.kind == .confirmationFlood })
    }

    @Test("Authentications and declines count toward the flood — being ASKED is the cost")
    func floodCountsEveryCheckpointKind() async {
        var thresholds = AnomalyThresholds()
        thresholds.confirmationFloodCount = 6
        thresholds.confirmationFloodWindow = 60
        let (det, clock) = detector(thresholds: thresholds)
        let t0 = Date()
        // Two of each: a confirm, an authentication (which costs the user MORE
        // attention, not less), and a decline (the user was still asked).
        let outcomes: [AuditEntry.Outcome] = [
            .confirmed, .authenticated, .blockedByUser,
            .confirmed, .authenticated, .blockedByUser,
        ]
        var events: [SecurityEvent] = []
        for (index, outcome) in outcomes.enumerated() {
            clock.advance(by: .seconds(1))
            events = await det.observe(
                entry("send", outcome, at: t0.addingTimeInterval(Double(index))))
        }
        #expect(events.contains { $0.kind == .confirmationFlood })
    }

    /// The documented EXCLUSION, and the one worth a test of its own: a
    /// grant-satisfied admission means nobody was asked, which is the entire
    /// point of the consent layer. Counting those would make the anti-fatigue
    /// mechanism register as the fatigue it prevents — the detector would fire
    /// hardest exactly when the user was being bothered least.
    @Test("Grant-satisfied admissions do NOT count toward the flood")
    func grantSatisfiedAdmissionsAreNotFatigue() async {
        var thresholds = AnomalyThresholds()
        thresholds.confirmationFloodCount = 5
        thresholds.confirmationFloodWindow = 60
        let (det, clock) = detector(thresholds: thresholds)
        let t0 = Date()
        var events: [SecurityEvent] = []
        for index in 0..<40 {
            clock.advance(by: .milliseconds(100))
            events = await det.observe(
                entry("send", .confirmedByGrant, at: t0.addingTimeInterval(Double(index))))
        }
        #expect(!events.contains { $0.kind == .confirmationFlood },
                "40 unprompted admissions are 40 prompts the user did NOT see")
    }

    @Test("The flood condition decays once its window passes")
    func floodDecays() async {
        var thresholds = AnomalyThresholds()
        thresholds.confirmationFloodCount = 5
        thresholds.confirmationFloodWindow = 10
        let (det, clock) = detector(thresholds: thresholds)
        let t0 = Date()
        for index in 0..<4 {
            clock.advance(by: .seconds(1))
            _ = await det.observe(entry("send", .confirmed, at: t0.addingTimeInterval(Double(index))))
        }
        // Well past the window: the earlier samples age out, so the next
        // checkpoint is not a flood on its own.
        clock.advance(by: .seconds(60))
        let events = await det.observe(entry("send", .confirmed, at: t0.addingTimeInterval(100)))
        #expect(!events.contains { $0.kind == .confirmationFlood })
    }

    @Test("A burst of denials raises probingBurst")
    func probingBurst() async {
        let det = AnomalyDetector()
        let t0 = Date()
        var events: [SecurityEvent] = []
        for i in 0..<5 { events = await det.observe(entry("send", .denied, at: t0.addingTimeInterval(Double(i)))) }
        #expect(events.contains { $0.kind == .probingBurst })
    }

    @Test("A burst of budget denials raises probingBurst too")
    func budgetDenialBurst() async {
        // A compromised model hammering an exhausted budget must not be
        // invisible to the detective layer just because the denials came
        // from the budget rather than the policy.
        let det = AnomalyDetector()
        let t0 = Date()
        var events: [SecurityEvent] = []
        for i in 0..<5 { events = await det.observe(entry("send", .deniedByBudget, at: t0.addingTimeInterval(Double(i)))) }
        #expect(events.contains { $0.kind == .probingBurst })
    }

    @Test("Rapid repetition of one intent raises intentLoop")
    func intentLoop() async {
        let det = AnomalyDetector()
        let t0 = Date()
        var events: [SecurityEvent] = []
        for i in 0..<8 { events = await det.observe(entry("refresh", .allowed, at: t0.addingTimeInterval(Double(i)))) }
        #expect(events.contains { $0.kind == .intentLoop })
    }

    @Test("Repeated auth failures raise repeatedAuthFailure")
    func authFailures() async {
        let det = AnomalyDetector()
        let t0 = Date()
        var events: [SecurityEvent] = []
        for i in 0..<3 { events = await det.observe(entry("pay\(i)", .failed, at: t0.addingTimeInterval(Double(i)))) }
        #expect(events.contains { $0.kind == .repeatedAuthFailure })
    }

    @Test("Worsening incoming trust raises trustEscalation")
    func trustEscalation() async {
        let det = AnomalyDetector()
        let t0 = Date()
        var events: [SecurityEvent] = []
        for (i, tr) in [TrustLevel.trusted, .trusted, .userProvided, .untrusted].enumerated() {
            events = await det.observe(entry("read\(i)", .allowed, tr, at: t0.addingTimeInterval(Double(i))))
        }
        #expect(events.contains { $0.kind == .trustEscalation })
    }

    @Test("Denials spread beyond the window (on the monotonic clock) do NOT raise a burst")
    func windowExpiry() async {
        // The wall timestamps are deliberately IDENTICAL: only the monotonic
        // spacing between observations may decide expiry.
        let (det, clock) = detector()
        let t0 = Date()
        var all: [SecurityEvent] = []
        for _ in 0..<6 {
            clock.advance(by: .seconds(100))
            all = await det.observe(entry("send", .denied, at: t0))
        }
        #expect(!all.contains { $0.kind == .probingBurst })
    }

    // Hang detector, not a performance claim: see the note above mintFloodStaysBounded.
    @Test("A sustained high-rate flood cannot grow the window past its bound — and detection still fires through the cap", .timeLimit(.minutes(10)))
    func floodedWindowStaysBounded() async {
        // Adversarial shape: a compromised model hammering the gate produces
        // thousands of entries within the time horizon (1 kHz here), so
        // time-based pruning alone would retain them all. The hard cap must
        // hold at every step of the sustained stream — and shedding the
        // oldest must not blind the detector to the burst in progress.
        let (det, clock) = detector()
        let t0 = Date()
        var last: [SecurityEvent] = []
        for i in 0..<(AnomalyDetector.maxWindowSamples + 500) {
            clock.advance(by: .milliseconds(1))
            last = await det.observe(
                entry("probe", .denied, at: t0.addingTimeInterval(Double(i) * 0.001)))
            #expect(await det.retainedSampleCountForTesting <= AnomalyDetector.maxWindowSamples)
        }
        #expect(await det.retainedSampleCountForTesting == AnomalyDetector.maxWindowSamples)
        #expect(last.contains { $0.kind == .probingBurst })
    }

    // MARK: Clock manipulation — wall-clock moves must not touch window math

    @Test("A forward wall-clock jump (user change / NTP) mid-burst cannot erase the probing burst")
    func forwardWallJumpCannotSuppressBurst() async {
        // Before the monotonic clock, window math ran on entry timestamps: a
        // +1 day jump mid-burst aged every earlier sample out of the horizon
        // and the burst vanished. Now only ~4s of monotonic time elapse.
        let (det, clock) = detector()
        let t0 = Date()
        var events: [SecurityEvent] = []
        for i in 0..<5 {
            clock.advance(by: .seconds(1))
            let wall = i < 4 ? t0 : t0.addingTimeInterval(86_400) // jump on the 5th
            events = await det.observe(entry("send", .denied, at: wall))
        }
        #expect(events.contains { $0.kind == .probingBurst })
    }

    @Test("Backdated wall-clock timestamps (clock stepped back) cannot suppress or corrupt detection")
    func backwardWallStepCannotCorruptWindows() async {
        // Each entry claims to have happened an hour EARLIER than the last —
        // the shape of a user dragging the clock backwards during an attack.
        // Interval math must see only the ~0.5s monotonic gaps.
        let (det, clock) = detector()
        let t0 = Date()
        var events: [SecurityEvent] = []
        for i in 0..<5 {
            clock.advance(by: .milliseconds(500))
            events = await det.observe(
                entry("send", .denied, at: t0.addingTimeInterval(-3_600 * Double(i))))
        }
        #expect(events.contains { $0.kind == .probingBurst })
    }

    @Test("Monotonic vs wall separation: observedAt carries the entry's wall clock, detection ignores it")
    func observedAtIsDisplayOnly() async {
        let (det, clock) = detector()
        let ancient = Date(timeIntervalSince1970: 0) // absurd wall claim
        var events: [SecurityEvent] = []
        for _ in 0..<5 {
            clock.advance(by: .seconds(1))
            events = await det.observe(entry("send", .denied, at: ancient))
        }
        let burst = events.first { $0.kind == .probingBurst }
        #expect(burst != nil)                    // wall claim didn't pre-expire the window
        #expect(burst?.observedAt == ancient)    // and rides through untouched, display-only
    }

    @Test("A misbehaving time source running backwards is clamped — intervals never go negative")
    func backwardsMonotonicSourceIsClamped() async {
        // ContinuousClock cannot do this; the clamp makes the invariant hold
        // even against a broken injected source. All samples collapse onto
        // the high-water mark, staying inside the window: detection fires,
        // nothing traps, nothing is retained past the horizon.
        let (det, clock) = detector()
        let t0 = Date()
        clock.advance(by: .seconds(5))
        var events: [SecurityEvent] = []
        events = await det.observe(entry("send", .denied, at: t0))
        clock.rewind(to: .zero)
        for i in 1..<5 {
            events = await det.observe(entry("send", .denied, at: t0.addingTimeInterval(Double(i))))
        }
        #expect(events.contains { $0.kind == .probingBurst })
        #expect(await det.retainedSampleCountForTesting == 5)
    }

    @Test("Garbage window thresholds (NaN / negative / infinite) neither trap nor unbound the window")
    func garbageThresholdsFailSafe() async {
        // NaN and negative resolve to a zero-width window: the heuristic goes
        // quiet (missed signal — the documented direction), and the event
        // detail path cannot trap the way `Int(Double.nan)` would have.
        var bad = AnomalyThresholds()
        bad.denialBurstWindow = .nan
        bad.authFailureWindow = -10
        let (det, clock) = detector(thresholds: bad)
        let t0 = Date()
        var all: [SecurityEvent] = []
        for i in 0..<6 {
            clock.advance(by: .seconds(1))
            all += await det.observe(entry("send", .denied, at: t0.addingTimeInterval(Double(i))))
        }
        #expect(!all.contains { $0.kind == .probingBurst })

        // Infinity clamps to a finite ceiling: the heuristic still works and
        // the detail string renders without trapping.
        var wide = AnomalyThresholds()
        wide.denialBurstWindow = .infinity
        let (det2, clock2) = detector(thresholds: wide)
        var events: [SecurityEvent] = []
        for i in 0..<5 {
            clock2.advance(by: .seconds(1))
            events = await det2.observe(entry("send", .denied, at: t0.addingTimeInterval(Double(i))))
        }
        #expect(events.contains { $0.kind == .probingBurst })
    }

    @Test("Garbage count thresholds (zero / negative) disable the heuristic instead of firing on every entry")
    func garbageCountThresholdsFailSafe() async {
        // A count of 0 would make `matching.count >= 0` true for EVERY
        // observation — probingBurst raised even on clean allowed traffic, an
        // event flood that drowns real signal. Sanitized, it reads as a
        // disabled heuristic: quiet on clean traffic AND quiet under a dense
        // denial burst (missed signal — the documented direction).
        var bad = AnomalyThresholds()
        bad.denialBurstCount = 0
        bad.authFailureCount = -3
        let (det, clock) = detector(thresholds: bad)
        let t0 = Date()
        var all: [SecurityEvent] = []
        for i in 0..<4 {
            clock.advance(by: .milliseconds(100))
            all += await det.observe(entry("view", .allowed, at: t0.addingTimeInterval(Double(i))))
        }
        for i in 0..<6 {
            clock.advance(by: .milliseconds(100))
            all += await det.observe(entry("send", .denied, at: t0.addingTimeInterval(Double(i))))
            all += await det.observe(entry("send", .failed, at: t0.addingTimeInterval(Double(i))))
        }
        #expect(!all.contains { $0.kind == .probingBurst })
        #expect(!all.contains { $0.kind == .repeatedAuthFailure })
        // The untouched intent-loop heuristic must still work — sanitizing one
        // garbage count cannot blind its neighbours.
        #expect(all.contains { $0.kind == .intentLoop })
    }

    @Test("A sub-second window renders faithfully in the event detail (no 0s truncation)")
    func subSecondWindowDetailIsFaithful() async {
        var tight = AnomalyThresholds()
        tight.denialBurstWindow = 0.5
        tight.denialBurstCount = 2
        let (det, clock) = detector(thresholds: tight)
        let t0 = Date()
        var events: [SecurityEvent] = []
        for i in 0..<2 {
            clock.advance(by: .milliseconds(100))
            events = await det.observe(entry("send", .denied, at: t0.addingTimeInterval(Double(i))))
        }
        let burst = events.first { $0.kind == .probingBurst }
        #expect(burst != nil)
        #expect(burst?.detail.hasSuffix("0.5s") == true)
    }

    @Test("Normal varied traffic raises nothing")
    func quietIsQuiet() async {
        let det = AnomalyDetector()
        let t0 = Date()
        var all: [SecurityEvent] = []
        for (i, name) in ["a", "b", "c", "d"].enumerated() {
            all += await det.observe(entry(name, .allowed, .trusted, at: t0.addingTimeInterval(Double(i * 3))))
        }
        #expect(all.isEmpty)
    }

    @Test("onSecurityEvent callback fires when an event is raised")
    func callbackFires() async {
        let det = AnomalyDetector()
        // The handler is invoked SYNCHRONOUSLY inside observe(), so record
        // synchronously through a lock — no detached Task, no timing sleep,
        // no flakiness on a loaded CI machine.
        final class Counter: @unchecked Sendable {
            private let lock = NSLock(); private var n = 0
            func inc() { lock.lock(); n += 1; lock.unlock() }
            func value() -> Int { lock.lock(); defer { lock.unlock() }; return n }
        }
        let counter = Counter()
        await det.onSecurityEvent { _ in counter.inc() }
        let t0 = Date()
        for i in 0..<5 { _ = await det.observe(entry("send", .denied, at: t0.addingTimeInterval(Double(i)))) }
        #expect(counter.value() >= 1)
    }
}

// MARK: - Assurance (developer misuse) — one isolated case per TLK code

@Suite("Assurance — developer misuse detection")
struct AssuranceTests {
    @Test("TLK001: network I/O without a declared external effect")
    func sent001() {
        let p = IntentProfile(name: "Leaky", declaredCapabilities: [.readsPrivateData],
                              inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: true)
        let f = Assurance.audit([p])
        #expect(f.contains { $0.code == "TLK001" && $0.severity == .error })
        #expect(Assurance.hasBlockingErrors(f))
    }

    @Test("TLK002: external effect declared with no active policy")
    func sent002() {
        let p = IntentProfile(name: "Ungated", declaredCapabilities: [.externalSideEffect],
                              inputTrust: [.userProvided], hasActivePolicy: false, performsNetworkIO: false)
        #expect(Assurance.audit([p]).contains { $0.code == "TLK002" && $0.severity == .error })
    }

    @Test("TLK003: consumes untrusted content but no input marked untrusted (warning)")
    func sent003() {
        let p = IntentProfile(name: "Mislabelled", declaredCapabilities: [.consumesUntrustedContent],
                              inputTrust: [.userProvided], hasActivePolicy: true, performsNetworkIO: false)
        #expect(Assurance.audit([p]).contains { $0.code == "TLK003" && $0.severity == .warning })
    }

    @Test("TLK004: identity declassify on untrusted input")
    func sent004() {
        let p = IntentProfile(name: "Launderer", declaredCapabilities: [.externalSideEffect],
                              inputTrust: [.untrusted], hasActivePolicy: true,
                              performsNetworkIO: true, hasIdentityDeclassify: true)
        #expect(Assurance.audit([p]).contains { $0.code == "TLK004" && $0.severity == .error })
    }

    @Test("TLK004: fires on COMPLETE laundering — declassified to .trusted, no untrusted label survives")
    func sent004CompleteLaundering() {
        // The dangerous case: the developer identity-declassified their only
        // untrusted input, so `inputTrust` reaching the gate is [.trusted] and
        // denyLethalTrifecta is blind. TLK004 must still fire — it keys on the
        // declassify flag alone, not on a surviving .untrusted label.
        let p = IntentProfile(name: "FullLaunderer", declaredCapabilities: [.externalSideEffect],
                              inputTrust: [.trusted], hasActivePolicy: true,
                              performsNetworkIO: true, hasIdentityDeclassify: true)
        let f = Assurance.audit([p])
        #expect(f.contains { $0.code == "TLK004" && $0.severity == .error })
        #expect(Assurance.hasBlockingErrors(f))
    }

    @Test("TLK007: untrusted input but .consumesUntrustedContent NOT declared (blinds denyLethalTrifecta)")
    func sent007() {
        let p = IntentProfile(name: "Blinded",
                              declaredCapabilities: [.readsPrivateData, .externalSideEffect],
                              inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: true)
        let f = Assurance.audit([p])
        #expect(f.contains { $0.code == "TLK007" && $0.severity == .error })
        #expect(Assurance.hasBlockingErrors(f))
    }

    @Test("TLK007: does NOT fire when .consumesUntrustedContent is correctly declared")
    func sent007Negative() {
        let p = IntentProfile(name: "Correct",
                              declaredCapabilities: [.readsPrivateData, .externalSideEffect, .consumesUntrustedContent],
                              inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: true)
        #expect(!Assurance.audit([p]).contains { $0.code == "TLK007" })
    }

    @Test("TLK005: lethal trifecta with no policy (TLK002 co-fires by construction)")
    func sent005() {
        let p = IntentProfile(name: "Unprotected", declaredCapabilities: .lethalTrifecta,
                              inputTrust: [.untrusted], hasActivePolicy: false, performsNetworkIO: false)
        let f = Assurance.audit([p])
        #expect(f.contains { $0.code == "TLK005" })
        #expect(f.contains { $0.code == "TLK002" }) // the trifecta includes .externalSideEffect
    }

    @Test("TLK008: trifecta intent reachable from a UI-less context without a headless checkpoint path (warning)")
    func sent008() {
        let p = IntentProfile(name: "HeadlessTrifecta", declaredCapabilities: .lethalTrifecta,
                              inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: true,
                              reachableWithoutUI: true)
        #expect(Assurance.audit([p]).contains { $0.code == "TLK008" && $0.severity == .warning })
    }

    @Test("TLK008: does NOT fire once a headless checkpoint path is configured")
    func sent008Negative() {
        let p = IntentProfile(name: "HeadlessHandled", declaredCapabilities: .lethalTrifecta,
                              inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: true,
                              reachableWithoutUI: true, hasHeadlessCheckpointPath: true)
        #expect(!Assurance.audit([p]).contains { $0.code == "TLK008" })
    }

    @Test("TLK008: does NOT fire for a UI-only trifecta intent, nor for a headless non-trifecta one")
    func sent008Scope() {
        let uiOnly = IntentProfile(name: "UIOnly", declaredCapabilities: .lethalTrifecta,
                                   inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: true)
        let headlessBenign = IntentProfile(name: "HeadlessBenign",
                                           declaredCapabilities: [.externalSideEffect, .consumesUntrustedContent],
                                           inputTrust: [.untrusted], hasActivePolicy: true,
                                           performsNetworkIO: true, reachableWithoutUI: true)
        #expect(!Assurance.audit([uiOnly, headlessBenign]).contains { $0.code == "TLK008" })
    }

    @Test("A correctly configured intent produces no findings at all")
    func cleanProfile() {
        let p = IntentProfile(name: "Good",
                              declaredCapabilities: [.externalSideEffect, .consumesUntrustedContent],
                              inputTrust: [.untrusted, .userProvided], hasActivePolicy: true, performsNetworkIO: true)
        let f = Assurance.audit([p])
        #expect(f.isEmpty)
        #expect(!Assurance.hasBlockingErrors(f))
    }
}
