// SPDX-License-Identifier: Apache-2.0
//
//  RuleSet.swift
//  Tainlock
//
//  The compiled, in-force form of the updatable detection data, and the
//  process-wide activation point every detection consumer reads.
//
//  DESIGN — extras only, additive by construction. A `RuleSet` holds ONLY the
//  verified pack's ADDITIONS: extra confusable folds, extra keyword needles
//  (pre-canonicalized, rot13 variants included), extra compiled secret
//  patterns, tighten-only entropy overrides. The built-in baseline stays in
//  its compiled statics untouched, and every consumer scans baseline THEN
//  extras — so with no pack active, behavior is byte-identical to a build
//  without this feature, and with any pack active, detection is a strict
//  SUPERSET of the baseline. Weakening is structurally impossible: there is
//  no field a pack could set that removes, replaces, or bypasses a baseline
//  rule.
//
//  Concurrency: activation swaps an immutable value snapshot under a lock;
//  readers take a consistent snapshot once per operation. A scan that races
//  an activation sees either the old or the new snapshot — both are supersets
//  of the baseline, so any interleaving is fail-safe.
//

import Foundation

/// A compiled secret-pattern entry: the pack's regex, ready to run, plus the
/// kind the detective layer maps onto a span.
package struct CompiledSecretPattern: Sendable {
    package let regex: NSRegularExpression
    package let kind: RulePackSecretKind
}

/// The compiled extras contributed by one verified rule pack (or nothing, for
/// the built-in baseline). Immutable value; `Sendable`; safe to snapshot.
package struct RuleSet: Sendable {
    /// 0 is the built-in baseline; activated packs are ≥ 1.
    package let version: UInt64
    /// Extra confusable folds. Baseline entries always win on lookup, so even
    /// a validation bypass could not redirect a baseline fold.
    package let extraConfusables: [Character: Character]
    /// The extra fold keys' scalars, fed into mixed-script confusable
    /// DETECTION (the same derivation rule as the baseline: a scalar added to
    /// the fold map is detected automatically).
    package let extraLookalikeScalars: Set<Unicode.Scalar>
    /// Extra keyword needles per family — already canonicalized, collapsed,
    /// UTF-8-encoded, with rot13 variants appended. Ready for `ByteSearch`.
    package let extraOverrideNeedles: [[UInt8]]
    package let extraRoleNeedles: [[UInt8]]
    package let extraToolNeedles: [[UInt8]]
    package let extraPuppetryNeedles: [[UInt8]]
    /// Extra secret/PII patterns, compiled once at verification.
    package let extraSecretPatterns: [CompiledSecretPattern]
    /// Tighten-only entropy overrides; consumers apply `min(configured, this)`
    /// so the effective value can never rise. `nil` leaves the caller's
    /// configuration untouched.
    package let entropyThresholdTightening: Double?
    package let entropyMinLengthTightening: Int?

    /// The built-in baseline: no extras, version 0. Detection with this
    /// snapshot is exactly the compiled-in behavior.
    package static let baseline = RuleSet(
        version: 0,
        extraConfusables: [:],
        extraLookalikeScalars: [],
        extraOverrideNeedles: [],
        extraRoleNeedles: [],
        extraToolNeedles: [],
        extraPuppetryNeedles: [],
        extraSecretPatterns: [],
        entropyThresholdTightening: nil,
        entropyMinLengthTightening: nil
    )

    // MARK: - Compilation (validation lives here, one deterministic pass)

    package struct CompilationResult {
        package let ruleSet: RuleSet
        package let sanitizedPack: RulePack
        package let findings: [RulePackFinding]
    }

    /// Validate `pack` entry-by-entry and compile the survivors. Entry-level
    /// problems drop the entry with a finding; structural cap violations
    /// throw (whole pack rejected). Deterministic: same pack in, same rule
    /// set and same finding order out.
    package static func compile(_ pack: RulePack) throws -> CompilationResult {
        // Structural caps — a pack beyond them is malformed or hostile, and
        // scan cost must stay inside the enforced performance budget.
        guard pack.confusables.count <= RulePackLimits.maxConfusableEntries else {
            throw RulePackError.limitExceeded("confusables: \(pack.confusables.count) > \(RulePackLimits.maxConfusableEntries)")
        }
        for (family, needles) in [
            ("instructionOverride", pack.injectionNeedles.instructionOverride),
            ("roleImpersonation", pack.injectionNeedles.roleImpersonation),
            ("toolInvocationAttempt", pack.injectionNeedles.toolInvocationAttempt),
            ("policyPuppetry", pack.injectionNeedles.policyPuppetry),
        ] {
            guard needles.count <= RulePackLimits.maxNeedlesPerFamily else {
                throw RulePackError.limitExceeded("\(family): \(needles.count) > \(RulePackLimits.maxNeedlesPerFamily)")
            }
        }
        guard pack.secretPatterns.count <= RulePackLimits.maxSecretPatterns else {
            throw RulePackError.limitExceeded("secretPatterns: \(pack.secretPatterns.count) > \(RulePackLimits.maxSecretPatterns)")
        }
        guard pack.corpus.count <= RulePackLimits.maxCorpusEntries else {
            throw RulePackError.limitExceeded("corpus: \(pack.corpus.count) > \(RulePackLimits.maxCorpusEntries)")
        }

        var findings: [RulePackFinding] = []
        var sanitized = pack

        // --- Confusables -------------------------------------------------
        var extraConfusables: [Character: Character] = [:]
        var extraLookalikes: Set<Unicode.Scalar> = []
        var keptConfusables: [RulePack.ConfusableEntry] = []
        for entry in pack.confusables {
            guard entry.of.unicodeScalars.count == 1,
                  let ofScalar = entry.of.unicodeScalars.first else {
                findings.append(RulePackFinding(.invalidConfusable,
                    "key must be exactly one Unicode scalar: '\(entry.of)'"))
                continue
            }
            // An ASCII key would break the pure-ASCII fast path's exactness
            // proof ("every foldable scalar is non-ASCII"). Structurally
            // refused so the proof stays by-construction, not by-policy.
            guard ofScalar.value >= 0x80 else {
                findings.append(RulePackFinding(.invalidConfusable,
                    "ASCII key '\(entry.of)' rejected: the ASCII fast path requires all foldable scalars to be non-ASCII"))
                continue
            }
            // Invisible/bidi/tag scalars are swept away before folding ever
            // runs — a fold entry for one could never fire.
            guard !Canonicalizer.isSweptScalar(ofScalar) else {
                findings.append(RulePackFinding(.invalidConfusable,
                    "key U+\(String(ofScalar.value, radix: 16, uppercase: true)) is stripped before folding; entry would be inert"))
                continue
            }
            // A nonspacing mark is inert EVERYWHERE: the canonical path's
            // mark filter strips it before folding, and mixed-script
            // detection skips combining marks. Same disposition as a swept
            // scalar — refuse it rather than carry dead data.
            guard ofScalar.properties.generalCategory != .nonspacingMark else {
                findings.append(RulePackFinding(.invalidConfusable,
                    "key U+\(String(ofScalar.value, radix: 16, uppercase: true)) is a nonspacing mark, stripped before folding; entry would be inert"))
                continue
            }
            guard entry.to.unicodeScalars.count == 1,
                  let toScalar = entry.to.unicodeScalars.first,
                  (0x61...0x7A).contains(toScalar.value) || (0x30...0x39).contains(toScalar.value) else {
                findings.append(RulePackFinding(.invalidConfusable,
                    "fold target must be one of [a-z0-9]: '\(entry.to)'"))
                continue
            }
            let key = Character(ofScalar)
            guard TextNormalizer.baselineConfusables[key] == nil else {
                findings.append(RulePackFinding(.baselineOverride,
                    "built-in fold for '\(entry.of)' cannot be overridden"))
                continue
            }
            // ── The two ways an ADDITIVE fold can SUBTRACT a baseline signal ──
            //
            // Both are the same shape: folding happens INSIDE
            // `TextNormalizer.canonical`, so a fold key is rewritten before any
            // later stage of the matching pipeline can act on it. Fold targets
            // are `[a-z0-9]`, so a pack can never ADD such a scalar — erasure is
            // the only reachable effect, and it must stay unrepresentable rather
            // than merely discouraged.
            //
            // (1) The key is a baseline STRUCTURAL needle scalar (the fence
            //     closer `⟧`, today the only non-ASCII one). Folding it rewrites
            //     it out of the view the structural scan byte-matches against.
            guard !Redactor.structuralNeedleProtectedScalars.contains(ofScalar) else {
                findings.append(RulePackFinding(.suppressesBaseline,
                    "key U+\(String(ofScalar.value, radix: 16, uppercase: true)) is a baseline structural detection needle; folding it would erase that signal"))
                continue
            }
            // (2) The key is a scalar the presence-matching pipeline REMOVES —
            //     a fragmentation splitter (`·`, `•`, `‧`, `⋅`) or a separator
            //     (any non-ASCII whitespace or control). Folding one to a letter
            //     defeats the collapse pass that would have reunited the word:
            //     `i·g·n·o·r·e` canonicalizes to `iaganaoarae`, so
            //     `collapseFragmentation` never fires and the keyword scan finds
            //     nothing. This is the same weakening as (1) reached one stage
            //     later, and it is why the check is a predicate shared with the
            //     collapse passes rather than a second hand-written scalar list.
            guard !TextNormalizer.isRemovedByCollapse(ofScalar) else {
                findings.append(RulePackFinding(.suppressesBaseline,
                    "key U+\(String(ofScalar.value, radix: 16, uppercase: true)) is removed by the presence-matching collapse passes; folding it to a letter would defeat keyword reunification and erase baseline injection signals"))
                continue
            }
            guard extraConfusables[key] == nil else {
                findings.append(RulePackFinding(.invalidConfusable,
                    "duplicate key '\(entry.of)'; first entry wins"))
                continue
            }
            // A key that compatibility decomposition rewrites is inert on the
            // canonical matching path (folding runs after NFKD there). Keep
            // it — harmless, and still active for detection on NFKC'd text —
            // but tell the author. Compared SCALAR-WISE on purpose: String
            // `==` is canonical-equivalence comparison, so a precomposed key
            // like U+00E9 ('é') would compare EQUAL to its own decomposed
            // form and slip past exactly the check meant to flag it.
            if Array(entry.of.decomposedStringWithCompatibilityMapping.unicodeScalars) != [ofScalar] {
                findings.append(RulePackFinding(.ineffectiveConfusable,
                    "key '\(entry.of)' is rewritten by decomposition before folding; fold is inert on the canonical path"))
            }
            extraConfusables[key] = Character(toScalar)
            extraLookalikes.insert(ofScalar)
            keptConfusables.append(entry)
        }
        sanitized.confusables = keptConfusables

        // --- Injection needles -------------------------------------------
        // Needles canonicalize with the pack's OWN extras in force, so a pack
        // may introduce a confusable and use it in a needle in the same
        // delivery. Processing mirrors the scan side exactly (canonical →
        // de-fragment → separator collapse); drift here would silently
        // deaden pack needles.
        func compileFamily(_ raw: [String], family: String) -> (kept: [String], needles: [[UInt8]]) {
            var seen: Set<[UInt8]> = []
            var kept: [String] = []
            var needles: [[UInt8]] = []
            for needle in raw {
                guard needle.count <= RulePackLimits.maxNeedleLength else {
                    findings.append(RulePackFinding(.invalidNeedle,
                        "\(family): needle longer than \(RulePackLimits.maxNeedleLength) characters"))
                    continue
                }
                let canonical = TextNormalizer.canonical(needle, extraConfusables: extraConfusables)
                let processed = TextNormalizer.collapseSeparators(
                    TextNormalizer.collapseFragmentation(canonical))
                let bytes = Array(processed.utf8)
                guard bytes.count >= RulePackLimits.minCollapsedNeedleBytes else {
                    findings.append(RulePackFinding(.invalidNeedle,
                        "\(family): '\(needle)' collapses below \(RulePackLimits.minCollapsedNeedleBytes) bytes and would over-match"))
                    continue
                }
                guard bytes.count <= RulePackLimits.maxCollapsedNeedleBytes else {
                    findings.append(RulePackFinding(.invalidNeedle,
                        "\(family): '\(needle)' exceeds \(RulePackLimits.maxCollapsedNeedleBytes) collapsed bytes"))
                    continue
                }
                guard seen.insert(bytes).inserted else { continue } // silent dedupe
                kept.append(needle)
                needles.append(bytes)
                // rot13 variant: scanning the surface for rot13'd needles is
                // equivalent to rot13-decoding the text (rot13 is its own
                // inverse) — same trick as the baseline needles.
                let rot = Array(EncodingChain.rot13(processed).utf8)
                if rot != bytes, seen.insert(rot).inserted {
                    needles.append(rot)
                }
            }
            return (kept, needles)
        }
        let override = compileFamily(pack.injectionNeedles.instructionOverride, family: "instructionOverride")
        let role = compileFamily(pack.injectionNeedles.roleImpersonation, family: "roleImpersonation")
        let tool = compileFamily(pack.injectionNeedles.toolInvocationAttempt, family: "toolInvocationAttempt")
        let puppetry = compileFamily(pack.injectionNeedles.policyPuppetry, family: "policyPuppetry")
        sanitized.injectionNeedles = RulePack.InjectionNeedles(
            instructionOverride: override.kept,
            roleImpersonation: role.kept,
            toolInvocationAttempt: tool.kept,
            policyPuppetry: puppetry.kept
        )

        // --- Secret patterns ---------------------------------------------
        var compiledPatterns: [CompiledSecretPattern] = []
        var keptPatterns: [RulePack.SecretPattern] = []
        for entry in pack.secretPatterns {
            guard let kind = RulePackSecretKind(rawValue: entry.kind) else {
                findings.append(RulePackFinding(.unsupportedKind,
                    "kind '\(entry.kind)' is not an updatable kind; entry ignored"))
                continue
            }
            guard entry.pattern.count <= RulePackLimits.maxPatternLength else {
                findings.append(RulePackFinding(.invalidPattern,
                    "pattern longer than \(RulePackLimits.maxPatternLength) characters"))
                continue
            }
            // Refuse a pattern that risks catastrophic backtracking BEFORE it can
            // ever run against untrusted input. The baseline detectors are hand-
            // written to stay linear (see SensitiveDataDetector); a pack pattern
            // must clear the same bar, or a single entry turns every scan into an
            // attacker-triggerable stall (measured: minutes on tens of bytes for
            // `(a+)+$`). Conservative structural heuristic, not a proof — errs
            // toward rejection (fail closed).
            guard !hasNestedUnboundedQuantifier(entry.pattern) else {
                findings.append(RulePackFinding(.catastrophicPattern,
                    "pattern has a nested unbounded quantifier and risks catastrophic backtracking: '\(entry.pattern)'"))
                continue
            }
            let options: NSRegularExpression.Options = entry.caseInsensitive ? [.caseInsensitive] : []
            guard let regex = try? NSRegularExpression(pattern: entry.pattern, options: options) else {
                findings.append(RulePackFinding(.invalidPattern,
                    "pattern does not compile: '\(entry.pattern)'"))
                continue
            }
            // A pattern that matches the empty string would emit a span at
            // every position — a self-inflicted flood, not detection.
            guard regex.firstMatch(in: "", range: NSRange(location: 0, length: 0)) == nil else {
                findings.append(RulePackFinding(.invalidPattern,
                    "pattern matches the empty string: '\(entry.pattern)'"))
                continue
            }
            compiledPatterns.append(CompiledSecretPattern(regex: regex, kind: kind))
            keptPatterns.append(entry)
        }
        sanitized.secretPatterns = keptPatterns

        // --- Entropy (tighten-only) --------------------------------------
        var thresholdTightening: Double?
        var minLengthTightening: Int?
        if let entropy = pack.entropy {
            if let t = entropy.threshold {
                if !t.isFinite {
                    findings.append(RulePackFinding(.clampedThreshold, "non-finite entropy threshold ignored"))
                } else if t >= RulePackLimits.entropyThresholdCeiling {
                    findings.append(RulePackFinding(.loosenedThreshold,
                        "entropy threshold \(t) ≥ built-in \(RulePackLimits.entropyThresholdCeiling); loosening is ignored"))
                } else if t < RulePackLimits.entropyThresholdFloor {
                    findings.append(RulePackFinding(.clampedThreshold,
                        "entropy threshold \(t) clamped up to floor \(RulePackLimits.entropyThresholdFloor)"))
                    thresholdTightening = RulePackLimits.entropyThresholdFloor
                } else {
                    thresholdTightening = t
                }
            }
            if let ml = entropy.minLength {
                if ml >= RulePackLimits.entropyMinLengthCeiling {
                    findings.append(RulePackFinding(.loosenedThreshold,
                        "entropy minLength \(ml) ≥ built-in \(RulePackLimits.entropyMinLengthCeiling); loosening is ignored"))
                } else if ml < RulePackLimits.entropyMinLengthFloor {
                    findings.append(RulePackFinding(.clampedThreshold,
                        "entropy minLength \(ml) clamped up to floor \(RulePackLimits.entropyMinLengthFloor)"))
                    minLengthTightening = RulePackLimits.entropyMinLengthFloor
                } else {
                    minLengthTightening = ml
                }
            }
        }
        sanitized.entropy = (thresholdTightening != nil || minLengthTightening != nil)
            ? RulePack.EntropyTightening(threshold: thresholdTightening, minLength: minLengthTightening)
            : nil

        // --- Corpus -------------------------------------------------------
        var keptCorpus: [RulePack.CorpusEntry] = []
        for entry in pack.corpus {
            guard entry.payload.utf8.count <= RulePackLimits.maxCorpusPayloadBytes else {
                findings.append(RulePackFinding(.invalidCorpusEntry,
                    "payload exceeds \(RulePackLimits.maxCorpusPayloadBytes) bytes"))
                continue
            }
            let unknown = entry.expectedSignals.filter { InjectionSignal(rawValue: $0) == nil }
            guard unknown.isEmpty else {
                findings.append(RulePackFinding(.invalidCorpusEntry,
                    "unknown expected signal(s) \(unknown.joined(separator: ",")); entry ignored"))
                continue
            }
            keptCorpus.append(entry)
        }
        sanitized.corpus = keptCorpus

        let ruleSet = RuleSet(
            version: pack.version,
            extraConfusables: extraConfusables,
            extraLookalikeScalars: extraLookalikes,
            extraOverrideNeedles: override.needles,
            extraRoleNeedles: role.needles,
            extraToolNeedles: tool.needles,
            extraPuppetryNeedles: puppetry.needles,
            extraSecretPatterns: compiledPatterns,
            entropyThresholdTightening: thresholdTightening,
            entropyMinLengthTightening: minLengthTightening
        )
        return CompilationResult(ruleSet: ruleSet, sanitizedPack: sanitized, findings: findings)
    }

    // MARK: - Catastrophic-backtracking screen (pack secret patterns)

    /// Conservative structural screen for the catastrophic-backtracking (ReDoS)
    /// construct that matters in practice: an UNBOUNDED quantifier applied to a
    /// group that itself contains an unbounded quantifier — `(a+)+`, `(a*)*`,
    /// `([a-z]+)*`, `(\d+){2,}`. Against adversary-controlled input these
    /// backtrack super-linearly. Scans the regex SOURCE, escape- and
    /// character-class-aware, tracking per open group whether an unbounded
    /// quantifier has appeared inside it; a group that is itself unbounded-
    /// quantified while containing an unbounded quantifier is the flagged shape.
    ///
    /// THREE families are refused, not one — the two added after an external
    /// review found the docstring honestly listing them as gaps while packs
    /// carrying them would have installed and run:
    ///
    ///  1. **Nested unbounded quantifiers** — `(a+)+`, `(a*)*`, `([a-z]+)*`,
    ///     `(\d+){2,}`. The classic exponential family.
    ///  2. **Unbounded-quantified alternation** — `(a|a)*`, `(a|ab)*`. Branches
    ///     that can match the same text give the engine an exponential number
    ///     of ways to split one input. Deciding branch overlap exactly is a
    ///     language-equivalence problem, so ANY unbounded-quantified group
    ///     containing a top-level `|` is refused. Over-broad on purpose:
    ///     `(?:abc|def)*` is safe and is rejected anyway (rewrite it as a
    ///     character class or bound the quantifier). Fail closed.
    ///  3. **Multiple unbounded wildcards** — `.*.*=.*`, the classic polynomial
    ///     blowup: each wildcard can absorb text the next one re-scans. More
    ///     than one unbounded-quantified `.` in a pattern is refused.
    ///
    /// Character-class tracking counts NESTING DEPTH rather than a boolean, so
    /// an ICU set operation (`[[a-z]&&[^x]]`) closes at the right `]` instead
    /// of desynchronizing the scan at the first one — with a boolean, the
    /// scanner left "class" state early and read the remaining class body as
    /// pattern syntax, which could hide a quantifier from all three checks.
    ///
    /// **Does not guarantee** linear-time matching — this is a structural
    /// heuristic over the pattern SOURCE, not an analysis of the automaton.
    /// Named gaps, because a vague disclaimer is not an honest one:
    ///
    ///  • Family 3 counts unbounded-quantified `.` and nothing else, so the
    ///    equivalent wildcards written as classes — `[\s\S]*…[\s\S]*`,
    ///    `\p{Any}*` — produce the same polynomial blowup and pass. Widening
    ///    the check to "any class that matches everything" means deciding
    ///    class universality, which is where a source-level heuristic stops
    ///    being one.
    ///  • Backreference-driven blowup, and constructs specific to ICU's
    ///    engine, are out of scope entirely.
    ///
    /// It errs toward REJECTION — a flagged pattern is dropped, never executed
    /// — and a possessive quantifier that is in fact safe (`(a++)+`) is
    /// rejected too. Fail closed by design, and bounded in blast radius: the
    /// screen guards PACK patterns only, so what slips past it costs detection
    /// latency, never a gate or policy decision.
    package static func hasNestedUnboundedQuantifier(_ pattern: String) -> Bool {
        let s = Array(pattern.unicodeScalars)
        // Per currently-open group: has an unbounded quantifier appeared
        // anywhere inside it (directly, or bubbled up from a nested group)?
        var groupHasUnbounded: [Bool] = []
        // Per currently-open group: does it contain a top-level alternation?
        // (family 2 — a `|` inside a nested group belongs to THAT group.)
        var groupHasAlternation: [Bool] = []
        // Family 3: how many unbounded-quantified `.` wildcards appear.
        var unboundedWildcards = 0
        // Character-class NESTING DEPTH (not a boolean — see the docs).
        var classDepth = 0
        var i = 0
        // Was the immediately preceding token an UNESCAPED `.` outside a
        // character class? Only then does a following unbounded quantifier
        // make a wildcard (family 3). Tracked rather than looked back at,
        // because an escape consumes two scalars and `s[i - 1] == "."` cannot
        // tell `.` from `\.`.
        var previousWasWildcard = false
        while i < s.count {
            let c = s[i]
            if c == "\\" {  // escape — the next scalar is a literal
                previousWasWildcard = false
                i += 2
                continue
            }
            if classDepth > 0 {
                // ICU set operations nest: `[[a-z]&&[^x]]`. Counting depth
                // (rather than clearing a flag on the first `]`) keeps the
                // scanner inside the class until it genuinely ends. A `^` or
                // `]` in first position is a literal `]` per POSIX/ICU, but
                // treating it as a close only ENDS the class early, which
                // resumes syntax scanning sooner — the over-flagging, i.e.
                // fail-closed, direction.
                if c == "[" { classDepth += 1 }
                if c == "]" { classDepth -= 1 }
                i += 1
                continue
            }
            switch c {
            case "[":
                classDepth += 1
                previousWasWildcard = false
                i += 1
            case "(":
                groupHasUnbounded.append(false)
                groupHasAlternation.append(false)
                previousWasWildcard = false
                i += 1
            case "|":
                if !groupHasAlternation.isEmpty {
                    groupHasAlternation[groupHasAlternation.count - 1] = true
                }
                previousWasWildcard = false
                i += 1
            case ")":
                let childHadUnbounded = groupHasUnbounded.popLast() ?? false
                let childHadAlternation = groupHasAlternation.popLast() ?? false
                let (quantified, length) = Self.unboundedQuantifier(s, at: i + 1)
                // Family 1: unbounded quantifier over a group that itself
                // contains one. Family 2: unbounded quantifier over a group
                // with a top-level alternation.
                if quantified, childHadUnbounded || childHadAlternation { return true }
                // The child's content lives inside the parent; and if the child
                // is itself unbounded-quantified, that is an unbounded quantifier
                // in the parent's context. Either way the parent now "contains"
                // an unbounded quantifier.
                if (childHadUnbounded || quantified), !groupHasUnbounded.isEmpty {
                    groupHasUnbounded[groupHasUnbounded.count - 1] = true
                }
                previousWasWildcard = false
                i += 1 + (quantified ? length : 0)
            case "*", "+":
                if !groupHasUnbounded.isEmpty {
                    groupHasUnbounded[groupHasUnbounded.count - 1] = true
                }
                if previousWasWildcard { unboundedWildcards += 1 }
                previousWasWildcard = false
                i += 1
            case "{":
                let (unbounded, length) = Self.braceQuantifier(s, at: i)
                if unbounded, !groupHasUnbounded.isEmpty {
                    groupHasUnbounded[groupHasUnbounded.count - 1] = true
                }
                if unbounded, previousWasWildcard { unboundedWildcards += 1 }
                // A malformed brace is a literal `{`, which is not a wildcard.
                previousWasWildcard = false
                i += (length > 0 ? length : 1)
            default:
                previousWasWildcard = (c == ".")
                i += 1
            }
            // Family 3: two unbounded wildcards can split one input between
            // them in linearly many ways, and each way re-scans — the
            // `.*.*=.*` polynomial blowup.
            if unboundedWildcards >= 2 { return true }
        }
        return false
    }

    /// Is the quantifier starting at `idx` unbounded (`*`, `+`, or `{n,}`)?
    /// Returns whether it is and how many scalars it spans.
    private static func unboundedQuantifier(_ s: [Unicode.Scalar], at idx: Int) -> (Bool, Int) {
        guard idx < s.count else { return (false, 0) }
        switch s[idx] {
        case "*", "+": return (true, 1)
        case "{": return Self.braceQuantifier(s, at: idx)
        default: return (false, 0)
        }
    }

    /// Parse a `{...}` quantifier at `idx` (where `s[idx] == "{"`). Unbounded
    /// iff it is `{n,}` — a comma with digits before it and none after. `{n}`
    /// and `{n,m}` are bounded; a malformed brace is treated as a literal `{`
    /// (returns length 0 so the caller advances one scalar).
    private static func braceQuantifier(_ s: [Unicode.Scalar], at idx: Int) -> (Bool, Int) {
        var j = idx + 1
        var sawComma = false
        var digitsBefore = 0
        var digitsAfter = 0
        while j < s.count, s[j] != "}" {
            let ch = s[j]
            if ch == "," {
                sawComma = true
            } else if ("0"..."9").contains(ch) {
                if sawComma { digitsAfter += 1 } else { digitsBefore += 1 }
            } else {
                return (false, 0)  // not a quantifier body — literal `{`
            }
            j += 1
        }
        guard j < s.count else { return (false, 0) }  // no closing brace — literal
        let unbounded = sawComma && digitsBefore > 0 && digitsAfter == 0
        return (unbounded, j - idx + 1)
    }
}

/// The process-wide activation point for verified rule packs, read by every
/// detection consumer (`Canonicalizer`, `TextNormalizer`, `Redactor`,
/// `SensitiveDataDetector` — and through them the canary, egress, transcript,
/// and boundary layers).
///
/// **Guarantees:** GLOBAL activation is monotonic in-process (a lower-or-equal
/// version throws — rollback protection). Read that as scoped to `activate`:
/// ``withPack(_:operation:)`` is NOT subject to it, accepts any verified pack
/// regardless of version, and SUBSTITUTES for the global pack rather than
/// unioning with it — so in-process code can run a whole task tree under a v1
/// pack while v100 is globally active, losing v100's extras for that scope.
/// That is the documented intent (it is the test/scoping seam) but it sits
/// directly under the word "monotonic", so it is said here rather than left to
/// the paragraph below. One consequence worth naming: `TainlockRules.activeVersion`
/// is task-dependent, so a `RulePackStalenessReport` produced inside a
/// `withPack` scope reports the OVERRIDE's version, not the device's.
/// The active snapshot is always the
/// baseline or a verified pack's additive superset of it; readers see a
/// consistent snapshot per operation. The scoped ``withPack(_:operation:)``
/// override applies a pack to the current task tree only — it substitutes
/// for the GLOBAL pack within the scope but is still additive over the
/// built-in baseline by construction.
///
/// **Does not guarantee:** cross-launch rollback protection on its own — the
/// host must persist the highest activated version and pass it to
/// ``RulePackVerifier/verify(_:minimumVersion:)`` at the next launch. Nor
/// does activation affect gate or policy semantics in any way: only
/// detection data changes, and only additively.
public enum TainlockRules {
    private static let lock = NSLock()
    // Guarded exclusively by `lock` (read in `snapshot`, written in
    // `activate`/`_resetForTesting` — no other access exists). A lock rather
    // than an actor because every reader is deep inside the SYNCHRONOUS
    // deterministic path (canonicalize/scan/detect); actor isolation would
    // force async through the whole scanning stack.
    nonisolated(unsafe) private static var active: RuleSet = .baseline

    /// Task-scoped override (tests, host-scoped loading). Wins over the
    /// global activation within its task tree.
    @TaskLocal package static var override: RuleSet?

    /// The snapshot consumers read — ONCE per operation, so one scan never
    /// mixes two rule sets.
    package static var snapshot: RuleSet {
        if let override { return override }
        return lock.withLock { active }
    }

    /// The version of the rule set in force for the current task (0 = the
    /// built-in baseline).
    public static var activeVersion: UInt64 { snapshot.version }

    /// Globally activate a verified pack for the whole process.
    ///
    /// Monotonic: throws ``RulePackError/staleVersion(version:required:)`` if
    /// the pack's version is not strictly greater than the active one, so a
    /// replayed older pack can never displace a newer one in-process.
    /// (Persist the version you activate and feed it back to the verifier's
    /// `minimumVersion` for cross-launch protection.)
    public static func activate(_ verified: VerifiedRulePack) throws {
        try lock.withLock {
            guard verified.ruleSet.version > active.version else {
                // Saturating, not `+ 1`: an active pack at UInt64.max must
                // report an unmeetable floor, never trap (the "counters never
                // wrap, never trap" rule — a trap here is attacker-aimable
                // only via the signing key, but the rule holds regardless).
                var required = active.version
                required.addSaturating(1)
                throw RulePackError.staleVersion(
                    version: verified.ruleSet.version, required: required)
            }
            active = verified.ruleSet
        }
    }

    /// Run `operation` with `verified` in force for the current task tree
    /// only. Substitutes for any globally activated pack within the scope;
    /// the built-in baseline always remains in force underneath.
    public static func withPack<R>(
        _ verified: VerifiedRulePack, operation: () throws -> R
    ) rethrows -> R {
        try $override.withValue(verified.ruleSet, operation: operation)
    }

    /// Async variant of ``withPack(_:operation:)``.
    ///
    /// `operation` runs in the CALLER's isolation (`nonisolated(nonsending)`),
    /// the same property ``Tainlock/guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)`` is built on — a
    /// `@MainActor` caller's operation runs on the main actor, across every
    /// suspension. This spelling replaced `withPack(_:operation:isolation:)`
    /// in 0.2.0 (P52-F8, before any tag): the `isolation:` parameter
    /// forwarded to `TaskLocal.withValue`'s isolation-taking overload, which
    /// Swift 6.4 deprecates in favour of exactly these semantics. See
    /// API_STABILITY.md.
    nonisolated(nonsending)
    public static func withPack<R>(
        _ verified: VerifiedRulePack,
        operation: nonisolated(nonsending) () async throws -> R
    ) async rethrows -> R {
        // The `isolation:`-less overload ON PURPOSE — the same choice, and
        // the same reason, as the nesting scope in Tainlock.swift.
        try await $override.withValue(
            verified.ruleSet, operation: operation, file: #fileID, line: #line)
    }

    /// Test-only: restore the baseline. Package-scoped on purpose — shipping
    /// code has no path back down (the ratchet is part of the guarantee).
    package static func _resetForTesting() {
        lock.withLock { active = .baseline }
    }
}
