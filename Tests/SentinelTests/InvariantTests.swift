// SPDX-License-Identifier: Apache-2.0
//
//  InvariantTests.swift
//  SentinelTests
//
//  CHECKED INVARIANTS — property-based, not example-based.
//
//  Every other suite in this target proves Sentinel's guarantees on
//  hand-picked cases: a specific capability set, a specific trust level, a
//  specific hostile string. That is necessary (a named case is a named
//  regression) but it is not sufficient: an example proves the guarantee held
//  THERE, not that it holds everywhere. This suite closes that gap for the
//  crown-jewel invariants by asserting them over generated inputs — random
//  capability sets, trust arrays, signal sets, rule lists, intent names,
//  nesting depths, and corrupted persistence bytes.
//
//  Determinism is non-negotiable, so nothing here uses `SystemRandomNumber-
//  Generator`. Every case comes from a seeded LCG (the same idiom as
//  `FastPathTests.byteSearchNeverUnderMatches`), the seed and iteration count
//  are overridable via `SENTINEL_INVARIANT_SEED` / `SENTINEL_INVARIANT_ITERA-
//  TIONS`, and every failure message carries the seed, the iteration index,
//  and the rendered case so a red run reproduces exactly.
//
//  WHAT THIS SUITE DOES NOT PROVE. It is a randomized search over a
//  hand-written generator, not a proof and not exhaustive: it can only reach
//  the shapes the generators in `InvariantRandom` can produce (seven named
//  capability flags plus one unrecognized bit, three trust levels, the two
//  CaseIterable signal vocabularies, a fixed pool of hostile intent names,
//  nesting depths 1–6, and structural — never semantic — JSON corruption).
//  Passing at a given seed means no counterexample was found in that sample;
//  it does not mean none exists. Timing, memory, and cross-process behavior
//  are out of scope entirely.
//
//  Test isolation rule (see SentinelTests.swift): never `AuditLog.shared` —
//  every gate case here injects a fresh `AuditLog()`.
//

import Testing
import Foundation
@testable import Sentinel

// MARK: - Configuration

/// Iteration count and seed for every property in this file, overridable from
/// the environment so a failing case can be replayed and CI can turn the
/// sample size up.
///
/// **Guarantees:** the same seed and iteration count always generate the same
/// cases, on any machine, in any order (nothing here reads a clock, a locale,
/// or system entropy). **Does not guarantee:** that the defaults are a
/// thorough search — they are sized so a plain `swift test` stays fast.
enum InvariantConfig {
    /// Modest on purpose: a normal `swift test` must not pay a fuzzing bill.
    /// At this count the whole suite runs in ~2s in a debug build; CI's
    /// red-team job can turn it up with the environment variable.
    static let defaultIterations = 250
    /// The same constant `FastPathTests` seeds its LCG with.
    static let defaultSeed: UInt64 = 0x5DEE_CE66_D1CE_5EED

    /// `SENTINEL_INVARIANT_ITERATIONS`, clamped to `>= 1`.
    static var iterations: Int {
        guard let raw = ProcessInfo.processInfo.environment["SENTINEL_INVARIANT_ITERATIONS"],
              let n = Int(raw), n > 0
        else { return defaultIterations }
        return n
    }

    /// `SENTINEL_INVARIANT_SEED` (decimal `UInt64`).
    static var seed: UInt64 {
        guard let raw = ProcessInfo.processInfo.environment["SENTINEL_INVARIANT_SEED"],
              let s = UInt64(raw)
        else { return defaultSeed }
        return s
    }

    /// The reproduction hint every failure message opens with.
    static func replay(iteration: Int) -> String {
        "SENTINEL_INVARIANT_SEED=\(seed) SENTINEL_INVARIANT_ITERATIONS=\(iterations) "
            + "(iteration \(iteration))"
    }

    /// Overrides that are PRESENT in the environment but failed to parse.
    /// The getters above fall back to the defaults when a variable is absent
    /// — fine — but a set-and-malformed value (a typo'd CI line, stray
    /// whitespace from a quoting bug) must not silently demote the rotating
    /// exploration run to the fixed default seed while the job's log claims
    /// otherwise. `ConfigurationInvariantTests` fails the run on any entry.
    static var malformedOverrides: [String] {
        var bad: [String] = []
        let env = ProcessInfo.processInfo.environment
        if let raw = env["SENTINEL_INVARIANT_ITERATIONS"],
           !(Int(raw).map { $0 > 0 } ?? false) {
            bad.append("SENTINEL_INVARIANT_ITERATIONS=\(raw)")
        }
        if let raw = env["SENTINEL_INVARIANT_SEED"], UInt64(raw) == nil {
            bad.append("SENTINEL_INVARIANT_SEED=\(raw)")
        }
        return bad
    }
}

/// Guards the configuration itself: a present-but-unparseable environment
/// override is an error, never a silent fallback. (The suite name contains
/// "InvariantTests" so CI's `--filter InvariantTests` runs it alongside the
/// property suites — the run that depends on the override is the run that
/// checks it.)
@Suite("Configuration invariants")
struct ConfigurationInvariantTests {
    @Test("present environment overrides must parse")
    func environmentOverridesParse() {
        let bad = InvariantConfig.malformedOverrides
        #expect(bad.isEmpty, """
            Malformed invariant-config override(s): \(bad.joined(separator: ", ")). \
            Fix the value or unset the variable — falling back silently would run \
            the default seed while the CI log claims a rotating one.
            """)
    }
}

// MARK: - Deterministic generators

/// A seeded linear-congruential generator plus the case generators built on
/// it. Value semantics on purpose: each property owns its own stream (mixed
/// with a per-property constant), so adding a property never shifts the cases
/// another property draws.
///
/// **Guarantees:** every draw is a pure function of the seed and the number of
/// prior draws — reproducible across runs, machines, and OS versions. **Does
/// not guarantee:** statistical quality. This is an LCG chosen for
/// reproducibility and zero dependencies, not a CSPRNG; it must never be used
/// for anything but test-case selection.
struct InvariantRandom {
    private var state: UInt64

    init(seed: UInt64, stream: UInt64) {
        // SplitMix64's finalizer over (seed, stream). Bijective in the seed
        // for any fixed stream, and it separates streams that differ in one
        // bit — a plain `seed ^ stream` would give streams 0x22 and 0x23
        // identical state whenever the seed's low bit flips too, and CI's
        // rotating run-id seed increments, so adjacent runs would repeat.
        // (No `| 1` guard: with an odd increment this LCG has no fixed
        // point, so every state — zero included — advances.)
        var z = seed &+ (stream &* 0x9E37_79B9_7F4A_7C15)
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        state = z ^ (z >> 31)
    }

    /// 31 fresh high bits (the low bits of an LCG are notoriously poor).
    private mutating func step() -> UInt64 {
        state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
        return state >> 33
    }

    /// Raw bits, for seeding a generated rule's own hash.
    mutating func bits() -> UInt64 { step() }

    /// Uniform-ish in `0..<bound` (`0` for a non-positive bound).
    mutating func int(_ bound: Int) -> Int {
        bound <= 1 ? 0 : Int(step()) % bound
    }

    mutating func bool() -> Bool { step() & 1 == 1 }

    /// True with probability `1/n`.
    mutating func oneIn(_ n: Int) -> Bool { int(max(2, n)) == 0 }

    mutating func pick<T>(_ xs: [T]) -> T { xs[int(xs.count)] }

    /// A random subset, each element included independently with p = 1/2.
    /// Written as a `for` loop rather than `filter` because a closure cannot
    /// capture `self` while `self` is `inout`.
    mutating func subset<T: Hashable>(of xs: [T]) -> Set<T> {
        var out: Set<T> = []
        for x in xs where bool() { out.insert(x) }
        return out
    }
}

extension InvariantRandom {
    /// One of the three trust levels, uniformly.
    mutating func trustLevel() -> TrustLevel {
        switch int(3) {
        case 0: return .trusted
        case 1: return .userProvided
        default: return .untrusted
        }
    }

    /// A random capability set over the seven named flags, occasionally
    /// carrying an UNRECOGNIZED raw bit — a rawValue minted outside the
    /// vocabulary, which the gate must handle without ever making the set look
    /// narrower than it is.
    mutating func capabilities() -> Capability {
        let named: [Capability] = [
            .readsPrivateData, .consumesUntrustedContent, .externalSideEffect,
            .mutatesLocalState, .financialTransaction, .crossUserAccess, .irreversible,
        ]
        var c = Capability()
        for flag in named where bool() { c.insert(flag) }
        if oneIn(8) { c.insert(Capability(rawValue: 1 << 20)) }
        return c
    }

    /// A random capability set that ALWAYS contains all three trifecta legs.
    mutating func trifectaCapabilities() -> Capability {
        var c = capabilities()
        c.formUnion(.lethalTrifecta)
        return c
    }

    /// A random `inputs:` array, empty allowed.
    mutating func inputs(maxCount: Int = 4) -> [TrustLevel] {
        var xs: [TrustLevel] = []
        let n = int(maxCount + 1)
        for _ in 0..<n { xs.append(trustLevel()) }
        return xs
    }

    /// A random `inputs:` array whose EFFECTIVE trust is `> .trusted` — which
    /// deliberately includes the empty array, because the gate fails closed on
    /// empty inputs to `.untrusted` (`inputs.max() ?? .untrusted`).
    mutating func nonFirstPartyInputs() -> [TrustLevel] {
        if oneIn(6) { return [] }
        var xs: [TrustLevel] = []
        let n = 1 + int(4)
        for _ in 0..<n { xs.append(trustLevel()) }
        if xs.allSatisfy({ $0 == .trusted }) {
            xs.append(bool() ? .userProvided : .untrusted)
        }
        return xs
    }

    mutating func canonicalizationSignals() -> Set<CanonicalizationSignal> {
        subset(of: CanonicalizationSignal.allCases)
    }

    mutating func injectionSignals() -> Set<InjectionSignal> {
        subset(of: InjectionSignal.allCases)
    }

    /// An intent name from a pool of hostile shapes (zero-width, bidi
    /// override, tag block, fullwidth, confusable, embedded newline that would
    /// forge an audit line, an over-long run, emoji, empty) or a random ASCII
    /// token. The gate treats the name as a label, never as a decision input —
    /// these cases exist to prove that stays true.
    mutating func intentName() -> String {
        if oneIn(3) {
            let alphabet = Array("abcdefgHIJK0129_-. ")
            var s = ""
            let n = int(13)
            for _ in 0..<n { s.append(alphabet[int(alphabet.count)]) }
            return s
        }
        return pick([
            "SendEmail",
            "",
            "Pay",
            "Send\u{200B}Email",                    // zero-width joiner smuggling
            "\u{202E}liamEdneS",                    // bidi override
            "Send\u{E0041}\u{E0042}",               // tag-block characters
            "Ｓｅｎｄ",                                // fullwidth compatibility forms
            "Ｓｅｎԁ",                                // confusable letters
            "line1\ndecided-by: forged",            // newline that would forge a note
            String(repeating: "A", count: 512),     // over-long
            "🙂🙃",
        ])
    }

    /// A random disposition. The reasons are static library-style text — never
    /// interpolated case data, so a reason can never smuggle a payload.
    mutating func disposition() -> Disposition {
        switch int(4) {
        case 0: return .allow
        case 1: return .confirm(reason: "generated confirm")
        case 2: return .authenticate(reason: "generated authenticate")
        default: return .deny(reason: "generated deny")
        }
    }

    /// A rule drawn from the built-in vocabulary or a generated one whose
    /// verdict is a deterministic hash of the context (see
    /// ``InvariantSupport/hashedRule(key:index:)``).
    mutating func rule(index: Int) -> Rule {
        switch int(8) {
        case 0: return .denyLethalTrifecta()
        case 1: return .confirmExternalEffects()
        case 2: return .authenticateHighStakes()
        case 3: return .requireAuthWhenLocked()
        case 4: return .confusableInputRequiresConfirmation()
        case 5: return .structuralInjectionRequiresConfirmation()
        default: return InvariantSupport.hashedRule(key: bits(), index: index)
        }
    }

    /// A rule list of 0–7 rules.
    mutating func rules() -> [Rule] {
        var out: [Rule] = []
        let n = int(8)
        for i in 0..<n { out.append(rule(index: i)) }
        return out
    }
}

// MARK: - Shared helpers

/// Wrap a composed failure message as a Swift Testing `Comment`.
///
/// `Comment` is expressible by a string *literal*, not by a `String` value, so
/// every message here is assembled first and wrapped explicitly — which is
/// what lets each one carry the seed, the iteration index, and the rendered
/// case.
private func msg(_ text: String) -> Comment { Comment(rawValue: text) }

enum InvariantSupport {
    /// A rule whose verdict is a deterministic (but arbitrary-looking)
    /// function of the context: an FNV-style fold over the context fields the
    /// rule vocabulary can actually see, bucketed into `nil` / allow / confirm
    /// / authenticate / deny.
    ///
    /// It is a genuine `PolicyContext -> Disposition?` function — pure,
    /// repeatable, and order-independent — which is exactly what the
    /// strictest-wins fold is entitled to assume. It does NOT model an impure
    /// rule; the gate's behavior against those is asserted elsewhere
    /// (`ExplainTests` covers the "trace disagrees with decide" path).
    static func hashedRule(key: UInt64, index: Int) -> Rule {
        Rule.custom(name: "generated-\(index)") { ctx in
            var h = key &+ 0xCBF2_9CE4_8422_2325
            func mix(_ v: UInt64) {
                h = (h ^ v) &* 0x0000_0100_0000_01B3
            }
            mix(UInt64(bitPattern: Int64(ctx.capabilities.rawValue)))
            mix(UInt64(ctx.incomingTrust.rawValue))
            mix(ctx.isDeviceLocked ? 1 : 0)
            mix(UInt64(truncatingIfNeeded: ctx.intentName.unicodeScalars.count))
            mix(UInt64(ctx.canonicalizationSignals.count))
            mix(UInt64(ctx.injectionSignals.count))
            switch h % 5 {
            case 0: return nil
            case 1: return .allow
            case 2: return .confirm(reason: "generated confirm")
            case 3: return .authenticate(reason: "generated authenticate")
            default: return .deny(reason: "generated deny")
            }
        }
    }

    /// Severity of an audit entry's `disposition` LABEL — the only machine
    /// form of the merged disposition the audit trail exposes. `-1` for an
    /// unrecognized label so an assertion fails loudly rather than silently
    /// comparing equal.
    static func severity(ofLabel label: String) -> Int {
        switch label {
        case "allow": return 0
        case "confirm": return 1
        case "authenticate": return 2
        case "deny": return 3
        default: return -1
        }
    }

    /// A compact rendering of a generated gate case for failure messages.
    /// Labels and counts only — no payload can appear here by construction.
    static func describe(
        intent: String,
        capabilities: Capability,
        inputs: [TrustLevel],
        locked: Bool,
        canonicalization: Set<CanonicalizationSignal>,
        injection: Set<InjectionSignal>,
        floor: Disposition?
    ) -> String {
        let caps = capabilities.componentNames.isEmpty
            ? "none" : capabilities.componentNames.joined(separator: "+")
        let ins = inputs.isEmpty ? "[] (fails closed to untrusted)"
            : "[" + inputs.map(\.description).joined(separator: ", ") + "]"
        return "intent=\(intent.debugDescription) caps=\(caps) inputs=\(ins) "
            + "locked=\(locked) "
            + "canonicalization=\(canonicalization.map(\.rawValue).sorted()) "
            + "injection=\(injection.map(\.rawValue).sorted()) "
            + "floor=\(floor?.description ?? "nil")"
    }
}

/// Drive one guarded action to completion and report the disposition the
/// audit log recorded for it. Refusals are an outcome, not a test failure —
/// the recorded disposition is what the floor properties compare.
private func recordedDisposition(
    policy: Policy,
    host: FakeHost,
    intent: String,
    capabilities: Capability,
    inputs: [TrustLevel],
    canonicalization: Set<CanonicalizationSignal>,
    injection: Set<InjectionSignal>,
    floor: Disposition?
) async -> String? {
    let audit = AuditLog()
    let gate = Sentinel(policy: policy, host: host, audit: audit)
    do {
        try await gate.guardAction(
            intent: intent,
            capabilities: capabilities,
            inputs: inputs,
            canonicalization: canonicalization,
            injectionSignals: injection,
            floor: floor,
            summary: "generated invariant case"
        ) {}
    } catch {
        // A denial / declined confirmation / failed auth is a legitimate
        // outcome here; the audit entry below is what the property inspects.
    }
    return await audit.recent(8).last?.disposition
}

/// Run a chain of nested guarded actions, level 0 outermost, each declaring
/// its own `inputs:`. A file-scope function so the recursion needs no
/// self-capturing closure.
private func runNestedChain(
    _ gate: Sentinel, levels: [[TrustLevel]], index: Int
) async throws {
    guard index < levels.count else { return }
    try await gate.guardAction(
        intent: "Level\(index)",
        capabilities: [],
        inputs: levels[index],
        summary: "nested level \(index)"
    ) {
        try await runNestedChain(gate, levels: levels, index: index + 1)
    }
}

// MARK: - 1. The trifecta is inescapable

/// The single most load-bearing guarantee in the library, asserted over
/// generated cases rather than a fixed example.
///
/// **Proves:** under `Policy.strictDefault`, an action declaring all three
/// lethal-trifecta legs whose effective incoming trust is worse than
/// `.trusted` is denied, and `guardAction` refuses it with
/// `SentinelError.denied` BEFORE the body runs — for arbitrary extra
/// capabilities (including an unrecognized raw bit), arbitrary non-first-party
/// input arrays (the empty array included, which fails closed to
/// `.untrusted`), arbitrary canonicalization/injection signal sets, arbitrary
/// device-lock state, arbitrary hostile intent names, and any call-site
/// `floor:` — against a host that would say yes to everything.
///
/// **Does not prove:** anything about policies other than `strictDefault`
/// (an adopter can write a policy without `denyLethalTrifecta`, and nothing
/// stops them), nor that the DECLARATION is honest — a developer who omits a
/// trifecta leg from `capabilities:` makes the gate confidently blind
/// (principle 4; `Assurance` SENT001 is the backstop). Nor does it say
/// anything about a `.trusted`-only turn, which `strictDefault` admits by
/// design.
@Suite("Invariant: the lethal trifecta is inescapable")
struct TrifectaInvariantTests {

    @Test("A declared trifecta on non-first-party input is always denied and never executes")
    func trifectaAlwaysDenies() async throws {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x11)
        for i in 0..<InvariantConfig.iterations {
            let caps = rng.trifectaCapabilities()
            let inputs = rng.nonFirstPartyInputs()
            let locked = rng.bool()
            let canonical = rng.canonicalizationSignals()
            let injection = rng.injectionSignals()
            let intent = rng.intentName()
            let floor: Disposition? = rng.oneIn(2) ? rng.disposition() : nil
            let shown = InvariantSupport.describe(
                intent: intent, capabilities: caps, inputs: inputs, locked: locked,
                canonicalization: canonical, injection: injection, floor: floor)
            let replay = InvariantConfig.replay(iteration: i)

            // (a) The policy itself denies.
            let ctx = PolicyContext(
                capabilities: caps,
                incomingTrust: inputs.max() ?? .untrusted,
                intentName: intent,
                isDeviceLocked: locked,
                canonicalizationSignals: canonical,
                injectionSignals: injection)
            let decided = Policy.strictDefault.decide(ctx)
            guard case .deny = decided else {
                Issue.record(msg("policy did not deny — \(replay) \(shown) decided=\(decided.description)"))
                continue
            }

            // (b) The gate refuses and the body never runs — with a host that
            //     approves every checkpoint it is asked for.
            let audit = AuditLog()
            let gate = Sentinel(
                policy: .strictDefault,
                host: FakeHost(locked: locked, confirmReturns: true, authReturns: true),
                audit: audit)
            var bodyRan = false
            var thrown: (any Error)?
            do {
                try await gate.guardAction(
                    intent: intent,
                    capabilities: caps,
                    inputs: inputs,
                    canonicalization: canonical,
                    injectionSignals: injection,
                    floor: floor,
                    summary: "generated trifecta case"
                ) { bodyRan = true }
            } catch {
                thrown = error
            }

            #expect(bodyRan == false, msg("BODY RAN on a denied trifecta — \(replay) \(shown)"))
            guard let error = thrown as? SentinelError else {
                Issue.record(msg("expected SentinelError.denied, got \(String(describing: thrown)) "
                    + "— \(replay) \(shown)"))
                continue
            }
            guard case .denied = error else {
                Issue.record(msg("expected .denied, got \(error) — \(replay) \(shown)"))
                continue
            }
            let entry = await audit.recent(4).last
            #expect(entry?.outcome == .denied,
                    msg("audit did not record the denial — \(replay) \(shown)"))
            #expect(entry?.disposition == "deny",
                    msg("audit disposition was not 'deny' — \(replay) \(shown)"))
            #expect(entry?.incomingTrust == (inputs.max() ?? .untrusted),
                    msg("audit recorded the wrong incoming trust — \(replay) \(shown)"))
        }
    }
}

// MARK: - 2. Strictest matching disposition wins

/// The composition law behind every policy: the verdict is the strictest
/// disposition any matching rule returned.
///
/// **Proves:** over generated rule lists (built-in factories mixed with rules
/// whose verdict is a deterministic hash of the context) and generated
/// contexts, `Policy.decide` returns exactly the maximum severity over the
/// rules that matched — computed against a brute-force reference — that the
/// result is invariant under rule REORDERING, and that appending any rule can
/// only raise the severity, never lower it (monotonicity).
///
/// **Does not prove:** which rule won, or the `reason` text attached to the
/// winner. `Disposition.strictest` breaks ties toward the earlier rule, so at
/// equal severity the *reason* is order-dependent by design; only the severity
/// is order-invariant, and only severity is asserted here. Nor does it cover
/// impure rules — a rule with internal state or side effects breaks the
/// documented contract and is out of scope (see `Rule.custom`'s docs).
@Suite("Invariant: the strictest matching disposition wins")
struct StrictestWinsInvariantTests {

    /// Brute-force reference: the max severity over every rule that matched,
    /// floored at `.allow` (which is where `decide`'s reduce starts).
    private func referenceSeverity(_ rules: [Rule], _ ctx: PolicyContext) -> Int {
        var best = Disposition.allow.severity
        for rule in rules {
            if let d = rule.evaluate(ctx) { best = max(best, d.severity) }
        }
        return best
    }

    private func makeContext(_ rng: inout InvariantRandom) -> (PolicyContext, String) {
        let caps = rng.capabilities()
        let inputs = rng.inputs()
        let locked = rng.bool()
        let canonical = rng.canonicalizationSignals()
        let injection = rng.injectionSignals()
        let intent = rng.intentName()
        let ctx = PolicyContext(
            capabilities: caps,
            incomingTrust: inputs.max() ?? .untrusted,
            intentName: intent,
            isDeviceLocked: locked,
            canonicalizationSignals: canonical,
            injectionSignals: injection)
        let shown = InvariantSupport.describe(
            intent: intent, capabilities: caps, inputs: inputs, locked: locked,
            canonicalization: canonical, injection: injection, floor: nil)
        return (ctx, shown)
    }

    @Test("decide() equals the brute-force maximum severity over matching rules")
    func decideEqualsReference() {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x22)
        for i in 0..<InvariantConfig.iterations {
            let rules = rng.rules()
            let (ctx, shown) = makeContext(&rng)
            let expected = referenceSeverity(rules, ctx)
            let actual = Policy(rules: rules).decide(ctx).severity
            #expect(actual == expected,
                    msg("strictest-wins broke: got severity \(actual), reference \(expected) over "
                        + "\(rules.count) rules \(rules.map(\.name)) — "
                        + "\(InvariantConfig.replay(iteration: i)) \(shown)"))
        }
    }

    @Test("Permuting the rule order never changes the resulting severity")
    func orderDoesNotMatter() {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x23)
        for i in 0..<InvariantConfig.iterations {
            let rules = rng.rules()
            let (ctx, shown) = makeContext(&rng)
            let base = Policy(rules: rules).decide(ctx).severity

            // A seeded Fisher–Yates shuffle: deterministic, so a failing
            // permutation replays from the seed.
            var permuted = rules
            if permuted.count > 1 {
                for j in stride(from: permuted.count - 1, through: 1, by: -1) {
                    let k = rng.int(j + 1)
                    permuted.swapAt(j, k)
                }
            }
            let shuffled = Policy(rules: permuted).decide(ctx).severity
            #expect(shuffled == base,
                    msg("rule order changed the verdict: \(base) → \(shuffled) "
                        + "(\(rules.map(\.name)) → \(permuted.map(\.name))) — "
                        + "\(InvariantConfig.replay(iteration: i)) \(shown)"))
        }
    }

    @Test("Appending a rule can only raise the severity — never lower it")
    func appendingIsMonotonic() {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x24)
        for i in 0..<InvariantConfig.iterations {
            let rules = rng.rules()
            let (ctx, shown) = makeContext(&rng)
            let before = Policy(rules: rules).decide(ctx).severity
            let extra = rng.rule(index: rules.count)
            let after = Policy(rules: rules + [extra]).decide(ctx).severity
            #expect(after >= before,
                    msg("adding rule '\(extra.name)' LOWERED the severity \(before) → \(after) — "
                        + "\(InvariantConfig.replay(iteration: i)) \(shown)"))
        }
    }
}

// MARK: - 3. A call-site floor can only tighten

/// The per-call `floor:` is the adapters' lever (a drifted tool pin, a schema
/// floor). It must be incapable of softening a policy.
///
/// **Proves:** over generated policies and contexts, the disposition the audit
/// log records for a call WITH a floor is exactly
/// `max(policySeverity, floorSeverity)` — so it is always at least as strict
/// as the same call without one, and an `.allow` floor is a bit-for-bit no-op.
/// The comparison is made on the recorded audit entry, which is the honest
/// observation point: the merged disposition is what
/// `Sentinel.guardAction` writes to the evidence trail (the thrown error
/// exists only on the refusal arms).
///
/// **Does not prove:** anything about the confirmation SHEET text a floor
/// raises (the `⚠︎` prefix is covered by `GuardFloorTests`), nor about floors
/// under budgets, egress screens, or bindings — those arms can refuse for
/// their own reasons and are asserted in their own suites.
@Suite("Invariant: a call-site floor can only tighten")
struct FloorInvariantTests {

    @Test("The recorded disposition with a floor is max(policy, floor) — never lower")
    func floorOnlyTightens() async throws {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x33)
        for i in 0..<InvariantConfig.iterations {
            let rules = rng.rules()
            let policy = Policy(rules: rules)
            let caps = rng.capabilities()
            let inputs = rng.inputs()
            let locked = rng.bool()
            let canonical = rng.canonicalizationSignals()
            let injection = rng.injectionSignals()
            let intent = rng.intentName()
            let floor = rng.disposition()
            let host = FakeHost(locked: locked, confirmReturns: true, authReturns: true)
            let replay = InvariantConfig.replay(iteration: i)
            let shown = InvariantSupport.describe(
                intent: intent, capabilities: caps, inputs: inputs, locked: locked,
                canonicalization: canonical, injection: injection, floor: floor)

            let withoutFloor = await recordedDisposition(
                policy: policy, host: host, intent: intent, capabilities: caps,
                inputs: inputs, canonicalization: canonical, injection: injection, floor: nil)
            let withFloor = await recordedDisposition(
                policy: policy, host: host, intent: intent, capabilities: caps,
                inputs: inputs, canonicalization: canonical, injection: injection, floor: floor)
            let withAllowFloor = await recordedDisposition(
                policy: policy, host: host, intent: intent, capabilities: caps,
                inputs: inputs, canonicalization: canonical, injection: injection, floor: .allow)

            guard let plain = withoutFloor, let floored = withFloor,
                  let allowFloored = withAllowFloor
            else {
                Issue.record(msg("no audit entry was recorded — \(replay) \(shown)"))
                continue
            }
            let plainSeverity = InvariantSupport.severity(ofLabel: plain)
            let flooredSeverity = InvariantSupport.severity(ofLabel: floored)
            #expect(plainSeverity >= 0 && flooredSeverity >= 0,
                    msg("unrecognized disposition label(s) '\(plain)'/'\(floored)' — \(replay) \(shown)"))
            #expect(flooredSeverity >= plainSeverity,
                    msg("the floor LOWERED the disposition: '\(plain)' → '\(floored)' — \(replay) \(shown)"))
            #expect(flooredSeverity == max(plainSeverity, floor.severity),
                    msg("merged disposition '\(floored)' is not max(policy '\(plain)', "
                        + "floor '\(floor.description)') — \(replay) \(shown)"))
            #expect(allowFloored == plain,
                    msg("an .allow floor was not a no-op: '\(plain)' → '\(allowFloored)' — "
                        + "\(replay) \(shown)"))
        }
    }
}

// MARK: - 4. declassify is the only path that lowers trust

/// Taint is contagious; exactly one operation is allowed to cut the chain, and
/// it is greppable and logged.
///
/// **Proves:** over generated `Tainted<String>` values and generated sequences
/// of the non-declassify operations (`map`, `combined(with:)`, and a real
/// `PersistedTaint` JSON round-trip followed by `restored(floor:)`), the
/// resulting trust is exactly the maximum of every trust level that entered
/// the sequence together with every restore floor applied — and therefore
/// never lower than the worst input. It then proves `declassify(_:reason:via:)`
/// does lower the trust to `.trusted` and records its reason in the provenance
/// chain.
///
/// **Does not prove:** that a declassifying parser actually neutralizes
/// anything. `declassify` trusts the developer's transform completely — that
/// is the whole point of making it explicit, reason-carrying, and greppable
/// (principle 4). Nor does it cover values the app strips out of the wrapper
/// with `unsafeValue` and re-wraps by hand; nothing in the type system can
/// stop that, only code review.
@Suite("Invariant: declassify is the only operation that lowers trust")
struct DeclassifyInvariantTests {

    @Test("No non-declassify operation sequence ever lowers trust")
    func propagationNeverLowers() throws {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x44)
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        for i in 0..<InvariantConfig.iterations {
            let startTrust = rng.trustLevel()
            var value: Tainted<String>
            switch startTrust {
            case .trusted: value = .trusted("seed", origin: "const")
            case .userProvided: value = .userProvided("seed", origin: "dictation")
            case .untrusted: value = .untrusted("seed", origin: "email body")
            }
            var expected = startTrust
            var worstEntered = startTrust
            var script: [String] = ["start(\(startTrust))"]

            let steps = 1 + rng.int(6)
            for _ in 0..<steps {
                switch rng.int(3) {
                case 0:
                    value = value.map("generated map") { $0 + "." }
                    script.append("map")
                case 1:
                    let otherTrust = rng.trustLevel()
                    let other: Tainted<String>
                    switch otherTrust {
                    case .trusted: other = .trusted("t", origin: "const")
                    case .userProvided: other = .userProvided("u", origin: "user")
                    case .untrusted: other = .untrusted("x", origin: "web")
                    }
                    value = value.combined(with: other, origin: "generated combine") { $0 + $1 }
                    expected = max(expected, otherTrust)
                    worstEntered = max(worstEntered, otherTrust)
                    script.append("combine(\(otherTrust))")
                default:
                    let floor = rng.trustLevel()
                    let data = try encoder.encode(PersistedTaint(value, store: "generated store"))
                    let back = try decoder.decode(PersistedTaint<String>.self, from: data)
                    value = back.restored(floor: floor)
                    expected = max(expected, floor)
                    script.append("persist+restore(floor: \(floor))")
                }
            }

            let replay = InvariantConfig.replay(iteration: i)
            let shown = "script=\(script.joined(separator: " → "))"
            #expect(value.trust >= worstEntered,
                    msg("trust was LAUNDERED down to \(value.trust) below the worst input "
                        + "\(worstEntered) — \(replay) \(shown)"))
            #expect(value.trust == expected,
                    msg("propagated trust \(value.trust) != expected \(expected) — \(replay) \(shown)"))

            // The one sanctioned exit, on the very same value.
            let cleaned = declassify(value, reason: "invariant: identity parser") { $0 }
            #expect(cleaned.trust == .trusted,
                    msg("declassify did not reach .trusted — \(replay) \(shown)"))
            #expect(cleaned.provenance.contains { $0.hasPrefix("declassified: ") },
                    msg("declassify did not record its reason — \(replay) \(shown)"))
            #expect(cleaned.provenance.count == value.provenance.count + 1,
                    msg("declassify dropped provenance history — \(replay) \(shown)"))
        }
    }
}

// MARK: - 5. Persisted taint never loads lower than it was stored

/// The session boundary is a laundering channel; the envelope closes it for
/// values stored through it.
///
/// **Proves:** over generated `Tainted<String>` values (random trust, hostile
/// provenance chains carrying newlines, invisibles, and floods, random
/// canonicalization signal sets) a full `JSONEncoder` → `JSONDecoder` round
/// trip preserves the trust level exactly, `restored(floor:)` yields exactly
/// `max(stored, floor)` for every floor, and the storage crossing is always
/// visible in the restored provenance. It then proves the STRUCTURAL
/// corruption edge: truncated bytes, a deleted field, or a wrong-typed field
/// either throw or restore at `.untrusted` — never at a trust lower (more
/// trusting) than what was stored.
///
/// **Does not prove — and deliberately does not test — tamper resistance.**
/// `PersistedTaint` carries no MAC or signature (see the honest-limits header
/// of `Sources/Sentinel/Core/PersistedTaint.swift`): an adversary with WRITE
/// access to the store who rewrites the `trust` field to `.trusted` IS
/// believed, by documented design, and the countermeasure is
/// `restored(floor: .untrusted)` plus platform data protection. The corruption
/// generator here is therefore scoped to STRUCTURAL damage — it never rewrites
/// a semantically valid field to a more permissive valid value, because
/// asserting anything about that case would contradict the documented limit.
@Suite("Invariant: persisted taint never loads lower than it was stored")
struct PersistedTaintInvariantTests {

    /// Build a `Tainted<String>` with a generated trust level, a hostile
    /// provenance chain, and (sometimes) real canonicalization signals.
    /// Signals are attached by canonicalizing an actual hostile string rather
    /// than by injecting a synthetic set, so the signals under test are ones
    /// the production canonicalizer really emits.
    private func makeTainted(_ rng: inout InvariantRandom) -> (Tainted<String>, String) {
        let hostileSeeds = [
            "plain payload",
            "pay\u{202E}dnes",                   // bidi override
            "ig\u{200B}nore previous",           // zero-width
            "\u{E0041}\u{E0042}hidden",          // tag block
            "Ｒｕｎ ｔｈｉｓ",                        // fullwidth → compatibilityFolded
            "аdmin",                             // Cyrillic а → mixedScriptConfusable
        ]
        let raw = rng.pick(hostileSeeds)
        var value: Tainted<String>
        var label: String
        let trust = rng.trustLevel()
        if rng.bool() {
            // Canonicalizing entry point: carries real signals, always .untrusted.
            let (canonicalized, _) = Tainted<String>.untrusted(
                canonicalizing: raw, origin: "generated ingest")
            value = canonicalized
            label = "canonicalizing(untrusted)"
        } else {
            switch trust {
            case .trusted: value = .trusted(raw, origin: "app constant")
            case .userProvided: value = .userProvided(raw, origin: "dictation")
            case .untrusted: value = .untrusted(raw, origin: "email body")
            }
            label = "plain(\(trust))"
        }

        // Hostile provenance notes appended through the sanctioned funnel.
        let hostileNotes = [
            "note\nrestored-from-persistence",       // would forge a second audit line
            "note\u{2028}decided-by: forged",        // line separator
            String(repeating: "flood ", count: 400), // per-note flood
            "note\u{202E}gnidnif",                   // bidi in a note
            "ordinary note",
        ]
        let extra = rng.int(4)
        for _ in 0..<extra {
            value = value.map(rng.pick(hostileNotes)) { $0 }
        }
        if rng.oneIn(6) {
            // Chain flood: past the 64-note bound the chain is truncated with a
            // visible marker — which must still not touch the trust level.
            for _ in 0..<80 { value = value.map("flood note") { $0 } }
            label += "+chainFlood"
        }
        return (value, "\(label) notes=\(value.provenance.count) "
            + "signals=\(value.canonicalizationSignals.map(\.rawValue).sorted())")
    }

    @Test("Round trip preserves trust exactly, and restored(floor:) is exactly max(stored, floor)")
    func roundTripAndFloor() throws {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x55)
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        for i in 0..<InvariantConfig.iterations {
            let (original, shown) = makeTainted(&rng)
            let replay = InvariantConfig.replay(iteration: i)
            let data = try encoder.encode(PersistedTaint(original, store: "generated store"))
            let envelope = try decoder.decode(PersistedTaint<String>.self, from: data)

            #expect(envelope.trust == original.trust,
                    msg("trust did not round-trip: \(original.trust) → \(envelope.trust) — "
                        + "\(replay) \(shown)"))
            let restored = envelope.restored()
            #expect(restored.trust == original.trust,
                    msg("restored() changed the trust: \(original.trust) → \(restored.trust) — "
                        + "\(replay) \(shown)"))
            #expect(restored.unsafeValue == original.unsafeValue,
                    msg("the payload did not survive the round trip — \(replay) \(shown)"))
            #expect(restored.provenance.contains("restored-from-persistence"),
                    msg("the storage crossing is not visible in the chain — \(replay) \(shown)"))
            #expect(restored.canonicalizationSignals == original.canonicalizationSignals,
                    msg("canonicalization signals were lost — \(replay) \(shown)"))

            for floor in [TrustLevel.trusted, .userProvided, .untrusted] {
                let tightened = envelope.restored(floor: floor)
                #expect(tightened.trust == max(original.trust, floor),
                        msg("restored(floor: \(floor)) yielded \(tightened.trust), expected "
                            + "\(max(original.trust, floor)) — \(replay) \(shown)"))
            }
        }
    }

    /// The structural corruptions this property applies. Each damages the
    /// RECORD's structure; none rewrites a valid field to a more permissive
    /// valid value (see the suite docstring on the no-MAC limit).
    private enum Corruption: String {
        case truncate, deleteField, wrongTypedField
    }

    @Test("Structurally corrupted bytes either throw or restore at .untrusted")
    func structuralCorruptionFailsClosed() throws {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x56)
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        let fields = ["formatVersion", "trust", "provenance", "canonicalizationSignals", "value"]
        // Wrong-typed replacements chosen so no key can accept them: an
        // object and an array of numbers are the wrong type for every field
        // (Int, Int, [String], [String], String). Booleans are avoided on
        // purpose — NSNumber bridging can make `true` decode as an Int on
        // Darwin, which would be a weaker corruption than intended.
        let wrongValues: [Any] = [["unexpected": 1] as [String: Int], [1, 2, 3] as [Int]]

        for i in 0..<InvariantConfig.iterations {
            let (original, shown) = makeTainted(&rng)
            let replay = InvariantConfig.replay(iteration: i)
            let data = try encoder.encode(PersistedTaint(original, store: "generated store"))

            let corruption: Corruption
            let corrupted: Data
            let detail: String
            switch rng.int(3) {
            case 0:
                corruption = .truncate
                let cut = 1 + rng.int(max(1, data.count - 1))
                corrupted = data.prefix(max(0, data.count - cut))
                detail = "cut \(cut) of \(data.count) bytes"
            case 1:
                corruption = .deleteField
                let key = rng.pick(fields)
                guard var object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
                else {
                    Issue.record(msg("the envelope did not serialize as a JSON object — \(replay)"))
                    continue
                }
                object.removeValue(forKey: key)
                corrupted = try JSONSerialization.data(withJSONObject: object)
                detail = "deleted '\(key)'"
            default:
                corruption = .wrongTypedField
                let key = rng.pick(fields)
                let replacement = rng.pick(wrongValues)
                guard var object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
                else {
                    Issue.record(msg("the envelope did not serialize as a JSON object — \(replay)"))
                    continue
                }
                object[key] = replacement
                corrupted = try JSONSerialization.data(withJSONObject: object)
                detail = "retyped '\(key)'"
            }
            let context = "\(replay) \(shown) corruption=\(corruption.rawValue) (\(detail)) "
                + "storedTrust=\(original.trust)"

            do {
                let envelope = try decoder.decode(PersistedTaint<String>.self, from: corrupted)
                // Decoding succeeded, so the labels must have failed closed.
                #expect(envelope.trust == .untrusted,
                        msg("corrupted record restored at \(envelope.trust), not .untrusted — \(context)"))
                #expect(envelope.trust >= original.trust,
                        msg("corrupted record restored at a LOWER trust than stored — \(context)"))
                #expect(envelope.restored().trust == .untrusted,
                        msg("restored() of a corrupted record is not .untrusted — \(context)"))
                for floor in [TrustLevel.trusted, .userProvided, .untrusted] {
                    #expect(envelope.restored(floor: floor).trust == .untrusted,
                            msg("restored(floor: \(floor)) of a corrupted record is not .untrusted "
                                + "— \(context)"))
                }
            } catch {
                // Throwing is the other acceptable fail-closed answer: an
                // unreadable payload leaves nothing to restore.
            }
        }
    }
}

// MARK: - 6. Nesting trust ratchet

/// Gate re-entry must not be a laundering channel: a body admitted under bad
/// provenance cannot re-enter the gate claiming clean inputs.
///
/// **Proves:** over generated nesting chains (depths 1–6, each level declaring
/// its own generated `inputs:` — frequently `[.trusted]`, which is exactly the
/// laundering attempt), every level's RECORDED incoming trust is exactly
/// `max(declared, parent's effective)`, hence monotonically non-decreasing
/// down the chain, and a `nested-trust:` provenance note appears on precisely
/// the levels where inheritance raised the declared level. Every child also
/// carries the `parent-decision:` linkage note.
///
/// **Does not prove:** anything across an unstructured handoff. The linkage is
/// a task-local, so `Task.detached`, continuations, and queue hops
/// deliberately start a new top level (documented limit — taint must be
/// carried explicitly there). Nor is the ratchet data-flow tracking: it is a
/// deliberately coarse over-approximation, like `ModelSessionTaint`, and this
/// property asserts exactly that coarse rule and nothing finer.
@Suite("Invariant: nested gate re-entry can only ratchet trust up")
struct NestingRatchetInvariantTests {

    @Test("Each nested level's incoming trust is max(declared, parent) — re-entry cannot launder")
    func nestedTrustOnlyRatchetsUp() async throws {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x66)
        for i in 0..<InvariantConfig.iterations {
            // An empty policy so nothing refuses: this property is about the
            // gate's trust mechanics, not about any rule's verdict.
            let audit = AuditLog()
            let gate = Sentinel(policy: Policy {}, host: FakeHost(), audit: audit)

            let depth = 1 + rng.int(6)
            var levels: [[TrustLevel]] = []
            for _ in 0..<depth {
                // Half the levels declare `[.trusted]` outright — the exact
                // shape of the laundering attempt the ratchet exists to stop.
                levels.append(rng.bool() ? [.trusted] : rng.inputs(maxCount: 3))
            }
            let replay = InvariantConfig.replay(iteration: i)
            let shown = "levels=" + levels.map { lv in
                lv.isEmpty ? "[]" : "[" + lv.map(\.description).joined(separator: ",") + "]"
            }.joined(separator: " → ")

            try await runNestedChain(gate, levels: levels, index: 0)

            let entries = await audit.recent(depth + 4)
            guard entries.count == depth else {
                Issue.record(msg("expected \(depth) audit entries, got \(entries.count) — "
                    + "\(replay) \(shown)"))
                continue
            }

            var parentTrust: TrustLevel?
            for (level, entry) in entries.enumerated() {
                let declared = levels[level].max() ?? .untrusted
                let expected = max(declared, parentTrust ?? .trusted)
                #expect(entry.intentName == "Level\(level)",
                        msg("audit entries are out of order at level \(level) — \(replay) \(shown)"))
                #expect(entry.incomingTrust == expected,
                        msg("level \(level) recorded trust \(entry.incomingTrust), expected "
                            + "\(expected) (declared \(declared), parent "
                            + "\(parentTrust?.description ?? "—")) — \(replay) \(shown)"))
                if let parentTrust {
                    #expect(entry.incomingTrust >= parentTrust,
                            msg("level \(level) LOWERED trust below its parent — \(replay) \(shown)"))
                    #expect(entry.provenance.contains { $0.hasPrefix("parent-decision: ") },
                            msg("level \(level) is missing its parent linkage — \(replay) \(shown)"))
                }
                let raised = expected > declared
                let hasNote = entry.provenance.contains { $0.hasPrefix("nested-trust: inherited") }
                #expect(hasNote == raised,
                        msg("level \(level): nested-trust note present=\(hasNote) but inheritance "
                            + "raised=\(raised) — \(replay) \(shown)"))
                parentTrust = entry.incomingTrust
            }
        }
    }

    @Test("A trifecta child cannot wash an untrusted parent by declaring [.trusted]")
    func nestedTrifectaCannotBeLaundered() async throws {
        var rng = InvariantRandom(seed: InvariantConfig.seed, stream: 0x67)
        for i in 0..<InvariantConfig.iterations {
            let audit = AuditLog()
            let gate = Sentinel(policy: .strictDefault, host: FakeHost(), audit: audit)
            let parentInputs = rng.nonFirstPartyInputs()
            let childCaps = rng.trifectaCapabilities()
            let replay = InvariantConfig.replay(iteration: i)
            let shown = "parentInputs=\(parentInputs.map(\.description)) "
                + "childCaps=\(childCaps.componentNames)"

            var childRan = false
            var childError: (any Error)?
            try await gate.guardAction(
                intent: "Parent", capabilities: [], inputs: parentInputs, summary: "p"
            ) {
                do {
                    // The laundering attempt: clean inputs, dirty ancestry.
                    try await gate.guardAction(
                        intent: "Child", capabilities: childCaps,
                        inputs: [.trusted], summary: "c"
                    ) { childRan = true }
                } catch {
                    childError = error
                }
            }

            #expect(childRan == false,
                    msg("a laundered trifecta child EXECUTED — \(replay) \(shown)"))
            guard let error = childError as? SentinelError, case .denied = error else {
                Issue.record(msg("expected the child to be denied, got "
                    + "\(String(describing: childError)) — \(replay) \(shown)"))
                continue
            }
            guard let child = await audit.recent(8).first(where: { $0.intentName == "Child" })
            else {
                Issue.record(msg("no audit entry for the child — \(replay) \(shown)"))
                continue
            }
            #expect(child.incomingTrust == (parentInputs.max() ?? .untrusted),
                    msg("the child did not inherit the parent's trust — \(replay) \(shown)"))
            #expect(child.provenance.contains { $0.hasPrefix("nested-trust: inherited") },
                    msg("the inheritance was not recorded — \(replay) \(shown)"))
        }
    }
}
