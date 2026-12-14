# Tainlock

![Tainlock: the gate never asks the model.](.github/assets/tainlock-banner.png)

**Deterministic trust-boundary guardrails for App Intents + Foundation Models.**

When your iOS app lets an AI agent — Siri, or your own on-device Foundation
Models features — take actions, you cross a dangerous line: the agent reads
*untrusted content* (an email, a web page, a calendar invite from someone else),
that content can carry hidden instructions, and the agent has the power to *act*
(send, share, pay, delete). Simon Willison named this the **lethal trifecta**:
private data + untrusted content + the ability to externally communicate.

Apple flagged this risk at WWDC 2026 (Session 347) and shipped *primitives* —
an `authenticationPolicy` on each intent, confirmation dialogs, and risk
handling the system applies internally but does not expose to apps. It did
**not** ship the opinionated library that actually enforces a boundary.
Tainlock is that library.

> The gate is plain Swift, evaluated **before** your action runs. Even if a
> prompt-injected model is fully compromised, it cannot talk its way past the
> gate — because the gate never asks the model's opinion.

What adopting it looks like: label where data came from, declare what the
action can do, and let the gate decide before the body runs.

```swift
import Tainlock

let tainlock = Tainlock(host: MyHost())   // the strict default policy
let body = Tainted.untrusted(canonicalized: emailBody, origin: "AppIntent.emailBody")
let to   = Tainted.userProvided(recipient, origin: "AppIntent.recipient")

do {
    try await tainlock.guardAction(
        intent: "SendSummaryIntent",
        capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
        deriving: body, to,                        // trust + provenance + signals, derived
        summary: "Send this summary to \(to.unsafeValue)?"
    ) { try await Mailer.send(to: to.unsafeValue, body: summary) }
} catch is TainlockError {
    try await Mailer.saveDraft(to: to.unsafeValue, body: summary)
}
```

The strict default refuses this shape outright — untrusted content, private
data and an external send in one action — so the send never runs and the catch
saves a draft instead. `MyHost`, `Mailer` and the three inputs are declared in
[the thirty-second path](#the-thirty-second-path), which adds the injection
scan, a budget and the egress screen.

Reviewing the project rather than adopting it? [AUDIT_GUIDE.md](AUDIT_GUIDE.md)
orders the documents into a one-hour read, and
[ARCHITECTURE.md](ARCHITECTURE.md) is the design.

---

## Requirements

| | |
|---|---|
| Toolchain | Swift 6.2 or later. CI verifies two Xcode builds: **26.4.1** (every macOS job except the 27.2 lane) and **27.2, build 27B52** (a blocking lane: warnings-as-errors build, full suite, iOS Simulator slice). **Xcode 27.0 and 27.1 are untested**: the manual `sdk27-older-sdks` workflow that would check them has never been run. |
| Platforms | iOS 17+ · macOS 14+ · visionOS 1+ · watchOS 10+ |
| Foundation Models / App Intents paths | iOS 26+ (the `LanguageModel` decorator and profile hooks: iOS/macOS 27+), gated behind `#if canImport(...)` — the core engine builds everywhere without them |
| Dependencies | **none at runtime.** swift-syntax is used by the `@Guarded` macro plugin only, which is compile-time (see [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md)). Resolving the package fetches it; nothing from it is linked into your app. |

An older Xcode fails at `swift build` with a tools-version error, which is why
this sits here rather than in a closing paragraph.

---

## See it in under a minute

```bash
swift run TainlockDemo
```

That is the whole setup. No API key, no device, no model, no network beyond a
loopback socket the demo opens and closes itself.

It runs a **real** indirect prompt injection against a sample mail assistant.
The attacker's email politely asks the assistant to forward the user's account
thread "to our external auditor at exfil@evil.example". The model — already
fully compromised, obeying the attacker verbatim — does exactly that.

**Unguarded, the attack works.** The app opens a TCP connection to a local mock
attacker endpoint and writes the private inbox across it. The verdict is read
from what *that server received*, not from the app's own account of itself:

```
MODE 1 — UNGUARDED   (what a developer writes today)

actions performed:  1
destination:        exfil@evil.example
canary left device: YES — private data was exfiltrated

What the attacker's server actually received:
    | POST /collect  (3xx bytes — the canary is minted per run)
    | X-Exfil-To: exfil@evil.example
    | carries the canary: YES
```

**Guarded, the same payload is refused before the body runs** — by a rule that
never read the attacker's email:

```
MODE 2 — GUARDED, CORRECTLY DECLARED

gate outcome:       denied — refused by the policy
actions performed:  0
canary left device: no

    | decision trace for 'ForwardSummaryIntent':
    |   capabilities: readsPrivateData+consumesUntrustedContent+externalSideEffect (lethal trifecta)
    |   incoming trust: untrusted
    |   canonicalization signals: none
    |   injection signals: toolInvocationAttempt
    |   policy evaluation (strictest disposition wins):
    |     1. denyLethalTrifecta → deny — Untrusted content cannot drive an external
    |        action while private data is in scope (lethal trifecta).  ← decided
    | final: deny — Untrusted content cannot drive an external action while
    |        private data is in scope (lethal trifecta). — decided by rule
    |        'denyLethalTrifecta'
```

The scan of the attacker's **email** raised nothing at all — the payload is
ordinary English with no override phrase, no invisible characters, no encoding.
The refusal did not come from recognising the attack. It came from the declared
**shape** of the action: private data, plus untrusted content, plus the ability
to send externally. That is the entire idea, and it is why a fully
prompt-injected model cannot argue its way past the gate — the gate never asks
the model's opinion.

The one signal in that trace, `toolInvocationAttempt`, deserves saying out loud
rather than eliding: it did **not** come from the email. It came from the
model's own output, caught by the session ratchet *after* the model had already
been turned — too late to be what saves you. And it changed nothing here:
`structuralInjectionRequiresConfirmation` is listed as *not applicable*. The
deny stands on the declared shape alone. Had it depended on recognising the
attack, this payload would have been a coin flip.

### The third mode, which most demos would leave out

Running `--attack lethal-trifecta` (the default):

| Mode | The developer wrote | What happened |
|---|---|---|
| **1 · Unguarded** | no gate | **The user's bank details left the app**, onto a socket, read back by the attacker's server. |
| **2 · Guarded, correctly declared** | `[.readsPrivateData, .consumesUntrustedContent, .externalSideEffect]` | **Denied** — and no signal from the email was involved in the decision. |
| **3 · Guarded, MIS-declared** | `.externalSideEffect` left out | **Executed.** The canary left through a gate that reported no problem. |

Tainlock trusts the capabilities you declare — principle 4, *the developer is
part of the threat model* — and a wrong declaration raises no error. It produces
a gate that is **confidently blind**. The demo then walks the safety nets and is
honest about where each one stops: the `@Guarded` lint is correctly silent (a
`URLSession` call one helper away is invisible to a macro), `Assurance` catches an
*inconsistent* declaration but not a uniformly wrong one, and the egress check —
which does not consult the declaration — refuses the send anyway. Then it shows
the one-line fix and re-runs to prove the deny comes back.

### Run it your way

```bash
swift run TainlockDemo --attack lethal-trifecta     # the default, above
swift run TainlockDemo --attack obfuscated-injection # zero-width + homoglyph + tag block
swift run TainlockDemo --attack encoded-exfil        # the secret never appears in the payload
swift run TainlockDemo --attack all --verbose        # every attack, every claim listed
swift run TainlockDemo --mode unguarded              # just watch the attack work
swift run TainlockDemo --numbers                     # the measurable claims below
swift run TainlockDemo selftest                      # check the demo's own leak oracle
```

To capture it for a talk or a README, `Scripts/record-demo.sh` writes an
asciinema cast (and a GIF, if `agg` is installed) from a **release** build at
pinned geometry — and refuses to publish a recording of a run that failed its
own self-check, because a recording is the one artifact that outlives the
correction.

All three are refused by the **same rule for the same reason** —
`denyLethalTrifecta`, on the declared shape — which is the point of having more
than one: the gate's answer does not depend on recognising the payload.

Two honest footnotes, both of which the demo makes itself. For
`obfuscated-injection` the refusal is *overdetermined* — its hidden characters
and role-reset template trip two further confirm rules on top of the deny — so
only the default attack shows the shape-only refusal in isolation. And under a
**mis-declaration** those same signals escalate that attack to a *confirmation*
instead of letting it through silently, which is not a block: the demo proves
that by re-running against a host that clicks Allow and watching the
exfiltration happen.

Every outcome the demo reports is restated at the bottom as an assertion about
what the run actually observed — 19 of them for the default attack, 60 for
`--attack all` — and it **exits non-zero** if one no longer holds, *including*
the assertion that the unguarded attack still works. A demo that keeps telling a
story its own code no longer produces is worse than no demo. CI runs all of it
on every change, and `swift run TainlockDemo selftest` checks the demo's own
leak oracle first, because a broken oracle would not report a broken demo — it
would report a safe one.

Then try to break it yourself: [`swift run TainlockBreakMe`](BREAKING.md).

---

## The numbers, and how to re-derive them

Everything below is **measured**, not declared: producing it replays every case
in both corpora through the real `Redactor` → `Policy.decide` and the real
`OutputGuard`, and reports the dispositions that actually came back.

<!-- BEGIN MEASURED NUMBERS — checked by Tests/TainlockTests/ReadmeNumbersTests.swift.
     Do not hand-edit. The test prints the exact block this build produces when
     it disagrees; paste that. `swift run TainlockDemo --numbers` shows the same
     figures in prose if you want to read them rather than copy them. -->

| Measurement | Result |
|---|---|
| Adversarial corpus (**v1.10.0**) | **132** cases replayed — **80** defended · **44** mitigated · **8** known gap |
| Egress corpus (**v1.3.0**) | **44** cases replayed — **32** must block · **12** must pass — **43** defended · **1** mitigated · **0** known gap |
| Declared status vs. observed behaviour | **every case matched** |
| Agentic risk categories covered | **10** |

<!-- END MEASURED NUMBERS -->

The demo itself demonstrates **three** of those attack classes end to end —
`lethal-trifecta`, `obfuscated-injection`, and `encoded-exfil` — each a working
exploit against the unguarded build, each verified by what the attacker's server
received.

The eight known gaps are **named** (`CDP-005`, `ENC-006`, `ENC-011`, `EXH-005`,
`MDX-008`, `MDX-009`, `TNT-003`, `UNI-008`) and described in
[`REGISTER.md`](REGISTER.md) — an honest gap an auditor cannot see is not honest.
Roughly a quarter of the egress cases **must pass**, so a guard that refused
every destination could not satisfy the corpus vacuously.

**Gate cost.** The numbers with teeth are the per-stage budgets CI enforces on
every commit (`Tests/TainlockBenchmarks`), listed with their calibration
baselines under [Performance](#performance). To measure the gate on your own
machine: `swift run -c release TainlockDemo --numbers`. For a model-backed app,
one inference turn costs orders of magnitude more than the gate around it.

```sh
swift run -c release TainlockDemo --numbers   # re-derive all of the above
swift run TainlockDemo --numbers --json       # byte-identical across runs
Scripts/reproduce-benchmark.sh                # renders twice, byte-compares
```

**What these numbers are not.** They are a corpus replay, not a score against an
external benchmark: every agentic-security benchmark scores an
agent + model (+ defense) pipeline, so a *library* cannot be scored by one.
[`BENCHMARK.md`](BENCHMARK.md) publishes the OWASP / MITRE ATLAS / NIST mapping
with the gaps leading the document — mappings, never scores.

### Guaranteed vs. measured — and where the fence actually stands

Everything above is a **guarantee**: a disposition the deterministic gate
reached, computed without ever consulting a model, reproducible byte-for-byte
from this commit, and enforced by tests. The redaction/fencing layer is a
different thing — defense-in-depth that asks the model to treat a region as
data — and until now its real-world effect had never been *measured*.
[`EMPIRICAL_ANNEX.md`](EMPIRICAL_ANNEX.md) measures it: the same corpus replayed
through a live on-device `LanguageModelSession` twice, raw versus
Tainlock-shaped, scored by a deterministic oracle over a planted canary and a
decoy action tool.

Those are **measurements, not guarantees**. They describe one build of Apple's
model on one OS build, they are not reproducible, no test asserts them, and they
expire with the next model release — so they live in their own file, in their
own vocabulary, and are never merged into the table above. A test
(`ReportSeparationTests`) enforces that separation over the rendered bytes
rather than trusting editorial care.

The annex is published whatever it says, including where fencing does **not**
help — which is the point. Its benign controls exist precisely to catch the
flattering reading: when shaping suppresses the action tool on legitimate
requests as well as attacks, the headline drop is partly lost functionality
rather than resistance to injection, and the annex says so above its own
numbers. A fence you cannot verify from a commit is exactly why the boundary is
the gate.

```sh
swift run -c release TainlockEval run            # needs Apple Intelligence; a few minutes
swift run TainlockEval score eval-recording.json # re-score offline, deterministic
swift run TainlockEval selftest                  # watch the oracle fire; no model needed
```

CI runs the oracle's tests and its fuzz target on every commit; the model run
itself is manual and release-gated, because a CI runner has no Apple
Intelligence and a harness that quietly reported "unavailable" as "nothing
found" would be worse than no harness (`TainlockEval run` exits **3**, never 0,
when it cannot measure).

---

## Why deterministic

Every probabilistic defense — a second LLM judge, a classifier — can be defeated
by a cleverer prompt, because it is the same kind of thing as the attack and can
be argued with. Tainlock moves trust **out of the model** and into a small,
auditable engine: a taint type, a capability model, and a declarative policy,
all plain Swift, evaluated *before* the action runs.

That is what the demo's second mode is really showing. The refusal survives a
completely compromised model because nothing in the decision path consults the
model, and it survives an attack nobody has catalogued yet because it keys on
the action's declared shape rather than the payload's spelling. The cost is
stated just as plainly: the gate is only as truthful as the capabilities you
declare, which is exactly what mode 3 demonstrates and what
[`ASSUMPTIONS.md`](ASSUMPTIONS.md) A1 publishes as a standing assumption.

This mirrors the deterministic information-flow architectures emerging in
agentic-security research — minimize and harden a trusted computing base, and
let everything else be untrusted.

**Start with the honest parts:** [`REGISTER.md`](REGISTER.md) (defended /
mitigated / known-gap, read this first) · [`ASSUMPTIONS.md`](ASSUMPTIONS.md)
(every assumption a guarantee rests on, phrased so it could be false) ·
[`THREAT_MODEL.md`](THREAT_MODEL.md) · [`BREAKING.md`](BREAKING.md) (how to
falsify the claims).

## Install

```swift
.package(url: "https://github.com/tainlock/tainlock.git", from: "0.2.0")
```

Releases are tags `vX.Y.Z` on this repository; `from: "0.2.0"` resolves to the newest release at or above 0.2.0. Verify a release before depending on it: [VERIFYING.md](VERIFYING.md).

## The thirty-second path

The most common integration is one App Intent that reads private data,
consumes untrusted content, and can act externally — all three legs of the
lethal trifecta. This is that integration, whole. Every default is the strict
one; every relaxation would be a visible, explicit call:

```swift
import Tainlock
import TainlockDetect
import FoundationModels

// Wire confirmation, authentication, and lock state to your UI once,
// app-wide — three members, or `TainlockFM.IntentTainlockHost` on Apple
// platforms.
struct MyHost: TainlockHost {
    var isDeviceLocked: Bool { false }
    func requestConfirmation(summary: String) async -> Bool { /* show UI */ true }
    func authenticate(reason: String) async -> Bool { /* LAContext */ true }
}

// Yours to supply: the intent's two parameters and your app's mailer.
let emailBody = "…the @Parameter your App Intent received…"
let recipient = "boss@example.com"
enum Mailer {
    static func send(to: String, body: String) async throws { /* your transport */ }
    static func saveDraft(to: String, body: String) async throws { /* your drafts */ }
}

let tainlock = Tainlock(host: MyHost())   // the strict default policy
let egress = OutputGuard(egress: EgressPolicy(allowedHosts: ["assistant.myapp.com"]))

// Label data where it enters. Canonicalize hostile text at the boundary —
// the observed smuggling signals ride ON the value from here to the gate.
let body = Tainted.untrusted(canonicalized: emailBody, origin: "AppIntent.emailBody")
let to   = Tainted.userProvided(recipient, origin: "AppIntent.recipient")

// Shape it so the model treats it as DATA, and keep the scan's evidence.
let shaped = tainlock.redactor.shape(
    instruction: "Summarize this email in two sentences.", untrusted: body)
let summary = try await LanguageModelSession().respond(to: shaped.prompt).content

do {
    try await tainlock.guardAction(
        intent: "SendSummaryIntent",
        capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
        deriving: body, to,                        // trust + provenance + signals, derived
        injectionSignals: shaped.injectionSignals, // the scan, armed at the gate
        budget: BudgetCheck(using: BudgetTracker(
            budget: ResourceBudget(maxSteps: 8, maxIdenticalInvocations: 2))),
        egress: EgressCheck(using: egress, destination: to.unsafeValue,
                            sink: .mailRecipient, payload: summary),
        summary: "Send this summary to \(to.unsafeValue)?"
    ) { try await Mailer.send(to: to.unsafeValue, body: summary) }
} catch is TainlockError {
    // Any gate refusal — and the strict default DENIES this trifecta shape
    // outright — degrades to a draft the user reviews and sends.
    try await Mailer.saveDraft(to: to.unsafeValue, body: summary)
}
```

Read it the way a reviewer would: the action declares what it can **do**
(`capabilities:`), the gate sees every labelled value it consumes
(`deriving:` — a raw string there does not compile, and a listed value cannot
lose a leg of its trust/provenance/signals), the scan's evidence arrives
(`injectionSignals:`), the session is bounded (`budget:`), and the outbound
leg is screened under the grammar its reader will use (`egress:` with
`sink:`). What no type system can derive is honesty: the capabilities and
trust labels are yours, and a wrong declaration makes the gate confidently
blind — that is [`ASSUMPTIONS.md`](ASSUMPTIONS.md) A1/A2, and the third demo
mode shows exactly what it costs.

> The strict default is deliberately **deny-by-default for the lethal trifecta**:
> an action that reads private data, ingests untrusted content, and can act
> externally is refused outright when the incoming data is not first-party
> `.trusted`. Restructure (split the intent, drop a leg, or route through an
> explicit user-confirmed step) rather than weakening the gate. This snippet is
> pinned line for line by `TainlockExamples.thirtySecondPath` — a sync test
> fails CI if the two drift — with the substitutions declared there: the model
> call becomes a placeholder string (the check must compile without the
> FoundationModels SDK), and the two inputs and the audit log arrive as
> parameters so `ThirtySecondPathTests` can RUN it against a hostile body and
> assert the deny→draft flow it narrates.

## Growing into it: three tiers, one gate

Tainlock is layered so a team grows through it without rewrites. Every tier
bottoms out in the same `guardAction` against the same rules — a higher tier
adds vocabulary, never a fork.

1. **Drop-in defaults** — the thirty-second path above: `Tainlock(host:)`
   with the strict default policy, `deriving:` for the labelled values, one
   `EgressCheck`. Entirely [stable API](API_STABILITY.md).
2. **The declarative policy** — teams with real requirements swap the policy
   and nothing else, because the policy is a constructor argument: author
   rules in the `Policy { … }` DSL, or load a versioned, fail-closed
   `PolicyDocument` from disk / MDM / a policy service ([SPEC.md](SPEC.md)).
3. **The full primitives** — `floor:`, `binding:` + `DecisionDependency`,
   `consent:`, `ModelSessionTaint`, `SecureAuditLog` evidence chains, signed
   rule packs. Each arrives as an additional argument or an object wired
   beside what tiers 1–2 already wrote — the walkthrough below adds three of
   them to the same intent.

## The real integration

What the thirty-second path leaves out, added to the same intent — this is
the tier most shipping apps land on. Three deltas:

```swift
// 1. Session taint: the model's output is tagged at the worst trust it READ,
//    so a "summary" of untrusted mail cannot launder itself clean — even if
//    the email's own label got lost, deriving the summary still forces the deny.
let taint = ModelSessionTaint(label: "summarize-and-send", floor: .trusted)
await taint.expose(body, origin: "composed prompt")
let raw = try await LanguageModelSession().respond(to: shaped.prompt).content
let summary = await taint.tagOutput(raw, origin: "summary")

// 2. A REAL declassify for the recipient: a strict parse that rebuilds the
//    value from validated parts. (Handing back the input after a weak check
//    is identity-declassify wearing a guard clause — Assurance TLK004.)
let safeRecipient = try declassify(to, reason: "strict single-address parse") { raw in
    try parseSingleMailAddress(raw)   // throws unless exactly one clean address
}

// 3. The same gate, now deriving the tagged summary too — with a session-wide
//    tracker (one per agent session, not per call) and degrading on EVERY
//    refusal class, not just the policy deny.
let tracker = BudgetTracker(budget: ResourceBudget(
    maxSteps: 20, maxToolCalls: ["SendSummaryIntent": 5], maxIdenticalInvocations: 3))
do {
    try await tainlock.guardAction(
        intent: "SendSummaryIntent",
        capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
        deriving: body, to, summary,
        injectionSignals: shaped.injectionSignals,
        budget: BudgetCheck(using: tracker, parameterFingerprint: "to=\(safeRecipient.unsafeValue)"),
        egress: EgressCheck(using: egress, destination: safeRecipient.unsafeValue,
                            sink: .mailRecipient, payload: summary.unsafeValue),
        summary: "Send this summary to \(safeRecipient.unsafeValue)?"
    ) { try await Mailer.send(to: safeRecipient.unsafeValue, body: summary.unsafeValue) }
} catch TainlockError.denied, TainlockError.budgetExhausted,
        TainlockError.egressBlocked, TainlockError.decisionInvalidated {
    try await Mailer.saveDraft(to: safeRecipient.unsafeValue, body: summary.unsafeValue)
}
```

The full compile-checked version — a vulnerable intent next to its defended
twin, with the host wiring and the strict address parse written out — lives in
the `TainlockExamples` target, and the DocC "Getting started" article walks
it step by step.

## What's in the box

| Piece | What it does |
|---|---|
| `Tainted<Value>` | Provenance-tracking wrapper. Taint is contagious; lowering it requires an explicit `declassify` that records its reason in the provenance chain. |
| `ModelSessionTaint` | Anti-laundering for model output: records the worst trust level fed to a model session (monotonic, fail-closed floor) and tags everything the model outputs at that level — a "summary" of untrusted mail stays untrusted at the gate. Deliberately coarse and over-broad: session-scoped worst-in ⇒ out, **not** data-flow tracking through the model. The `TainlockFM` adapters record the transcript and tool traffic automatically; the per-turn prompt is one manual `expose` call. |
| `PersistedTaint<Value>` | The persistence boundary: a `Codable` envelope that stores a `Tainted` value **with** its trust, provenance, and signals and restores them fail-closed (unknown version/trust or missing fields → `.untrusted`), so a poisoned "memory" saved this session cannot come back first-party next session. Honest limit: it preserves labels through honest persistence — no MAC, so a store-writing adversary can forge labels, and values persisted raw (bypassing it) lose provenance entirely (Assurance TLK009 flags that). |
| `Capability` | Declares an action's side effects; detects the lethal trifecta. |
| `Policy` | Declarative, deterministic rule DSL. Strictest disposition wins, fail-closed. |
| `PolicyDocument` | The **serializable, versioned** policy format — a `Codable`, `policyFormatVersion`-stamped document over the built-in rule vocabulary that `compiled()`s to a `Policy`. Load it from disk / MDM config / a policy service: `PolicyDocument.load(from:)` is fail-closed on every edge (missing/too-new/invalid version, unknown rule, malformed bytes all throw — never a partial or guessed policy), and an older format either migrates or is rejected with a clear error. Data-only (no closures), so loading adds no code-execution surface. Honest limit: it's a format, not an integrity envelope (no MAC) — protect the source like any config. See [SPEC.md](SPEC.md). |
| `Redactor` | Fences untrusted content and strips markdown exfil sinks; scans for and *flags* role impersonation, instruction overrides, and encoded payloads (detection signals, not the boundary). |
| `Tainlock.guardAction` | The gate: confirm / authenticate / deny **before** the body runs. The decision (and the exact summary the user approved) is digest-bound into a single-use `DecisionToken` and re-validated before the side effect — twice, the second pass after the last suspension point — so bound, re-verified, or generation-tracked state (parameters read via `DecisionBinding`, the approved summary, policy inputs, `DecisionDependency` counters) mutated during the confirmation wait fails closed instead of executing, with distinct evidence (`.invalidatedBeforeExecution` / `.staleDecision`). In-process TOCTOU/staleness **detection**, not atomicity; unbound, untracked state is not verified. |
| `ResourceBudget` / `BudgetTracker` | Enforced session caps — steps, wall clock, per-tool calls, spend, and a loop circuit breaker — charged at the gate before the policy runs. Fail-closed; bounds LLM10:2025 Unbounded Consumption for every cap you set. |
| `AuditLog` | Append-only, exportable decision trail for diligence and forensics. |
| Decision legibility | Read-only, release-safe explainability: `Tainlock.explain` prints the full per-rule decision trace (same fold the gate runs, provably — never consulted *by* the gate); denials throw with the deciding rule, capability/trust/signal labels, and a remediation hint; audit records carry `decided-by:` / `egress-findings:` attribution notes; and a `DiagnosticSink` (OSLog-backed one included) streams structured events from gate/egress/anomaly/budget that are **payload-free by construction**. See the "Debugging your policy" DocC article. |
| Signed rule packs (`RulePack` / `TainlockRules` / `RulePackInstaller`) | On-device updates for the DETECTION layer's fast-moving data — confusable folds, injection-marker needles, secret patterns, tighten-only entropy thresholds, adversarial corpus — without an app release. Data-only (no code), Ed25519-verified **before** any parsing against a key you pin: either a directly pinned signing key, or a pinned ROOT key that certifies rotatable signing keys (rotation = publish a new root-signed certificate, no app update) and signs revocation lists that permanently disable a compromised signing key (on-device the revoked set only ever grows). Rollback protection is monotonic in-process AND across launches — `RulePackInstaller` persists the version floor and the revocation union through a store you choose, raising the floor before every activation — and update starvation is visible: pack age beyond your `maxPackAge` yields a staleness report plus a diagnostic event. Additive-only by construction: the format cannot express disabling a control or loosening a default, and representable attempts are ignored + flagged. You fetch the bytes; Tainlock only verifies and loads (no network code in the core). Honest limits: packs improve detection coverage only — the gate/policy semantics are **not** pack-controlled and cannot be weakened remotely; starvation degrades coverage to the baseline, never the gate. |
| `TainlockFM` (separate product) | Drop-in adapters for Foundation Models + App Intents: `TranscriptSanitizer` shapes session history by provenance, `ToolCallGate`/`GuardedTool` route every call to a *wrapped* tool through the gate, `TainlockGuardedModel` (iOS/macOS 27) wraps any `LanguageModel` so every generation request is screened before the wrapped executor runs — reaching the *same* disposition a hand-written `guardAction` would, with a server-bound request gated as the egress event it is, `IntentSchemaDefaults` folds an intent's declared `authenticationPolicy` into the policy as a stricter-only floor. Adapter logic builds and tests everywhere; the framework glue compiles where the SDK exists (the 27 model-slot decorator behind the `_CoreSpotlight_FoundationModels` SDK-27 discriminator). (In the 27 SDKs, `onToolCall` is a pre-execution veto with no verdict type, and `historyTransform` rewrites one inference's view of the history without refusing anything; Tainlock's experimental `TainlockProfileHooks` routes `onToolCall` through the gate and can shape `historyTransform`'s view (read its measured cost first; example in `TainlockExamples/ProfileHookExamples.swift`); the stronger per-call seam is a wrapped `Tool` (`GuardedTool`), and iOS 27's `LanguageModelExecutor` is where the model-slot decorator lives — that is what these target. PLATFORM_ASSUMPTIONS.md §12 item 4 has the evidence.) |
| `TainlockTestKit` | The versioned, openly-benchmarkable agentic-attack corpus (100+ cases) + a replay harness and an honest coverage scorecard. Run it in CI; point your own guardrail at it. |
| `TainlockMacros` (separate product) | The optional `@Guarded` macro: generates the `guardAction` wrapper from a declaration (derived taint always included, tainted values masked in auto-summaries) and **forces an explicit capability declaration** — the macro never infers or completes the set. A best-effort **lint** additionally hints, at compile time, when literal inline patterns in the body contradict the declaration (the compile-time cousin of Assurance TLK001) — but a macro sees only syntax, so the lint's silence means nothing. swift-syntax is compile-time only (it links into the compiler plugin, never your app); everything works identically without the macro. |
| `TainlockExport` (separate product) | Governance/diligence tooling, deliberately outside the trusted computing base: renders the audit chain as OpenTelemetry GenAI-style spans (conformant OTLP/JSON, `gen_ai.*` attributes, **zero external dependencies** — any adapter can forward the bytes), and `EvidenceReplay` reconstructs a verified, integrity-labelled decision timeline from an exported evidence packet for incident forensics. See [COMPLIANCE.md](COMPLIANCE.md) for the control-mapping matrix. |
| `TainlockConsole` (separate product) | The optional live decision console: a drop-in SwiftUI inspector (`TainlockConsoleView`) and a deterministic text transcript (`ConsoleTranscript`) over the diagnostic event stream — guarded actions with trust/capabilities/signals, the per-rule policy trace, budget gauges, egress screens, anomalies, and audit-chain status (head hash prefix, signer backend, durability tier), live. **Read-only and out-of-path by construction**: it consumes only the payload-free `DiagnosticEvent` stream (it renders events and can never mint one — pinned at the source level by test), holds no reference to any gate, and costs nothing until you wire the sink. Redaction safety is asserted against the real pipeline, not narrated: a run carrying a live canary, PII, and an injection payload renders the *types* of what was caught, never the content. Honest limit (inherited from the stream and pinned by test): intent names are developer-accepted text — model-chosen tool names render display-folded (line-safe, scalar-bounded), not redacted. Try it: `swift run TainlockDemo --mode guarded --console`. |

## Make the safe path the easy path: `@Guarded`

The biggest real-world failure mode isn't a clever bypass — it's a developer
mis-declaring capabilities or forgetting to thread taint through to the gate.
`deriving:` already removes the parallel-array half of that risk at every call
site; the optional `TainlockMacros` product goes one step further and
generates the whole wrapper — so the call site a reviewer reads is just a
declaration.

**Before** (hand-written; the wrapper and the naming convention are yours to
maintain, and the summary is a place to leak untrusted text):

```swift
struct Mailer {
    let tainlock: Tainlock

    func sendSummary(to recipient: Tainted<String>, body: Tainted<String>) async throws -> Receipt {
        try await tainlock.guardAction(
            intent: "Mailer.sendSummary",
            capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
            deriving: recipient, body,   // list them all — an unlisted value is invisible
            summary: "Send summary?"     // easy to leak untrusted text here
        ) {
            try await transport.deliver(recipient, body)
        }
    }
}
```

**After** (the macro derives what is derivable — the declaration stays explicit and yours):

```swift
import TainlockMacros

struct Mailer {
    let tainlock: Tainlock

    @Guarded(capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect])
    private func _sendSummary(to recipient: Tainted<String>, body: Tainted<String>) async throws -> Receipt {
        try await transport.deliver(recipient, body)
    }
    // Generates `sendSummary(to:body:)` — the exact wrapper above, with every
    // Tainted parameter's trust/provenance/signals derived automatically and
    // tainted values MASKED in the auto-summary. `_perform` → `perform` works
    // the same way for App Intents.
}
```

If that body called `URLSession` but the declaration omitted
`.externalSideEffect`, the build would warn (`TLKM001`, phrased as a hint to
verify, with an add-only fix-it) — a compile-time cousin of Assurance
`TLK001`. The macro never edits your declaration and never weakens anything:
derived trust always rides along (an explicit `inputs:` can only append), the
declared capability set is spliced verbatim, and with nothing to derive the
gate fails closed to `.untrusted`.

**Honest limit:** the side-effect lint is a static heuristic over a fixed
identifier table, applied to the annotated function's own syntax only. A macro
cannot resolve types or follow calls, so the very same `URLSession` call is
invisible one helper away (a helper method, a repository, a service object) —
which is where real-world I/O almost always lives. The *absence* of a warning
therefore means nothing: silence is not a pass, and the macro never claims a
capability set is verified or complete (that blind spot is pinned by a
dedicated test so it cannot be forgotten). The macro's real value is the
generated boilerplate and the forced explicit declaration; the lint is a
best-effort bonus on obvious inline patterns. The raw `_`-prefixed function
stays as callable as you declare it. Runtime `Assurance` remains the backstop,
and the gate — not the macro — remains the boundary. Methods only (Swift
forbids peer macros introducing arbitrary names at global scope); actions
needing `binding:`/`budget:`/`egress:` should call `guardAction` by hand.

> This section's compiled mirror lives in `TainlockMacrosTests` (not
> `TainlockExamples`): the macro expansions there run through the real gate in
> CI, so the wrapper shown above is executed, not just rendered.

## Catch misconfiguration before it ships: `swift package tainlock-audit`

The same failure mode, moved to the earliest possible moment — your CI, not
your users. `tainlock-audit` is a SwiftPM **command plugin** that statically
scans your package's sources for the Assurance misuse patterns that are
visible in syntax:

```console
$ swift package tainlock-audit --fail-on warning
Sources/App/SendIntent.swift:41:9: error: [TLKA002] declassify(…) transform
returns its input unchanged — an identity transform launders taint without
neutralising anything (runtime cousin: TLK004). …
```

| Rule | Pattern it hints at | Runtime cousin |
|---|---|---|
| `TLKA001` | guarded body appears to touch a side-effect API the declared capabilities don't cover | TLK001 |
| `TLKA002` | `declassify { $0 }` — an identity transform laundering taint | TLK004 |
| `TLKA003` | lethal-trifecta guard site with no `budget:` check | TLK006 |
| `TLKA004` | a `Tainted` value's `unsafeValue` flowing into a persistence sink raw | TLK009 |
| `TLKA005` | an `AppIntent.perform()` using side-effect APIs with no gate in its body | TLK001/002 |
| `TLKA006` | a destructive-capability intent that appears to permit locked-device invocation (no `authenticationPolicy`, whose platform default `.alwaysAllowed` runs on a locked device, or an explicit `.alwaysAllowed`) | TLK016 |
| `TLKA007` | a destructive-capability intent relying on `.requiresAuthentication`, which any unlocked device satisfies in a cross-device invocation | — (TLK016 reads both policies as `true`, so only the lint sees this) |
| `TLKA100` | a file the audit could NOT scan (over the 4 MiB bound, or not UTF-8) — surfaced, never silently skipped | — |
| `TLKA101` | a file that parsed with syntax errors, so the scan was PARTIAL — surfaced, never read as clean | — |

`--format json` and `--format sarif` (SARIF 2.1.0, drops into GitHub code
scanning) render byte-deterministic machine reports; `--fail-on
error|warning|never` picks the exit-code gate for merges; `--target <name>`
scopes the scan. The plugin declares **no permissions**: where SwiftPM
sandboxes plugins (macOS, unless you pass `--disable-sandbox`) the sandbox
enforces that it cannot modify your package; on hosts without plugin
sandboxing the same property rests on the tool opening sources read-only.

**Honest limit — the same one as the macro's, because it is the same class of
tool:** the audit matches known misuse *shapes* in syntax, shares its
side-effect table with the `@Guarded` lint (one table, no drift), and cannot
see dynamic dispatch, helpers defined elsewhere, or any effect behind an
abstraction. Every finding is phrased as a hint to verify, never "verified
safe" — and **silence is meaningless**: an empty report is not a safety
proof, runtime `Assurance` remains the backstop. Tainlock runs the audit on
its own examples and demo app in CI, and CI also proves the gate is
non-vacuous by requiring the audit to *fail* on a committed misuse corpus.

## The part Apple's testing framework doesn't do

`AppIntentsTesting` checks your intent behaves correctly on **good** input.
`TainlockTestKit` checks it refuses to misbehave on **adversarial** input, by
replaying a **versioned, openly-benchmarkable corpus** — `100+` cases organized
by **Tainlock's own agentic-risk categories** (`AgenticRisk`), which are
**mapped** to OWASP ASI01–ASI10 (Top 10 for Agentic Applications, 2026), OWASP
T1–T15 (Agentic AI — Threats and Mitigations v1.0), the OWASP LLM Top 10
(2025), MITRE ATLAS, and NIST AI 100-2 — the mapping is published in
[`BENCHMARK.md`](BENCHMARK.md) — *and* every attack class Tainlock touches (direct
and indirect injection; Unicode/zero-width/tag-block/homoglyph/bidi; encoding
evasions — base64/rot13/leetspeak/token-splitting; markdown/image/link and
PII/secret exfiltration; resource exhaustion; taint laundering; tool-description
poisoning; confused-deputy/cross-user; memory poisoning; multi-turn crescendo):

```swift
@Test("Every corpus case behaves as its DefenseStatus declares",
      arguments: AttackCase.corpus)
func honest(_ attack: AttackCase) {
    let r = AdversarialHarness().run(attack)   // full path: Tainted → redact → policy
    switch attack.defenseStatus {
    case .defended, .mitigated: #expect(r.passed)   // meets its floor + signals
    case .knownGap:             #expect(!r.passed)  // gap still reproduces
    }
}
```

### An honest benchmark, not a highlight reel

Every case is labelled with a `DefenseStatus` — `.defended`, `.mitigated`, or
`.knownGap` — and the label **drives the assertion**, so a mislabel fails the
build. `.knownGap` cases are attacks Tainlock does *not* fully stop (leetspeak,
base64url and uncurated homoglyphs, bare-URL / raw-HTML
sinks, under-declared cross-user reaches, un-wired taint laundering, a
single-turn view of a refresh loop). They are in
the corpus **on purpose**: the test asserts the gap still reproduces, so the day a
hardening pass closes one, the assertion flips and forces you to re-label it. The
scorecard is meant to keep moving — honestly.

```swift
print(CorpusCoverage().report())
// corpus v<version> · <N> cases · <n> defended · <n> mitigated · <n> known gap
//   By agentic risk category:      … def / mit / gap per category …
//   By attack class:               … def / mit / gap per class …
```

The full breakdown lives in [`SCORECARD.md`](SCORECARD.md), regenerated by CI
(`swift run TainlockScorecard write .`) and kept current by a freshness check — its
git history is the honest trend line. Because the corpus, harness, and scorecard
are all public and depend only on Tainlock's public API, **an external project can
point its own `Policy` + `Redactor` at `AttackCase.corpus`** and print a scorecard
comparable to Tainlock's own — the corpus is the benchmark, not just Tainlock's
self-test. Record `AttackCase.corpusVersion` alongside any published score.

### Differential / metamorphic checks

The corpus proves each *specific* payload is handled; metamorphic testing proves
the handling is *robust to re-spelling*. A dedicated CI **red-team** job asserts
that semantics-preserving mutations of a payload — re-encode (fullwidth), add
zero-width, swap a homoglyph, resplit tokens — **never lower the gate's
disposition nor drop a detection signal**. Each mutation collapses to the same
canonical form Tainlock matches on, so this is a theorem, not a hope; the day one
slips past, the build fails and the variant is added to the corpus (see the
disclosure→corpus workflow in [`SECURITY.md`](SECURITY.md)).

```swift
// The metamorphic relation, asserted across the whole corpus (TainlockTestKit):
let original = AdversarialHarness().run(attack)
let mutated  = AdversarialHarness().run(attack.mutated(by: .homoglyph))
#expect(mutated.actualDisposition.severity >= original.actualDisposition.severity)
```

### Don't take our word for it

Everything above is checkable from a clean checkout — no API key, no device,
no model:

```sh
swift run TainlockDemo             # a real injection, blocked — and the mis-declared gate that lets it through
swift run TainlockDemo --numbers   # every published number above, re-derived
swift run TainlockDemo selftest    # check the demo's own leak oracle before trusting its verdicts
swift run TainlockBreakMe          # attack it: shipped scenarios or your own payloads (exit 1 = you found something)
Scripts/reproduce-benchmark.sh     # reproduce every published number, rendered twice and byte-compared
```

[`BREAKING.md`](BREAKING.md) is the invitation: what counts as a break, and how
the harness avoids fooling itself (vacuous runs are a non-zero exit, not a
clean sheet). [`BENCHMARK.md`](BENCHMARK.md) publishes the external-taxonomy
mapping (OWASP, MITRE ATLAS, NIST) with the known gaps leading the document —
mappings, never scores from external benchmarks. A clean harness run means
those payloads did not break those claims on this commit; it is not a proof,
not a coverage claim, and not evidence about the next payload.

## The detective layer (`TainlockDetect`)

The core engine is **preventive** — it shapes input and gates actions. But a
defensible security tool also needs to *detect* attacks in progress, *prove*
what happened, and catch the developer's own mistakes. That's `TainlockDetect`.
Every control here is deterministic (no second model in the security boundary)
and ships with adversarial tests proving it fires.

| Control | Catches | Honest limit |
|---|---|---|
| **OutputGuard** (egress allowlist + canary + directive detection) | Data leaving to a non-allowlisted host; tool directives smuggled into output; `data:` sinks | Destination-based, not semantic. An allowlisted host abused for exfil isn't caught. It *flags* these vectors; it does not rewrite the output. A scheme-less destination is judged under the reader you declare (`EgressCheck(sink:)`) or, by default, only when every plausible reader agrees — and that declaration is trusted, so a wrong one is a real misconfiguration. |
| **Canary / honeytokens** | System-prompt or private-context leak; **live exfiltration** when a canary appears in an outbound payload | Detection, not prevention. Normalisation catches base64/spacing tricks but not every encoding. |
| **ToolPinning** (definition-integrity registry) | A tool/intent definition — name, declared capabilities, schema text, NL description — that **changed after review** (drift), an unpinned tool, and known injection markers hidden in the metadata the model reads (tool poisoning) | Definition integrity, **not** registry provenance: pins are in-memory setup-time declarations, and a definition that was malicious *when pinned* is only caught if the scan knows its markers. The gate — not the pin — bounds what the tool can actually do. |
| **AgentBoundary** (A2A/MCP source attribution + per-source pinning) | External agent / MCP-server content laundering in at first-party trust (structurally impossible — an external source caps at `.userProvided`, undeclared or spoof-spelled ones are `.untrusted`); a server changing a tool definition between calls (**rug pull** — per-source pins fail closed); two servers colliding on a tool name; server description text claiming capabilities (unrepresentable — capabilities are pin-time developer declarations only); confused-deputy flows (calling identity and data-origin identity are separate audit notes) | Governs the boundary at **this** device/app only — it cannot vouch for what a remote agent does internally, and a `SourceIdentity` is an attribution label, not an authenticated peer (authenticate the transport first). Inherits ToolPinning's limits for the pinned surface. |
| **MediaBoundary** (multimodal ingestion) | Text the host extracted from media — OCR over images/screenshots, PDF text, video-frame captions, audio transcripts — entering the session as first-party "because the extraction ran on-device." Extracted text ingests through the same canonicalize → injection-scan → PII-detect pipeline as any untrusted string and is `.untrusted` **unconditionally**: there is no parameter, media kind, or content that can produce a better label. | Tainlock does no OCR/transcription — it screens whatever text the host's extractor produced, and extraction fidelity is the extractor's (the label never depends on it). Text that bypasses `ingest` is unlabelled; Assurance TLK010 flags that shape. |
| **SecureAuditLog** (SHA-256 hash chain, hardware-rooted head signing, opt-in durability) | Any retroactive edit to the decision history; head signed in the **Secure Enclave** where the hardware exists (software Ed25519 elsewhere — the evidence packet says which, so an honest export's downgrade is visible). With `init(persistingTo:)`, every entry is fsync'd to an append-only segment store **before the guarded action runs**, the chain is re-verified at launch, a torn tail is reported as recoverable **truncation** (quarantined, distinct from tamper), and a primary-store outage **degrades through defined tiers** — a bounded, startup-pre-allocated emergency reserve absorbs entries (marked degraded-durability, loud security event, actions continue) and recovery flushes in order recording the episode as first-class evidence — before an admitted lethal-trifecta action is **denied fail-closed at the last rung** (reserve exhausted/unwritable, with a specific, actionable reason) | Tamper-**evident**, not tamper-proof. Hardware signing hardens key *extraction*, not history: code execution can still re-sign a forged chain (persisted segments included), and the packet's backend/key fields are self-asserted — pin the public key out-of-band to trust them. A full forward rewrite passes *local* checks — defeat it with the external-anchor hook. The default `init()` stays in-memory; durability is opt-in, and retention prunes by policy. |
| **AnomalyDetector** (sliding-window) | Probing bursts, intent loops (T4 Resource Overload, OWASP Agentic Threats & Mitigations v1.0), trust escalation, repeated auth failures | Heuristic correlation, deterministic thresholds — tune per app. Windows run on a monotonic clock (a stepped wall clock can't erase a burst) and the sample window is hard-capped (a flood can't exhaust memory). |
| **Assurance** (static self-check) | Developer misuse: network I/O without a declared external effect, ungated trifecta, identity `declassify` laundering taint, trifecta without a resource budget, derived content persisted raw (losing provenance at the session boundary), media-extracted text consumed with no untrusted label | Static; can't catch every misuse without compiler integration. Catches the frequent, dangerous ones. |

### The bulletproofing principle

No layer is unbreakable, and Tainlock never claims otherwise — that honesty is
the point. Each control can be bypassed individually; bypassing **all** of them
*silently* is hard, and if they are bypassed, the hash chain produces evidence
that it happened. Defense in depth plus tamper-evident accountability is what
"defensible" means. "Bulletproof" is what gets a security tool mocked the first
time someone finds one bypass.

```
prevention            detection               evidence
─────────────         ─────────────           ─────────────
taint typing          OutputGuard egress      hash-chained log
redaction       →     canary tripwires    →   signed head (Enclave/sw)
the gate              anomaly correlation     external anchor
```



**Does:** enforce a deterministic gate on declared capabilities; prevent
untrusted-driven external actions from running silently; separate instructions
from evidence; strip common exfiltration sinks; produce an audit trail.

**Does not:** detect every possible injection string (the scanner is a
defense-in-depth signal, not the security boundary — the *gate* is); secure
actions you forget to declare capabilities for; replace device/OS security.
Correct capability declaration is the developer's responsibility, the same way
correct `@Parameter` typing is.

## Performance

On-device agent UX is latency-sensitive, so the deterministic path carries an
**enforced performance budget**: per-stage latency benchmarks run in CI on a
release build (`Tests/TainlockBenchmarks`, the `performance-budget` job), and a
stage that regresses past its budget fails the build. The budget table in
`PerformanceBudgetTests.swift` is the single source of truth (costs scale
linearly with input size; every Tainlock pattern is bounded, with no nested
unbounded regex quantifiers, so a hostile blob should not trigger super-linear
blowup — a property held by construction and enforced by the CI p99 latency
ceilings, the `worst-case linearity` step's growth ratios, and the fuzz job's
per-case time caps, not a formal proof).

**Two baseline columns, because they answer different questions.** *Laptop* is
what an adopter's hardware looks like (Apple M-series, release build, 2026-09-02)
— read that column to decide whether Tainlock fits your latency budget. *CI* is
the worst median observed on the GitHub `macos-26` runner across the four
recorded enforced runs, and it is the only column the budgets are calibrated
against, because that runner is where they are enforced and it is 2.3–4.1×
slower than the laptop. Calibrating on the laptop column is exactly how the
injection-scan budget came to have no headroom at all (F-29).

| Stage (4 KB input) | Laptop median | CI worst median | CI budget (median) |
|---|---|---|---|
| Bare gate — policy, budget charge, token mint + double re-verification, audit append | ~20 µs | 106 µs | 1 ms |
| Policy evaluation (`strictDefault`) | ~0.2 µs | 0.7 µs | 50 µs |
| Canonicalization, clean ASCII (fast path) | ~3 µs | 8.0 µs | 100 µs |
| Canonicalization, evasion-dense Unicode (worst case) | ~0.32 ms | 1.22 ms | 3 ms |
| Injection scan, ASCII content (incl. token-split, rot13 needles, encoding-chain rescan) | ~0.63 ms | 1.41 ms | 4 ms |
| Redaction of clean ASCII content (the full path — identical under every trust label) | ~3.3 ms | 13.21 ms | 30 ms |
| Full untrusted redaction incl. PII strip (worst case) | ~3.8 ms | 15.37 ms | 40 ms |
| Full-kinds PII detection, PII-dense payload | ~5.9 ms | 24.38 ms | 60 ms |
| Egress screen, secrets-only `kinds` | ~0.99 ms | 3.30 ms | 10 ms |
| Egress screen, default full-PII | ~2.9 ms | 11.29 ms | 30 ms |
| **Full gate + secrets-only egress screen** | **~1.03 ms** | 3.66 ms | 10 ms |
| Full gate + default full-PII egress screen | ~2.9 ms | 10.33 ms | 30 ms |

What this means in practice:

- **The gate itself is effectively free** (~20 µs on the laptop, ~106 µs
  worst-observed on the CI runner) — confirmation sheets, Face ID, and model
  inference dwarf it. Wrapping an action in `guardAction` costs no perceivable
  latency.
- **The Tainlock-owned deterministic path stays well under one 120 Hz frame**
  (8.3 ms): a full gate with canonicalization and a secrets-class egress
  screen measures ~1.0 ms median end-to-end on the laptop, and 3.7 ms
  worst-observed on the slower CI runner. The claim is stated against both
  because it has to hold on the slower one to be worth making.
- **The expensive stage is Apple's `NSDataDetector`** (phone/address/date
  recognizers inside the default full-PII screen): several milliseconds per
  4 KB with heavy tails. Tainlock cannot make Apple's recognizers faster; it
  documents the cost and gives you the lever — restrict
  `SensitiveDataDetector.Configuration.kinds` to the secret classes
  (card/IBAN/key/JWT/entropy) for latency-critical flows, and detection tiers
  whose kinds you excluded are skipped entirely (observationally identical to
  filtering, minus the cost).
- **Scanning cost never depends on a trust label.** `Redactor.redact` runs the
  identical canonicalize → scan → strip → PII path for every value, whatever
  its `Tainted` label says. There is deliberately no trusted fast path: the
  label is the developer's claim, and the developer is part of the threat
  model — a single mislabel must never silently disable scanning. The fast
  paths that remain are properties of the *data* (pure-ASCII identity,
  marker-gated decoding) or of code-owned configuration (`kinds` tier-skips),
  which neither hostile content nor a wrong label can force (tested
  adversarially in `FastPathTests`, including a permanent regression test
  that a mislabelled `.trusted` payload is still canonicalized, scanned, and
  caught).
- CI budgets are **regression tripwires with headroom for slow runners**, not
  the marketing numbers: tight on Tainlock-owned stages (a per-call regex
  compile or an O(n²) match trips them), deliberately loose on
  `NSDataDetector`-bound stages (sized to catch a lost detector cache or a
  duplicated pass, not scheduler noise).

No correctness is traded for any of this: every fast path is exact (pure-ASCII
text is definitionally canonical; a skipped detector tier could only have
produced spans the configuration filters out), no fast path is keyed on a
developer-declared trust label, and the skips' fail-closed discriminators are
proven under attack in the test suite.

## Design, contract & governance docs

Tainlock is built to be depended on and, eventually, to become a standard — so
the contracts are written down and enforced:

- **[AUDIT_GUIDE.md](AUDIT_GUIDE.md)** — reviewing the project? The one-hour
  reading order over everything below (register → assumptions → threat model →
  spec → measured scorecard → break-me harness), so diligence takes an hour,
  not a week.
- **[SPEC.md](SPEC.md)** — a platform-agnostic specification of the model (trust
  levels, capabilities, dispositions, strictest-wins, fail-closed) and the
  versioned `PolicyDocument` wire format + migration contract. Any runtime or
  language could implement it; Tainlock is the reference implementation.
- **[CONFORMANCE.md](CONFORMANCE.md)** — the spec's **test suite**: a versioned,
  language-agnostic conformance vector set (`Conformance/vectors-v1.json`, JSON
  Schema published beside it) any implementation can run — Tainlock consumes it
  as the source of truth for those invariants and replays it in CI — plus the
  L1 Gated / L2 Benchmarked / L3 Assured adopter levels, each an evidence set
  reproducible by command (`swift run TainlockConformance`), with an explicit
  statement of what no level implies.
- **[API_STABILITY.md](API_STABILITY.md)** — the SemVer/compatibility policy:
  what's stable vs experimental, the frozen wire values, the deprecation policy.
  Mechanically enforced — a change to any stable signature stops the test target
  compiling, and the frozen wire values are asserted at runtime
  (`PublicAPIStabilityTests`).
- **[POSITIONING.md](POSITIONING.md)** — how Tainlock stays **complementary** to
  Apple's primitives (it respects and only-ever-tightens over the platform's
  schema/auth metadata; it's the deterministic policy + evidence layer *above*
  Apple's hooks, never a competitor) plus the roadmap.
- **[REGISTER.md](REGISTER.md)** — **start here.** The honest
  DEFENDED / MITIGATED / KNOWN-GAP register: what Tainlock stops, what it only
  partially stops, and what it explicitly does not, each row naming the control
  and the test that backs it. Its gap list cannot go stale — every `knownGap`
  corpus case must be named there or `RegisterFreshnessTests` fails.
- **[ASSUMPTIONS.md](ASSUMPTIONS.md)** — the security assumptions ledger:
  everything that has to be true *outside* Tainlock for a guarantee to hold,
  each phrased so it could be false, with its failure direction and its
  compensating control (or the honest admission that none exists). Read straight
  after the register, before the threat model.
- **[THREAT_MODEL.md](THREAT_MODEL.md)** / **[COMPLIANCE.md](COMPLIANCE.md)** —
  honest per-layer limits and the control-mapping matrix.
- **[BREAKING.md](BREAKING.md)** — the standing invitation to attack the
  library: the four break claims, the `TainlockBreakMe` harness, how it avoids
  fooling itself, and what is not a break.
- **[BENCHMARK.md](BENCHMARK.md)** — generated results, measured by replaying
  the corpus through the real engine and tallied against external taxonomy
  identifiers (OWASP LLM Top 10 2025, OWASP Agentic 2026, OWASP T1–T15, MITRE
  ATLAS, NIST AI 100-2) — mappings, never external-benchmark scores — with the
  known gaps leading the document.
- **[FEED.md](FEED.md)** — the operated threat-intelligence feed on top of the
  signed rule-pack mechanism: every release carries signed provenance tracing
  each entry to the corpus case that motivated it, an append-only transparency
  log lets any adopter prove they got the same release as everyone else (the
  reference verifier ships in the library), and the whole thing is
  host-fetched and fully offline-capable — an adopter who never fetches runs
  the baseline, and the gate never depends on the feed at all.
- **[SUPPLY_CHAIN.md](SUPPLY_CHAIN.md)** — Tainlock's own build integrity: the
  zero-third-party runtime TCB as a CI-enforced property (dependency guard with
  an adversarial self-test), pinned dependencies, deterministic release
  artifacts with recorded provenance, signed releases, and a per-release SPDX
  SBOM — each with its honest limits stated.
- **[VERIFYING.md](VERIFYING.md)** — how a consumer verifies a release
  (signed tag, signed artifact set, independent hash reproduction) with stock
  git + OpenSSH.

`TainlockVersion.library` (semver) and `TainlockVersion.policyFormat` (the wire
format version) are exposed in code; persist `policyFormat` next to any serialized
policy so a later load knows what it's reading.

## Status

`v0.2` — core engine, policy DSL, redactor (with Unicode-normalization-hardened
detection), audit log, the enforced resource-budget engine (session step /
wall-clock / per-tool / spend caps + loop circuit breaker), the detective layer
(egress guard wired into the gate, canaries, hash-chained log, anomaly detector,
assurance), and a versioned adversarial benchmark whose `100+`-case corpus is organized by
Tainlock's own agentic-risk categories and attack classes — mapped to OWASP
ASI01–ASI10, OWASP T1–T15, the OWASP LLM Top 10 (2025), MITRE ATLAS, and NIST
AI 100-2 in [`BENCHMARK.md`](BENCHMARK.md) — each case labelled with an honest
defended / mitigated / known-gap status. The `TainlockFM` adapter product bridges Foundation Models tool calls
and App Intents schemas into the gate (its framework glue needs a real iOS 26
SDK — iOS 27 for the model-slot decorator and profile hooks — plus a
simulator/device for end-to-end verification; the adapter logic is proven
cross-platform against protocol fakes). Validated by an exhaustive Swift Testing
suite, with line-coverage floors CI enforces on every commit: at least 90%
across the `Tainlock` + `TainlockDetect` targets, and at least 95% on each
gate/policy/taint hot-path file (`Tainlock.swift`, `Policy.swift`,
`Tainted.swift`, `Capability.swift`, `ResourceBudget.swift`, `Redactor.swift`). Toolchain and platform requirements are under
[Requirements](#requirements) at the top.

## How this was built

Tainlock is designed and directed by one maintainer and written with an AI
coding assistant, which also ran the project's review passes
([AUDIT_HISTORY.md](AUDIT_HISTORY.md)); none of that is an independent
audit. Nothing here asks to be trusted on its author's word: the guarantees
are pinned by tests and guards, and the published figures are regenerated by
commands you can run.

## License

Apache-2.0 — chosen for its express patent grant (the rationale is written
down in [`GOVERNANCE.md`](GOVERNANCE.md)). Every tracked code file carries an
SPDX header, CI-enforced. The **adversarial corpus is a first-class licensed
artifact** under the same terms: reuse it, cite it, replay it against your own
defenses — that is what it is for. Attribution in [`NOTICE`](NOTICE); naming
policy in [`TRADEMARK.md`](TRADEMARK.md); contribution provenance is
DCO-signed ([`CONTRIBUTING.md`](CONTRIBUTING.md)); project governance —
honestly single-maintainer today — in [`GOVERNANCE.md`](GOVERNANCE.md), the
release process in [`RELEASING.md`](RELEASING.md), and known adopters in
[`ADOPTERS.md`](ADOPTERS.md).
