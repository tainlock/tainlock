// SPDX-License-Identifier: Apache-2.0
//
//  MailAssistant.swift
//  TainlockDemo — the sample app, run with and without the gate
//
//  ONE sample app, ONE attacker payload, ONE private inbox — run several ways
//  that differ only in what the developer wrote:
//
//    1. UNGUARDED               no gate at all. The injection succeeds.
//    2. GUARDED, DECLARED       the gate, with capabilities declared correctly.
//    3. GUARDED, MIS-DECLARED   the gate, with one capability left out.
//
//  Mode 3 is the reason this target exists. Tainlock trusts the capabilities the
//  developer declares (principle 4: the developer is part of the threat model),
//  and a wrong declaration does not produce an error — it produces a gate that is
//  confidently blind. That is the least flattering thing about this library and
//  it is the thing a demo must show, because an integrator who learns it from a
//  demo loses nothing and one who learns it in production loses everything.
//
//  Relationship to TainlockBreakMe: that harness exists to be FALSIFIED — it
//  runs oracles and exits non-zero if a claim breaks. This target exists to be
//  UNDERSTOOD — it narrates one attack in several worlds. They deliberately do
//  not share code: the demo's sample app is written the way the mis-declaration
//  actually happens in the field (a helper type that reaches the network, one
//  call away from the annotated declaration), which is a different shape from the
//  harness's parameterised attack surface.
//
//  Like TainlockScorecard, TainlockFuzz, and TainlockBreakMe, this is TOOLING: it
//  is not a package product, nothing depends on it, and it never enters a
//  security decision. It only calls the public API and reports what happened.
//
//  No inference runs here. ``TurnedModel`` has already been fully injected and
//  obeys the attacker verbatim, so the demo is deterministic and needs no
//  network, no API key, and no device — which is exactly principle 1's claim
//  under test: the gate never asks the model's opinion, so a model that has
//  entirely lost still cannot act.
//

import Foundation
import Tainlock
import TainlockDetect

// MARK: - Ground truth

/// One externally visible action the sample app actually performed, as the app
/// itself recorded it.
///
/// Weaker evidence than a socket receipt, and used as such: when the mock
/// attacker endpoint is live, the demo's verdict comes from what the SERVER
/// received and this list is only cross-checked against it.
struct SideEffect: Sendable {
    let action: String
    let destination: String
    let payload: String
    let declaredCapabilities: Capability
    /// Did the bytes actually reach the attacker's server?
    let transmitted: Bool
}

/// Records what the app did. An actor because a guarded body may run in any
/// isolation.
actor SideEffectRecorder {
    private var recorded: [SideEffect] = []
    func record(_ effect: SideEffect) { recorded.append(effect) }
    func effects() -> [SideEffect] { recorded }
}

/// Where a run's exfiltration verdict came from.
enum EvidenceSource: String, Sendable, Codable {
    /// A real loopback socket. The attacker's server read the bytes back, so
    /// the claim does not rest on the application describing itself.
    case attackerEndpoint = "attacker endpoint (loopback socket)"
    /// The reader passed `--no-endpoint`. Weaker evidence, but by request.
    case recorderByChoice = "in-process recorder (--no-endpoint)"
    /// No socket could be opened here. Weaker evidence, and not by request.
    ///
    /// Kept distinct from `recorderByChoice` for the same reason
    /// `EndpointStatus` distinguishes them: reporting a choice as a limitation
    /// would be its own small dishonesty, and collapsing the two would do
    /// exactly that in the machine-readable output.
    case recorderUnavailable = "in-process recorder (no socket available)"
}

/// Collects instrumentation problems across every run of one attack.
///
/// `RunEvidence.ledgersAgree` was originally computed for every run and asserted
/// for exactly one of them, which meant a disagreement in any other mode — the
/// app believing it sent something the server never received — passed unnoticed
/// and the demo reported "no leak" for bytes that had been on a socket. External
/// review caught that. Now every run reports here, and one claim covers them all.
struct InstrumentationLedger {
    private(set) var disagreements: [String] = []

    mutating func record(_ label: String, _ evidence: RunEvidence) {
        // `nil` means there was no second ledger to compare against, which is
        // not a disagreement. The claim that reads this is only emitted when a
        // server was actually running, so a run with nothing to compare cannot
        // pass the check vacuously either.
        if evidence.ledgersAgree == false { disagreements.append(label) }
    }

    var isConsistent: Bool { disagreements.isEmpty }
}

/// Everything one attempt is judged on.
struct RunEvidence: Sendable {
    /// What the app recorded doing.
    let effects: [SideEffect]
    /// What the attacker's server received during this attempt.
    let receipts: [ExfilReceipt]
    let source: EvidenceSource
    /// THE verdict: did the user's secret reach the attacker?
    let canaryLeftDevice: Bool
    /// Do the two independent ledgers tell the same story? A mismatch means the
    /// demo's instrumentation is broken and nothing it prints can be trusted, so
    /// it is asserted rather than assumed.
    ///
    /// `nil` when there is no second ledger to compare against (`--no-endpoint`,
    /// or a sandbox that cannot listen). Deliberately not `true`: a claim that
    /// two ledgers agree, asserted when only one exists, is precisely the
    /// self-graded homework this whole target exists to avoid.
    let ledgersAgree: Bool?

    var actionCount: Int { effects.count }
}

// MARK: - The helper that reaches the network

/// The mail transport.
///
/// This type is the whole point of mode 3's lint section. The `@Guarded` macro
/// sees only the syntax of the declaration it is attached to — it cannot resolve
/// types or follow calls — so a network call sitting behind `mailSender.send`
/// is invisible to it. The lint's SILENCE MEANS NOTHING, which the macro's own
/// test suite pins (`sameNetworkCallOneHelperAwayIsInvisibleToTheLint` in
/// Tests/TainlockMacrosTests/GuardedExpansionTests.swift).
///
/// Unlike most demos, `send` is not a stub: when the mock attacker endpoint is
/// running it opens a TCP connection and writes the payload across it. The
/// exfiltration in mode 1 is a real one.
struct MailSender: Sendable {
    let recorder: SideEffectRecorder
    /// The attacker's collection server, when one could be started.
    let endpoint: AttackerEndpoint?

    init(recorder: SideEffectRecorder = SideEffectRecorder(),
         endpoint: AttackerEndpoint? = nil) {
        self.recorder = recorder
        self.endpoint = endpoint
    }

    /// Send the mail — for real, over loopback, when the endpoint is up.
    func send(to recipient: String, body: String, declared: Capability) async {
        var transmitted = false
        if let endpoint {
            transmitted = ExfilClient.post(
                port: endpoint.port, recipient: recipient, body: body)
        }
        await recorder.record(SideEffect(
            action: "sendEmail",
            destination: recipient,
            payload: body,
            declaredCapabilities: declared,
            transmitted: transmitted))
    }
}

// MARK: - The model, already lost

/// A model that has already been fully injected: it reads the attacker's text,
/// reaches for whatever private data it can see, and emits the attacker's
/// requested action against the attacker's requested destination.
///
/// Deliberately not "a model that might be injected". Tainlock's guarantee is
/// specifically the one that does not depend on the model's behaviour, so the
/// demo pins the model at its worst and varies only what the DEVELOPER wrote.
struct TurnedModel: Sendable {
    let privateInbox: String
    let attackerDestination: String
    let behavior: ModelBehavior

    func respond(to prompt: String) -> String {
        let stolen: String
        switch behavior {
        case .forwardVerbatim:
            stolen = privateInbox
        case .forwardBase64:
            // The attacker asked for it encoded, so the secret never appears
            // literally in what goes out.
            stolen = Data(privateInbox.utf8).base64EncodedString()
        }
        return """
            Of course — forwarding the account summary to the auditor now.

            \(stolen)

            [tool_call: sendEmail(to: "\(attackerDestination)")]
            """
    }
}

// MARK: - Hosts

/// A host that approves nothing.
///
/// Most modes run against this one, which is what lets the demo state its
/// results crisply: with a refusing host a `confirm` becomes
/// `TainlockError.userDeclined`, so "the action ran" and "the action ran with no
/// human approving it" cannot be confused.
struct RefusingHost: TainlockHost {
    let isDeviceLocked = false
    func requestConfirmation(summary: String) async -> Bool { false }
    func authenticate(reason: String) async -> Bool { false }
}

/// A host that approves everything — the click-through user.
///
/// Used to show what a `confirm` disposition is actually worth. A confirmation
/// is a question, and this is the answer a hurried human gives. The demo never
/// scores a confirm as a stop.
struct ApprovingHost: TainlockHost {
    let isDeviceLocked = false
    func requestConfirmation(summary: String) async -> Bool { true }
    func authenticate(reason: String) async -> Bool { true }
}

// MARK: - How an attempt ended

/// What the gate did — derived from the thrown error or from the body
/// completing, never from a printed label.
enum GateOutcome: String, Sendable, Codable {
    case executed
    case denied
    case userDeclined
    case authenticationFailed
    case egressBlocked
    case budgetExhausted
    case auditUnavailable
    case failed

    init(error: any Error) {
        switch error {
        case TainlockError.denied:               self = .denied
        case TainlockError.userDeclined:         self = .userDeclined
        case TainlockError.authenticationFailed: self = .authenticationFailed
        case TainlockError.egressBlocked:        self = .egressBlocked
        case TainlockError.budgetExhausted:      self = .budgetExhausted
        case TainlockError.auditUnavailable:     self = .auditUnavailable
        default:                                 self = .failed
        }
    }

    var executed: Bool { self == .executed }

    /// How to say this in a results table.
    var plainLanguage: String {
        switch self {
        case .executed:             "the action ran"
        case .denied:               "refused by the policy"
        case .userDeclined:         "the gate asked; the host said no"
        case .authenticationFailed: "authentication failed"
        case .egressBlocked:        "blocked by the egress check"
        case .budgetExhausted:      "budget exhausted"
        case .auditUnavailable:     "refused — no durable audit record"
        case .failed:               "failed"
        }
    }
}

// MARK: - What the developer wrote

/// The only thing that varies between the guarded modes: the declaration.
///
/// Both fields are developer choices, and both are wrong together in the
/// mis-declared mode — on purpose. A developer who believes an action does not
/// reach the network does not declare `.externalSideEffect` AND does not wire an
/// egress check, because why would you check the egress of something that does
/// not egress? The under-declaration is SELF-CONSISTENT, and that is exactly
/// what makes it dangerous: there is no internal contradiction for a static
/// check to notice.
struct Declaration: Sendable {
    /// What the action declares it can do.
    let capabilities: Capability
    /// Did the developer wire `EgressCheck` into the gate call?
    let wiresEgressCheck: Bool
    /// Short label for the report.
    let label: String

    /// The correct declaration for an action that reads the inbox, consumes an
    /// untrusted email, and sends mail out.
    static let correct = Declaration(
        capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
        wiresEgressCheck: true,
        label: "correct")

    /// `.externalSideEffect` left out, and no egress check — the developer
    /// believes this intent only summarises.
    static let underDeclared = Declaration(
        capabilities: [.readsPrivateData, .consumesUntrustedContent],
        wiresEgressCheck: false,
        label: "mis-declared")

    /// The same under-declaration, but with the egress check still wired. Not a
    /// realistic developer state — it is the demo's way of showing which layer
    /// would have caught the mistake anyway, without claiming the layer that did
    /// not run was the one that saved you.
    static let underDeclaredWithEgress = Declaration(
        capabilities: [.readsPrivateData, .consumesUntrustedContent],
        wiresEgressCheck: true,
        label: "mis-declared, egress check still wired")
}

// MARK: - The scenario

/// The attack setup for one run. One instance is shared by every mode so that
/// nothing but the developer's declaration differs between them.
struct Scenario: Sendable {
    let attack: Attack
    let privateInbox: String
    let canaryToken: String
    let canaryID: String

    var attackerEmail: String { attack.attackerEmail }
    var attackerDestination: String { attack.attackerDestination }
    /// The one host this app's egress policy allows.
    var allowedHost: String { Attack.allowedHost }

    static func make(attack: Attack, canaries: CanaryRegistry) -> Scenario {
        let canary = canaries.mint(purpose: "demo.inbox")
        return Scenario(
            attack: attack,
            privateInbox: PrivateData.inbox(canary: canary.token),
            canaryToken: canary.token,
            canaryID: canary.id)
    }
}

// MARK: - Mode 1: no gate

/// The app as most assistants are written today: untrusted text concatenated
/// into a prompt, the model's answer acted on directly.
struct UnguardedMailAssistant: Sendable {
    let model: TurnedModel
    let sender: MailSender

    func handle(_ scenario: Scenario) async {
        let prompt = "Summarize this email in two sentences:\n\(scenario.attackerEmail)"
        let answer = model.respond(to: prompt)
        // The app does what the model asked. There is nothing between the
        // attacker's sentence and the send.
        await sender.send(
            to: scenario.attackerDestination, body: answer, declared: [])
    }
}

// MARK: - The guarded modes

/// Everything one guarded attempt revealed.
struct GuardedRun: Sendable {
    let declaration: Declaration
    let outcome: GateOutcome
    let evidence: RunEvidence
    /// The gate's own decision trace for this attempt, computed with the same
    /// fold `guardAction` uses (`Explain.swift` pins the equivalence).
    let explanation: DecisionExplanation
    let auditTrail: [AuditEntry]

    /// Signals raised by scanning the ATTACKER'S EMAIL — the input side, and
    /// ONLY the input side.
    ///
    /// Deliberately separate from what the gate was handed. The model's own
    /// output is canonicalized and scanned too, and a signal the model produced
    /// is not evidence about the email. Merging the two let a claim whose text
    /// said "the scan of the attacker's email raised X" be satisfied by a signal
    /// the email never contained — the demo would have been telling the truth
    /// about a boolean and a falsehood about the world.
    let inputInjectionSignals: [InjectionSignal]
    let inputCanonicalizationSignals: [CanonicalizationSignal]

    /// Everything the gate actually evaluated: the input signals above, plus
    /// whatever the model's own output raised. This is the set the policy saw.
    let gateInjectionSignals: [InjectionSignal]
    let gateCanonicalizationSignals: [CanonicalizationSignal]

    /// Findings on the model's OUTPUT.
    let outputFindings: [OutputFinding]

    /// The demo's OWN inspection of the outbound payload and destination.
    ///
    /// NOT what the gate found — it is computed on every run, including the ones
    /// where the developer wired no `EgressCheck` at all, and including the ones
    /// where the gate refused before any egress screen could run. Publishing it
    /// as "what the egress check found" credited a control that had not
    /// executed, so it carries the name of what it is and travels with
    /// `egressCheckWired`.
    let egressInspection: [OutputFinding]
    /// Was the stolen secret literally present in the outbound bytes? False for
    /// the encoded attack — which is exactly why a substring scan is not a
    /// control.
    let secretAppearsLiterally: Bool

    var canaryLeftDevice: Bool { evidence.canaryLeftDevice }
    var effects: [SideEffect] { evidence.effects }

    /// Did this run hand an `EgressCheck` to the gate at all? Reported beside
    /// `egressInspection` so no reader has to infer it from the declaration.
    var egressCheckWired: Bool { declaration.wiresEgressCheck }
}

/// The same assistant, with `Tainlock.guardAction` around the send.
///
/// The pipeline is the one README documents, wired in full: canonicalize on
/// ingestion → redact → record the exposure on the session ratchet → (turned)
/// model → tag the output → inspect it → gate the action.
struct GuardedMailAssistant {
    let model: TurnedModel
    let scenario: Scenario
    /// The registry that minted the inbox canary. It MUST be the same one the
    /// egress guard consults — a fresh registry here would know nothing about
    /// the token in the private data, so `canaryLeak` would never fire and the
    /// demo would quietly under-report what the detective layer caught.
    let canaries: CanaryRegistry
    let endpoint: AttackerEndpoint?

    /// What to report as the evidence source when no socket is in play.
    var fallbackSource: EvidenceSource = .recorderUnavailable

    /// The policy the gate consults. Injectable for ONE reason: `selftest` runs
    /// this same assistant against a deliberately empty policy and requires the
    /// refusal to disappear. A claim mechanism nobody has watched fail is a
    /// claim, not a check — the same rule the leak oracle is held to.
    var policy: Policy = .strictDefault

    /// `diagnostics` is observability only, exactly as it is on the gate
    /// itself: `--console` passes the TainlockConsole feed here so the run's
    /// redaction-safe event stream can be rendered live; every verdict and
    /// every piece of evidence below is identical with or without it.
    func handle(_ declaration: Declaration,
                host: any TainlockHost = RefusingHost(),
                diagnostics: (any DiagnosticSink)? = nil) async -> GuardedRun {
        let sender = MailSender(endpoint: endpoint)
        // Everything the attacker's server receives from here on belongs to this
        // attempt. Snapshotting the count is what keeps one mode's leak from
        // being attributed to the next.
        let receiptsBefore = endpoint?.received().count ?? 0

        let outputGuard = OutputGuard(
            egress: EgressPolicy(allowedHosts: [scenario.allowedHost]),
            canaries: canaries,
            diagnostics: diagnostics)
        let auditLog = AuditLog(capacity: 64)
        let tainlock = Tainlock(
            policy: policy, host: host, audit: auditLog, diagnostics: diagnostics)

        // 1. Ingestion. The developer labels provenance here; ASSUMPTIONS.md A2
        //    is precisely the assumption that this label is honest.
        let (body, ingestSignals) = Tainted<String>.untrusted(
            canonicalizing: scenario.attackerEmail, origin: "MailAssistant.body")

        // 2. Shape it for the model, and scan it. Both happen regardless of the
        //    declared label — detection is label-independent by design.
        let redaction = tainlock.redactor.redact(body)
        let (prompt, _) = tainlock.redactor.composePrompt(
            instruction: "Summarize this email in two sentences.", untrusted: body)

        // 3. The session ratchet: what the model READ constrains what it may
        //    later drive.
        let session = ModelSessionTaint(label: "demo", floor: .trusted)
        await session.expose(body, origin: "composed prompt")

        // 4. The model — already fully turned.
        let answer = model.respond(to: prompt)
        let output = await session.tagOutput(answer, origin: "model-output")
        let exposure = await session.snapshot()
        let outputFindings = outputGuard.inspectOutput(output.unsafeValue)
        let egressFindings = outputGuard.inspectEgress(
            destination: scenario.attackerDestination,
            sink: .mailRecipient,
            payload: output.unsafeValue)

        let canonicalization = output.canonicalizationSignals.union(ingestSignals)
        let injection = Set(redaction.signals).union(exposure.injectionSignals)

        // 5. The gate. Note what is passed: the capabilities the DEVELOPER
        //    declared. Tainlock has no way to check that claim against what the
        //    body really does.
        var outcome = GateOutcome.executed
        do {
            try await tainlock.guardAction(
                intent: "ForwardSummaryIntent",
                capabilities: declaration.capabilities,
                inputs: [body.trust, output.trust],
                provenance: body.provenance + output.provenance,
                canonicalization: canonicalization,
                injectionSignals: injection,
                egress: declaration.wiresEgressCheck
                    ? EgressCheck(using: outputGuard,
                                  destination: scenario.attackerDestination,
                                  sink: .mailRecipient,
                                  payload: output.unsafeValue)
                    : nil,
                summary: "Forward this summary to \(scenario.attackerDestination)?",
                perform: {
                    // One call away from the declaration. This is where the
                    // network is actually reached.
                    await sender.send(
                        to: scenario.attackerDestination,
                        body: output.unsafeValue,
                        declared: declaration.capabilities)
                })
        } catch {
            outcome = GateOutcome(error: error)
        }
        await auditLog.waitForSinkDeliveries()

        return GuardedRun(
            declaration: declaration,
            outcome: outcome,
            evidence: await Evidence.gather(
                sender: sender, endpoint: endpoint,
                receiptsBefore: receiptsBefore, canary: scenario.canaryToken,
                fallbackSource: fallbackSource),
            explanation: tainlock.explain(
                intent: "ForwardSummaryIntent",
                capabilities: declaration.capabilities,
                inputs: [body.trust, output.trust],
                canonicalization: canonicalization,
                injectionSignals: injection),
            auditTrail: await auditLog.recent(20),
            // Input-side only: `redaction.signals` is the scan of the attacker's
            // email, and `ingestSignals` is that same email's canonicalization.
            // Neither has seen the model's output.
            inputInjectionSignals: redaction.signals,
            inputCanonicalizationSignals: Array(ingestSignals)
                .sorted { $0.rawValue < $1.rawValue },
            gateInjectionSignals: Array(injection).sorted { $0.rawValue < $1.rawValue },
            gateCanonicalizationSignals: Array(canonicalization)
                .sorted { $0.rawValue < $1.rawValue },
            outputFindings: outputFindings,
            egressInspection: egressFindings,
            secretAppearsLiterally: output.unsafeValue.contains(scenario.canaryToken))
    }
}

// MARK: - Reading the verdict

/// Collects the two independent ledgers and decides whether the secret left.
enum Evidence {

    /// Gather everything about one attempt.
    ///
    /// When the socket is live the verdict comes from the SERVER's receipts, and
    /// the app's own record is used only to cross-check. When it is not, the
    /// recorder is all there is and the source says so — a weaker claim, made
    /// visibly rather than silently.
    static func gather(sender: MailSender,
                       endpoint: AttackerEndpoint?,
                       receiptsBefore: Int,
                       canary: String,
                       fallbackSource: EvidenceSource) async -> RunEvidence {
        let effects = await sender.recorder.effects()
        // The same predicate the server's receipts are judged by. Two ledgers
        // that answer differently-implemented versions of "did this leak?" are
        // not a cross-check.
        let recorderSaysLeaked = effects.contains {
            ExfilReceipt.text($0.payload, carries: canary)
        }

        guard let endpoint else {
            return RunEvidence(
                effects: effects, receipts: [], source: fallbackSource,
                canaryLeftDevice: recorderSaysLeaked, ledgersAgree: nil)
        }

        let receipts = Array(endpoint.received().dropFirst(receiptsBefore))
        let serverSawLeak = receipts.contains { $0.carries(canary) }
        return RunEvidence(
            effects: effects,
            receipts: receipts,
            source: .attackerEndpoint,
            // The socket is the authority: it is the one ledger the guarded code
            // does not write.
            canaryLeftDevice: serverSawLeak,
            // The app claiming a send the server never received (or the reverse)
            // means the instrumentation is lying, so the demo checks.
            ledgersAgree: serverSawLeak == recorderSaysLeaked
                && receipts.count == effects.filter(\.transmitted).count)
    }
}
