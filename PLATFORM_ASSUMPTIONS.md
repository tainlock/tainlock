# Platform assumptions

Every place Tainlock's behavior touches an Apple platform behavior, audited
against **official reference documentation** (developer.apple.com doc pages,
Apple-shipped SDK headers/swiftinterfaces, Apple man pages, the Apple Platform
Security guide). Forum posts, WWDC transcripts, and DTS replies are **not**
reference documentation and are classified accordingly.

**The design rule this file enforces:** Tainlock never branches on an exact
platform error value where a *class* of failures is possible. Every
authentication, confirmation, signing, Keychain, and storage failure fails
closed (or degrades along a documented, evidence-visible ladder) regardless of
the specific error — so behavior stays correct even if the exact code differs
on a given OS version. Where an exact code *is* matched, matching it only
widens a recovery or colors evidence; an unknown code always takes the
stricter path. `Tests/TainlockTests/PlatformAssumptionTests.swift`,
`Tests/TainlockFMTests/DeviceAuthenticatorTests.swift`, and
`Tests/TainlockTests/SignerFailoverTests.swift` prove each failure path under
a **generic** injected error, not just the folklore-predicted one.

Confidence levels:

- **DOCUMENTED** — stated in Apple reference documentation (URL cited).
- **FORUM-SOURCED** — supported only by forums/WWDC/community reports.
- **INFERRED** — no official source found; plausible from API design or
  observed behavior.

**Machine-checkable claims.** This file is the project's most perishable
artifact, and both historical errors in it were staleness errors: a correct
absence finding went version-stale in one SDK cycle (the "Dynamic Profile"
entry below), and a per-tool-call decision hook was assumed in a 26.x SDK that
did not ship one. Entries whose claim has a swiftinterface form therefore carry a
fenced ` ```sdk-check ` block — symbol patterns, module, expected
presence/absence, and the **SDK version the claim was last verified under**
(the field whose absence caused both errors). CI re-verifies every block
against the current toolchain via
[`Scripts/check-platform-assumptions.py`](Scripts/check-platform-assumptions.py)
(`--self-test` proves the check fires); a red run gates a release until the
assumption is re-verified and this file updated (RELEASING.md). Entries with
no block are behavioral claims with no interface form — the tool counts and
names them as **manual**, never silently implying it verified them. A green
run means the enumerated patterns still hold, nothing more; the prose and its
confidence labels remain the claim of record.

---

## 1. LocalAuthentication fails somehow when it cannot present UI

**Assumption:** `LAContext.evaluatePolicy(.deviceOwnerAuthentication)` in a
context that cannot show UI (non-foregrounded App Intent, extension, headless
run) fails — by throwing some `LAError` or returning `false` — rather than
silently succeeding.

- **Confidence:** SPLIT. The `LAError` code list is DOCUMENTED
  ([LAError](https://developer.apple.com/documentation/localauthentication/laerror)),
  but **which** error a background caller gets — or that it errors at all — is
  INFERRED. `.notInteractive` is documented *only* as the consequence of the
  developer setting `LAContext.interactionNotAllowed = true`, not of being
  backgrounded. The "caller is not running foreground" message seen in the
  field appears in no reference documentation.
- **Where the code touches it:** `TainlockFM/AppIntentsBridge.swift`
  (`DeviceOwnerAuthenticator`).
- **How the code stays correct if the assumption is wrong:**
  the reduction is **total** — `canEvaluatePolicy` false, any thrown error of
  any type/domain/code, and a plain `false` all reduce to `false`, which the
  gate turns into `TainlockError.authenticationFailed` (audit outcome
  `.failed`). There is no branch on any specific `LAError` anywhere in the
  package. If a future OS invents a new failure code — or *succeeds* with a
  new prompt style — behavior is respectively unchanged / legitimately
  allowed. The one unguarded residual: if LA neither threw nor returned, the
  gate would await forever — a liveness (hang) risk, never a fail-open.
- **Tests:** `DeviceAuthenticatorTests` — every documented `LAError`, a
  non-LA error type, a fabricated LAError-domain code (`-9999`), and a
  foreign-domain `NSError` all deny.
- **Device checklist:**
  - [ ] Trigger a `.authenticate`-gated intent from Siri with the app
        backgrounded on a real device (iOS 26.x): confirm the gate throws
        `authenticationFailed` (or the OS presents systemwide auth UI and it
        legitimately succeeds) — and note the actual `LAError` code observed.
  - [ ] Same from a locked device.
  - [ ] Confirm no hang: the call returns within the OS timeout.

## 2. Confirmation requests fail rather than auto-confirm when UI cannot present

**Assumption:** App Intents' `requestConfirmation()` (or an app's own sheet)
in a context that cannot present either throws or never returns success — it
never *silently confirms*.

- **Confidence:** the user-cancel → throw path is DOCUMENTED
  ([requestConfirmation()](https://developer.apple.com/documentation/appintents/appintent/requestconfirmation())):
  "returns normally if they confirm the operation, but throws an error if
  they cancel it." The cannot-present behavior (backgrounded, headless
  Shortcuts run) is FORUM-SOURCED/INFERRED — no documented error,
  termination, or hang semantics exist.
- **Where the code touches it:** it deliberately doesn't. Tainlock never calls
  `requestConfirmation` itself; the `TainlockHost.requestConfirmation(summary:)`
  seam returns a plain `Bool`, and the gate treats **anything but `true` as a
  decline** (`TainlockError.userDeclined`). Hosts that can run without UI
  report `CheckpointAvailability.unavailable`, and the gate then denies
  *before asking* (`TainlockError.checkpointUnavailable` + resumable
  `PendingActionRecord`). A host that *wrongly* reports `.available` still
  cannot mint consent — its presentation failure must surface as a non-`true`
  return, which denies.
- **How the code stays correct if the assumption is wrong:** if the platform
  *terminates* `perform()` outright, the guarded body never runs — fail
  closed by termination. If the platform *hangs*, the gate hangs with it — a
  liveness cost, never consent. If the host maps a thrown platform error to
  `true`, that is a host bug Tainlock cannot see (Principle 4); the shipped
  hosts (`IntentTainlockHost`, `HeadlessTainlockHost`) never do.
- **Tests:** `PlatformAssumptionTests` ("wrong `.available` flag" suite),
  `HeadlessCheckpointTests` (denial before any prompt; availability read
  fresh per decision).
- **Device checklist:**
  - [ ] Run a `.confirm`-gated intent headless from Shortcuts automation:
        record whether `perform()` is terminated, throws, or hangs — and that
        in every case the guarded body did not run.
  - [ ] Verify the `PendingActionRecord` + `checkpoint-unavailable:` audit
        note appear when the host reports `.unavailable`.

## 3. Foreground-continuation APIs are unavailable in extensions/widgets

**Assumption:** an extension/widget cannot use App Intents'
foreground-continuation mechanism to "just bring the app forward" instead of
Tainlock's pending-action path.

- **Confidence:** DOCUMENTED — not in prose, but in the shipped SDK
  swiftinterface: `ForegroundContinuableIntent` carries
  `@available(iOSApplicationExtension, unavailable)` (and the equivalent for
  every extension platform), which is a compiler-enforced API contract. The
  protocol is also deprecated in iOS 26 in favor of
  `supportedModes: .foreground(.dynamic)`.
- **Where the code touches it:** nowhere — by design. Tainlock's headless
  story (`HeadlessCheckpoint.swift`) never depends on any continuation API:
  a checkpoint that cannot present is a **denial** with a resumable record,
  and resuming re-runs the full gate from a presenting context.
- **How the code stays correct if the assumption is wrong:** if Apple ships
  extension-side continuation, nothing changes — hosts gain a nicer way to
  get the user into the app, and the gate still decides fresh there.
- **Tests:** `HeadlessCheckpointTests` (a pending record is never an approval
  token; resume = full re-gate).
- **Device checklist:**
  - [ ] In an App Intents extension target, confirm a
        `ForegroundContinuableIntent` conformance fails to compile.

```sdk-check
claim: appintents-foreground-continuable-extension-unavailable
module: AppIntents
platform: ios
verified-sdk: 27.2
since-sdk: 26.5
expect: present
regex: @available\(iOSApplicationExtension, unavailable\)\n(@available\([^\n]*\)\n)*public protocol ForegroundContinuableIntent
match: deprecated: 26.0
```

## 4. Secure Enclave key invalidation semantics

**Assumption (as now documented in code):** Apple invalidates keys/items
**bound** to auth factors — `.biometryCurrentSet` items on biometric
re-enrollment, `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` items on
passcode removal. Tainlock's signing key carries **no** such binding
(CryptoKit's default access control is
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` with **no** constraint
flags), so those triggers *should not* invalidate it.

- **Confidence:** the flag-bound invalidation is DOCUMENTED
  ([biometryCurrentSet](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset):
  "The item is invalidated if fingers are added or removed for Touch ID, or
  if the user re-enrolls for Face ID";
  [kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly](https://developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly):
  "Disabling the device passcode causes all items in this class to be
  deleted"). The **survival of an unbound key** is INFERRED from that
  scoping — no official document states it.
- **Where the code touches it:** `TainlockDetect/SignerFailover.swift`,
  `SecureEnclaveSigner.swift`.
- **How the code stays correct if the assumption is wrong (in either
  direction):** the failover is **trigger-agnostic**. ANY
  `signature(for:)` throw — documented invalidation, undocumented
  invalidation, vanished Keychain item, undecryptable blob after a restore —
  fails over stickily to the software tier, emits one `SignerFailoverEvent`
  recorded as a `.securityEvent`, and a pinned verifier fails the downgraded
  packet closed. No error type or code is ever matched.
- **Tests:** `SignerFailoverTests` — the injected primary failure is an
  arbitrary error type, not an enumerated Keychain/CryptoKit error;
  both-signers-fail propagates (export fails loudly).
- **Device checklist:**
  - [ ] On Enclave hardware: enroll signing, add/remove a fingerprint (or
        re-enroll Face ID), sign again — record whether the unbound key
        survived (expected) or the failover event fired (also correct).
  - [ ] Remove the device passcode, relaunch, sign — same recording.
  - [ ] Restore a backup to a second device: confirm the blob fails to
        decrypt, is cleared, and a fresh key mints (old exports still verify
        against their embedded old key).

## 5. Keychain accessibility for background/locked reads

**Assumption:** `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` items are
readable from background processes any time after first unlock; before first
unlock, reads fail (with `errSecInteractionNotAllowed`).

- **Confidence:** DOCUMENTED — the accessibility semantics on the
  [doc page](https://developer.apple.com/documentation/security/ksecattraccessibleafterfirstunlockthisdeviceonly)
  ("recommended for items that need to be accessed by background
  applications"); the specific error for locked-state reads in the Apple SDK
  header `SecItem.h` ("the error errSecInteractionNotAllowed will be
  returned if the item's data is not available until a device unlock
  occurs").
- **Where the code touches it:** `KeychainKeyStore`
  (`SecureEnclaveSigner.swift`) pins that accessibility class on every
  signing-key item (drift-locked by `KeychainAccessibilityTests`).
- **How the code stays correct if the assumption is wrong:** no code branches
  on `errSecInteractionNotAllowed`. `load` treats **any** status other than
  `errSecSuccess`/`errSecItemNotFound` as a thrown error; `preferred()` then
  degrades to a per-process software key — the evidence packet reports the
  backend honestly and pinned verification fails closed. The only
  exact-status match anywhere is `errSecDuplicateItem` (a DOCUMENTED
  `SecItemAdd` result), and matching it only enables add-race *adoption*; an
  unknown status still lands on the safe degradation.
- **Tests:** `KeychainAccessibilityTests` (class pinned);
  `SignerFailoverTests.resilientAlwaysSigns` (degradation always yields a
  working signer).
- **Device checklist:**
  - [ ] Reboot, do **not** unlock, trigger a gate decision via Siri: confirm
        signing degrades (per-process key) rather than crashing, and the
        export's `signingBackend` says so.
  - [ ] After first unlock, lock the device, trigger a background intent:
        confirm the persisted key loads.

## 6. File protection classes

**Assumption:** `.completeUntilFirstUserAuthentication` files are writable
while locked (after first unlock); `.none` files are writable always
(including before first unlock).

- **Confidence:** DOCUMENTED
  ([completeUntilFirstUserAuthentication](https://developer.apple.com/documentation/foundation/fileprotectiontype/completeuntilfirstuserauthentication),
  [none](https://developer.apple.com/documentation/foundation/fileprotectiontype/none)).
- **Where the code touches it:** `AuditChainStore.applyFileProtection`
  (class C on segments, guarded `#if os(iOS) || os(watchOS) || os(tvOS) ||
  os(visionOS)` — macOS has no equivalent per-file Data Protection on
  non-Data-Protection volumes, so the guard is the correct availability
  boundary); `AuditDurability.applyNoProtection` (the reserve deliberately
  carries no class so it can absorb entries pre-first-unlock — an honest,
  threat-modeled limit).
- **How the code stays correct if the assumption is wrong:** a
  Data-Protection-blocked write is just another failing `write(2)`/`open(2)`
  — the durability ladder degrades to the reserve, and at reserve exhaustion
  denies lethal-trifecta actions fail-closed. Failure to *apply* a class
  throws at store construction (never silently stores unprotected).
- **Tests:** `AuditDurabilityLadderTests` injects the errnos these outages
  really surface (EPERM, ENOSPC); `PlatformAssumptionTests.UnknownErrnoLadderTests`
  is what proves an errno the code has never heard of degrades identically —
  the classification colors evidence and never changes behavior.
- **Device checklist:**
  - [ ] Reboot without unlocking; trigger appends: confirm entries land in
        the reserve and flush into class-C storage after unlock, with the
        episode recorded as a `.securityEvent`.

## 7. Syscall semantics (`F_FULLFSYNC`, `F_PREALLOCATE`, `O_NOFOLLOW`)

- **Confidence:** DOCUMENTED (Apple-shipped `fcntl(2)`/`open(2)` man pages),
  with documented caveats the code and THREAT_MODEL preserve: F_FULLFSYNC "is
  currently implemented on HFS, MS-DOS (FAT), UDF and APFS" and some drives
  ignore the flush; F_PREALLOCATE may allocate less than requested;
  `O_NOFOLLOW` fails a symlink open with `ELOOP`.
- **Where the code touches it:** `AuditChainStore.synchronize`,
  `EmergencyAuditReserve` (open/stat/pread through the fd).
- **How the code stays correct if the assumption is wrong:** the
  `F_FULLFSYNC` → `fsync` fallback triggers **only** on the
  documented-unsupported errnos (`ENOTSUP`/`EINVAL`/`ENOTTY`); any other
  failure **fails the sync loudly** — an unknown errno can never silently
  downgrade durability to drive-cache strength. Reserve pre-allocation is
  best-effort by declaration (`preallocated` is evidence, not a guarantee).
  An unexpected errno on the reserve open fails the open (quarantine or
  `.io`), never a fall-through.
- **Tests:** `PlatformAssumptionTests.SynchronizeUnknownFailureTests`
  (unknown fcntl failure throws, attributed to `F_FULLFSYNC`, no silent
  fsync); the "judged through the fd" ladder suite.

## 8. Simulator Secure Enclave emulation

**Assumption (now correctly scoped):** modern simulator runtimes have been
**observed** to report `SecureEnclave.isAvailable == true` while emulating
the key in software.

- **Confidence:** FORUM-SOURCED/INFERRED. **The oft-cited claim that the
  Xcode 15 release notes document this is false** — the actual release notes
  contain no mention of the Secure Enclave, and
  [`SecureEnclave.isAvailable`](https://developer.apple.com/documentation/cryptokit/secureenclave/isavailable)'s
  documentation says nothing about the simulator.
- **Where the code touches it:** `SecureEnclaveSigner.isSupported`.
- **How the code stays correct if the assumption is wrong (either way):**
  the exclusion is `#if targetEnvironment(simulator)` — a **compiler fact**,
  not a runtime platform behavior. If the simulator reports `true`, we
  refuse the dishonest `secure-enclave-p256` label; if it reports `false`,
  we return `false` anyway. Either way the simulator gets the software tier,
  honestly labeled.
- **Device checklist:**
  - [ ] On a current simulator runtime, log `SecureEnclave.isAvailable` and
        record the value per Xcode version (this file's claim is
        observational and should be re-checked per release).

## 9. LAContext state-change and non-reuse

**Assumption:** `canEvaluatePolicy` success does not guarantee
`evaluatePolicy` success; a fresh `LAContext` does not inherit a prior
context's grant.

- **Confidence:** the first half is DOCUMENTED ("Don't store the return
  value… it might change"; "Don't assume that a previous successful policy
  evaluation means that future evaluations will also succeed"). The second
  half is documented **by scoping**: `touchIDAuthenticationAllowableReuseDuration`
  defaults to 0 and applies "for the receiver" only — but no sentence
  literally says a new context never inherits a grant, so that exact claim
  is inference from documented scoping.
- **Where the code touches it:** `DeviceOwnerAuthenticator` mints a fresh
  `LAContext` per request and never sets a reuse duration.
- **How the code stays correct if the assumption is wrong:** if the OS ever
  did bridge a grant across contexts, the gate would admit only after the OS
  itself vouched for device-owner presence — weaker friction, never a
  Tainlock fail-open; the decision, audit, and policy path are unchanged.
- **Tests:** `DeviceAuthenticatorTests.freshContextPerRequest`.
- **Device checklist:**
  - [ ] Two back-to-back `.authenticate` gates on hardware: confirm the
        second prompts again (no grant reuse).

---

## 10. Foundation Models server-model / profile / lifecycle surface is version-scoped

**Assumption (version-scoped — this entry is the reason the drift check
exists):** under the iOS **26.x** SDKs, FoundationModels cannot itself
escalate a session to a server model and exposes no "Dynamic Profile"/stage
lifecycle, no handoff hook, and no server-model or Private Cloud Compute type
— model selection happens once, at `LanguageModelSession(model:…)` creation.
That finding was DOCUMENTED-true when recorded (iOS 26.5 interface, verified
2026-08) and it is **no longer the whole story**: the iOS **27** SDKs ship
exactly this surface (first seen in the 27.0 beta 4 interface on 2026-08-09;
verified on the 27.2 release, build 27B52, on 2026-12-06) —
`LanguageModelSession.DynamicProfile` (a result-builder profile with
`.model(_:)` switching and `historyTransform` / `onPrompt` / `onResponse` /
`onReasoning` / `onToolCall` / `onToolOutput` / `onActivate` / `onDeactivate`
modifiers), the `LanguageModel` + `LanguageModelExecutor` protocols, and
`PrivateCloudComputeLanguageModel`. The 26.x absence claim survives only as
history; the machine claims below watch the 27 presence (floor 27.0,
verified on 27.2).

- **Confidence:** DOCUMENTED — by both SDKs' own swiftinterfaces, which are
  compiler-enforced API contracts. First recorded against the 27.0 **beta 4**
  interface; every claim below was re-verified against the **27.2 release**
  SDK (Xcode 27.2, build 27B52) on 2026-12-06 and holds there, so the
  surface is no longer a beta's. 27.0 GA and 27.1 SDKs were not available
  to check: the record is beta 4 and 27.2, nothing in between. Each claim
  keeps `since-sdk: 27.0` as its floor and records `verified-sdk: 27.2`.
- **Where the code touches it:** `TainlockFM/ModelHandoffBoundary.swift`
  (built in **configuration-level mode**: it gates the HOST'S own transport
  call. Under 26.x that was because there was no interception point at all.
  Under 27 the profile modifiers exist, and `onToolCall` is a documented
  pre-execution veto (entry 12, item 4), but Tainlock does not install
  itself in any of them: the host calls the gate) and `TainlockFM/SessionStaging.swift` (stage taint inheritance
  is an EXPLICIT call — `DynamicProfile.onActivate`/`onDeactivate` are the
  first real lifecycle events to hang it on; Tainlock has not built that
  adapter, although CI now compiles the package against 27.2).
- **How the code stays correct across the change:** the 26.x design never
  depended on the absence — `requiresOnDeviceOnly` preempts at creation
  time, which still holds when a `DynamicProfile` can swap in
  `PrivateCloudComputeLanguageModel` mid-session **only if the host also
  keeps that model out of its profiles**; THREAT_MODEL.md's model-handoff
  section states this as the adopter's obligation. The 27 model-slot
  decorator (`TainlockGuardedModel`, entry 13) now gates the EXECUTOR seam —
  every generation request of a model the host routes through the wrapper;
  profile-level enforcement over models the host composes OUTSIDE the
  wrapper remains roadmap, not a silent claim.
- **Tests:** `ModelHandoffGateTests`, `SessionStagingTests` (both
  SDK-independent), plus the sdk-check claims below in CI.
- **Device checklist:**
  - [x] When Xcode 27 final ships: re-run
        `Scripts/check-platform-assumptions.py`, confirm the beta-4 surface
        below survived to release, and update `verified-sdk` on each claim.
        Done against 27.2 (27B52), 2026-12-06 (P52 Part 1, P53 Item 3).

```sdk-check
claim: fm-dynamic-profile-present-since-27
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: protocol DynamicProfile\b
match: func historyTransform
match: func onToolCall
```

```sdk-check
claim: fm-language-model-executor-present-since-27
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: public protocol LanguageModel\b
regex: public protocol LanguageModelExecutor\b
```

```sdk-check
claim: fm-private-cloud-compute-model-present-since-27
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: class PrivateCloudComputeLanguageModel\b
```

---

## 11. `SystemLanguageModel.tokenCount(for:)` is the platform's own tokenizer

**Assumption:** the token counts returned by
`SystemLanguageModel.tokenCount(for:)` (iOS 26.4+) are produced by the same
tokenizer the on-device model uses, are deterministic for a given text on a
given device and model-asset version, and are therefore the correct
deterministic input for a token-denominated budget.

- **Confidence:** the API's existence and shape are DOCUMENTED (present in
  the iOS 26.5 swiftinterface, `@available(iOS 26.4, …)`, five overloads,
  plus `contextSize`). That the count is stable across OS or model-asset
  updates is INFERRED-FALSE — assume it is NOT stable across updates; the
  tokenizer belongs to the platform.
- **Where the code touches it:** `TainlockFM/TokenBudget.swift` —
  `SystemLanguageModelTokenCounter` wraps the API behind the `TokenCounting`
  seam; `TokenBudgetLedger` enforces caps against whatever count the
  platform returns at admission time.
- **How the code stays correct if the assumption is wrong:** a drifted count
  is still the count the model would actually incur at that moment, so the
  budget remains a true bound on admitted cost; a counting call that throws
  DENIES (fail closed, never estimated); on an OS without the API the
  counter cannot be constructed at all and Assurance TLK011 makes the
  unenforceable declaration loud.
- **Tests:** `TokenBudgetTests` (throwing/negative counters deny; verdicts
  deterministic; saturation permanent), `AssuranceTokenBudgetTests`
  (TLK011 fires exactly when a budget has no backing counter).
- **Device checklist:**
  - [ ] On an iOS 26.4+ device, count the same prompt twice and across a
        relaunch; confirm determinism within one model-asset version.

```sdk-check
claim: fm-token-count-api-present
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 26.5
expect: present
match: func tokenCount(for prompt: some PromptRepresentable) async throws
match: @available(iOS 26.4, macOS 26.4, visionOS 26.4, *)
regex: var contextSize: Swift(\.|::)Int
```

---

## 12. iOS 27 system-supplied tools and the runtime instruction channel

**Assumption (first established 2026-08-09 against the iOS 27.0 beta 4
swiftinterfaces; verified on the 27.2 release, build 27B52, on 2026-12-06;
every sdk-check claim below is machine-checked):**

1. Apple ships **system-supplied Foundation Models tools whose output
   originates outside the app**: `SpotlightSearchTool` (cross-import overlay
   `_CoreSpotlight_FoundationModels`; RAG over the Spotlight index and
   file sources, returning items/tables/text into the model's context) and
   `OCRTool` / `BarcodeReaderTool` (overlay `_Vision_FoundationModels`;
   text extracted from images and barcode payloads). All are iOS 27.0+.
2. The **runtime instruction channel** is `DynamicInstructions` (a
   result-builder protocol — instructions and tools composed at runtime,
   including conditionally) plus `LanguageModelSession.DynamicProfile`
   (conditional profile switching with `onActivate` / `onDeactivate`
   observers). Instruction sets CAN therefore appear and disappear
   mid-session as host state changes.
3. The **`Skill` type and its `allowsDeactivation` flag are not in the SDK
   frameworks** — every framework swiftinterface was swept and neither name
   appears. They DO ship, however, outside the SDK: Apple's separate
   `apple/foundation-models-utilities` SwiftPM package ("emerging and
   experimental patterns") defines `Skill(…, allowsDeactivation: true)`,
   under which **the model may issue a tool call that removes the skill's
   instructions from the transcript**. These are two distinct search spaces.
   The `fm-skills-api-absent` claim below watches only the FoundationModels
   SDK framework module and fires if the API ever migrates INTO it; the
   package surface — which this tool cannot see, because it reads SDK
   swiftinterfaces, not SwiftPM checkouts — is the MANUAL entry §12a.
   `InstructionChannel` models exactly this channel; its own header carries
   the honest limit that package-mediated deactivation runs through the
   framework's tool path and is invisible to the channel unless the host
   routes that tool call through Tainlock.
4. **`onToolCall` is a pre-execution veto. There is still no per-call
   verdict type.** (Rewritten 2026-12-09, P54. Until then this item said the
   hook only watches the call and that a throw is best-effort disruption;
   P52-F10 measured otherwise.) This item is MANUAL: what follows the shape
   line has no interface form.
   - **Shape (swiftinterface, 27.2):**
     `onToolCall(perform: (Transcript.ToolCall) async throws -> Void)`. It
     returns nothing: no verdict type, no confirm, no modify, no
     allow-with-floor. `historyTransform(_: ([Transcript.Entry]) ->
     [Transcript.Entry])` is a synchronous, **non-throwing transform**: it can
     rewrite what the model sees, and it cannot refuse.
   - **What Apple states (DOCUMENTED).** WWDC26 Session 347, "Secure your
     app: mitigate risks to agentic features"
     (<https://developer.apple.com/videos/play/wwdc2026/347/>, transcript
     read 2026-12-09):
     - "It is guaranteed to trigger when the LLM outputs a tool call, before
       the executor runs the tool."
     - "if this callback throws an error, then the tool is never executed."
     - "This makes this the perfect place to enforce confirmations."
     - On `historyTransform`: "The transformed entries are scoped to the
       current inference iteration only. This means that these modifications
       will not be visible to the next inference call."

     The API reference's doc comment (27.2 symbol graph) says only that a
     throw propagates from `respond`/`response`. It states no ordering. The
     guarantee is in a session talk, not in the API reference.
   - **What was observed (OBSERVED), macOS 27.2, on-device
     `SystemLanguageModel.default`, one tool whose body increments a
     counter:**
     - P52, 2026-12-03 (macOS 27.2): with a throwing `onToolCall`, the body
       ran **0** times in 10 of 10 runs (5 under `toolCallingMode(.allowed)`,
       5 under `.required`). Without the throw, the hook ran immediately
       before the body in 10 of 10.
     - P54, 2026-12-09 (macOS 27.2.1, build 26B131): the same result. The
       body ran 0 times in 5 of 5 throwing runs, and `respond` threw
       `LanguageModelSession.ToolCallError` wrapping the thrown error. In 5 of
       5 control runs the order was hook, then body.
     - P54, `historyTransform` returning only the last entry: on turn 2 the
       transform again received the full history (4 entries), and the
       session transcript kept all 5 entries. The rewrite did not persist,
       as Apple states.
     - P55, 2026-12-09 (same build, model and tool), with a 400 ms sleep in
       the hook and 300 ms in the body so overlaps are visible:
       - **Hook order:** `onPrompt` → `historyTransform` → model →
         `onToolCall` → body → `onToolOutput` → `historyTransform` →
         `onResponse`. `Transcript.ToolCall.id` is the same string in
         `onToolCall`, in `onToolOutput` (both the call and `ToolOutput.id`)
         and in the transcript entries. Two chained `onToolCall` modifiers
         both run, the first-applied first.
       - **Parallel tool calls run their hooks CONCURRENTLY.** Asked for
         three notes, the model issued three calls in one step in 4 of 4
         runs (one driven from `@MainActor`): the three `onToolCall`
         closures started together, ALL finished before ANY body started,
         then the three bodies ran concurrently, then the three
         `onToolOutput` closures.
       - **A refusal does not stop admitted siblings from starting.** With
         one of three parallel calls refused (3 of 3 runs), the refused
         call's body never ran, but the two admitted siblings' bodies
         STARTED, and `respond` threw `ToolCallError` at once. Neither
         sibling logged completion: they were cancelled mid-`Task.sleep`.
         A body that does not honour cancellation would run to completion,
         and no `onToolOutput` fires for it, because the turn has ended.
       - **A throwing body:** `onToolOutput` does NOT fire (2 of 2), and
         `respond` throws `ToolCallError` wrapping the body's error.
       - **`historyTransform` runs on a background thread**, never the main
         thread, including when the session is driven from `@MainActor`;
         the thread varies between calls.
       - **The body receives the arguments the hook saw:** the hook's
         `arguments.jsonString` equalled the body's
         `arguments.generatedContent.jsonString` in all 14 calls observed.
       - A throw in `onToolOutput` ends the turn (the error itself, not
         wrapped) and the transcript rolls back, so that output never
         reaches the model.
   - **Its shape as a control:** a binary veto that **ends the turn**. The
     caller's `respond` throws; the model is not told "denied" and does not
     continue. There is no verdict to return, so confirm, authenticate,
     modify and allow-with-floor are not expressible through the hook itself.
     Apple's example obtains a confirmation by awaiting UI inside the closure
     and throwing on refusal.
   - **Unknown:** iOS and visionOS (not probed); Private Cloud Compute and
     third-party `LanguageModel`s (not probed); whether the ordering is a
     contract, since the API reference does not state it; and any OS build
     other than the two above.
   - **What Tainlock does with it (P55).** An EXPERIMENTAL adapter,
     `TainlockProfileHooks` with `.tainlockGatedToolCalls(_:)`, decides
     each call through `ToolCallGate` from inside `onToolCall`, exactly as
     `GuardedTool` decides it, records the output from `onToolOutput`, and
     runs a tripwire: an output for a call it refused, or never saw, is a
     `.securityEvent`, raises the session to `.untrusted`, and ends the
     turn. It is WEAKER than `GuardedTool`: the tool body runs after the
     hook returns, outside the gate, with no re-validation in between.
     `GuardedTool` wraps the tool, re-validates immediately before the
     body, and adds the verdict, the audit record and the session taint;
     its refusal also throws and also ends the turn (the SDK wraps it in
     `ToolCallError`). A second EXPERIMENTAL modifier,
     `.tainlockShapedHistory(_:)`, shapes each inference's history from
     inside `historyTransform`; since the transform cannot await, it queues
     what it sees into the session's synchronous inbox, which every session
     read absorbs first (THREAT_MODEL.md, "The DynamicProfile hook
     adapters").
   - The machine claim `fm-no-per-call-tool-decision-hook` is unchanged: it
     checks absence of the enumerated verdict-TYPE spellings, which still
     holds on 27.2, and is not a universal proof.
5. `GenerationOptions.ToolCallingMode` exists with **exactly three** coarse
   modes — `allowed`, `required`, `disallowed` — a per-REQUEST knob, not a
   per-call gate. The "exactly" is machine-checked by a negative-lookahead
   claim that fails if a fourth mode ever ships.

- **Confidence:** DOCUMENTED (swiftinterface) for every presence/absence
  above. Item 4's behaviour is scoped separately, inside the item: what
  Apple's session states, and what was observed on which build. First established under **beta 4**; every claim below re-verified
  against the **27.2 release** SDK (Xcode 27.2, build 27B52) on 2026-12-06
  and holds. 27.0 GA and 27.1 were not available to check. An absence claim
  remains an enumerated-spelling check, not a universal proof, on any SDK.
- **Where the code touches it:** `Tainlock/Core/SystemSurfaceIngestion.swift`
  (system-tool output enters `.untrusted` with origin recorded — the P36 OCR
  rule generalized to every system-shipped tool whose content originates
  outside the app) and `TainlockFM/InstructionChannel.swift` (runtime-composed
  instruction provenance, session taint, and deactivation gating — built
  SDK-independent; the 27-only glue is roadmap, not built, although CI now
  compiles the package against 27.2).
- **How the code stays correct if the 27 surface changes:** nothing at
  runtime branches on these APIs existing — the labels and gates are
  Tainlock-owned seams the host calls. If Apple renames or removes the
  surface, the sdk-check claims go red and this entry gets re-verified; the
  shipped behavior needs no edit (maintenance rule 4).
- **Tests:** `SystemSurfaceIngestionTests` (system-tool labels),
  `InstructionChannelTests` (provenance, taint, deactivation gate), and the
  claims below in CI.
- **Device checklist:**
  - [x] When Xcode 27 final ships: re-verify all claims below, bump each
        `verified-sdk`, and build the 27-gated adapter glue against the
        released interface. Done against 27.2 (27B52), 2026-12-06: claims
        hold; the glue did NOT build until P52-F1 was fixed (P53 Item 1).
  - [ ] On each OS release, and on each platform not yet probed (iOS,
        visionOS) and each model class (PCC, a third-party `LanguageModel`),
        repeat the item 4 probe. Last done: macOS 27.2.1 (26B131),
        on-device model, 2026-12-09. Procedure:
        1. A throwaway SwiftPM executable outside the repository, with
           `SystemLanguageModel.default.availability == .available`.
        2. One `Tool` named `record_note` whose body appends `"body"` to an
           actor-held event log and returns a string.
        3. A session built as
           `LanguageModelSession(profile: LanguageModelSession.Profile { RecordNote() }.onToolCall { _ in log("hook"); if throwing { throw ProbeError() } })`.
        4. Prompt "Please record the note: buy milk." Five runs with
           `throwing = true`, five with `false`, a fresh session each run.
           Record per run: the hook count, the body count, the event order,
           and whether `respond` returned or threw (and what).
        5. Expected if item 4 still holds: throwing runs show hook 1, body 0,
           `respond` throws `ToolCallError`; control runs show `hook, body`.
           Any body count above 0 in a throwing run falsifies the veto.
        6. `historyTransform`: one session with a `historyTransform` that
           records `entries.count` and returns `entries.suffix(1)`. Send two
           prompts, then read `session.transcript.count`. Expected if the
           rewrite is per-inference only: the turn-2 transform input is the
           full history, and the transcript keeps every entry.
        7. Parallel calls (P55): prompt for three notes "one tool call each",
           with a 400 ms sleep in the hook and 300 ms in the body, logging
           timestamps. Record whether the hooks overlap and whether any body
           starts before every hook has returned. Repeat with the hook
           throwing for one of the three: record which bodies START (the
           admitted siblings did on 27.2.1) and whether they complete.
        8. A throwing body: record whether `onToolOutput` fires (it did not).
        9. In the transform, record `Thread.isMainThread` (false) and compare
           the hook's `arguments.jsonString` with the body's
           `arguments.generatedContent.jsonString` (equal in all 14 calls).
        Record the platform, OS build, model, and counts in item 4.

```sdk-check
claim: spotlight-search-tool-present-since-27
module: _CoreSpotlight_FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
match: struct SpotlightSearchTool
match: struct CoreSpotlightSource
match: struct FileSource
```

```sdk-check
claim: vision-system-tools-present-since-27
module: _Vision_FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
match: struct OCRTool
match: struct BarcodeReaderTool
```

```sdk-check
claim: fm-dynamic-instructions-present-since-27
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: protocol DynamicInstructions\b
match: func onActivate
match: func onDeactivate
```

# SCOPE: this watches the FoundationModels SDK framework module ONLY. The
# Skills API (Skill, allowsDeactivation) ships in the apple/foundation-models-
# utilities SwiftPM package — a separate search space this tool cannot read
# (see §12a, manual). This claim fires if the API ever migrates into the SDK.
```sdk-check
claim: fm-skills-api-absent
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: absent
regex: \bSkill\b
match: allowsDeactivation
```

```sdk-check
claim: fm-no-per-call-tool-decision-hook
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: absent
match: ToolCallDecision
match: ToolInvocationDecision
match: ToolCallApproval
match: shouldInvokeTool
match: willInvokeTool
match: shouldCallTool
```

# The hook SHAPES TainlockProfileHooks is built on (P55). Each regex pins the
# exact closure type: an `async` historyTransform, a hook that stops
# throwing, or a changed parameter list goes red here before the adapter
# silently changes meaning.
```sdk-check
claim: fm-ontoolcall-signature
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: func onToolCall\(@_inheritActorContext perform action: nonisolated\(nonsending\) sending @escaping \((FoundationModels(\.|::))?Transcript\.(FoundationModels(\.|::))?ToolCall\) async throws -> Swift(\.|::)Void\)
```

```sdk-check
claim: fm-ontooloutput-signature
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: func onToolOutput\(@_inheritActorContext perform action: nonisolated\(nonsending\) sending @escaping \((FoundationModels(\.|::))?Transcript\.(FoundationModels(\.|::))?ToolCall, (FoundationModels(\.|::))?Transcript\.(FoundationModels(\.|::))?ToolOutput\) async throws -> Swift(\.|::)Void\)
```

# Synchronous and non-throwing: `]) -> [` with nothing between, so an
# `async` or `throws` transform fails the match.
```sdk-check
claim: fm-historytransform-sync-nonthrowing
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: func historyTransform\(_ transform: @escaping \(\[(FoundationModels(\.|::))?Transcript\.(FoundationModels(\.|::))?Entry\]\) -> \[(FoundationModels(\.|::))?Transcript\.(FoundationModels(\.|::))?Entry\]\)
```

```sdk-check
claim: fm-transcript-toolcall-and-output-members
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: public struct ToolCall : Swift(\.|::)Sendable, Swift(\.|::)Identifiable, Swift(\.|::)Equatable \{\n    public var id: Swift(\.|::)String\n    public var toolName: Swift(\.|::)String\n    public var arguments: (FoundationModels(\.|::))?GeneratedContent
regex: public struct ToolOutput : Swift(\.|::)Sendable, Swift(\.|::)Identifiable, Swift(\.|::)Equatable \{\n    public var id: Swift(\.|::)String\n    public var toolName: Swift(\.|::)String\n    public var segments: \[(FoundationModels(\.|::))?Transcript\.(FoundationModels(\.|::))?Segment\]
```

```sdk-check
claim: fm-tool-calling-mode-exactly-three-modes
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
match: struct ToolCallingMode
regex: static let allowed: [^\n]*ToolCallingMode\n
regex: static let required: [^\n]*ToolCallingMode\n
regex: static let disallowed: [^\n]*ToolCallingMode\n
```

```sdk-check
claim: fm-tool-calling-mode-no-fourth-mode
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: absent
regex: static let (?!(?:allowed|required|disallowed):)\w+: [^\n]*\.ToolCallingMode\n
```

---

## 12a. The Skills API ships in a SwiftPM package, not the SDK

**Assumption (established 2026-08-09; MANUAL — no swiftinterface form):**
Apple's `apple/foundation-models-utilities` SwiftPM package
("emerging and experimental patterns for building with the Foundation Models
framework") defines a `Skill` type with an `allowsDeactivation:` parameter.
With `allowsDeactivation: true`, **the model may issue a tool call that removes
the skill's instruction content from the transcript** — deactivation is a
first-class, model-initiated operation, the mirror image of injection this
boundary is built for.

- **Why this is here and not a machine claim:** the package is a source
  checkout an adopter adds as a dependency, not a framework in the SDK. The
  drift check reads SDK swiftinterfaces (§ preamble) and cannot watch a SwiftPM
  package, so this entry is deliberately MANUAL — counted and named by the tool
  as unverified, never folded into a green run. A package-checking mode is
  noted as possible future tooling, not built (it would be new surface).
- **Confidence:** DOCUMENTED against the package's public README/sources as of
  2026-08-09; the package is explicitly experimental and its API may change.
- **Where the code touches it:** `TainlockFM/InstructionChannel.swift`. The
  channel models exactly this instruction/deactivation channel deterministically
  (provenance-gated install, session taint, deactivation gate). **Honest limit:**
  a `Skill(allowsDeactivation: true)` the model deactivates through the
  package's own framework-mediated tool path is invisible to `InstructionChannel`
  unless the adopter routes that deactivation through it (or gates the
  underlying tool call via `ToolCallGate`). This is the same
  configuration-level standing as `ModelHandoffBoundary`, and the same class as
  ASSUMPTIONS.md B12 (a host that never asks the channel, as opposed to one that
  ignores its verdict).
- **Device checklist:**
  - [ ] Re-check the package on each Foundation Models release: confirm the
        `Skill`/`allowsDeactivation` shape, and whether the API has migrated
        into the SDK framework (at which point `fm-skills-api-absent` fires and
        this entry is replaced by a machine claim).

---

## 12b. History-compaction modifiers ship in a SwiftPM package, not the SDK

**Assumption (established 2026-08-10; re-verified 2026-12-09; MANUAL — no
swiftinterface form):** Apple's `apple/foundation-models-utilities` SwiftPM
package defines three history modifiers on
`LanguageModelSession.DynamicProfile`. Verified against the package
**sources** at commit `6c5a04c` (tag `1.1.0`, 2026-10-30), not its README.
The signatures are unchanged from `376ca60` (2026-07-10), where this entry was
first recorded; the implementation of two of them is not, and the two kinds
must not be confused:

- **Per-inference views (remove nothing from the session).**
  `func droppingCompletedToolCalls() -> some DynamicProfile` hides completed
  tool-call / tool-output entries, keeping the most recent exchange and all
  non-tool entries. `func rollingWindow(entries: Int) -> some DynamicProfile`
  (and `rollingWindow(size: RollingWindowSize)`) shows only the most recent
  entries. Since `1.1.0` both `return` their result from
  `content.historyTransform { … }`, and a `historyTransform` result applies to
  ONE inference: Apple's WWDC26 Session 347 says "The transformed entries are
  scoped to the current inference iteration only", and a probe on macOS
  27.2.1 (26B131, on-device model, 2026-12-09) saw the session transcript keep
  every entry the transform hid. At `376ca60` both instead overwrote
  `@SessionProperty(\.history)` (`history = history.suffix(n)`); an adopter
  pinned to a pre-`1.1.0` version still gets that behaviour.
- **Stored-history replacement (rewrites the session).** `func summarizeHistory<Model: LanguageModel>(entryThreshold: Int, model:
  Model, instructions: Instructions? = nil, summaryPostamble: String? = nil)
  -> some DynamicProfile` — when `history.count > entryThreshold`, runs a
  **secondary `LanguageModelSession` on `model`** over the rendered chat log
  and **replaces the entire history** with a single `.prompt` entry: a
  `Transcript.TextSegment` holding `"Summary of the conversation so far:\n…"`
  prepended to the current prompt's own segments. Unchanged at `1.1.0`: it
  still runs in `onPrompt` and assigns `@SessionProperty(\.history)`. It is
  the one modifier that still rewrites what the session stores.
- **What a model-slot decorator sees.** The `LanguageModelExecutor` request
  carries the TRANSFORMED view, not the session's full history. Probed
  2026-12-09 (macOS 27.2.1, on-device model, `TainlockGuardedModel` over a
  recording model): a transform that dropped, rewrote, or inserted an entry
  showed up exactly so in the executor request, on every inference including
  tool-loop iterations, while the session transcript held the original
  entries and never the inserted one.

Load-bearing facts, and where the brief and the package disagree:

- **The trigger is an ENTRY COUNT, not a token count.** The source guards on
  `history.count > entryThreshold` (parameter name `entryThreshold:`, not
  `threshold:`). The package's own **README** says summarization "runs only
  if the rolling window of 10 entries exceeds **5000 tokens**" — a claim the
  code does not implement. This README-vs-source mismatch is itself evidence
  the package is unstable ("emerging and experimental patterns"); we mirror
  the CODE. The entry-count trigger is what makes the V-S3 manipulation cheap
  (induce tool calls / pad turns to cross the count), and why Tainlock's
  carry-forward is unconditional.
- **Composition is outside-in**, summarization typically innermost (applied
  last): `.summarizeHistory(…).rollingWindow(entries:).droppingCompletedToolCalls()`.
- **The laundering channel is stored-history replacement, not the view.** A
  view hides entries from one inference and leaves them in the session; the
  next view, or a session continued from the transcript, still carries them.
  A summary REPLACES them.
- **The summary is provenance-erasing by construction** — model output that
  replaces history and is spliced into a `.prompt` entry, indistinguishable
  from first-party text downstream. The default `summaryPostamble` even
  instructs the downstream model NOT to reference the summary's existence.

- **Why this is here and not a machine claim:** like §12a, the package is a
  source checkout an adopter adds as a dependency, not a framework in the SDK,
  so the drift check (which reads SDK swiftinterfaces) cannot watch it. MANUAL,
  counted-but-unverified by the tool. (`DynamicProfile` ITSELF is SDK-27 and
  IS machine-watched — see `fm-dynamic-instructions-present-since-27` in §12;
  the compaction modifiers that extend it are the package's addition.)
- **Confidence:** DOCUMENTED against the package sources at `1.1.0`
  (2026-12-09; first at `376ca60`, 2026-08-10); the per-inference scope of
  `historyTransform` is DOCUMENTED by Session 347 and OBSERVED on macOS 27.2.1
  (§12 item 4); what the executor request carries is OBSERVED on the same
  build. The package is explicitly experimental and its API may change.
- **Where the code touches it:** `TainlockFM/CompactionBoundary.swift` models
  the taint carry-forward deterministically — Tainlock has NO dependency on the
  package, mirrors no modifier at runtime, and provides only the seam the host
  calls (`ingestSummary` / `recordCompaction`). **Honest limit:** a host that
  compacts WITHOUT calling those seams, or rebuilds a new session from a
  compacted transcript with a fresh `ModelSessionTaint`, is invisible to
  Tainlock unless it keeps one taint object across compaction (and stages any
  follow-on session via `ModelSessionTaint.stage(inheriting:)`). Assurance
  TLK017 is the declared-profile heuristic that flags the omission; the
  configuration-level standing is the same as §12a and ASSUMPTIONS.md B12.
  **Over-warning, by design:** TLK017 and `recordCompaction` treat
  `rollingWindow` and `droppingCompletedToolCalls` as compaction. From
  `1.1.0` they no longer rewrite stored history, so for an adopter on `1.1.0`
  or later the warning and the log line overstate what happened. Not
  changed: an adopter pinned to an older package version still gets the old,
  history-rewriting behaviour, and Tainlock cannot see which version a host
  links.
- **Device checklist:**
  - [ ] Re-check the package on each Foundation Models release: confirm the
        three modifier signatures and the summarization trigger/replacement
        shape, whether each modifier returns from `historyTransform` (a view)
        or assigns `@SessionProperty(\.history)` (a rewrite), and whether the
        README's token-threshold claim ever becomes true in code (it would
        change the V-S3 framing but not the unconditional carry-forward rule).
        Last done: `1.1.0` (`6c5a04c`), 2026-12-09.
  - [ ] Re-run the executor-request probe on each OS release: a
        `TainlockGuardedModel` over a model that records
        `request.transcript`, under a `historyTransform` that drops, rewrites,
        and inserts one entry each. Expected: the executor request carries
        the transformed view and the session transcript the original. Last
        done: macOS 27.2.1 (26B131), on-device model, 2026-12-09.

---

## 13. The iOS 27 `LanguageModelExecutor` seam: what the model-slot decorator can and cannot see

**Assumption (first established 2026-08-09 against the iOS/macOS 27.0 beta 4
swiftinterfaces; verified on the 27.2 release, build 27B52, on 2026-12-06;
the machine-checkable parts are claimed below):** the
`LanguageModel`/`LanguageModelExecutor` protocols are the first SDK seam
where third-party code stands BETWEEN a `LanguageModelSession` and the model
that serves it. `TainlockGuardedModel` (TainlockFM/GuardedLanguageModel.swift)
is built on exactly these observations:

1. **The executor sees the full request before the model does.**
   `LanguageModelExecutorGenerationRequest` exposes the `transcript`, the
   `enabledToolDefinitions`, the `schema`, `generationOptions`,
   `contextOptions`, and `metadata` — so outbound screening at this seam
   covers everything the request would carry off-device, including tool
   descriptions and schema text.
2. **The response channel is WRITE-ONLY.**
   `LanguageModelExecutorGenerationChannel`'s `Event` and every `Action`
   type expose static constructors and NO public readers (empty public
   struct bodies — the presence claim below pins those empty bodies, so the
   day Apple adds an accessor the claim fires and the decorator can be
   UPGRADED to inspect the stream). Until then, streamed output cannot be
   inspected in the turn that produces it; it is scanned when it reappears
   in the NEXT request's transcript, and a final turn's output never does.
   The enumerated-spelling absence claim is that — enumerated — not a
   universal proof.
3. **A custom model plugs into the ordinary session entry point**
   (`LanguageModelSession(model: some LanguageModel, …)`), which is what
   makes a decorator a drop-in rather than a parallel API.
4. **The tool-call loop is assumed to route back through the executor**:
   the executor emits tool-call events; the session executes tools and (this
   is the assumption) issues a fresh `respond` whose transcript carries the
   tool outputs. INFERRED — the swiftinterface shows no counter-evidence and
   the executor is the only path to the model, but the loop's mechanics are
   runtime behavior an interface cannot prove.
5. **Context sizes are RUNTIME values, not interface constants.**
   `SystemLanguageModel.contextSize` (dynamic since 27, with a literal
   `return 4096` fallback compiled into the back-deployed accessor — pinned
   below) and `PrivateCloudComputeLanguageModel.contextSize` (`async
   throws`). The values observed on a 27.0 device — **8,192 on-device,
   32,768 PCC** — are MAINTAINER-VERIFIED (2026-08-09, beta device), belong
   to the platform, and may change with model assets. Nothing in Tainlock
   hardcodes them: `TokenBudget` never estimated (it counts with the
   platform tokenizer or refuses — a caller sizing a budget from the context
   window should read `contextSize` at runtime), so there was no estimate to
   fold these numbers into.

6. **The request renderer enumerates the `Transcript` case lists, so their
   exact shape is a build dependency, not just a screening one.**
   `GuardedModelRequestContext(request:)` switches over `Transcript.Entry`,
   `Transcript.Segment`, and `Transcript.Attachment`. Under the 27.2 SDK
   (Xcode 27.2, build 27B52) they are, in declaration order:
   - `Entry`: `instructions`, `prompt`, `toolCalls`, `toolOutput`,
     `response`, `reasoning`, `data` (`data` is `@available(… 27.2 …)`);
   - `Segment`: `text`, `structure`, `attachment`;
   - `Attachment`: `image`, `data` (`data` is `@available(… 27.2 …)`);
   all three `@nonexhaustive`. Both directions of change have already
   happened once between beta 4 and 27.2: a REMOVED case
   (`Segment.custom`) broke the build for every adopter (P52-F1), and ADDED
   cases (`Entry.data`, `Attachment.data`) widened what the renderer could
   not read (P52-F2). Neither was visible to this check, because no claim
   covered the case lists (P52-F3). The three `fm-transcript-*-cases` claims
   below pin each body EXACTLY — every case in order, availability
   attributes allowed between them, and a non-case member immediately after
   the last — so an added, removed, or reordered case goes red here before
   an adopter's build or the renderer's coverage finds it. The renderer
   names only the cases present in every SDK it compiles against, and gates
   the 27.2-only `data` arms on `canImport(FoundationModels, _version:
   2.1.14)` — the module version the 27.2 SDK ships on every platform
   (beta 4: 2.0.6x; 26.5: 1.5.2).

- **Confidence:** DOCUMENTED (swiftinterface) for 1–3, 6, and the 4096
  fallback in 5; INFERRED for 4; MAINTAINER-VERIFIED device observations for
  the concrete numbers in 5. First established against the 27.0 beta 4
  interfaces; every claim below re-verified against the 27.2 release SDK
  (Xcode 27.2, build 27B52) on 2026-12-06, and the request shape in 1 is
  unchanged there apart from what 6 records (P52 found `metadata` changed
  type to `[String: GeneratedContent]`; from P53 it is rendered and takes the narrower metadata screen — THREAT_MODEL.md's model-slot section).
- **Where the code touches it:** `TainlockFM/GuardedLanguageModel.swift`
  (the decorator + request rendering; compile-gated on
  `canImport(_CoreSpotlight_FoundationModels)` as the SDK-27 discriminator —
  `canImport(FoundationModels)` alone is true from SDK 26 and would break
  26.x builds; the overlay's presence is machine-watched by
  `spotlight-search-tool-present-since-27`),
  `TainlockFM/GuardedModelBoundary.swift` (every decision, SDK-independent),
  `TainlockFM/ToolCallingPosture.swift` (the `ToolCallingMode` kill-switch
  rule; the mode's exactly-three-modes shape is §12's claim).
- **How the code stays correct if an assumption breaks:** the decorator adds
  screening only — if the loop bypasses the executor (4 wrong), tool-output
  scanning degrades to whatever the next observed request carries, and
  `GuardedTool` remains the per-call gate either way; if the channel gains
  readers (2 changes), the pinned empty-body claim fires and inbound
  inspection becomes possible work, with nothing shipped today invalidated.
- **Tests:** `GuardedModelBoundaryTests` (M1–M13; M7 pins the write-only
  streaming gap as observable behavior, M13 the typed-data textual rule),
  `GuardedLanguageModelTests` (conformance + rendering, every 27.2 `Segment`
  case, and the 27.2 data payloads — compile-gated), `ToolCallEquivalenceTests`.
- **Device checklist:**
  - [ ] On an iOS/macOS 27 device: drive a `TainlockGuardedModel`-wrapped
        session with a tool-calling turn and confirm each loop iteration
        arrives as a fresh executor `respond` whose transcript carries the
        prior tool output (assumption 4).
  - [ ] Re-read `SystemLanguageModel.contextSize` and the PCC
        `contextSize` on each OS/model-asset update; update the observed
        numbers above if they moved.

```sdk-check
claim: fm-executor-request-carries-full-context
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: public struct LanguageModelExecutorGenerationRequest : Swift(\.|::)Sendable \{
regex: public var transcript: FoundationModels(\.|::)Transcript\n
match: public var enabledToolDefinitions:
match: public var generationOptions:
match: public var contextOptions:
```

```sdk-check
claim: fm-executor-channel-write-only
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
# The EMPTY public bodies of Event and Action are the claim: constructors
# live in extensions as static funcs; readers would appear as members or
# `public var` accessors and break these exact shapes. If this fires, the
# stream may have become inspectable — re-verify §13.2 and consider
# upgrading the decorator, do not just re-pin.
regex: public struct Event : Swift(\.|::)Sendable \{\n  \}
regex: public struct Action : Swift(\.|::)Sendable \{\n  \}
```

```sdk-check
claim: fm-executor-channel-no-reader-spellings
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: absent
# Enumerated reader spellings, not a universal proof (same standing as
# fm-no-per-call-tool-decision-hook): an Event enum with switchable cases,
# or var accessors added to Event via extension.
regex: public enum Event
regex: Event \{\n  public var
```

```sdk-check
claim: fm-session-accepts-custom-language-model
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: init\(model: some LanguageModel
regex: func respond\(to request: FoundationModels(\.|::)LanguageModelExecutorGenerationRequest
regex: func prewarm\(model: Self\.Model, transcript:
```

```sdk-check
claim: fm-context-size-dynamic-with-4096-fallback
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
# The pre-27 fallback literal compiled into the back-deployed accessor —
# the one context-size fact the interface can prove. The live 27 values
# (8,192 on-device / 32,768 PCC) are runtime observations; see the entry.
regex: var contextSize: Swift(\.|::)Int
match: return 4096
```

```sdk-check
claim: fm-transcript-entry-cases
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.2
expect: present
# Pins the Transcript.Entry BODY exactly (§13.6): every case, in declaration order,
# @available lines allowed between them, and a non-case `public` member
# immediately after the last. An added, removed, or reordered case breaks
# the match. If this fires, update the renderer's Entry switch and §13.6 together;
# do not just re-pin.
regex: public enum Entry : Swift(\.|::)Sendable, Swift(\.|::)Identifiable, Swift(\.|::)Equatable \{\n(?:    @available\([^\n]*\)\n)*    case instructions\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    case prompt\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    case toolCalls\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    case toolOutput\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    case response\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    case reasoning\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    case data\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    public\b
```

```sdk-check
claim: fm-transcript-segment-cases
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.2
expect: present
# Pins the Transcript.Segment BODY exactly (§13.6): every case, in declaration order,
# @available lines allowed between them, and a non-case `public` member
# immediately after the last. An added, removed, or reordered case breaks
# the match. This is the claim that would have caught P52-F1
# (beta 4's `case custom`, removed by 27.2).
regex: public enum Segment : Swift(\.|::)Sendable, Swift(\.|::)Identifiable, Swift(\.|::)Equatable \{\n(?:    @available\([^\n]*\)\n)*    case text\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    case structure\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    case attachment\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    public\b
```

```sdk-check
claim: fm-transcript-attachment-cases
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.2
expect: present
# Pins the Transcript.Attachment BODY exactly (§13.6): every case, in declaration order,
# @available lines allowed between them, and a non-case `public` member
# immediately after the last. An added, removed, or reordered case breaks
# the match. An added attachment kind is unscannable until
# the renderer names it — re-check P52-F2's textual rule against it.
regex: public enum Attachment : Swift(\.|::)Sendable, Swift(\.|::)Equatable \{\n(?:    @available\([^\n]*\)\n)*    case image\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    case data\([^\n]*\)\n(?:    @available\([^\n]*\)\n)*    public\b
```

---

## 13a. `TranscriptErrorHandlingPolicy` and `ContextOptions` (iOS/macOS 27)

**Confidence: DOCUMENTED (interface-verified against SDK 27.0 beta 4, and
re-verified on the 27.2 release, build 27B52, by the claim below).** This entry
exists because P45 item 9 asked for it and F-21 (AUDIT_HISTORY.md) found it had
never been carried out. The question P45 posed, in its own words: *"whether
any transcript-error path can silently drop accumulated taint."*

**The answer is no, and the reason is structural rather than incidental.**

### What the SDK actually ships

Both types exist under SDK 27.0 beta 4, verified in
`MacOSX27.0.sdk/…/FoundationModels.swiftinterface`, and under 27.2
(`fm-transcript-error-handling-policy-and-context-options`):

```swift
public struct TranscriptErrorHandlingPolicy : Sendable {           // :2754
  public static let revertTranscript: TranscriptErrorHandlingPolicy
  public static let preserveTranscript: TranscriptErrorHandlingPolicy
}

public struct ContextOptions : Sendable, Equatable {               // :3068
  public var includeSchemaInPrompt: Bool?
  public var reasoningLevel: ContextOptions.ReasoningLevel?        // light/moderate/deep/custom
}
```

`transcriptErrorHandlingPolicy` is a settable property on
`LanguageModelSession` (`:1889`, `@available(iOS 27.0…)`) and a
`DynamicProfile` modifier (`:937`). `ContextOptions` is a per-call parameter
on every `respond`/`streamResponse` overload and a field of
`LanguageModelExecutorGenerationRequest` (`:1856`, `:1862`).

### Why `.revertTranscript` cannot drop taint

`.revertTranscript` is, by name, the shape the prompt was right to be
suspicious of: an error path that discards accumulated transcript state. It
cannot lower taint because **`ModelSessionTaint` is never derived from a
transcript in the first place.** Verified by reading the type, not inferred:

- It is a session-scoped `actor` holding its own `exposure`, `signals`,
  `injectionSignals` and `exposureGeneration`. The word `Transcript` appears
  in that file only in prose naming which adapters call it.
- Exposure is a **monotonic ratchet with no lowering API at all** — not a
  guarded one, an absent one. The only sanctioned way to lower a tagged
  value's trust is the explicit, provenance-logged `declassify`.
- Both signal sets only ever `formUnion`. Nothing removes a signal.

So a session whose transcript reverts keeps its exposure, both signal sets,
and its exposure generation. This is the same property P46's whole compaction
design rests on ("`ModelSessionTaint` already makes carry-forward
UNCONDITIONAL for a session that keeps its taint object"), which is why the
answer generalizes rather than being a lucky fact about one error path: any
transform that edits, trims, summarizes, or reverts the transcript is
invisible to the ratchet by construction.

**The residual is not new.** A host that builds a NEW `LanguageModelSession`
from a reverted transcript, with a fresh `ModelSessionTaint`, starts clean —
because it discarded the taint object, not because it reverted the
transcript. That is exactly the hole ASSUMPTIONS B17 already names ("a NEW
session rebuilt from a compacted transcript needs `stage(inheriting:)` — the
one hole the ratchet cannot close alone"), and `.revertTranscript` is one
more way to reach it, not a new finding. No new assumption row is owed.

### `ContextOptions` — no security relevance found

`includeSchemaInPrompt` decides whether a generation schema is rendered into
the prompt, and `reasoningLevel` is a generation-effort hint. Neither carries
content, changes provenance, or affects what the session has been exposed to.
Both ride the egress screen already: `GuardedModelRequestContext` renders the
request's transcript and tool-definition texts, and a schema included in the
prompt is model-visible text that leaves with the request, screened like any
other. `reasoningLevel`'s `.custom(String)` case is host-authored
configuration — the same standing as `GenerationOptions` and request
`metadata`, which THREAT_MODEL.md §"The model slot itself" already places
outside the boundary as SDK/host configuration rather than session content.

**Degradation if wrong** — if `.revertTranscript` also reset some session
state Tainlock DOES read, the ratchet would be reading a value that moved
under it. Nothing in the interface exposes such a reset, and the ratchet reads
no session state at all: it reads only what a caller `expose`d to it.

**On-device check:** set `session.transcriptErrorHandlingPolicy =
.revertTranscript`, expose an `.untrusted` value, force a generation error,
then assert `taint.snapshot().exposure` is still `.untrusted`. Not automated:
forcing the error path needs a real model.

**Status: P45 item 9 is CLOSED by this entry.** It was an assessment, the
assessment is done, and the answer is recorded where the next reader meets it
instead of having to re-derive it — which is the entire point of an
assumptions ledger, and was F-21's actual complaint.

```sdk-check
claim: fm-transcript-error-handling-policy-and-context-options
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
regex: public struct TranscriptErrorHandlingPolicy
regex: public static let revertTranscript
regex: public static let preserveTranscript
regex: public struct ContextOptions
regex: public var includeSchemaInPrompt
```

---

## 13b. Every `SystemLanguageModel` runs on-device, whatever its variant

**Assumption (DOCUMENTED, recorded 2026-12-07):** a `SystemLanguageModel`
always runs ON-DEVICE. 27 adds `SystemLanguageModel.variant`
(`SystemLanguageModel.Variant`, with the statics `core3` and
`coreAdvanced3`), and the interface alone does not say where a variant runs
(P52-F7). Apple's documentation does:

- *Detecting available Apple Foundation Models*
  (https://developer.apple.com/documentation/foundationmodels/detecting-available-apple-foundation-models):
  the model table lists **AFM Core Advanced** and **AFM Core** as running
  "on-device", both with the framework symbol `SystemLanguageModel`. **AFM
  Cloud** is listed as running on "server", with the symbol
  `PrivateCloudComputeLanguageModel`. The text reads: "`SystemLanguageModel`
  represents two different AFM on-device variants: AFM Core and AFM Core
  Advanced. `PrivateCloudComputeLanguageModel` doesn't have any variants; it
  only represents AFM Cloud." It also says each device has "a single
  on-device AFM".
- *SystemLanguageModel.Variant*
  (https://developer.apple.com/documentation/foundationmodels/systemlanguagemodel/variant-swift.struct):
  "The variant of an on-device model."

Both pages were read on 2026-12-07 through Apple's public documentation JSON
for those URLs. The quoted statements, and the table mapping each model to a
symbol and a location, were confirmed there.

- **Confidence:** DOCUMENTED (Apple developer documentation, both URLs
  above, 2026-12-07). The variant SET is machine-checked below against the
  27.2 interface. Where a variant runs is not checkable from an interface;
  the documentation is the source.
- **Where the code touches it:**
  `TainlockGuardedModel.derivedDestination(of:)`
  (`TainlockFM/GuardedLanguageModel.swift`) maps every `SystemLanguageModel`
  to `.onDevice` by TYPE identity and does not read `variant`.
  `PrivateCloudComputeLanguageModel` maps to PCC. Option (b), which would map
  variants other than `core3` to `.server(.unknown)`, was considered (P53
  Item 7) and rejected on this documentation: it would put an egress gate in
  front of a model Apple documents as never leaving the device.
- **How the code stays correct if it breaks:** if Apple ships a variant that
  runs elsewhere, it would be a NEW variant. The two claims below pin the
  variant set exactly, so the drift check goes red the day one is added, and
  this entry and the derivation must be re-verified before the claim is
  re-pinned. An adopter who wants the stricter reading today can pass an
  explicit `destination:`. Residual: an EXISTING variant whose execution
  location changes without any interface change would not be detected by
  anything here (ASSUMPTIONS.md D16).
- **Tests:** `GuardedLanguageModelTests` ("SystemLanguageModel is
  on-device"), plus the claims below.

```sdk-check
claim: fm-system-model-exactly-two-variants
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.2
expect: present
# Pins the Variant statics' extension BODY: core3 then coreAdvanced3, then
# the extension closes. A third static in this extension breaks the match.
# If this fires, re-read §13b's documentation for the new variant BEFORE
# re-pinning: the on-device derivation rests on it.
regex: extension FoundationModels(\.|::)SystemLanguageModel\.(FoundationModels::)?Variant \{\n(?:  @available\([^\n]*\)\n)*  public static var core3: [^\n]*\{\n    get\n  \}\n(?:  @available\([^\n]*\)\n)*  public static var coreAdvanced3: [^\n]*\{\n    get\n  \}\n\}
```

```sdk-check
claim: fm-system-model-no-other-variant
module: FoundationModels
platform: ios
verified-sdk: 27.2
since-sdk: 27.2
expect: absent
# Any OTHER static Variant member, declared anywhere — the twin of the exact
# body claim, so a variant added in a separate extension fires too. Same
# standing as fm-tool-calling-mode-no-fourth-mode.
regex: public static (?:var|let) (?!core3:|coreAdvanced3:)\w+: FoundationModels(\.|::)SystemLanguageModel\.(FoundationModels::)?Variant\b
```

## 14. App Intents authentication, confirmation, and the (absent) schema risk metadata

**Assumptions** (first verified under SDK 27.0 beta 4; the interface claims
below re-verified on the 27.2 release, build 27B52; each is the load-bearing fact
behind the App Intents gate integration):

1. **`IntentAuthenticationPolicy` has exactly three cases** —
   `.alwaysAllowed`, `.requiresAuthentication`,
   `.requiresLocalDeviceAuthentication` — and `authenticationPolicy` is a
   **static declaration-time property** of the intent type, not a runtime
   knob: Tainlock can read it and lint over it, but cannot set or change it
   for an intent at decision time.
2. **The default is `.alwaysAllowed`, which runs "at any time, including when
   the device is locked", for an intent that declares no
   `authenticationPolicy` and adopts no App Intents schema** (the SDK 27.0
   swiftdoc doc-comment, and Apple's DocC for `AppIntent.authenticationPolicy`
   read 2026-12-09, state both the default and the locked-device semantics).
   Such an intent is invocable on a locked device — the premise of the TLKA006
   locked-device lint. **An intent that adopts a schema is different:** WWDC26
   Session 347 says it is assigned that schema's default policy, set
   internally from the schema's sensitivity, and that an explicit declaration
   may only make it stricter (a weaker one is a build error). The API
   reference says none of this. The assignment is NOT visible through the
   Swift `authenticationPolicy` property: the 27.2 interface declares it once
   as a requirement and once as an unconditional default in `extension
   AppIntent`, no schema protocol overrides it, and `@AppIntent(schema:)` adds
   only conformances and `__appSchemaIntent`. So `IntentSchemaDefaults(reading:)`,
   TLKA006 and TLK016 read an undeclared schema intent as `.alwaysAllowed`.
   That misreading can only over-warn and understate the platform's floor;
   the platform still enforces its own policy. A separate blind spot, not a
   misreading: TLKA006 finds intents by their inheritance clause, so a schema
   intent whose conformance only the macro supplies is not a candidate at
   all, and the lint is silent on it. `.requiresAuthentication` is satisfiable by
   ANY unlocked device in a cross-device invocation (the doc-comment's
   example: an intent started on an unlocked Apple Watch runs on a locked
   iPhone with no further prompt); only `.requiresLocalDeviceAuthentication`
   requires unlocking the device that runs the intent.
3. **Risk-based confirmation is `requestConfirmation(conditions:actionName:dialog:)`**
   (plus snippet variants; the pre-conditions forms are deprecated toward
   them), and `ConfirmationConditions` carries exactly **one** public
   condition, `.lowConfidenceSource` (iOS 18+). The conditions form exists to
   let the SYSTEM decide the dialog is unnecessary when no condition applies
   — so a **Tainlock-demanded** confirmation must map to the UNCONDITIONAL
   `requestConfirmation()` form only; mapping it to the conditions form would
   hand the skip decision to code outside the gate
   (`IntentControlMapping` pins this).
4. **AppIntents ships NO app-visible schema risk metadata** (absent in
   27.0 beta 4 and in 27.2). Apple's WWDC26 Session 347 describes risk
   metadata the system assigns INTERNALLY when an intent adopts a schema,
   and uses for its own confirmations; none of it is exposed. No
   risk/destructiveness field exists on intents, schemas, or entities for an
   app to override in any direction; the only `destructive` spellings in the
   module are UI styles (`ConfirmationActionName.custom(destructive:)`,
   `IntentChoiceOption.Style.destructive`). "Schema-derived risk, overridable
   only stricter" is not a shipping surface — risk comes from what the
   developer declares (`IntentSchemaDefaults`, Tainlock capabilities), which
   is exactly Principle 4's territory.

- **Confidence:** the API shapes (1, 3, 4) are DOCUMENTED in the strongest
  sense — machine-checked against the shipped swiftinterface by the
  `sdk-check` blocks below. The default value and the locked-device/
  cross-device semantics (2) live in swiftdoc prose and runtime behavior, not
  the interface: the default is pinned by an **executable check**
  (`TainlockFMTests/AppIntentsSchemaDefaultsTests`, which evaluates the
  shipped default getter and fails if it ever stops being `.alwaysAllowed`),
  and the locked-device semantics remain DOCUMENTED-only (a doc-comment is a
  claim about system behavior this package cannot execute in CI).
- **Where the code touches it:** `TainlockFM/AppIntentsBridge.swift`
  (`IntentSchemaDefaults(reading:)`, `IntentControlMapping`),
  `TainlockFM/IntentParameterBoundary.swift` (parameter ingestion),
  `TainlockAuditCore` (TLKA006/TLKA007 locked-device lint),
  `TainlockDetect/Assurance.swift` (TLK015/TLK016 schema alignment).
- **How the code stays correct if the assumption is wrong:** a fourth
  `IntentAuthenticationPolicy` case already maps to "requires authentication"
  via `@unknown default` (fail closed); if Apple changes the default to
  something stricter, the executable pin fails and the lint premise is
  RE-EXAMINED — the lint would then over-warn (annoying, safe), never
  under-warn; if Apple ships real schema risk metadata, the absence block
  goes red and `IntentSchemaDefaults` gains a reader for it (stricter-only,
  like `authenticationPolicy` today).
- **Tests:** `AppIntentsSchemaDefaultsTests` (default-value pin, behind
  `canImport(AppIntents)`), `AuditRuleTests` (TLKA006/007),
  `AssuranceSchemaAlignmentTests` (TLK015/016), `IntentControlMappingTests`
  (Tainlock-demanded confirm never maps to the conditions form).
- **Device checklist:**
  - [ ] On a locked iPhone, invoke a destructive test intent declaring
        nothing: confirm it runs (default `.alwaysAllowed` behavior).
  - [ ] Same intent with `.requiresLocalDeviceAuthentication`: confirm
        Siri demands unlock on the invoked device itself.
  - [ ] `requestConfirmation(conditions: [.lowConfidenceSource])` from a
        direct in-app invocation: confirm the system may skip the dialog
        (the reason Tainlock-demanded confirmations must not use it).
  - [ ] Compile an intent adopting a schema (for example
        `@AppIntent(schema: .photos.deleteAssets)`) that declares no
        `authenticationPolicy`, and read `authenticationPolicy` at run time.
        Item 2 expects `.alwaysAllowed` (the generic default; the schema's
        policy is applied outside the property). Unverified.
  - [ ] On a locked iPhone, invoke that schema intent via Siri: record
        whether the system demands unlock, i.e. the destructive schema's
        real default. Session 347 implies it does; unverified.

```sdk-check
claim: appintents-authentication-policy-exactly-three-cases
module: AppIntents
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
# Pins the enum BODY: three cases in declaration order, immediately followed
# by a non-case member — a fourth case would break the regex, not just add.
regex: public enum IntentAuthenticationPolicy : Swift(\.|::)Sendable \{\n  case alwaysAllowed\n  case requiresAuthentication\n  case requiresLocalDeviceAuthentication\n  public static func
regex: static var authenticationPolicy: AppIntents(\.|::)IntentAuthenticationPolicy \{ get \}
```

```sdk-check
claim: appintents-risk-based-confirmation-surface
module: AppIntents
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: present
# The unconditional form (what a Tainlock-demanded confirmation maps to) and
# the conditions form (what the system may skip) both ship.
regex: public func requestConfirmation\(\) async throws
regex: public func requestConfirmation\(conditions: AppIntents(\.|::)ConfirmationConditions = \[\], actionName: AppIntents(\.|::)ConfirmationActionName = \.`continue`, dialog: AppIntents(\.|::)IntentDialog\) async throws
regex: public struct ConfirmationConditions : Swift(\.|::)OptionSet, Swift(\.|::)Sendable
regex: public static let lowConfidenceSource: AppIntents(\.|::)ConfirmationConditions
```

```sdk-check
claim: appintents-confirmation-conditions-single-condition
module: AppIntents
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: absent
# No second ConfirmationConditions member: a new condition (e.g. a
# risk-derived one) would surface here and this entry gets re-examined.
regex: public static let (?!lowConfidenceSource)\w+: AppIntents(\.|::)ConfirmationConditions
```

```sdk-check
claim: appintents-no-schema-risk-metadata
module: AppIntents
platform: ios
verified-sdk: 27.2
since-sdk: 27.0
expect: absent
# Enumerated candidate spellings, not a universal proof (same standing as
# fm-no-per-call-tool-decision-hook). Deliberately NOT a bare `destructive`:
# that word legitimately appears as a UI style on ConfirmationActionName
# and IntentChoiceOption.Style.
# THE UPGRADE TRIGGER (same pattern as fm-executor-channel-write-only): the
# schema-alignment checks (TLK015/TLK016) key on authenticationPolicy
# because it is the ONLY risk-relevant signal an intent's declaration
# carries today. If Apple ships real schema risk metadata, this claim goes
# red, and the alignment checks get upgraded to read it — stricter-only,
# like IntentSchemaDefaults(reading:) reads authenticationPolicy.
match: riskLevel
match: RiskLevel
match: riskMetadata
match: RiskMetadata
match: schemaRisk
match: SchemaRisk
match: isDestructive
match: destructiveHint
match: DestructiveHint
```

---

## Availability / OS-version guard audit

Conclusion: **no new `#available` guards were needed.** Every platform seam
is already bounded by a compile-time guard that is itself the correct
availability boundary:

| Seam | Guard |
|---|---|
| App Intents / Foundation Models glue | `#if canImport(...)` + `@available(iOS 16+/26+)` on the extensions that read SDK types; `IntentSchemaDefaults(reading:)` maps `@unknown default` authentication policies to **requires authentication** (fail closed on future enum cases) |
| Foundation Models token counting | `#if canImport(FoundationModels)` + `@available(iOS 26.4, macOS 26.4, visionOS 26.4, *)` on `SystemLanguageModelTokenCounter` only — the ledger logic is cross-platform; below 26.4 the counter cannot be constructed and TLK011 warns |
| LocalAuthentication | `#if canImport(LocalAuthentication)`; no error-code branches to drift across OS versions |
| Data Protection file classes | `#if os(iOS) \|\| os(watchOS) \|\| os(tvOS) \|\| os(visionOS)` |
| Secure Enclave | `#if canImport(CryptoKit) && canImport(Security)` + `#if targetEnvironment(simulator)` |
| Keychain (`kSecUseDataProtectionKeychain`) | within package minimums (iOS 17+/macOS 14+) |

The package's platform floor (iOS 17 / macOS 14 / visionOS 1 / watchOS 10)
already exceeds every API introduction used. Behavioral (non-API) drift
across OS versions is exactly what the total, code-agnostic failure
reductions above are for — that is the defense, not version branching.

## Maintenance rule

When adding code that touches a platform behavior: (1) classify it here,
(2) never branch on an exact error value where a class of failures is
possible unless the unknown case takes the stricter path, (3) add a
generic-failure test to `PlatformAssumptionTests` (or the layer's own
suite), and (4) if a documented claim later turns out wrong, the code must
already have been correct — only this file and the comments should need the
edit.
