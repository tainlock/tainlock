# Code-review findings — historical record

> **The project was renamed Sentinel → Tainlock in August 2026; entries below predate the rename and keep the old names verbatim.**
>
> **This file is an archive, not the current posture.** It records earlier review
> passes as they were written at the time; individual entries below have since been
> superseded. For what Sentinel guarantees TODAY read [`REGISTER.md`](REGISTER.md)
> first, then [`ASSUMPTIONS.md`](ASSUMPTIONS.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md).
> The most recent external-review round is written up in THREAT_MODEL's revision
> table (revisions 15–16), not here.
>
> Three review passes are recorded here. **Part 3 (newest)** is a whole-package
> audit + hardening pass. **Part 1** is the SentinelFM adapter layer. **Part 2**
> is the pre-existing v0.2 egress/detector work.

---

## Part 4 — second whole-package review pass

Five parallel finder agents (core taint/policy, guard/budget/redactor, output-guard/PII/
canary, audit-chain/anomaly/assurance, FM adapters/examples), each verifying its own
findings by tracing the code. The audit-chain and (deep) guard layers came back clean;
four genuine issues were confirmed and fixed, all with adversarial tests. Suite grew
299 → 303 (all passing; 1 pre-existing Keychain known issue). Build clean under
`-warnings-as-errors`.

### Source fixes (code made safer)

- **D1 (minor) — Confusable DETECTION set drifted from the FOLDING map.** `ё Ё`
  (Cyrillic→e) and uppercase Greek `Ζ` (zeta→z) / `Θ` (theta→o) were folded to a Latin
  letter for keyword matching but absent from `Canonicalizer.latinLookalikes`, so a token
  disguised with them folded to a Latin keyword yet raised no `mixedScriptConfusable`
  signal — breaking the invariant the code comment explicitly claims. **Fixed:** the four
  scalars added; the documented science-notation exclusions (`α ε ρ ι`, `Ω`) stay out.
  Test: `detectionMatchesFolding`.
- **D2 (minor) — IBAN egress screen missed the standard print format.** The pattern
  required contiguous chars, so the ISO 13616 4-char-group form (`DE89 3704 0044 …`, the
  canonical human format on invoices/email — not obfuscation) slipped the screen while the
  contiguous form was caught, and the credit-card path already allowed grouping. **Fixed:**
  strict-4-group-or-contiguous pattern (shaped so greedy matching can't wander into
  following prose), `ibanValid` strips grouping spaces before mod-97. Test:
  `ibanSpaceGroupedIsFlagged`.
- **D3 (minor) — Homoglyph-scheme markdown sink was detected but not stripped.** `scan`
  folds confusables before detecting (so `httр:` with Cyrillic р raises `.exfiltrationSink`),
  but `stripSinks` ran its literal `https?:` regexes on un-folded text, so the live sink
  survived into the fenced data the model reads — a detect/strip asymmetry. **Fixed:**
  `stripSinks` now DETECTS on a confusable-folded view but EXCISES from the ORIGINAL text
  (offsets align 1:1 because the fold is per-Character), so legitimate non-Latin content is
  never itself folded. Tests: `stripsHomoglyphSchemeSink`, `stripPreservesNonLatinContent`.
- **D4 (minor/latent) — `TranscriptSanitizer` dropped carried ingest-time signals.** The
  `.userProvided` and `.trusted` branches recomputed canonicalization signals from the
  (already-cleaned) text instead of unioning the value's carried `canonicalizationSignals` —
  the same fail-open class `Redactor.redact` and `ToolCallGate.run` guard against. A no-op
  through today's public API (only `untrusted(canonicalizing:)` populates those signals), but
  it silently breaks the "signals travel with the value" invariant the instant a
  `userProvided(canonicalizing:)` factory is added. **Fixed:** both branches union the
  carried signals.

---

## Part 3 — whole-package audit + hardening

Seven parallel finder dimensions (core gate/policy/budget, taint/canonicalizer/
redactor, detective/evidence layer, output-guard/PII, FM adapters, tests/concurrency,
docs-vs-code honesty), each finding adversarially verified by a 3-lens refutation
panel. 14 findings confirmed and fixed; 8 docs/hygiene items self-verified and fixed.
Suite grew from 283 → 299 tests (all passing; 1 pre-existing Keychain known issue).

### Source fixes (code made safer)

- **C0/C11 (MAJOR) — `AuditLog` sink deliveries were NOT append-ordered.** The actor
  is reentrant, so two concurrent `guardAction` appends could deliver to the sink
  out of order — scrambling a downstream `SecureAuditLog` hash chain and
  `AnomalyDetector`'s order-sensitive window. **Fixed:** sink delivery now uses the
  same capped serialized-drain the `SecureAuditLog` anchor sink already uses, plus
  `waitForSinkDeliveries()`. Tests: `sink`, `sinkDeliveriesAreAppendOrdered`.
- **C1 (MAJOR) — Post-approval budget expiry recorded a false audit entry.** The
  wall-clock/spend recheck inside `proceed()` hardcoded `disposition: "deny"`, so an
  action the user had already confirmed/authenticated before the session expired was
  recorded as an admission-time budget deny with no human interaction. **Fixed:**
  records the policy's true disposition (like the egress path); two docstrings
  corrected to distinguish admission denial from post-approval expiry.
- **C4 (MAJOR) — Assurance SENT004 missed complete taint laundering.** It required a
  surviving `.untrusted` label, so a fully laundered input (declassified to `.trusted`)
  went unflagged — the exact silent bypass it exists to catch. **Fixed:** fires on the
  identity-declassify flag alone. Test: `sent004CompleteLaundering`.
- **C5 (MAJOR) — No Assurance check for the dangerous mirror of SENT003.** An
  `.untrusted` input with `.consumesUntrustedContent` undeclared blinds
  `denyLethalTrifecta` (deny silently downgraded to a one-tap confirm), and Assurance
  reported the profile clean. **Fixed:** new error-severity **SENT007**. Tests:
  `sent007`, `sent007Negative`.
- **C6 (MAJOR) — Backslash-in-authority egress bypass.** `https://evil.com\@allowed.com`
  parses as host `allowed.com` under Foundation but `evil.com` under WebKit's WHATWG
  parser, so it cleared the allowlist while a WKWebView sink navigated to the attacker.
  **Fixed:** any authority containing a parser-divergent backslash now fails closed
  (`.critical`) in both the URL and bare-destination paths. Test:
  `backslashAuthorityParserDifferential`.
- **C7 (MAJOR) — Lowercased IBAN evaded the egress PII screen.** The extraction regex
  was case-sensitive; a lowercased (still-valid) IBAN slipped every tier. **Fixed:**
  case-insensitive extraction (`ibanValid` already uppercases before mod-97). Test:
  `ibanLowercaseIsFlagged`.
- **C10 (MAJOR) — `isEgressAllowed` claimed to block tool directives but didn't.**
  The directive scan lived only in `inspectOutput`, never `inspectEgress`. **Fixed:**
  factored into a shared helper and run on the outbound payload too. Test:
  `directiveOnEgressBlocked`.
- **C3 (minor) — Combining-diacritic keyword evasion.** NFKC composed `o`+U+0301 into
  `ó`, which no confusable fold touched, so `ignóre`/`óverride` slipped `Redactor.scan`.
  **Fixed:** `TextNormalizer.canonical` now NFKD-decomposes and strips nonspacing marks
  before folding (presence-matching only; signal detection still preserves accents).
  Test: `combiningDiacritic`.
- **C8 (minor) — Re-spelled undeclared tool name minted fresh budget buckets.** The
  earlier label-canonicalization fix left `request.toolName` raw on the undeclared
  path, so a model looping while zero-width-re-spelling the name never tripped the
  circuit breaker. **Fixed:** budget keys on the canonicalized, separator-stripped
  name (audit keeps the raw name). Test: `toolNameRespellingSeesBreaker`.
- **C9 (minor) — Zalgo value defeated the summary length cut.** `quoted()` bounded
  graphemes but a base letter + hundreds of combining marks is one grapheme with
  unbounded scalars. **Fixed:** bounds scalars too. Test: `zalgoValueIsScalarBounded`.

### Docstrings humbled (claim made honest, not code changed)

- **C2 (minor) —** `Outcome` docstrings said the body "Ran"; the record is written
  just before `body()`, so a throwing body leaves the admission outcome. Reworded to
  "the gate was satisfied and the body was dispatched."
  **SUPERSEDED (revision 15).** "Dispatched" was still wrong: three paths write an
  admission entry and then REFUSE, so the entry attests admission only. The current
  wording, the `supersedes-admission:` correction note, and
  `DecisionTimeline.effectiveOutcome` are the fix — see THREAT_MODEL revision 15.

### Working-tree tampering reverted

- **A prior verification agent left two artifacts in the working tree:** a commented-out
  autolink strip in `Redactor.stripSinks` (`// MUTATION-TEST: autolink strip disabled`)
  that broke a real control, and two scratch test files. The mutation is **reverted**
  (restoring `Redactor.swift` to its committed state), the scratch files deleted, and
  their value salvaged into permanent tests (`stripsAutolinkSink`, the
  `Configuration.kinds` suite). The whole tree was swept for other tamper markers — none.

### Coverage + docs (self-verified)

- Gate-level locked-device test (`requireAuthWhenLocked` had only a policy test);
  `Configuration.kinds`/`enableEntropyScan` egress opt-out tests; deflaked
  `AnomalyDetector.callbackFires` (was a Task racing a fixed sleep). Docs: full
  Apache-2.0 LICENSE text; README/GettingStarted quickstart no longer reference the
  non-shipping `LiveSentinelHost`; README Status → v0.2 (+ budget engine + SentinelFM);
  CONTRIBUTING/ci.yml "three targets" → four; CLAUDE.md architecture map corrected
  (stale example path, missing files); THREAT_MODEL SensitiveDataDetector row and
  SENT001–SENT007 range updated.

---

## Part 1 — SentinelFM adapter layer

Audited by four independent passes (adversarial security, test adequacy, senior
code/claims review, and a v0.2 status verifier). Verdict: **ship**. The two core
edits made for the adapters — exposing `Sentinel.audit` (append-only actor; adds
no capability an in-process caller lacked) and factoring the fence preamble into
`Redactor.untrustedDataPreamble` (behavior-neutral, `package`-scoped) — were both
confirmed sound.

### Fixed this pass

- **P1-1 (MAJOR) — Confirmation-summary line-break spoofing.** `ToolCallGate.quoted`
  neutralized only Unicode `Cc` controls, so U+2028 LINE SEPARATOR / U+2029
  PARAGRAPH SEPARATOR (category Zl/Zp, and NFKC-stable so the canonicalizer
  neither strips nor flags them) passed through and could inject hard line breaks
  into the confirmation sheet — contradicting the docstring's "a newline cannot
  fake extra lines" guarantee. **Fixed:** `quoted` now also maps `.lineSeparator`
  / `.paragraphSeparator` to spaces. Test: `summaryLineBreakSpoofIsFlattened`.
- **P1-2..6 (doc/polish nits from senior review):** widened `TranscriptSanitizer`
  init to `any SensitiveDataRedacting` (symmetry with core `Redactor`); documented
  that `Rule.schemaFloor` applies policy-wide (stricter-only, but a sharp edge for
  multi-tool policies); softened README "route every model tool call" → "every
  call to a wrapped tool"; corrected the FM example's "the intent's schema floor"
  to "a hand-declared schema floor"; softened GettingStarted's "mirrors" claim.

No critical bypass, trust-laundering path, fail-open on error, or concurrency
defect was found in the adapter layer.

---

## Part 2 — pre-existing v0.2 egress/detector work

Original review confirmed 18/18 candidate findings; the resource-budget feature
drew zero. Current status of the eight tracked items:

### Fixed (fail-open / signal-drop security bugs)

- **F1 — Empty/whitespace destination fails open** (`OutputGuard.classifyDestination`).
  A destination that trimmed to empty returned clean, skipping the allowlist.
  **Fixed:** an empty non-nil destination is now an unconditional `.critical`
  `.disallowedEgress`, matching `classifyURL`'s unparseable-host branch.
- **F2 — NFKC shed the unparseable-host fail-closed guard** (`OutputGuard.urls`).
  Canonicalizing before extraction let a compatibility-char host fold into a
  parseable one and dodge the unconditional-`.critical` guard under
  `denyUnknownHosts:false`. **Fixed:** URL tokens are now extracted from BOTH the
  canonicalized and raw text and unioned, so the raw unparseable token keeps its
  critical classification while the canonical token still catches obfuscation.
- **F3 — Sensitive-data egress scan ran on the RAW payload** (`OutputGuard.inspectEgress`).
  Zero-width-split / fullwidth-digit obfuscation evaded the LLM02 egress screen
  even though the adjacent URL path canonicalized. **Fixed:** the egress decision
  now scans the raw payload AND its canonicalized form, unioned (fail-closed both
  ways; spans are never reused, only the boolean).
- **F4 — Redactor dropped ingest-time canonicalization signals** (`Tainted` / `Redactor.redact`).
  `redact` re-canonicalized already-cleaned text (from `Tainted.untrusted(canonicalizing:)`)
  and returned an EMPTY signal set, so `confusableInputRequiresConfirmation` never
  fired on the documented composition. **Fixed:** `Tainted` now carries a
  `canonicalizationSignals` set (populated at canonicalizing ingest, preserved
  through `map`, unioned through `combined`), and `redact` unions it with what it
  recomputes.
- **Cyrillic detector/folder drift** (`Canonicalizer.latinLookalikes`). Lowercase
  в к м н т were folded by `TextNormalizer.confusables` but absent from the
  confusable-DETECTION set (their uppercase forms were present), so a token spelled
  with them folded to a Latin keyword yet raised no `mixedScriptConfusable` signal.
  **Fixed:** the lowercase forms are added, aligning detection with folding. (The
  Greek lowercase divergence is left as-is — it is intentional and documented, to
  avoid over-blocking science notation like "TNFα"/"25kΩ".)

### Documented (honest-limits — full fix is a genuine product decision)

- **F7 — PII/secrets inside an allowlisted URL are not independently flagged.**
  An `NSDataDetector` `.url` span subsumes query-string secrets, and `.url` is
  deliberately excluded from egress-sensitivity (URLs have the allowlist path).
  Flagging secrets sent to an allowlisted host would break legitimate authenticated
  requests (API keys in query strings), so this is a maintainer product decision,
  not a mechanical bug. **Disclosed** in `SensitiveDataDetector`'s honest-limits
  header.
- **F8 — Entropy tier is blind to hex-encoded secrets.** A 16-symbol hex alphabet
  caps Shannon entropy at log2(16)=4.0 = the default threshold, so hex tokens never
  trip it while equal-strength base64 does. **Disclosed** in the honest-limits
  header, with two mitigations (an `.apiKey` prefix pattern, or lowering the
  threshold for hex-heavy payloads).

### Open — maintainer decision required

- **F5 — Per-call detector/regex compilation on the security hot path.** A
  PERFORMANCE item, not a correctness or security bug; `detect()` recompiles its
  `NSDataDetector` + regexes each call. Left for opportunistic optimization
  (static compiled storage requires a justified `Sendable` annotation).
- **F6 — `SensitiveDataDetector` default-on is a behavior change for adopters.**
  A genuine product decision (opt-in vs opt-out) already documented in the
  `OutputGuard` initializer's BEHAVIOR NOTE. If it stays default-on, it needs a
  CHANGELOG/migration note and a version bump — a release-management call for the
  maintainer, deliberately NOT decided here.

### Notes

- The GettingStarted example pairs an email recipient as the egress `destination`
  against an API-host allowlist; the broadened catch degrades gracefully, but the
  example can never actually *send* — resolving this depends on the F6/F7 decisions.
