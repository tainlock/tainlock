# The Deterministic Agent-Action Gate — Specification

**Version:** 0.1 (draft) · **Policy format version:** 1 · **Status:** seed of an
open standard, reference implementation is [Tainlock](./README.md).

> This document describes the Tainlock model **independently of Swift, Apple
> platforms, or any single runtime**. It defines a small, deterministic trust
> model — provenance, capabilities, dispositions, and a strictest-wins policy —
> that any language or agent runtime can implement to get the same core
> guarantee: *even a fully prompt-injected, compromised model cannot talk its way
> past the gate, because the gate never asks the model's opinion.* The goal is
> that a policy written once can be understood — and enforced identically — by
> independent implementations.
>
> Conformance language: **MUST**, **MUST NOT**, **SHOULD**, **MAY** are used per
> [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## 1. Motivation and scope

An AI agent becomes dangerous when a single unit of work combines three
properties Simon Willison named the **lethal trifecta**: access to **private
data**, exposure to **untrusted content**, and the ability to produce an
**external side effect** (send, share, pay, delete). Untrusted content can carry
hidden instructions; a model that acts on them can exfiltrate data or take
unauthorized actions. No probabilistic filter reliably stops this — a cleverer
prompt defeats any classifier.

This specification defines a **deterministic decision layer** that sits between
an agent's intent to act and the action itself. It is **not** a model, a
classifier, or a heuristic. It is a pure function from declared facts about an
action to a **disposition** (allow / confirm / authenticate / deny). Its security
value comes precisely from being deterministic and small.

**In scope:** the trust model, the capability model, dispositions, the policy
evaluation rule, fail-closed semantics, and the portable serialized policy
format (with its versioning/migration contract).

**Out of scope:** how a runtime detects injection strings, redacts content,
stores evidence, or presents confirmation UI. Those are valuable but
implementation-defined; this spec is the *decision core* they surround. An
implementation MAY add detection/evidence layers (the reference implementation
does) but MUST NOT let any of them make the core decision non-deterministic.

## 2. The four invariants

A conformant implementation MUST uphold all four:

1. **Deterministic decision path.** The disposition MUST be a pure, total
   function of its declared inputs (§3–§6). No model inference, network call,
   clock, randomness, or ambient mutable state may influence it. Given identical
   inputs, an implementation MUST return an identical disposition.
2. **Honest limits.** An implementation MUST document what its controls do NOT
   guarantee. This spec's guarantee is about the *decision*, not about the
   correctness of the *declarations* fed to it (see invariant 4).
3. **Fail closed.** Any ambiguity MUST resolve to the stricter disposition. Where
   a choice between allow and a stricter outcome is unclear, the stricter outcome
   MUST win. Absence of information (missing inputs, unparseable policy, unknown
   version) MUST be treated as the dangerous case, not the safe one.
4. **The declarer is in the threat model.** The gate trusts the capabilities and
   trust levels supplied to it. Wrong declarations make it confidently blind.
   This is an accepted, documented limit — not a defect — and an implementation
   SHOULD provide tooling to catch misdeclaration, but the decision core assumes
   declarations are honest.

## 3. Trust levels (provenance)

Every value that can flow into an action carries a **trust level** describing
where it came from. There are exactly three, **totally ordered** from most to
least trustworthy:

| Level | Wire value | Meaning |
|---|---|---|
| `trusted` | `0` | First-party data the developer created or fully controls (app constants, schema, validated local records the user themselves wrote). |
| `userProvided` | `1` | Direct input from the human user this session (typed, dictated). Trusted as *intent*, but MUST NOT be spliced into instructions verbatim. |
| `untrusted` | `2` | Content from outside the trust boundary (emails, web pages, other people's calendar invites, tool outputs, retrieved documents, media-extracted text). MUST be treated as potentially adversarial. |

**Ordering.** A higher wire value means *less* trustworthy:
`trusted < userProvided < untrusted`. "Worst" (highest) is the most dangerous.

**Rules:**

- **Contagion.** Combining two values takes the **worst** (highest) trust level
  of the inputs. Taint MUST NOT decrease through an ordinary transformation.
- **The incoming trust of an action** is the worst trust level among all values
  flowing into it. If an action declares inputs but the set is **empty**, the
  incoming trust MUST default to `untrusted` (fail closed — an empty declaration
  is indistinguishable from a forgotten one).
- **Declassification** — lowering a value's trust to `trusted` — MUST be an
  explicit, recorded operation performed by a *validating transform* (a strict
  parse to a bounded, typed value), never an identity relabel. It SHOULD append a
  reason to the value's provenance so it is auditable. An implementation SHOULD
  flag identity declassification as misuse.
- **Model output.** Because an implementation cannot see which output tokens
  derive from which inputs, output from a model session MUST carry at least the
  worst trust level of any input the session has seen (a monotonic,
  session-scoped ratchet). This is deliberately coarse: it over-tags rather than
  laundering provenance. It is NOT data-flow tracking.
- **Persistence.** A value that crosses a storage boundary MUST retain its trust
  level, or be restored fail-closed to `untrusted` if the stored label cannot be
  read intact. Persistence MUST NOT reset taint.

## 4. Capabilities

An action declares a set of **capabilities** — what it can DO. Capabilities are a
bit set; the wire values are frozen powers of two:

| Capability | Wire bit | Meaning |
|---|---|---|
| `readsPrivateData` | `1 << 0` | Reads private/sensitive user data. |
| `consumesUntrustedContent` | `1 << 1` | Ingests content from outside the trust boundary. |
| `externalSideEffect` | `1 << 2` | Sends data off-device / takes an externally-visible action. |
| `mutatesLocalState` | `1 << 3` | Writes/deletes persistent local state. |
| `financialTransaction` | `1 << 4` | Moves money or makes a purchase. |
| `crossUserAccess` | `1 << 5` | Touches another user's data. |
| `irreversible` | `1 << 6` | No undo (permanent delete, send-and-forget). |

The **lethal trifecta** is the mask
`readsPrivateData | consumesUntrustedContent | externalSideEffect`. An action
"is lethal-trifecta" when its capability set contains all three bits.

An implementation MAY define further capability bits for richer policy, but MUST
NOT reuse or redefine the seven frozen bits above, and MUST preserve their
meaning across versions (they appear in serialized audit records and policies).
Rendering an unrecognized bit MUST make the set look *no narrower* than it is
(fail visible).

## 5. Dispositions

The decision core returns exactly one **disposition**. There are four, **totally
ordered by strictness** (the "severity" ranking is frozen):

| Disposition | Severity | Meaning |
|---|---|---|
| `allow` | `0` | Run with no friction. |
| `confirm` | `1` | Run only after explicit human confirmation of the *resolved* action (the concrete, declassified parameters). |
| `authenticate` | `2` | Require device/user authentication before running. |
| `deny` | `3` | Refuse; the action is too dangerous under any one-tap flow. |

A disposition MAY carry a human-readable `reason` (attribution metadata). The
`reason` MUST NOT participate in any decision or comparison of strictness; two
dispositions of the same severity are equally strict regardless of reason.

**Strictest-wins combinator.** For any two dispositions, the combined result is
the one with the higher severity. This operation is associative and commutative
on severity, so the order of combination does not change the winning severity.

## 6. Policy evaluation

A **policy** is an ordered list of **rules**. A rule is a pure function from a
**decision context** to an optional disposition: it returns a disposition when it
applies, or "not applicable."

### 6.1 The decision context

The context supplied to every rule MUST contain at least:

- `capabilities` — the action's capability set (§4).
- `incomingTrust` — the worst trust level flowing in (§3).
- `intentName` — a stable identifier for the action (attribution only).
- `isDeviceLocked` — whether the device/session is locked.
- `canonicalizationSignals` — a set of Unicode-evasion signals observed while
  normalizing the action's text inputs (implementation-defined vocabulary; MAY be
  empty). Only used by escalating rules.
- `injectionSignals` — a set of structural-injection signals observed while
  scanning the inputs (implementation-defined; MAY be empty). Only used by
  escalating rules.
- `auditDurability` — the durability state of the decision record the
  implementation would write: one of `durable`, `degraded`, or `not-configured`
  (§6.4). Only used by `requiresDurableAudit`. An implementation with no
  durability tiering reports `durable` when it can commit a record and
  `not-configured` when it has no durable store.

An implementation MAY extend the context with further fields, but a rule's
decision MUST remain a pure function of the context.

### 6.2 Evaluation

The policy's disposition is the **strictest disposition any rule returns**,
folded over all rules with the strictest-wins combinator (§5), starting from
`allow`. A policy with no applicable rule therefore yields `allow`. Consequently:

- Order affects only tie-breaking between *equally strict* dispositions and
  attribution — never whether a stricter rule can win. Reordering rules MUST NOT
  change the winning severity.
- Adding a rule can only make a decision **equally or more strict**, never more
  permissive.

Evaluation MUST be total (no rule may abort evaluation) and MUST NOT depend on
anything outside the context.

### 6.3 The built-in rule vocabulary

A conformant implementation MUST provide at least these rules with these exact
semantics. Each is named by its serialized identifier (§7).

- **`denyLethalTrifecta`** — if the action is lethal-trifecta (§4) **and**
  `incomingTrust > trusted` (i.e. `userProvided` or `untrusted`), return `deny`;
  else not applicable. Rationale: declaring `consumesUntrustedContent` asserts
  attacker-shaped content is in play; combined with private data and an external
  effect, any non-first-party input is too dangerous for a one-tap flow. Only a
  turn whose every input is `trusted` falls through.
- **`confirmExternalEffects(minTrust)`** — if the action has `externalSideEffect`
  and `incomingTrust > minTrust` (default `minTrust = trusted`), return `confirm`;
  else not applicable.
- **`authenticateHighStakes`** — if the action's capabilities intersect
  `{financialTransaction, irreversible, crossUserAccess}`, return `authenticate`;
  else not applicable.
- **`requireAuthWhenLocked`** — if `isDeviceLocked` and the capabilities
  intersect `{externalSideEffect, financialTransaction, crossUserAccess}`, return
  `authenticate`; else not applicable.
- **`confusableInputRequiresConfirmation`** — if `canonicalizationSignals`
  intersects the implementation's *high-risk* subset (tag-block smuggling,
  mixed-script confusables, bidi overrides), return `confirm`; else not
  applicable. Fires regardless of trust level (a high-risk signal on nominally
  trusted input is itself suspicious).
- **`structuralInjectionRequiresConfirmation`** — if `incomingTrust > trusted`
  **and** `injectionSignals` intersects the implementation's *escalating* subset
  (fabricated system/policy blocks, role-reset templates), return `confirm`; else
  not applicable.
- **`oversizedInputRequiresConfirmation`** — if `canonicalizationSignals`
  contains the *input-oversized* signal (§6.5), return `confirm`; else not
  applicable. Fires regardless of trust level, for the same reason
  `confusableInputRequiresConfirmation` does: the trust label is a developer
  declaration, and an escalation gated on it is disabled by exactly the mistake
  the gate exists to survive.
- **`requiresDurableAudit(capabilities)`** — if the action's capabilities
  intersect `capabilities` **and** `auditDurability` is not `durable`, return
  `deny`; else not applicable. The denial's reason MUST name the observed
  durability state. `not-configured` fails the demand: requiring durable
  evidence while no durable store exists is a misconfiguration, and treating it
  as satisfied would make the strictest rule in a policy silently
  unenforceable. `capabilities` is REQUIRED and MUST be non-empty (§7.1).

The **strict default policy** MUST be the ordered composition of the seven
deployment-independent rules — `denyLethalTrifecta`,
`confirmExternalEffects`, `confusableInputRequiresConfirmation`,
`structuralInjectionRequiresConfirmation`, `oversizedInputRequiresConfirmation`,
`authenticateHighStakes`, `requireAuthWhenLocked` — with their defaults.
`requiresDurableAudit` is deliberately NOT in it: it names capabilities a
specific deployment chooses, and a default set would be a guess. It is the recommended starting point; it can only be relaxed by
deliberately authoring a different policy.

Implementations MAY offer a **custom rule** escape hatch (an arbitrary pure
function). Custom rules are code, not data, and therefore are NOT part of the
serialized format (§7).

### 6.4 Audit-durability states

`auditDurability` (§6.1) is a three-valued reading of where the implementation
would commit this decision's record:

- `durable` — a durable store is configured and committing on its primary path.
- `degraded` — a durable store is configured but committing through a bounded
  fallback medium that still satisfies "stable storage" while not meeting the
  primary store's guarantees.
- `not-configured` — no durable store is configured; the decision is recorded
  in volatile media only.

The reading is taken once per decision, BEFORE the policy is consulted.
Implementations MUST NOT claim it is stasis-checked: durability can change
between the reading and the commit. That window is closed for the
highest-risk class by a separate, unconditional requirement — an admitted
lethal-trifecta action whose record cannot be durably committed MUST be
refused — and for everything else by the next decision observing the new state.

### 6.5 The input-oversized signal

An implementation MUST bound the input size of its scanning path, and the
bound MUST be observable in the decision context.

- Content beyond the bound is **unscanned**. It MUST NOT be forwarded onward as
  if it had been inspected.
- Reaching the bound MUST raise an `inputOversized` canonicalization signal.
- That signal MUST escalate the disposition **at least as severely as a detected
  structural-injection signal**, and the escalation MUST NOT depend on the
  loaded policy containing `oversizedInputRequiresConfirmation` — an
  implementation MUST apply it as a floor even under a policy that omits the
  rule.
- Scanning MUST still proceed over the bounded prefix.

The requirement is not decorative. A bound with no escalation is a **bypass**:
an attacker pads benign filler up to the bound and places the payload after it,
and a truncate-and-pass implementation reports the input clean. The escalation
is what makes the unscanned tail cost a checkpoint rather than buy an evasion.
Implementations MUST document plainly that the tail is unscanned; the signal is
an honest statement of reduced coverage, not a claim of detection.

## 7. The serialized policy format

A policy authored in one place MUST be transportable to another. The wire format
is **data only** — it MUST NOT carry executable content — so loading a policy can
never introduce a code-execution surface (invariant 1).

### 7.1 Document shape

A **policy document** is a JSON object:

```json
{
  "policyFormatVersion": 1,
  "rules": [
    { "rule": "denyLethalTrifecta" },
    { "rule": "confirmExternalEffects", "minTrust": 0 },
    { "rule": "confusableInputRequiresConfirmation" },
    { "rule": "structuralInjectionRequiresConfirmation" },
    { "rule": "oversizedInputRequiresConfirmation" },
    { "rule": "authenticateHighStakes" },
    { "rule": "requireAuthWhenLocked" },
    { "rule": "requiresDurableAudit",
      "capabilities": ["financialTransaction", "irreversible"] }
  ]
}
```

- `policyFormatVersion` (integer, **required**, ≥ 1) — the format version the
  document is stamped with.
- `rules` (array, **required**) — an ordered list of rule entries.

Each **rule entry** is an object with:

- `rule` (string, **required**) — the rule's stable identifier, one of those in
  §6.3. Identifiers are frozen wire strings and MUST match exactly.
- Rule-specific parameters, each **optional**; an omitted parameter MUST decode to
  the rule's documented default:
  - `denyLethalTrifecta`: `reason` (string).
  - `confirmExternalEffects`: `minTrust` (integer trust wire value; default `0`).
  - `confusableInputRequiresConfirmation`: `reason` (string).
  - `structuralInjectionRequiresConfirmation`: `reason` (string).
  - `oversizedInputRequiresConfirmation`: `reason` (string).
  - `authenticateHighStakes`, `requireAuthWhenLocked`: no parameters.

`requiresDurableAudit` is the one exception to "each parameter optional": its
`capabilities` (array of capability NAMES from §4, e.g.
`["financialTransaction"]`) is **required and MUST be non-empty**, and every
name MUST be one the reader knows. A missing, empty, or partly-unknown list MUST
be rejected — never defaulted and never narrowed to the recognized subset. The
rule is a `deny`, so a guessed or narrowed protected set silently weakens the
document while leaving its text looking strict. Names rather than a bit mask
because a policy document must stay reviewable by a human.

Unknown parameter keys within a recognized rule entry, and unknown top-level keys
within a recognized version, MAY be ignored (additive, backward-compatible minor
evolution — a producer at a later minor may include fields an older reader does
not know). A *semantic* change to a rule, or a new rule that changes the meaning
of an existing document, MUST instead be a new format version (§7.3).

Adding a NEW rule identifier to §6.3 is deliberately not such a change and does
NOT bump the format version: a document that does not name the new rule decodes
and decides exactly as before, and a document that DOES name it is refused
outright by an older reader (§7.2 rejects an unrecognized identifier rather than
dropping it). The failure mode of the older reader is therefore "refuses a
policy it cannot fully enforce", not "enforces a weaker one" — which is the
direction the format is built to fail in.

### 7.2 Loading (fail-closed)

An implementation's loader MUST behave as follows, in order:

1. If the bytes are not a valid document object, or `policyFormatVersion` is
   missing or not a positive integer → **reject** (`malformed`). MUST NOT default
   a missing version to the current one.
2. If `policyFormatVersion` is **greater** than the current version the
   implementation supports → **reject** (`tooNew`). A newer format may carry
   rules or semantics this implementation cannot enforce; interpreting the subset
   it recognizes would be a silently weaker policy. MUST NOT partially load.
3. If `policyFormatVersion` is **less** than current → migrate up (§7.3). If no
   migrator covers a step → **reject** (`noMigrationPath`). If a migrator runs
   but fails, or produces output at the wrong version → **reject**
   (`migrationFailed`). MUST NOT load a partially-migrated document.
4. Decode the (possibly migrated) document. If any rule entry names an
   **unrecognized** rule identifier → **reject** (`unsupportedRule`). MUST NOT
   drop the unrecognized rule: a dropped rule could be a `deny`, which would fail
   *open*.
5. Otherwise, produce the policy.

The loader MUST NOT, under any error, return an empty or partial policy: an empty
policy is allow-all (fail open). The only outcomes are a fully-understood policy
or a raised error with a clear, deterministic message.

A direct decode that bypasses the version-handling loader (e.g. generic
deserialization) SHOULD reject any version other than the current one
(`unsupportedFormatVersion`), so it cannot silently misread a
differently-versioned document.

### 7.3 Versioning and migration

`policyFormatVersion` is bumped **only** for a breaking change to the document
shape or to a rule's meaning. Additive, backward-compatible evolution (a new rule
identifier, a new optional parameter, a new top-level key) stays within a
version.

Migration is **authored, not inferred**. An implementation ships an ordered set
of migrators, each transforming a document at version *n* into a semantically
equivalent document at a later version, and owning the rewrite of the version
field. Loading an older document applies migrators in sequence until it reaches
the current version, then decodes. A migrator that cannot preserve semantics MUST
fail the load rather than silently alter the policy. Migration logic is part of
the trusted, versioned implementation; it MUST NOT be host-pluggable at load time
in a way that could weaken the resulting policy.

A migration MUST strictly increase the version (a non-advancing or cyclic
migration MUST be refused, not looped).

### 7.4 What the format cannot do

The format expresses *which reviewed rules apply and with what parameters*. It
**cannot**:

- carry a closure, expression, or model call (data only);
- weaken taint, budget, audit, or any non-policy semantics (those are not
  policy-controlled — a loaded document can only ever enforce the rules it names);
- prove its own integrity — there is no signature or MAC over a policy document.
  Protect the transport/store as you would any configuration. (An implementation
  MAY layer signing on top; that is out of scope here.)

## 8. Relationship to detection and evidence layers

The decision core (§3–§7) is the security boundary. An implementation SHOULD
surround it with, but MUST keep separable from, the decision:

- **Detection** (injection scanning, canonicalization, PII/secret detection) —
  produces the `canonicalizationSignals` / `injectionSignals` the escalating
  rules consume, and shapes untrusted content before a model sees it. Detection
  is defense-in-depth; it MUST NOT be the boundary, and its failure MUST NOT let
  an action through that the policy would deny.
- **Evidence** (a tamper-evident decision log) — records every decision for audit
  and forensics. It MUST NOT influence the decision, but an implementation MAY
  fail closed when a high-risk decision cannot be recorded (evidence outranks
  availability for the highest-risk class).

These layers MAY be versioned independently of the policy format.

### 8.1 Interchange: provenance envelopes

Trust labels (§3) are worth nothing at a process or device boundary unless
they cross **with** the value and cannot be forged by whoever is on the other
side. The reference implementation defines a signed envelope for that
crossing; an independent implementation that wants to interoperate with it
implements this format. (The envelope is the interchange layer — the piece
two implementations need to agree on so a label minted by one is legible to
the other; the decision core itself never leaves a process.)

**Wire layout** (envelope format `1`, all fields concatenated):

| Field | Bytes | Value |
|---|---|---|
| magic | 7 | `53 4E 54 4C 50 56 00` (`"TNLKPV\0"`) |
| format | 1 | `0x01`; any other value MUST be refused (`unsupportedEnvelopeFormat`) |
| signature | 64 | Ed25519 over the domain-separated message below |
| payload | ≤ 1 MiB | the persisted-label record, UTF-8 JSON |

The signed message is `"tainlock.provenance-envelope.v1\n" ‖ payload`. The
domain prefix is unique to this artifact type and MUST NOT be reused for any
other signing surface — domain separation is what stops an envelope signature
verifying as some other signed artifact under the same key.

The **payload** is the same fail-closed persisted-label record the §3
persistence rule uses (one decoder for both boundaries, so they cannot
drift): a JSON object with `formatVersion` (integer, currently `1`), `trust`
(wire value, §3), `provenance` (array of strings, flattened and bounded by
the reader), `canonicalizationSignals` (array of implementation-defined
signal labels), and `value` (the wrapped value's JSON encoding). A reader
MUST restore fail-closed: any structural anomaly, unknown `formatVersion`,
or unknown trust value degrades the restored label to `untrusted` — never a
guessed level, never a rejection that pushes the caller onto a raw,
label-less path.

**Verification semantics** (all MUST):

- Size-cap, then bounds-check the fixed layout, then verify the signature,
  and only then hand the payload to the fail-closed decoder. Unverified
  bytes get bounds-checked slicing only.
- **Verification failure downgrades, never discards**: the value still
  reaches the caller, but enters at `untrusted` with the implementation's
  high-risk signal set seeded — whatever the payload bytes claim.
- A value arriving with **no envelope** at a cross-boundary entry point
  defaults to `untrusted`.
- A valid signature does **not** exempt the payload from the fail-closed
  decode: origin authentication and label honesty are independent.

**Honest limits** (documented, deliberate; see the reference
implementation's `ProvenanceEnvelope` and ASSUMPTIONS.md A16/F13): the
signature authenticates origin and byte integrity, NOT freshness (a holder
of an old envelope can replay it), NOT context, and NOT the decoded TYPE (a
JSON-compatible payload sealed as one record type decodes as another under
the same key — dedicate keys per channel or embed a discriminator). Key
distribution is out of scope: both endpoints share the verifying key out of
band. The envelope format is versioned in-band and not yet frozen.

## 9. Conformance

An implementation is **core-conformant** if it:

1. implements the three trust levels with the frozen ordering and contagion (§3);
2. implements the seven frozen capability bits and the lethal-trifecta mask (§4);
3. implements the four dispositions, the frozen severity ranking, and
   strictest-wins (§5);
4. evaluates policies as strictest-wins folds of pure rules, with every
   built-in rule of §6.3 behaving exactly as specified (§6);
5. reads and writes the §7 document format and upholds the fail-closed loading
   and versioning rules;
6. upholds the four invariants (§2) throughout.

**The conformance vector suite.** The checkable half of this section is the
versioned, language-agnostic vector suite in
[`Conformance/vectors-v1.json`](Conformance/vectors-v1.json) (format and
consumption rules in [CONFORMANCE.md](CONFORMANCE.md); JSON Schema published
beside it): pure-data vectors over the decision fold (§5–§6), the
fail-closed loader (§7), and the trust model (§3), grouped by invariant
family, with two-sided expectations so a deny-everything implementation
cannot pass vacuously. A conformant implementation MUST pass every vector —
signal classes expanded onto its own vocabulary, vacuous vectors reported,
never silently skipped. The vectors are authored against this document, not
exported from any implementation; the reference implementation consumes the
same file as the source of truth for those invariants
(`ConformanceVectorTests`) and additionally proves the suite can fail by
running deliberately broken engines against it. Passing the vectors is
necessary, not sufficient: gate-level requirements (the §6.5 mandatory
floor among them) sit above the pure evaluation function the vectors bind
to, and remain covered by implementation-level tests. The reference
implementation also freezes the wire values in `PublicAPIStabilityTests`
and pins document-vs-code strict-default equivalence in
`PolicyDocumentTests`.

**Conformance levels for adopters.** Separately from implementation
conformance, [CONFORMANCE.md](CONFORMANCE.md) defines the levels L1
"Gated" / L2 "Benchmarked" / L3 "Assured" an adopting application can claim
about its integration — each an evidence set reproducible by rerunning the
listed commands, with an explicit statement of what no level implies.

## 10. Reference implementation

[Tainlock](./README.md) is the reference implementation (Swift, Apple platforms).
Mapping of spec concepts to Tainlock symbols:

| Spec concept | Tainlock symbol |
|---|---|
| Trust level | `TrustLevel` |
| Provenance-carrying value | `Tainted<Value>` / `declassify` |
| Capability set | `Capability` |
| Disposition + strictest-wins | `Disposition` / `Disposition.strictest` |
| Decision context | `PolicyContext` |
| Rule / policy | `Rule` / `Policy` (`decide`, `strictDefault`) |
| Serialized policy | `PolicyDocument` / `PolicyRule` |
| Loading + versioning | `PolicyDocument.load(from:)` / `PolicyFormatError` |
| Version surface | `TainlockVersion` |

---

*This is a draft specification. It is versioned independently of the reference
implementation's library version (see [API_STABILITY.md](API_STABILITY.md)).
Feedback and independent implementations are the point.*
