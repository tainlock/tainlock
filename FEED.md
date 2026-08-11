# FEED.md — The Sentinel threat-intelligence feed

This document defines how Sentinel's updatable detection data becomes an
**operated, curated, signed feed**: the publication process, the cadence
commitment, key custody, the provenance every release carries, and the
transparency log that lets any adopter prove they received the same release
as everyone else. The *mechanism* (signed rule packs, key rotation,
revocation, rollback floors, staleness detection) is specified in code —
`Sources/Sentinel/Rules/` — and frozen by `PublicAPIStabilityTests`. This
document is the *operations* layer on top.

**The bright line, first.** The feed improves DETECTION coverage over time.
It never touches gate or policy semantics: the pack format has no
representation for weakening a control (`RulePack.swift`), provenance and the
transparency log are adopter-side verification artifacts that no runtime
security decision reads (pinned by `RulePackFeedTests/runtimeIsolation`), and
a device that never receives a single feed artifact runs the byte-identical
built-in baseline. A starved or offline device degrades to that baseline with
a **visible** staleness signal (`RulePackInstaller.stalenessReport`), never
silently. The feed makes Sentinel current; the gate makes it safe.

## 1. What a release is

One feed release publishes up to three artifacts, all verified by
`RulePackVerifier` against keys pinned in the adopter's binary:

| Artifact | Magic | What it is |
|---|---|---|
| Rule pack | `SNTLRP` | The detection data itself: confusable folds, injection needles, secret patterns, tighten-only entropy values, adversarial corpus entries. Additive-only by format. |
| Provenance | `SNTLPV` | The release's signed lineage: pack version, publication time, a human-readable changelog of the threat classes added, and **the id of every corpus case that motivated each entry**. Bound to the exact pack envelope bytes by SHA-256, so lineage cannot be forged for or transplanted onto other bytes. |
| Transparency log | `SNTLTL` | The append-only, hash-chained record of every release ever published (see §4). |

Revocation lists (`SNTLRL`) and signing-key certificates are published on the
same channel when keys rotate or burn; they are rare, root-signed events.

Provenance is a **separate signed artifact**, not fields inside the pack, on
purpose: the pack payload format is frozen at version 1 and its unknown-field
sweep is a deliberately low-noise channel — provenance fields inside the
payload would either trip that channel on every older binary or lock older
binaries out with a format bump. The cost is stated honestly: a pack can
circulate without its provenance. Absence is visible (the adopter simply does
not hold the artifact), never silent, and pack verification does not depend
on it.

## 2. Distribution: the host fetches, Sentinel verifies

Sentinel contains **no network code**. The feed is data an adopter pulls
however they like — their CDN, their MDM, an air-gapped copy on removable
media — and hands to `RulePackVerifier`/`RulePackInstaller` as bytes. There
is no service dependency, no phone-home, no account: an adopter who never
fetches anything is fully functional on the built-in baseline forever. The
value of the feed is the **content and its provenance**, not an operational
coupling — which is also why the feed is an asset with no liability tail: it
can pause, move, or change hands without any deployed gate changing behavior.

## 3. How a disclosure becomes a feed entry

The pipeline, end to end — every step already exists in this repository:

1. **Disclosure.** A researcher reports per [`SECURITY.md`](SECURITY.md).
2. **Corpus case, failing-first.** The report becomes an `AttackCase` (or
   `EgressCase`) via `Scripts/new-corpus-case.py`, committed in the same
   change as any new `ASSUMPTIONS.md` row it revealed. The case id (e.g.
   `INJ-041`) is minted here.
3. **Detection data.** If the class is expressible as pack data (needles,
   folds, patterns, entropy), the entry is authored into the next pack.
   Gate-level fixes ship as library releases, not packs — packs cannot touch
   gate semantics, by format.
4. **Proof the entry fires.** The pack ships its own corpus entries;
   `RulePackCorpusRunner` (SentinelTestKit) replays them against the real
   scanner *with the pack in force* in the feed's authoring CI. A pack whose
   needles do not fire does not publish.
5. **Provenance.** The release's `RulePackProvenance` cites the motivating
   corpus-case ids per entry. Authoring CI checks every cited id resolves
   against the shipped corpora — on-device verification checks the id's
   *shape* only, and says so (`RulePackProvenance.swift`).
6. **Sign.** Pack and provenance are signed by the current signing key under
   the root-issued certificate (envelope format 2; `RulePackSigner` runs in
   the signing environment, never on-device).
7. **Log.** The transparency log gains one entry — index, pack version, pack
   envelope digest, provenance envelope digest, timestamp, chained to the
   previous entry's hash — and the whole log is re-signed and published
   beside the release.

## 4. The transparency log

**Design.** The same tamper-evident idea as `SecureAuditLog`, applied to
releases: each entry commits to its predecessor by SHA-256, indices are
contiguous from 0, pack versions strictly increase, and the first entry links
to a 64-zero genesis constant. The whole log is one signed artifact,
re-verified in full on every read — releases number in the hundreds over the
feed's lifetime, so there are deliberately no Merkle consistency proofs, no
partial views, and no verifier state to desynchronize. The entry cap (2048)
is sized so a full log still fits the 1 MiB payload cap; the fit is pinned by
test.

**Entry hash layout** (so a verifier in any language can reimplement it):
SHA-256 over the concatenation of

```
"sentinel.rulepack.transparency-log.entry.v1\n"
index                     (UInt64, big-endian, 8 bytes)
packVersion               (UInt64, big-endian, 8 bytes)
packEnvelopeDigest        (raw 32 bytes)
provenance presence byte  (0x01 if present, 0x00 if absent)
provenanceEnvelopeDigest  (raw 32 bytes; zeros if absent)
publishedAtMillis         (Int64 two's-complement, big-endian, 8 bytes)
previousEntryHash         (raw 32 bytes)
```

rendered as lowercase hex. Envelope digests are SHA-256 over the *complete*
signed envelope bytes as published, so a digest names one exact artifact,
signatures included.

**What an adopter does with it.** The reference verifier ships in the
library:

```swift
let verified = try verifier.verifyTransparencyLog(logEnvelope)   // origin + chain
verified.includes(packEnvelopeDigest:                            // inclusion
    RulePackVerifier.envelopeDigest(packEnvelope))
verified.isAppendOnlyExtension(of: retainedSnapshot)             // append-only
```

Retain each verified log — the shipped append-only check
(`isAppendOnlyExtension(of:)`) compares full entry lists, so a retained
`headHash` alone cannot drive it. On every fetch, check the new log
**extends** the retained one before accepting it, and check the pack you were
served is **included**. The `headHash` serves the out-of-band half: two
adopters comparing `headHash` values compare their entire histories in one
string. An adopter who retains nothing has **no split-view protection at
all** — the per-artifact guarantees (origin, internal chain validity) still
hold, but nothing distinguishes an internally consistent forged log from the
real history (§7). This is what
defeats a targeted "special pack for one victim": a pack served to one
adopter but absent from the public log fails the inclusion check, and a log
rewritten to hide it fails the append-only check against any snapshot
retained from before the rewrite.

**Location.** The canonical log is published alongside each release on the
feed's distribution channel, and its current `headHash` is included in the
release announcement. Until the first public feed release, no log exists;
the first release creates entry 0.

## 5. Cadence commitment

- **Scheduled releases:** monthly, even when the delta is small — a cadence
  that only ships "when something happens" cannot be distinguished from a
  stalled feed, and the staleness detector (`maxPackAge`) is calibrated
  against a promised rhythm.
- **Out-of-band releases:** within days for an attack class observed in
  active use, versioned like any other release and logged like any other
  entry.
- **Idempotent redelivery:** serving the current release again is a no-op by
  design (`RulePackInstaller` does not reset the staleness clock for a
  same-version re-install), so mirrors can be dumb.
- Recommended adopter setting: `maxPackAge` of 2–3× the scheduled cadence.
  Staleness degrades detection coverage only, never gate semantics, and it is
  the adopter's signal to check their delivery path.

This is a commitment, not a measurement. The published transparency log *is*
the measurement — anyone can read the cadence actually kept out of the
timestamps in the log, which is exactly why they are in the signed payload.

## 6. Key custody

- **Root key:** offline, hardware-backed where available. It signs exactly
  two things — signing-key certificates and revocation lists — both rare,
  reviewed, auditable events. It never touches release automation. Root
  compromise is recovered by app update, like any pinned-key scheme; the pack
  format's additive-only rule bounds what even that compromise can do to
  deployed gates.
- **Signing key:** the day-to-day release signer, held in the signing
  environment (CI secret or signing service), **disposable by design**.
  Rotation = certify a successor (no app update needed); compromise =
  revocation list (kill switch, permanent on-device union).
- **No time-based expiry, on purpose:** verification stays deterministic and
  the device clock is never a security input. Revocation is the kill switch.

## 7. Honest limits — what the feed does NOT guarantee

- **A compromised signing key** can publish noisy-but-valid packs (bounded:
  the format is additive-only, so at worst false-positive noise, never a
  weakened control) and can fork the transparency log — *until revoked*.
  Fork detection is the adopter's retained snapshot plus the append-only
  check; it is detection, not prevention, and it requires the adopter to
  actually retain and compare (`ASSUMPTIONS.md` F14/F15).
- **Timestamps are data.** Signed, human-meaningful, and rendered — but no
  verification step reads a clock, so a lying timestamp is caught by
  cross-checking the log against the world (announcements, mirrors), not by
  the verifier.
- **Provenance is attributable, not true.** A signature proves who published
  the lineage, not that the lineage is editorially accurate. The
  cited-ids-resolve check runs in authoring CI; on-device checks are shape
  only.
- **Blocked delivery is starvation, not bypass.** An attacker who can block
  the feed freezes detection coverage at the baseline or last-activated pack
  — visibly, via staleness. Gate and policy semantics are untouched.
- **No operational history is claimed by this document.** The reputation
  half of the feed — cadence actually kept, attack classes actually caught
  first — accrues in the public transparency log and the corpus's git
  history, or it does not exist.
