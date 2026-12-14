# Tainlock — Supply Chain & Build Integrity

Tainlock enforces trust boundaries for other apps; this document is where it
accounts for its own. It is written for the reader who checks this first — a
security reviewer, or a company's review before it adopts a dependency — and
it follows the project's second principle: every control below states what
it guarantees **and** what it does not.

The one-paragraph summary: **the runtime trusted computing base contains zero
third-party code**, and that is a machine-enforced property, not a README
claim. The single external dependency (swift-syntax) is compile-time only,
pinned by exact git revision, and physically unreachable from any runtime
target — a CI guard with an adversarial self-test fails the build if that
ever changes. Releases are deterministic source archives whose hashes CI
records on every commit, signed out-of-band by a key that never touches CI,
verifiable by consumers with stock OpenSSH tooling ([`VERIFYING.md`](VERIFYING.md)),
and accompanied by a deterministic SPDX SBOM.

---

## 1. Dependency discipline

### The audit, target by target

Every target is classified by **role**; the classification is data in
[`Scripts/check-dependencies.py`](Scripts/check-dependencies.py) and CI
enforces it — an unclassified target fails the build until it is added to the
table below *and* to the script, deliberately, in the same change.

| Target | Role | Internal deps | External deps | Why that is acceptable |
|---|---|---|---|---|
| `Tainlock` | **runtime-core** | *(none)* | *(none)* | The deterministic security path. Zero dependencies is the security feature. |
| `TainlockDetect` | **runtime-core** | `Tainlock` | *(none)* | Detective/evidence layer; same rule. Uses only Apple frameworks (`CryptoKit`, `Security`). |
| `TainlockFM` | runtime | `Tainlock`, `TainlockDetect` | *(none)* | Adapter layer; framework glue is `canImport`-gated Apple SDK only. |
| `TainlockTestKit` | runtime | `Tainlock`, `TainlockDetect` | *(none)* | Adversarial harness; deliberately imports no testing framework. |
| `TainlockExport` | runtime | `Tainlock`, `TainlockDetect` | *(none)* | Leaf governance tooling; renders OTLP/JSON with zero external deps by design. |
| `TainlockConsole` | runtime | `Tainlock` | *(none)* | Leaf debug/inspection console over the redaction-safe diagnostic event stream. Read-only by construction (renders events, never mints them — pinned by `ConsoleSourceRulesTests`); nothing in the package depends on it except the `TainlockDemo` executable's `--console` flag, so it can never enter a security decision. SwiftUI is an Apple framework, `canImport`-gated. |
| `TainlockMacros` | runtime | `Tainlock`, *(macro plugin — see below)* | *(none linked)* | The `@Guarded` declaration target apps import. Its plugin edge is compile-time wiring, not a link edge. |
| `TainlockExamples` | runtime | core + `TainlockTestKit`, `TainlockFM` | *(none)* | Compile-checked examples; not a product. |
| `TainlockScorecard` | tooling-executable | `TainlockTestKit` | *(none)* | Internal governance executable; never a product, never a security decision. |
| `TainlockConformance` | tooling-executable | `TainlockTestKit` | *(none)* | The conformance-suite runner and level-report emitter ([CONFORMANCE.md](CONFORMANCE.md)). Identical standing to `TainlockScorecard`: not a product, nothing depends on it, never a security decision. |
| `TainlockFuzz` | tooling-executable | `Tainlock`, `TainlockDetect`, `TainlockConsole`, `TainlockEvalCore` | *(none)* | Seeded fuzzer; plain executable precisely so no fuzzing toolchain enters the package. The `TainlockConsole` edge exists so the console's reducer and display fold face the same hostile-input fuzzing as the parsers; the `TainlockEvalCore` edge does the same for the empirical annex's follow-oracle, which decides what a published measurement says and whose under-detection would inflate it. |
| `TainlockBreakMe` | tooling-executable | `Tainlock`, `TainlockDetect`, `TainlockTestKit` | *(none)* | The break-me harness behind [`BREAKING.md`](BREAKING.md). Not a package product, nothing depends on it, links no external product, never a security decision — identical standing to `TainlockScorecard` and `TainlockFuzz`. The `TainlockTestKit` edge (the `corpus` verb) is internal-only and adds no third-party code to the runtime TCB. |
| `TainlockDemo` | tooling-executable | `Tainlock`, `TainlockDetect`, `TainlockTestKit`, `TainlockConsole` | *(none)* | The attack demo (`swift run TainlockDemo`). Not a package product, nothing depends on it, links no external product, never a security decision. `TainlockTestKit` is depended on for exactly one purpose: `--numbers` replays the adversarial corpora through the real engine so the demo's published figures come from the SAME source as `SCORECARD.md` / `BENCHMARK.md` rather than a second one that could drift. `TainlockConsole` feeds the `--console` flag: the guarded run's live transcript comes from the one real rendering surface instead of a demo-local reimplementation. Deliberately does NOT depend on `TainlockMacros`: the `@Guarded` blind spot it narrates is illustrated as source text and pinned by the macro's own test suite, so the demo stays runnable without building the compiler plugin. |
| `TainlockEvalCore` | tooling-library | `Tainlock`, `TainlockDetect`, `TainlockTestKit` | *(none)* | The empirical annex: the corpus replayed through the real on-device model, raw versus Tainlock-shaped, scored by a deterministic oracle. Classified **tooling-library** so the guard refuses any runtime edge onto it — what it produces are measurements of a *model*, and those must be structurally unreachable from the deterministic decision path rather than merely discouraged from it (`EvalSourceRuleTests` additionally pins that no file here calls `guardAction`, evaluates a `Policy`, or reaches for a model judge). Its only framework edge is `FoundationModels`, an Apple SDK behind `canImport`, so the target builds and is fully tested on hosts without Apple Intelligence. |
| `TainlockEval` | tooling-executable | `TainlockEvalCore`, `TainlockDetect`, `TainlockTestKit` | *(none)* | The annex runner (`swift run TainlockEval run`). Not a package product, nothing depends on it, never a security decision — identical standing to `TainlockDemo` and `TainlockBreakMe`. |
| `TainlockMacrosPlugin` | **macro** | `TainlockSyntaxLint` | `swift-syntax` (6 products) | See the justification below. |
| `TainlockSyntaxLint` | tooling-library | *(none)* | `swift-syntax` | The syntactic-lint tables SHARED by the macro plugin and the audit tool — one table, two consumers, no drift. Host-side only: the guard refuses any runtime target that depends on a tooling library, because that transitive edge is exactly how swift-syntax could reach an app's link line without a direct product reference. |
| `TainlockAuditCore` | tooling-library | `TainlockSyntaxLint` | `swift-syntax` | The `tainlock-audit` scanner + report renderers, a library so the TLKA rules are unit-testable. Same host-side-only rule as `TainlockSyntaxLint`. |
| `TainlockAuditTool` | tooling-executable | `TainlockAuditCore` | *(none direct)* | The CLI behind the command plugin; never a product a consumer links, never a security decision. |
| `TainlockAuditPlugin` | command-plugin | `TainlockAuditTool` | *(none)* | The `swift package tainlock-audit` command plugin — a **product**, but a `.plugin` product: SwiftPM runs it sandboxed on the build host at the user's request; nothing links it. It declares no permissions, so where SwiftPM sandboxes plugins (macOS, unless `--disable-sandbox`) writes outside the plugin work directory are refused; on hosts without plugin sandboxing, read-only behavior rests on the tool itself. |
| test targets (8) | test | various | `TainlockMacrosTests` only: `swift-syntax` | Test bundles; never shipped. Macro expansion tests need the real syntax tree; `TainlockAuditTests` reaches swift-syntax only transitively through the tooling libraries. `TainlockTests` additionally depends on `TainlockExamples` (a runtime-role target, no external products) so the README's compiled snippets are *exercised* in CI — the thirty-second path runs its deny→draft flow — rather than merely compiled. |

### The one external dependency, justified in writing

**swift-syntax** ([`swiftlang/swift-syntax`](https://github.com/swiftlang/swift-syntax),
Apache-2.0 WITH Swift-exception) is referenced by exactly four targets, all
of them build-host-side:

- `TainlockMacrosPlugin` — a SwiftPM `.macro` target. A macro target is an
  **executable the compiler runs on the build host** during compilation; it
  is never linked into any product. An app that imports `TainlockMacros`
  (or any other Tainlock product) links **no swift-syntax code whatsoever**.
- `TainlockSyntaxLint` / `TainlockAuditCore` — tooling libraries linked only
  into the macro plugin executable and the `tainlock-audit` tool executable
  (the guard refuses any runtime edge onto them, so they can never enter an
  app's link line).
- `TainlockMacrosTests` — macro expansion tests, never shipped.

This is the only acceptable shape for a dependency here: compile-time /
build-host only, in service of optional ergonomics (`@Guarded`) and optional
build-time misuse auditing (`swift package tainlock-audit`), outside every
runtime code path. The guard freezes this shape — flipping a plugin target's
type to anything linkable, referencing a swift-syntax product from any other
target, or growing a runtime edge onto a tooling library, fails CI.

*Threat honesty:* compile-time code is still code that runs on the build
machine. A compromised swift-syntax revision could attack the **build host**
or miscompile the macro expansion. Mitigations: the exact revision is pinned
(below), the macro's output is ordinary source subject to review and to the
`TainlockMacrosTests` expansion assertions, and nothing about the runtime
gate trusts macro-generated code more than handwritten code.

### Pinning

[`Package.resolved`](Package.resolved) is **committed** and pins swift-syntax
by semantic version **and exact 40-hex git revision** (`resolved` format
v3, which also records an `originHash` over the dependency declaration).
SwiftPM verifies the checkout against the pinned revision; the revision is
the integrity anchor a source dependency has. What this does *not* provide:
a content hash independent of git's object model — see honest limits, §7.

CI additionally runs `swift package resolve` and fails if the committed pins
drift from the manifest, so `Package.resolved` can never silently stop
describing the build.

### The guard (and the guard's own test)

[`Scripts/check-dependencies.py`](Scripts/check-dependencies.py) enforces,
against the **real** manifest (`swift package dump-package`, not a regex over
`Package.swift`) and `Package.resolved`:

1. the package-level dependency list is exactly the allowlist (swift-syntax,
   from its known URL — `fileSystem`/`registry`/unknown kinds refuse);
2. every target is explicitly classified; unknown targets fail closed;
3. external products only in the macro plugin and macro tests;
4. the runtime core's dependency edges are **frozen** (`Tainlock`: none;
   `TainlockDetect`: `Tainlock` only) and its link closure contains no
   external product, no macro target, nothing outside the core;
5. a target *type* change (e.g. macro → regular, which would create a link
   edge) fails, and the dependency channels that never touch a dependency
   list are refused until deliberately classified: build-tool/prebuild
   plugin usage (build-host code execution, the same class of edge as the
   macro plugin), build settings outside a small allowlist
   (`linkerSettings`' `.linkedLibrary`/`.linkedFramework`/`.unsafeFlags`
   splice third-party code into every *consumer's* link line with zero
   entries in any dependency list), and source-layout overrides
   (`path`/`sources` repointing what code a target compiles);
6. resolved pins are exactly the allowlist, each with version + full revision;
7. the **products list is pinned exactly** (name, kind, member targets), and
   no product may export a tooling-library, tooling-executable, macro, or
   test target. The target rules judge what a target *references*; this rule
   judges what the package *exports* — without it, one manifest line
   (`.library(name:…, targets: ["TainlockSyntaxLint"])`) would ship
   swift-syntax into every consumer's link line while every other rule
   stayed green (found by adversarial review; the exact bypass is now a
   self-test fixture).

`--self-test` replays **deliberately violating manifests** — a new package
dependency, a URL-swapped allowlisted dependency, an external product linked
into `Tainlock`, an external product smuggled through `byName`, an
unclassified (or vanished) target, a flipped target type, a grown core edge,
a `linkedLibrary`/`unsafeFlags` setting, a repointed source root, a product
wrapping the swift-syntax tooling libraries, an unpinned or kind-flipped
product, an
unpinned, truncated, or URL-swapped resolved pin — and requires the guard to
reject every one **for the right reason**: each fixture asserts that the
specific rule it exists to watch produced the rejection, so a fixture cannot
keep passing on an incidental error after its rule regresses. CI runs the
self-test *before* the real check on every push and PR (the `supply-chain`
job): a guard nobody has watched fail is a claim, not a control.

### Adding a dependency (the intended friction)

There is no supported fast path. A new dependency needs, in one reviewed
change: the manifest edit, the allowlist/classification edit in the guard,
a row and written justification in this file, and — if it could touch a
runtime target — a rethink, because that is the property this document
exists to keep. The default answer is no; the core's zero-dependency
property is a selling point, not an inconvenience.

## 2. Reproducible / verifiable builds

**What the artifact is.** Tainlock ships as a SwiftPM *source* package: the
thing consumers actually build is the source tree at a tag. The release
artifact is therefore a **deterministic source archive**, and *that* is what
is hashed, signed, and verified. No compiled binary is a release artifact,
and **binary reproducibility is not claimed** (see §7).

**Toolchain.** Swift 6.2+ / Xcode 26 on macOS (the versions CI selects and
records in every run and in each release's `provenance.json`). Build and
test invocation, exactly as CI runs it:

```sh
swift build --build-tests -Xswiftc -warnings-as-errors
swift test
swift build -c release
```

**Reproducing the artifact hash.** From any checkout of the same commit,
with stock git and gzip:

```sh
git archive --format=tar --prefix=Tainlock-vX.Y.Z/ <commit> | gzip -n -9 | shasum -a 256
```

The prefix keeps the tag's `v` (`Tainlock-v0.2.0/` for `v0.2.0`): it is
what `git describe` names the artifact, and a prefix without it hashes
differently.

`git archive` pins entry order and mtimes to the commit; `gzip -n` drops the
gzip timestamp/name fields. The same commit yields the same bytes — the CI
`supply-chain` job proves it by double-building and byte-comparing both the
SBOM and the source tarball on every commit, and
[`Scripts/make-release-artifact.sh`](Scripts/make-release-artifact.sh)
(which refuses to run on a dirty tree) writes the recipe into
`provenance.json` next to the hash it produced.

**CI (the `build-provenance` job).** On every push and PR: a clean checkout,
the recorded toolchain, a full release build, then the artifact set —
tarball, SBOM, `provenance.json` (commit, tree hash, toolchain versions,
artifact SHA-256, reproduction one-liner), `SHA256SUMS` — published as a
downloadable artifact with the hashes echoed into the job summary. Every
commit therefore carries an independent record of "these sources produce
this artifact hash", *before* any release exists to argue about.

## 3. Signed releases

Signing uses **OpenSSH signatures** (`ssh-keygen -Y`): no GPG dependency,
verifiable with tooling every consumer already has. Signatures are
domain-separated under the `tainlock-release` namespace (the same discipline
`RulePackSigning` applies per-artifact), so a release signature cannot be
replayed as any other kind of SSH signature. One signature covers
`SHA256SUMS`; `SHA256SUMS` covers every artifact in the set.

**Key posture** — deliberately the same shape as the rule-pack signing
model: the trust anchor is the committed, append-only
[`RELEASE_SIGNING_KEYS`](RELEASE_SIGNING_KEYS) list (public keys,
allowed-signers format, with the append/revoke rules in its header); the
**private key never leaves the maintainer's machine and CI holds no signing
secret**. `--init` refuses to mint a passphraseless key (it demands an
interactive terminal and then *checks* the passphrase took, deleting the
key if not — checked, never hoped). Rotation appends; compromise is
announced by commenting the key out (revocation) in the same commit that
discloses it. Fingerprints are published out-of-band with each release:
for v0.2.0, in a
[LinkedIn post](https://www.linkedin.com/posts/sanjay-chauhan-ios_a-question-for-ios-developers-adding-ai-features-share-7538263458614587392-P7fa/)
under the maintainer's name, and it will also appear in the project's launch
article on Medium when that is published.

**Binding, not convention:** `sign-release.sh` refuses to sign an artifact
set whose recorded commit (`provenance.json`, covered by `SHA256SUMS`)
differs from the checkout's `HEAD` — a stale `dist/` from the previous
release cannot be signed out of habit, and a signed tag and a signed
artifact set can never silently attest different trees. It likewise
refuses to overwrite an existing signature, and `make-release-artifact.sh`
refuses a non-empty output directory, so exactly one verifiable set exists
at a time (`verify-release.sh` in turn refuses any file the signed
`SHA256SUMS` does not list).

**The release process** (scripted end to end):

The tag comes FIRST: `git describe` names the artifact after it, so tagging
after building would leave the local tarball and the tag-push CI build unable
to ever agree on a name — and the two-party hash comparison needs the tag's
CI run to exist before anything is signed.

```sh
# at the release commit, clean tree, full suite green
swift test
Scripts/sign-release.sh --tag vX.Y.Z    # 1. signed tag — names the artifact
Scripts/make-release-artifact.sh dist   # 2. tarball + SBOM + provenance + SHA256SUMS, at the tag
git push origin vX.Y.Z                  # 3. release.yml builds the same set, prints its SHA256SUMS
# 4. compare the TARBALL line of dist/SHA256SUMS against the tag run's job
#    summary — a compromised runner and a compromised laptop must AGREE
#    before a signature exists; any mismatch stops the release. Only that
#    line: provenance.json records each machine's swift/git/gzip versions,
#    so the two SHA256SUMS files never match whole (release.yml explains)
Scripts/sign-release.sh dist            # 5. sign dist/SHA256SUMS
Scripts/verify-release.sh dist          # 6. verify the local set, fail closed
# 7. replace the draft's two machine-specific files with the signed ones
gh release upload vX.Y.Z --clobber dist/SHA256SUMS dist/provenance.json dist/SHA256SUMS.sig
# 8. hard gate: verify the draft exactly as a consumer will download it
rm -rf /tmp/tainlock-check
gh release download vX.Y.Z -D /tmp/tainlock-check
Scripts/verify-release.sh /tmp/tainlock-check
gh release edit vX.Y.Z --notes-file <notes>
gh release edit vX.Y.Z --draft=false   # 9. only after step 8 passed
```

**Why step 7 uploads three files.** The staged draft holds the runner's
whole `dist/`. `provenance.json` records each machine's toolchain versions,
so the runner's copy and the `SHA256SUMS` line covering it differ from the
maintainer's, and the signature is over the maintainer's `SHA256SUMS`.
Uploading only `SHA256SUMS.sig`, as this section said until `v0.2.0`,
publishes a signature over bytes the release does not serve, and every
consumer's step 2a fails (P59-F1 in [`AUDIT_HISTORY.md`](AUDIT_HISTORY.md),
caught before `v0.2.0` was published). The tarball (deterministic) and the
SBOM (machine-independent since P58, §4) are byte-identical on both sides,
so the runner's copies stay. Step 8 checks that, so it is a hard gate:
`--draft=false` does not run until the downloaded draft verifies.

**The Release workflow must not be re-run after step 7.** While the release
is a draft, a re-run takes `release.yml`'s refresh path and re-uploads the
runner's `dist/` with `--clobber`, putting the runner's `SHA256SUMS` and
`provenance.json` back beside the signature. After a re-run, repeat steps 7
and 8.

The tag-push workflow ([`release.yml`](.github/workflows/release.yml))
rebuilds and re-tests the tagged commit on **both** toolchains CI verifies
`main` with — Xcode 26.4.1 and the released Xcode 27.2 (`gate-xcode27`,
which staging `needs:`; enforced by `Scripts/check-release-toolchain.py`,
P53 Item 5) — produces the same deterministic
artifact set, and stages a **draft** release — unsigned, clearly labeled —
that only becomes a release after the maintainer's tarball hash matches, the
signed `SHA256SUMS`, `provenance.json` and signature replace the runner's,
and the downloaded draft verifies. Consumers verify with
[`VERIFYING.md`](VERIFYING.md) or `Scripts/verify-release.sh`.

**CI proof.** The `supply-chain` job runs the whole sign/verify round-trip
on every commit with an *ephemeral* key — and then proves the verification
path **fails closed**: a flipped artifact byte, a re-hashed `SHA256SUMS`,
and a rogue key must each be refused for the job to pass.

### Release-path rehearsal

CI's ephemeral-key round-trip does not exercise a *real* signed git tag, and
before the first release neither did anything else — so the tag path and the
maintainer's key handling were correct by construction and by nothing else.
That gap was closed by a full rehearsal against a **throwaway key and a
throwaway tag** (`v0.0.0-dryrun`, deleted afterwards; the key was generated
outside the repository, never added to `RELEASE_SIGNING_KEYS`, and destroyed).

Proven end to end: `--tag` produces a tag that `git verify-tag` accepts against
an allowed-signers file; the artifact set builds, signs, and verifies; the
tarball hash re-derived independently from the tag by `VERIFYING.md`'s step-3
recipe matches the signed `SHA256SUMS`; the whole set is byte-identical across
rebuilds; and the extracted archive builds, passes the full test suite, and runs
the demo, the break-me harness, and the dependency guard on its own.

Proven to **refuse**: a modified tarball, a modified `SHA256SUMS`, a missing
signature, an unlisted file *or subdirectory* planted beside a good set, a
`SHA256SUMS` that no longer covers the SBOM, a signature minted in the `git`
namespace replayed as a release signature, a tag or artifact set signed by a key
absent from the anchor, re-signing an already-signed set, signing a `dist/` built
from a different commit, building into a non-empty directory, and building from a
dirty tree. Every one exits non-zero.

What the rehearsal **did not** cover, recorded rather than glossed:

- `sign-release.sh --init` requires an interactive terminal (it refuses a
  non-TTY precisely so it cannot silently mint a passphraseless key — that
  refusal *was* verified). A real key therefore has to be generated by hand
  at a terminal. The v0.2.0 key was generated on the maintainer's machine
  (`7b3e727`); any later key has to be generated by hand as well.
- Until v0.2.0, `RELEASE_SIGNING_KEYS` held **zero** key lines, and
  verification correctly failed closed: `verify-release.sh` refuses an empty
  anchor with "there is nothing to verify against". The first key was
  committed before the v0.2.0 tag, with its fingerprint published in a
  [LinkedIn post](https://www.linkedin.com/posts/sanjay-chauhan-ios_a-question-for-ios-developers-adding-ai-features-share-7538263458614587392-P7fa/)
  (and, once it is published, the launch article on Medium), so step 0 of `VERIFYING.md`
  has an anchor to pin from that release on.
- It never staged a draft and verified what the draft serves. It signed and
  verified a local set only, so it could not see that the documented upload
  (the signature alone) left the runner's `SHA256SUMS` beside a signature
  over the maintainer's. Publishing `v0.2.0` found it before the release was
  public (P59-F1 in [`AUDIT_HISTORY.md`](AUDIT_HISTORY.md)); the release
  process above now downloads and verifies the draft before publishing.

## 4. SBOM

[`Scripts/generate-sbom.py`](Scripts/generate-sbom.py) renders an **SPDX 2.3
JSON** SBOM from the real manifest and the committed pins: the root package,
every target with its audited role (drawn from the *same* policy table the
dependency guard enforces — one source of truth), every external dependency
with resolved version, exact pinned revision, license expression and purl,
and the full dependency graph with honestly-typed edges (`BUILD_DEPENDENCY_OF`
for the compiler plugin, `TEST_DEPENDENCY_OF` for tests — swift-syntax
appears as what it is, never as a runtime edge).

Deterministic by construction — no wall clock (`created` comes from
`SOURCE_DATE_EPOCH` or the commit time), no locale, sorted output — so the
same commit renders byte-identical SBOMs. CI generates it twice and
byte-compares on every commit, publishes it as a build artifact, and every
release ships it inside the signed artifact set.

**Machine-independent, not only deterministic (P58).** The repository
location comes from `git remote get-url origin`, and that depends on how the
checkout was cloned: CI's is `https://github.com/tainlock/tainlock`, and a
maintainer who cloned over SSH has `git@github.com:tainlock/tainlock.git`.
Copied verbatim, the SSH form was an invalid SPDX download location and gave
a different SBOM from CI's for the same commit. Every recognised form (scp,
`ssh://`, `git://`, `http(s)://` with or without `.git`, credentials or a
port) now renders as the https form, and anything else renders `NOASSERTION`.
A validator refuses to write any other location, so an edit that bypasses
the normaliser fails closed. `--self-test` proves both, and CI runs it before
the render. Checked on this change: an SSH-origin render on a Mac is
byte-identical to the SBOM CI published for the same commit.

## 5. CI hardening

- Every GitHub Action in every workflow is **pinned by full commit SHA**
  (the tracked tag noted in a comment). A mutable `@v4` is the same seam as
  an unpinned dependency; same rule, same fix.
- A pin must also declare a **runtime the hosted runners still ship**. GitHub
  removed Node 20 from hosted runners on 2026-09-23 and now forces Node 20
  actions onto Node 24, so an action pinned to a `node20` release runs on a
  runtime its authors never released it for. Current pins, re-checked
  2026-12-07 (P53 Item 6): `actions/checkout` v7.0.1 (`3d3c42e5…`, `node24`),
  `actions/upload-artifact` v7.0.2 (`cf430e03…`, `node24`),
  `maxim-lobanov/setup-xcode` v1.7.0 (`ed7a3b1f…`, `node24`). A re-pin across
  a major version reads that major's release notes for changes touching our
  triggers (`push`, `pull_request`, tag `push`, `workflow_dispatch`) or the
  inputs we pass, and records what it found in the commit.
- The `supply-chain` job order is deliberate: guard self-test (the guard must
  fail on violations) → real guard → pin-sync check → SBOM determinism →
  signing round-trip with adversarial cases.
- CI holds **no secrets** used in any trust decision: no signing keys, no
  tokens beyond the default scoped `GITHUB_TOKEN` the release workflow uses
  to stage a draft.

### CI job layout

`ci.yml` has 13 Mac-hosted jobs (12 on `macos-26`, one on `xcode-27`) and
two on `ubuntu-latest`. Requested all at once, the hosted pool left nine Mac
jobs unacquired for 25-35 minutes and then cancelled them, on three runs in
a row (P56b). Capped at four, runs 13 and 14 still had jobs refused: in run
14, two of the four requested together after the gate. So after the compile
gate at most **two** Mac jobs are in flight (P58):

| Wave | Lane A (`macos-26`) | Lane B (`macos-26`) | Waits for |
|---|---|---|---|
| 1, compile gate | `build-test`, `platform-slices`, `sdk-drift` (`macos-26`); `build-test-xcode27` (`xcode-27`) | | nothing |
| 2 | `red-team` | `thread-sanitizer` | all of wave 1 succeeding |
| 3 | `performance-budget` | `build-provenance` | wave 1, and its lane predecessor |
| 4 | `fuzz` | `tainlock-audit` | same |
| 5 | `demo` | `break-me` | same |
| 6 | | `supply-chain` | same |
| — | `governance`, `dco` (`ubuntu-latest`) | | nothing; `dco` on pull requests only |

The lanes are balanced on runs 13 and 14's job times (about 30 minutes
each, after a wave 1 of about 20-23), so a push takes roughly 50-55 minutes
of execution plus queueing. Runner-minutes are unchanged; only concurrency
changed. Two is a guess from two runs (the pool granted two of four in run
14, three of four in run 13), not a measured optimum. Each later job names
the four wave-1 jobs in `needs:` and runs `if: !cancelled()` and all four
succeeded. If wave 1 fails, nothing after it starts and the run is red.
After wave 1, a failed job never skips another: its lane successor still
runs. A superseded run still stops everything.

**Inside a job (P58).** A step's default condition skips it when any earlier
step failed, which lets one failed check silence an independent one (F-26).
`red-team` and `governance` run each independent check on `!cancelled()`
(in `governance`, each guard when its own self-test passed). `supply-chain`,
`demo`, `break-me` and `tainlock-audit` still have the default shape, which
is recorded in AUDIT_HISTORY.md under F-26.

No job moved to `ubuntu-latest`. Each candidate would stop verifying
something: `supply-chain` checks that `swift package resolve` leaves
`Package.resolved` unchanged and round-trips a signature with the macOS
`ssh-keygen` that signs real releases; `build-provenance` publishes the hash
of an archive built by macOS `git archive` and `gzip -n`, which a Linux
gzip would change; `sdk-drift` reads the Xcode SDK's interfaces.

The ordering is checked by reading the workflow and by a simulation of its
`needs:` graph, not by running it: a workflow cannot run locally.

## 6. Where the docs live

| Question | Document |
|---|---|
| How is a release cut, end to end? | [`RELEASING.md`](RELEASING.md) |
| How do I verify a release? | [`VERIFYING.md`](VERIFYING.md) |
| Who maintains this, and under what license rationale? | [`GOVERNANCE.md`](GOVERNANCE.md) |
| How do I report a vulnerability, and what happens then? | [`SECURITY.md`](SECURITY.md) |
| What does each control guarantee and not guarantee? | [`THREAT_MODEL.md`](THREAT_MODEL.md) |
| Framework mappings (OWASP / NIST / SAIF / EU AI Act) | [`COMPLIANCE.md`](COMPLIANCE.md) |
| API stability & frozen wire values | [`API_STABILITY.md`](API_STABILITY.md) |
| Platform behaviors the code assumes | [`PLATFORM_ASSUMPTIONS.md`](PLATFORM_ASSUMPTIONS.md) |

## 7. Honest limits

Stated per principle 2; a diligence reader should weigh these, not discover
them.

- **Source, not binary, reproducibility.** The deterministic, hashable,
  signable artifact is the source archive. Compiled Swift binaries are not
  claimed to be bit-reproducible across machines or toolchains, and no
  binary is a release artifact.
- **The trust anchor lives in the repo it anchors.** `RELEASE_SIGNING_KEYS`
  is committed; an attacker who can rewrite the repository can swap keys
  and history together. Compensating controls: out-of-band fingerprint
  publication (a [LinkedIn post](https://www.linkedin.com/posts/sanjay-chauhan-ios_a-question-for-ios-developers-adding-ai-features-share-7538263458614587392-P7fa/)
  under the maintainer's name, and the launch article on Medium when that is
  published), TOFU continuity across releases, and signed tags (rewriting
  a signed tag breaks verification for anyone who pinned the key earlier).
  This is tamper-*evident* against consumers who pinned once, not
  tamper-proof against a first-contact attacker. GitHub's infrastructure is
  trusted for hosting; it is not trusted for *signing* — nothing GitHub
  serves can mint a valid signature.
- **Revision pins inherit git's object model.** A `Package.resolved` pin is
  a git commit hash (SHA-1, hardened by git's collision detection), not an
  independent content digest of the source archive. SwiftPM provides no
  artifact checksum for source dependencies; the pin plus the upstream's
  own integrity is what there is, and this line is here so nobody reads
  "checksum" as more than that.
- **`git archive` stability is empirical.** Its output is stable for a given
  git version and has been stable across versions in practice, but is not a
  formally specified byte format. `provenance.json` records the git and gzip
  versions; a consumer whose re-derived hash differs should compare against
  the signed `SHA256SUMS` (the authoritative object) before concluding
  tamper.
- **The guard trusts the toolchain that runs it.** `check-dependencies.py`
  judges the manifest as `swift package dump-package` reports it. A
  compromised local toolchain could lie; CI's toolchain comes from the
  runner image. The guard closes the "a dependency drifts in unnoticed"
  seam — developer mistake and reviewer fatigue, its actual threat — not
  "the compiler is hostile."
- **No third-party attestation framework.** There is no SLSA provenance
  attestation, no Sigstore/transparency log, no notarized toolchain claim —
  the controls above are self-contained and verifiable with git, OpenSSH,
  and a shell. If the project adopts one later it will be *in addition to*
  these, and this document will say exactly what it adds.
- **Scripts are tooling, not runtime code.** Everything under `Scripts/`
  and the CI workflows runs at build/release time and never enters a
  security decision on device. That covers the release and dependency
  tooling above and the benchmark/disclosure tooling alike:
  [`Scripts/reproduce-benchmark.sh`](Scripts/reproduce-benchmark.sh)
  (replays the corpus suites, renders `SCORECARD.md`/`BENCHMARK.md` and
  their JSON twins twice and byte-compares them, and records the toolchain
  in `benchmark-environment.json`) and
  [`Scripts/new-corpus-case.py`](Scripts/new-corpus-case.py) (turns a
  reported bypass into a reviewable corpus case), and
  [`Scripts/check-platform-assumptions.py`](Scripts/check-platform-assumptions.py)
  (the SDK drift check: re-verifies `PLATFORM_ASSUMPTIONS.md`'s
  machine-readable claims against the toolchain's swiftinterfaces — it reads
  documentation and SDK text, ships in no product, and is deliberately
  classified here as tooling rather than accidentally left out of the TCB)
  render, generate, and verify; they decide nothing. The four principles
  still apply to them as process (fail closed, honest limits), but the
  runtime TCB is the Swift code in `Sources/Tainlock*` alone.
