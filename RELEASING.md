# Releasing Tainlock

The release process in one place, by reference — the authoritative detail for
each step lives where it always did ([`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md) for
artifact/signing/SBOM mechanics, [`VERIFYING.md`](VERIFYING.md) for the
consumer side). Releases are cut by the maintainer
([`GOVERNANCE.md`](GOVERNANCE.md)); nothing below is automated end-to-end on
purpose — the signing key never touches CI.

## Preconditions (all of them, no exceptions)

1. Clean tree on `main`, full suite green locally: `swift build && swift test`.
2. The enforced budgets and adversarial jobs are green in CI for the release
   commit: `performance-budget`, `red-team`, `fuzz`, `thread-sanitizer`,
   `supply-chain`, `sdk-drift`, `governance`.
   A red `sdk-drift` job means [`PLATFORM_ASSUMPTIONS.md`](PLATFORM_ASSUMPTIONS.md)
   and the toolchain's SDK disagree — **it gates the release**: no tag is cut
   until the named assumption is re-verified against the current
   swiftinterface and the entry (prose, `verified-sdk`, and any dependent
   code comments) is updated in a reviewed commit. Never silence the check
   by deleting a claim; a claim that stopped holding is exactly the
   information the release notes must carry.
3. Published artifacts are fresh:
   [`Scripts/reproduce-benchmark.sh`](Scripts/reproduce-benchmark.sh) replays
   the corpus and regenerates [`SCORECARD.md`](SCORECARD.md) and
   [`BENCHMARK.md`](BENCHMARK.md) — CI fails on staleness, but run it before
   tagging anyway; the tag should never race a regeneration.
4. Version surfaces agree: `TainlockVersion.library` (semver) matches the tag
   about to be cut, and any stable-API or wire-format change already updated
   [`API_STABILITY.md`](API_STABILITY.md) / [`SPEC.md`](SPEC.md) in the commit
   that made the change (their standing same-commit rules).
5. The key that will sign is in [`RELEASE_SIGNING_KEYS`](RELEASE_SIGNING_KEYS),
   **committed before the tag**, so the tagged tree carries its own trust
   anchor; and its fingerprint is published outside GitHub: for v0.2.0, in a
   [LinkedIn post](https://www.linkedin.com/posts/sanjay-chauhan-ios_a-question-for-ios-developers-adding-ai-features-share-7538263458614587392-P7fa/)
   under the maintainer's name, and it will also appear in the project's
   launch article on Medium when that is published.
   A key added after the tag would leave the tagged tree unable to verify
   itself.

## Cutting the release

The scripts fix the order: `git describe` names the artifact after the tag,
so the tag comes FIRST, and nothing is signed until the tag run's tarball
hash agrees with yours. Full detail in [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md) §3.

```bash
# 1. Signed tag, at the release commit (the key must be loaded; see --init)
Scripts/sign-release.sh --tag vX.Y.Z

# 2. Deterministic artifact set into dist/: tarball + SBOM + provenance +
#    SHA256SUMS (refuses a dirty tree or a non-empty output folder)
Scripts/make-release-artifact.sh dist

# 3. Push the tag; release.yml rebuilds the set on both toolchains and stages
#    a DRAFT release with its SHA256SUMS in the job summary
git push origin vX.Y.Z

# 4. Compare the TARBALL line of dist/SHA256SUMS with the tag run's. They must
#    be equal. Only that line: provenance.json records each machine's own
#    swift/git/gzip versions, so the two SHA256SUMS files never match whole.

# 5. Sign and verify the LOCAL set
Scripts/sign-release.sh dist
Scripts/verify-release.sh dist

# 6. Replace the draft's two machine-specific files with yours, and add the
#    signature
gh release upload vX.Y.Z --clobber dist/SHA256SUMS dist/provenance.json dist/SHA256SUMS.sig

# 7. HARD GATE: download the draft exactly as a consumer will, and verify it
rm -rf /tmp/tainlock-check
gh release download vX.Y.Z -D /tmp/tainlock-check
Scripts/verify-release.sh /tmp/tainlock-check

# 8. Notes, then publish, only after step 7 passed
gh release edit vX.Y.Z --notes-file <notes>
gh release edit vX.Y.Z --draft=false
```

**Why step 6 replaces two files, not only adds the signature.** The draft
that `release.yml` staged holds the runner's whole `dist/`: tarball,
`sbom.spdx.json`, `provenance.json` and `SHA256SUMS`. `provenance.json`
records each machine's own swift, git and gzip versions, so the runner's
copy differs from yours, and so does the `SHA256SUMS` line that covers it.
Your signature is over **your** `SHA256SUMS`. Uploading only
`SHA256SUMS.sig` would publish the runner's `SHA256SUMS` beside a signature
over different bytes, and `VERIFYING.md` step 2a would fail for every user.
That is what these steps said until `v0.2.0`, where it was caught before
publishing (`AUDIT_HISTORY.md`, P59-F1). So `SHA256SUMS` and
`provenance.json` are replaced with the copies the signature covers. The
tarball and the SBOM stay as the runner built them: the tarball is
deterministic, and the SBOM renders the same on both machines since P58
([`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md) §4), so your signed `SHA256SUMS`
lists the runner's bytes for both. Step 7 is what checks that, not this
paragraph: if either ever differs, verification fails there.

**Step 7 is a hard gate.** `--draft=false` runs only after the downloaded
draft verifies. Verifying `dist/` (step 5) proves your local set; it says
nothing about the files the release will actually serve.

**Do not re-run the Release workflow after step 6.** While the release is
still a draft, a re-run takes the "refresh" path in `release.yml` and
uploads the runner's `dist/` with `--clobber`, putting the runner's
`SHA256SUMS` and `provenance.json` back beside your signature. If a re-run
happens anyway, repeat steps 6 and 7 before publishing.

## After tagging

- Verify your own release as a consumer would: [`VERIFYING.md`](VERIFYING.md),
  all steps, from a clean directory.
- Release notes name: new/changed controls (with their THREAT_MODEL.md rows),
  new corpus cases, any `knownGap` status changes, and any maintainer or
  signing-key changes ([`RELEASE_SIGNING_KEYS`](RELEASE_SIGNING_KEYS) is
  append-only; a new key is a release-notes event, never a quiet swap).

## Honest limits

Same as the supply chain's ([`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md) §7): source
(not binary) reproducibility; the trust anchor lives in the repository it
anchors, compensated by out-of-band fingerprint publication (a [LinkedIn post](https://www.linkedin.com/posts/sanjay-chauhan-ios_a-question-for-ios-developers-adding-ai-features-share-7538263458614587392-P7fa/)
under the maintainer's name, and the project's launch article on Medium when
that is published) and signed-tag
continuity. A release is a claim about a source tree, not about any compiled
binary.
