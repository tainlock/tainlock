# Releasing Sentinel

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
4. Version surfaces agree: `SentinelVersion.library` (semver) matches the tag
   about to be cut, and any stable-API or wire-format change already updated
   [`API_STABILITY.md`](API_STABILITY.md) / [`SPEC.md`](SPEC.md) in the commit
   that made the change (their standing same-commit rules).

## Cutting the release

```bash
# 1. Deterministic source artifact (refuses a dirty tree; git archive + gzip -n)
Scripts/make-release-artifact.sh vX.Y.Z

# 2. SBOM, rendered from the dependency guard's own role table
Scripts/generate-sbom.py

# 3. Sign the artifact set and the tag — OpenSSH namespaced signatures,
#    private key local-only, never in CI
Scripts/sign-release.sh vX.Y.Z

# 4. Push the signed tag; the release workflow (release.yml) rebuilds the
#    artifact set and its hashes independently — laptop and runner must AGREE
#    before anything is published (SUPPLY_CHAIN.md §3)
git push origin vX.Y.Z
```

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
anchors, compensated by out-of-band fingerprint publication and signed-tag
continuity. A release is a claim about a source tree, not about any compiled
binary.
