# Verifying a Tainlock release

> **Every step below resolves against one file, `RELEASE_SIGNING_KEYS`, the
> trust anchor.** A signed release appends its key to that file before it is
> tagged, so a tagged tree carries the key its own release verifies against.
> A tree whose `RELEASE_SIGNING_KEYS` lists no key has no signed release, and
> there this procedure correctly ends in a refusal, not a success: an anchor
> that accepted anything would be far worse.


Every Tainlock release is a deterministic source archive plus an SBOM and a
provenance record, covered by one signed `SHA256SUMS` file and a signed git
tag. Verification needs nothing beyond git, OpenSSH (`ssh-keygen`), and a
SHA-256 tool — all present on a stock Mac (`shasum`); on Linux substitute
coreutils' `sha256sum` wherever a command below says `shasum -a 256`
(`SHA256SUMS` uses the same two-column format both tools emit and check).

What verifying proves, precisely: *the artifact bytes you downloaded are the
bytes a key on the maintainers' signer list signed.* What it does not prove
is covered in [Honest limits](#honest-limits) — read that section too; it is
short and it is the part most verification guides omit.

## Step 0 — obtain the trust anchor

The signer list is [`RELEASE_SIGNING_KEYS`](RELEASE_SIGNING_KEYS) (OpenSSH
allowed-signers format) at the repository root.

Because that file lives in the same repository it verifies, do not take it
purely on faith on first contact:

- compare the key fingerprint against the one published outside GitHub, in
  [this LinkedIn post](https://www.linkedin.com/posts/sanjay-chauhan-ios_a-question-for-ios-developers-adding-ai-features-share-7538263458614587392-P7fa/),
  under the maintainer's name; it will also appear in the project's launch
  article on Medium when that is published. The repository names the
  maintainer Sanjay Kumar; the maintainer's LinkedIn and Medium accounts
  carry the name Sanjay Chauhan, so the post is the maintainer's. The release
  notes repeat the fingerprint, but they live on the same host as this
  file; and
- once you have verified a release, **pin your copy** of the file; future
  releases should verify against the copy you already trust (trust on first
  use, continuity thereafter). A key that changes without an announced,
  signed rotation is a red flag, not an upgrade.

```sh
# fingerprint of each listed key, for out-of-band comparison
# (an allowed-signers line is: principal [options] keytype key)
awk '!/^[[:space:]]*#/ && NF >= 3 {
  for (i = 2; i < NF; i++)
    if ($i ~ /^(ssh-|ecdsa-|sk-)/) { print $i, $(i + 1); break }
}' RELEASE_SIGNING_KEYS | ssh-keygen -lf -
```

## Step 1 — verify the release tag

```sh
git clone https://github.com/tainlock/tainlock.git && cd tainlock
git -c gpg.ssh.allowedSignersFile="$PWD/RELEASE_SIGNING_KEYS" verify-tag vX.Y.Z
```

Expect `Good "git" signature for tainlock-release with ED25519 key SHA256:…`
— and that fingerprint should be the one you pinned in step 0.

> **Read the whole line, and trust the exit code over your eyes.** When the tag
> is signed by a key that is *not* on your signer list, git still prints
> `Good "git" signature with ED25519 key SHA256:…` — "good" here means only
> *this signature is internally well-formed*, and the missing
> `for tainlock-release` is the entire difference. It then adds
> `No principal matched.` and exits non-zero. So a script must branch on the
> exit status, never grep for `Good`, and a human must check that the principal
> and the fingerprint are both the ones they pinned. (Verified by rehearsal, not
> assumed — see [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md#release-path-rehearsal).)

## Step 2 — verify the artifact set

The release page is `https://github.com/tainlock/tainlock/releases/tag/vX.Y.Z`.
Download its five files, `Tainlock-vX.Y.Z.tar.gz`, `sbom.spdx.json`,
`provenance.json`, `SHA256SUMS` and `SHA256SUMS.sig`, into one new, empty
folder of their own, outside your clone. With the GitHub CLI:

```sh
# still in the root of your clone from step 1
DL="$(mktemp -d)"
gh release download vX.Y.Z -R tainlock/tainlock -D "$DL"
```

Without it, each file is at
`https://github.com/tainlock/tainlock/releases/download/vX.Y.Z/<file name>`.

The commands below run from the root of your clone, where
`RELEASE_SIGNING_KEYS` and `Scripts/` are, and name the downloads folder as
`$DL`. Either run the script:

```sh
Scripts/verify-release.sh "$DL" RELEASE_SIGNING_KEYS
```

or do the core of it by hand:

```sh
# 2a. the signature over SHA256SUMS, in the domain-separated release namespace
ssh-keygen -Y verify -f RELEASE_SIGNING_KEYS \
    -I tainlock-release -n tainlock-release \
    -s "$DL/SHA256SUMS.sig" < "$DL/SHA256SUMS"

# 2b. every artifact against its signed digest (SHA256SUMS names the files
#     relative to its own folder, so the check runs there)
(cd "$DL" && shasum -a 256 -c SHA256SUMS)
```

Both must succeed. The script checks two more things worth mirroring by
hand: that `SHA256SUMS` covers the whole set (tarball, SBOM, provenance —
a signature over a shrunken list verifies less than "the set"), and that
the directory contains **nothing the list omits** (`ls` it: a file sitting
next to a verified set is a file the signature never vouched for). Any
failure is a hard stop — do not use the artifact, and please report it
(see [`SECURITY.md`](SECURITY.md)).

## Step 3 (optional) — reproduce the artifact hash yourself

The tarball is deterministic: anyone can re-derive it from the tagged commit
and compare hashes, independent of the release page entirely.

```sh
# the exact recipe is also recorded in provenance.json
git archive --format=tar --prefix=Tainlock-vX.Y.Z/ vX.Y.Z | gzip -n -9 | shasum -a 256
```

The `v` is part of the prefix: for `v0.2.0` it is `Tainlock-v0.2.0/`, the
folder name inside the published tarball. `Tainlock-0.2.0/` gives a
different hash, not a sign of tampering.

Compare against the `Tainlock-….tar.gz` line in the signed `SHA256SUMS`, and
against the hash the release workflow's job summary recorded for the tag.
Three independent derivations — yours, CI's, the signed set — should agree.
(The per-commit `build-provenance` artifact records the same recipe, but its
version string comes from `git describe` at whatever commit it ran on — only
a run at the tagged commit, after tagging, produces the release's file name,
so compare hashes there via the recipe in its `provenance.json`, not by file
name.)

If yours differs but steps 1–2 passed: check your git/gzip versions against
`provenance.json` first (see honest limits) before concluding tamper.

## Step 4 — consuming via SwiftPM

Depend on an exact version and commit your app's `Package.resolved`, so the
revision you verified is the revision you keep building:

```swift
.package(url: "https://github.com/tainlock/tainlock.git", exact: "0.2.0")
```

Releases are tags `vX.Y.Z` on this repository. Use the version you verified in step 1; `0.2.0` is the version this
checkout declares (`TainlockVersion.library`). The pinned `revision` in your
`Package.resolved` must match the tagged commit you verified in step 1
(`git rev-parse vX.Y.Z^{commit}`).

## Honest limits

- **Verification authenticates bytes, not intent.** A valid signature means
  the maintainers' key signed those bytes — it does not mean the code is
  free of vulnerabilities, and it cannot help if the maintainers themselves
  or their signing machine are compromised. The two-party check (maintainer
  signs only when local hashes agree with CI's independent build — see
  [`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md)) raises the bar to *both* being
  compromised together; it does not eliminate it.
- **First contact is the weak link.** Every guarantee above bottoms out in
  step 0. Pin the signer list and the fingerprint; continuity does the rest.
- **`git archive` reproduction is empirical**, not a specified byte format:
  a hash mismatch in step 3 with differing git/gzip versions is expected
  noise, and the signed `SHA256SUMS` remains the authoritative object. A
  mismatch with *matching* tool versions is worth reporting.
- **The SBOM describes; it does not attest.** `sbom.spdx.json` is signed as
  part of the set, and it is generated from the real manifest — but it is a
  rendering of the dependency facts, not an independent proof of them. The
  enforcement lives in CI (`Scripts/check-dependencies.py`).
