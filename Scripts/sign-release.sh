#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Sign a Tainlock release: the artifact set (via its SHA256SUMS) and,
# optionally, the git tag.
#
# Signing uses OpenSSH signatures (`ssh-keygen -Y`) — shipped with macOS,
# no GPG dependency, verifiable with stock tooling (see VERIFYING.md).
# The signature namespace is domain-separated ("tainlock-release") so a
# release signature can never be replayed as any other kind of SSH
# signature, and vice versa.
#
# One signature covers SHA256SUMS; SHA256SUMS covers every artifact —
# tarball, SBOM, provenance — so verifying the pair verifies the set.
#
# Key handling (mirrors the RulePackSigning posture — the signing key is
# disposable, the trust anchor is the COMMITTED public-key list):
#   - the PRIVATE key lives outside the repository
#     ($TAINLOCK_SIGNING_KEY or ~/.config/tainlock/release-signing-key);
#     it is never committed and never leaves the maintainer's machine —
#     CI has no signing secret;
#   - the PUBLIC key is committed to RELEASE_SIGNING_KEYS (allowed-signers
#     format) — `--init` generates a keypair and prints the exact line to
#     append; key rotation = append the new key, keep the old line so past
#     releases still verify, and note the rotation in SUPPLY_CHAIN.md.
#
# Usage:
#   Scripts/sign-release.sh --init            generate a signing keypair
#   Scripts/sign-release.sh --tag v1.2.3      create the signed release tag
#   Scripts/sign-release.sh [distdir]         sign <distdir>/SHA256SUMS
#
# --tag is deliberately a SEPARATE, artifact-free step, and it comes FIRST:
# `git describe` names the artifact after the tag, so the tag must exist
# before make-release-artifact.sh runs or the local tarball and the tag-push
# CI build can never agree on a name (or a hash). Order of a release:
# tag → build artifact → push tag → compare hashes with CI → sign SUMS.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
key="${TAINLOCK_SIGNING_KEY:-$HOME/.config/tainlock/release-signing-key}"
namespace="tainlock-release"
principal="tainlock-release"

if [ "${1:-}" = "--init" ]; then
    if [ -e "$key" ]; then
        echo "error: $key already exists — refusing to overwrite a signing" \
             "key. Rotation appends a NEW key; it never destroys the old one." >&2
        exit 1
    fi
    # The passphrase is the only thing standing between a stolen laptop and
    # a signed release — so its presence is CHECKED, not hoped for. On a
    # non-interactive stdin ssh-keygen accepts the empty prompt and silently
    # mints a passphraseless key; refuse that up front.
    if [ ! -t 0 ]; then
        echo "error: --init needs an interactive terminal — the key must be" \
             "given a passphrase, and a non-interactive run would silently" \
             "create it without one" >&2
        exit 1
    fi
    (umask 077; mkdir -p "$(dirname "$key")")
    ssh-keygen -t ed25519 -f "$key" -C "$principal"
    # Verify the passphrase actually took: an unencrypted key loads with an
    # empty passphrase. A fresh keyless key is deleted, never kept.
    if ssh-keygen -y -P "" -f "$key" >/dev/null 2>&1; then
        rm -f "$key" "$key.pub"
        echo "error: the key was created WITHOUT a passphrase — refusing to" \
             "keep it. Run --init again and set one." >&2
        exit 1
    fi
    echo
    echo "Append this line to RELEASE_SIGNING_KEYS and commit it:"
    echo
    # Two namespaces: "$namespace" for artifact-set signatures, "git" because
    # git hardwires that namespace for signed tags/commits. Artifact
    # verification still demands -n "$namespace" explicitly, so a signature
    # minted in one namespace never verifies in the other.
    echo "$principal namespaces=\"$namespace,git\" $(cut -d' ' -f1-2 "$key.pub")"
    echo
    echo "Publish the key fingerprint OUT-OF-BAND as well (a LinkedIn post" \
         "under the maintainer's name, and the launch article on Medium once" \
         "that is published; RELEASING.md precondition 5): a key" \
         "that only exists in the repo it verifies is a weaker anchor. Fingerprint:"
    ssh-keygen -lf "$key.pub"
    exit 0
fi

if [ ! -f "$key" ]; then
    echo "error: signing key not found at $key — run Scripts/sign-release.sh" \
         "--init (or set TAINLOCK_SIGNING_KEY)" >&2
    exit 1
fi

if [ "${1:-}" = "--tag" ]; then
    tag="${2:?usage: sign-release.sh --tag <tagname>}"
    git -C "$repo_root" -c gpg.format=ssh -c user.signingkey="$key" \
        tag -s "$tag" -m "Tainlock $tag"
    echo "created signed tag: $tag"
    echo
    echo "next: Scripts/make-release-artifact.sh dist   # named after the tag"
    exit 0
fi

distdir="${1:-dist}"
sums="$distdir/SHA256SUMS"

if [ ! -f "$sums" ]; then
    echo "error: $sums not found — run Scripts/make-release-artifact.sh first" >&2
    exit 1
fi

# Bind the signature to THIS checkout: the artifact set records the commit
# it was built from (provenance.json, itself covered by SHA256SUMS), and it
# must be the commit the repo is sitting on — otherwise a stale dist/ from
# a previous release gets signed out of habit, and both signed objects (tag
# and artifact set) verify while attesting different trees.
if [ ! -f "$distdir/provenance.json" ]; then
    echo "error: $distdir/provenance.json not found — sign only a complete" \
         "artifact set (run Scripts/make-release-artifact.sh)" >&2
    exit 1
fi
artifact_commit="$(python3 -c 'import json, sys
print(json.load(open(sys.argv[1]))["commit"])' "$distdir/provenance.json")"
head_commit="$(git -C "$repo_root" rev-parse HEAD)"
if [ "$artifact_commit" != "$head_commit" ]; then
    echo "error: $distdir was built from commit ${artifact_commit}, but HEAD" \
         "is ${head_commit} — check out the release commit (or rebuild the" \
         "artifact set) before signing" >&2
    exit 1
fi

# Refuse to silently supersede an existing signature: `ssh-keygen -Y sign`
# would PROMPT over an existing .sig — in CI or any non-interactive run that
# is a hang, and an accidental "y" re-signs bytes nobody re-checked.
if [ -e "${sums}.sig" ]; then
    echo "error: ${sums}.sig already exists — remove it first if you really" \
         "mean to re-sign (a signature should change only when the bytes did)" >&2
    exit 1
fi

ssh-keygen -Y sign -f "$key" -n "$namespace" "$sums"
echo "signed: ${sums}.sig"

echo
echo "verify locally before publishing:"
echo "  Scripts/verify-release.sh $distdir"
