#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Verify a Tainlock release artifact set. Consumer-facing: VERIFYING.md
# walks through exactly this, step by step, for people who prefer to run
# the commands by hand.
#
# What "verified" means here (and what it does not): the signature proves
# the SHA256SUMS file was signed by a key in the allowed-signers list, and
# the checksums prove the artifacts match that file. It does NOT prove the
# list itself is trustworthy — obtain RELEASE_SIGNING_KEYS out-of-band or
# check its fingerprint against an independent source (see VERIFYING.md's
# honest-limits section). Fail closed: any mismatch is a hard failure.
#
# Usage: Scripts/verify-release.sh [distdir] [allowed-signers-file]
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
distdir="${1:-dist}"
signers="${2:-$repo_root/RELEASE_SIGNING_KEYS}"
namespace="tainlock-release"
principal="tainlock-release"
sums="$distdir/SHA256SUMS"

fail() { echo "VERIFICATION FAILED: $*" >&2; exit 1; }

# Environment probes come FIRST and are reported as environment problems: a
# missing tool must never be dressed up as a tamper verdict (the same rule
# the audit store applies — a resource condition is not a manufactured
# integrity finding).
command -v ssh-keygen >/dev/null 2>&1 \
    || fail "environment: ssh-keygen not found on PATH — cannot verify (this is a broken environment, not a statement about the artifacts)"
if command -v shasum >/dev/null 2>&1; then
    sha256() { shasum -a 256 "$@"; }
elif command -v sha256sum >/dev/null 2>&1; then
    sha256() { sha256sum "$@"; }
else
    fail "environment: no SHA-256 tool (shasum or sha256sum) on PATH — cannot verify (this is a broken environment, not a statement about the artifacts)"
fi

[ -f "$sums" ]       || fail "$sums not found"
[ -f "$sums.sig" ]   || fail "$sums.sig not found — unsigned artifact sets do not verify"
[ -f "$signers" ]    || fail "allowed-signers file $signers not found"
# A real allowed-signers entry has at least principal + keytype + key;
# comment and whitespace-only lines do not count as keys.
awk '!/^[[:space:]]*#/ && NF >= 3 { found = 1 } END { exit !found }' "$signers" \
    || fail "$signers contains no keys — there is nothing to verify against (a release must be verified, never assumed)"
# The signature only covers what SHA256SUMS lists: a set whose SUMS file
# omits the source tarball, the SBOM, or the provenance record verifies
# less than "the set". Guards a malformed (honest-key-signed) release, not
# an attacker.
grep -Eq '^[0-9a-f]{64}  Tainlock-.+\.tar\.gz$' "$sums" \
    || fail "SHA256SUMS does not cover a Tainlock source tarball"
for required in sbom.spdx.json provenance.json; do
    grep -Eq "^[0-9a-f]{64}  ${required//./\\.}\$" "$sums" \
        || fail "SHA256SUMS does not cover ${required} — the signature must cover the whole artifact set"
done

# 1. The signature over SHA256SUMS, in the domain-separated release
#    namespace, against the committed allowed-signers list.
if ! ssh-keygen -Y verify -f "$signers" -I "$principal" -n "$namespace" \
        -s "$sums.sig" < "$sums"; then
    fail "signature on SHA256SUMS did not verify against $signers"
fi

# 2. Every artifact against its signed digest.
(cd "$distdir" && sha256 -c SHA256SUMS) \
    || fail "artifact digests do not match the signed SHA256SUMS"

# 3. The converse: everything IN the directory is covered. "VERIFIED" reads
#    as a verdict on the directory, so a file the signature never covered —
#    a stale previous release, a planted look-alike tarball — must refuse,
#    not sit quietly beside a passing set.
listed="$(sed -E 's/^[0-9a-fA-F]{64} [ *]//' "$sums")"
unlisted=""
while IFS= read -r base; do
    case "$base" in SHA256SUMS|SHA256SUMS.sig) continue ;; esac
    printf '%s\n' "$listed" | grep -Fxq -- "$base" \
        || unlisted="${unlisted}${base} "
done < <(find "$distdir" -mindepth 1 -maxdepth 1 -exec basename {} \;)
if [ -n "$unlisted" ]; then
    fail "entr(ies) in $distdir not covered by the signed SHA256SUMS: ${unlisted}— remove them and re-verify (the signature vouches only for what it lists)"
fi
# `-mindepth 1` with no type filter on purpose: the previous sweep matched only
# files and symlinks, so a planted SUBDIRECTORY (dist/extra/Tainlock-v9.9.9.tar.gz)
# sat beside a passing set while this script printed a verdict it describes as
# covering the directory. A directory is not coverable by a digest list, so its
# presence is itself the finding.

echo
echo "VERIFIED: signature and artifact digests check out against $signers"
echo "(trust anchor caveat: confirm the allowed-signers list out-of-band —"
echo " see VERIFYING.md)"
