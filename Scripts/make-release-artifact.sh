#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Build the deterministic Tainlock release artifact set into dist/.
#
# The artifact consumers actually receive from a SwiftPM library is the
# SOURCE TREE at a tag — so the release artifact is a deterministic source
# archive, and its hash is reproducible by anyone from the same commit:
#
#   git archive   pins every mtime to the commit time and orders entries
#                 stably for a given tree;
#   gzip -n       omits the input name and timestamp from the gzip header.
#
# Produces, in <outdir> (default dist/):
#   Tainlock-<version>.tar.gz    the source archive (version = git describe)
#   sbom.spdx.json               the SBOM for the same commit
#   provenance.json              commit, tree hash, toolchain, artifact hash
#   SHA256SUMS                   digests of all of the above — the ONE file
#                                the release signature covers (see
#                                Scripts/sign-release.sh / VERIFYING.md)
#
# Honest limits: `git archive` output is stable in practice for a given git
# version but not formally specified across git versions — provenance.json
# records the git and gzip versions used, and VERIFYING.md tells consumers
# to compare against SHA256SUMS rather than re-deriving the tarball when
# their tool versions differ. Compiled binaries are NOT claimed reproducible;
# no binary is a release artifact.
#
# Usage: Scripts/make-release-artifact.sh [outdir]
# Must run from a CLEAN checkout at the release commit (HEAD).
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
outdir="${1:-dist}"
# Resolve outdir against the CALLER's cwd before we cd — otherwise a
# relative outdir silently lands under the repo root while every hint and
# habit points at the caller's directory.
case "$outdir" in /*) ;; *) outdir="${PWD}/${outdir}" ;; esac
cd "$repo_root"

# Environment probe, distinct from any integrity verdict: no SHA-256 tool
# is a broken environment, never a statement about the artifacts.
if command -v shasum >/dev/null 2>&1; then
    sha256() { shasum -a 256 "$@"; }
elif command -v sha256sum >/dev/null 2>&1; then
    sha256() { sha256sum "$@"; }
else
    echo "error: no SHA-256 tool (shasum or sha256sum) on PATH" >&2
    exit 1
fi

if [ -n "$(git status --porcelain)" ]; then
    echo "error: working tree is not clean — a release artifact must be" \
         "derivable from a commit alone" >&2
    git status --short >&2
    exit 1
fi

commit="$(git rev-parse HEAD)"
tree="$(git rev-parse "HEAD^{tree}")"
version="$(git describe --tags --always)"

# The version becomes a file name and a tar prefix: refuse characters that
# would splinter the path (a tag like `release/v1`) or embed whitespace.
case "$version" in
    *[!A-Za-z0-9._-]*)
        echo "error: version '$version' (git describe) contains characters" \
             "unsafe in an artifact name — release tags must match" \
             "[A-Za-z0-9._-]+" >&2
        exit 1 ;;
esac
# Two tags on HEAD make `git describe` pick one arbitrarily — a "v2.0.0
# release" could silently ship a tarball named after v1.0.0. Ambiguity
# resolves to refusal, not to a guess.
if [ "$(git tag --points-at HEAD | wc -l)" -gt 1 ]; then
    echo "error: multiple tags point at HEAD" \
         "($(git tag --points-at HEAD | tr '\n' ' ')) — the artifact name" \
         "would be ambiguous; remove the tag that should not name this" \
         "release" >&2
    exit 1
fi
artifact="Tainlock-${version}.tar.gz"

mkdir -p "$outdir"
# A stale artifact next to a fresh SHA256SUMS is exactly what verification
# cannot vouch for (the signature covers listed files only) — refuse to
# build into a dirty outdir rather than leave debris for "VERIFIED" to sit
# beside.
if [ -n "$(ls -A "$outdir")" ]; then
    echo "error: $outdir is not empty — remove previous artifacts first so" \
         "the directory holds exactly one verifiable set" >&2
    exit 1
fi

git archive --format=tar --prefix="Tainlock-${version}/" "$commit" \
    | gzip -n -9 > "${outdir}/${artifact}"

python3 "${repo_root}/Scripts/generate-sbom.py" \
    --output "${outdir}/sbom.spdx.json" > /dev/null

artifact_sha256="$(sha256 "${outdir}/${artifact}" | cut -d' ' -f1)"
swift_version="$(swift --version 2>&1 | head -n 1)"
git_version="$(git --version)"
gzip_version="$(gzip --version 2>&1 | head -n 1)"

# provenance.json: enough for an independent party to re-derive and compare
# the artifact hash from the same commit. Timestamp is the COMMIT time, not
# the wall clock, so re-running at the same commit is byte-identical. Values
# cross into Python via the environment and json.dumps — never interpolated
# into source, so a quote in a tool's version string cannot break (or
# reshape) the JSON.
PROV_ARTIFACT="$artifact" \
PROV_SHA256="$artifact_sha256" \
PROV_COMMIT="$commit" \
PROV_TREE="$tree" \
PROV_VERSION="$version" \
PROV_COMMIT_TS="$(git log -1 --format=%ct)" \
PROV_SWIFT="$swift_version" \
PROV_GIT="$git_version" \
PROV_GZIP="$gzip_version" \
python3 - "$outdir" <<'EOF'
import json, os, sys
env = os.environ
provenance = {
    "artifact": env["PROV_ARTIFACT"],
    "artifactSHA256": env["PROV_SHA256"],
    "commit": env["PROV_COMMIT"],
    "treeHash": env["PROV_TREE"],
    "version": env["PROV_VERSION"],
    "commitTimestamp": int(env["PROV_COMMIT_TS"]),
    "toolchain": {
        "swift": env["PROV_SWIFT"],
        "git": env["PROV_GIT"],
        "gzip": env["PROV_GZIP"],
    },
    "reproduce": ("git archive --format=tar --prefix=Tainlock-"
                  f"{env['PROV_VERSION']}/ {env['PROV_COMMIT']}"
                  " | gzip -n -9 | shasum -a 256"),
}
with open(sys.argv[1] + "/provenance.json", "w") as f:
    json.dump(provenance, f, indent=2, sort_keys=True)
    f.write("\n")
EOF

(
    cd "$outdir"
    sha256 "$artifact" sbom.spdx.json provenance.json > SHA256SUMS
)

echo "release artifact set written to ${outdir}/:"
cat "${outdir}/SHA256SUMS"
echo
echo "commit ${commit} (tree ${tree})"
echo "next: Scripts/sign-release.sh \"${outdir}\"   # see VERIFYING.md"
