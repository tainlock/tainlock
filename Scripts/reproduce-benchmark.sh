#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# reproduce-benchmark.sh — one command that reproduces every published number.
#
# Run it and you have, from a clean checkout and nothing else:
#
#   1. the full adversarial corpus, the metamorphic sweep, and the egress
#      corpus replayed through the real engine (the tests that make the labels
#      trustworthy);
#   2. SCORECARD.md + scorecard.json          — coverage from declared labels;
#   3. BENCHMARK.md + benchmark-results.json  — results MEASURED by replay,
#      tallied against external taxonomy identifiers;
#   4. benchmark-environment.json             — the toolchain, platform, and
#      commit these numbers came from;
#   5. a REPRODUCIBILITY CHECK: everything in (2) and (3) is generated twice and
#      byte-compared, so "deterministic" is verified here rather than asserted.
#
# Why the environment lives in its own file: the results documents contain no
# clock, no locale, and no machine facts, which is exactly what lets two people
# on two machines diff them and get nothing. Folding a toolchain string into
# them would destroy that property. So the environment is recorded ALONGSIDE,
# and a reader who wants to know what produced a number has both halves.
#
# This is TOOLING. It never enters a security decision; it runs tests and
# renders artifacts.
#
# Usage:
#   Scripts/reproduce-benchmark.sh [OUTPUT_DIR]     # default: the repo root
#   TAINLOCK_SKIP_TESTS=1 Scripts/reproduce-benchmark.sh   # artifacts only
#
# Exit codes: 0 = reproduced · 1 = a test failed or output was not reproducible
#             2 = environment/usage error

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output_dir="${1:-$repo_root}"
# Resolve a relative OUTPUT_DIR against the CALLER's cwd, once, before anything
# uses it. Every `swift run` below runs inside a `( cd "$repo_root" && … )`
# subshell, so a bare `out` would be created here and written there — and the
# byte-comparison would then diff an empty directory against a full one and
# report "artifacts are NOT reproducible", which is a false and alarming verdict
# for what is only a path bug. (`make-release-artifact.sh` already does this;
# the reasoning is the same.)
case "$output_dir" in
    /*) ;;
    *)  output_dir="${PWD}/${output_dir}" ;;
esac

if ! command -v swift >/dev/null 2>&1; then
    echo "error: the Swift toolchain is not on PATH" >&2
    exit 2
fi
# python3 writes the environment sidecar. Checked here so a missing interpreter
# is the documented exit 2 rather than a bare 127 after the slow part has run.
if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 is not on PATH (needed to write benchmark-environment.json)" >&2
    exit 2
fi
mkdir -p "$output_dir"

say() { printf '\n=== %s\n' "$1"; }

# ONE trap, installed once. Two `trap ... EXIT` statements do not compose — the
# second silently replaces the first, and the temp file the first was cleaning
# up leaks on every run.
cleanup_paths=""
cleanup() { [ -n "$cleanup_paths" ] && rm -rf $cleanup_paths; return 0; }
trap cleanup EXIT

say "Toolchain"
swift --version

# ── 1. The tests that make the published labels mean anything ────────────────
# Without these, BENCHMARK.md is a document asserting that a corpus says what it
# says. With them, every declared label has been checked against the real
# engine's behavior on this commit.
if [ "${TAINLOCK_SKIP_TESTS:-0}" = "1" ]; then
    say "Corpus regression suites — SKIPPED (TAINLOCK_SKIP_TESTS=1)"
    echo "WARNING: the artifacts below were rendered without running the suites"
    echo "that verify their labels. Do not publish numbers produced this way."
    tests_ran="skipped"
else
    say "Corpus regression suites (adversarial + metamorphic + egress)"
    # `swift test --filter NoSuchSuite` prints "0 tests … passed" and EXITS 0,
    # so a renamed suite would make this script report `"regressionSuites":
    # "passed"` having asserted nothing — the same failure CI guards against
    # with assert-tests-ran.sh, on the command an auditor actually runs. The
    # guard belongs here MORE than in CI: this is the script the claim rests on.
    suite_log="$(mktemp)"
    cleanup_paths="$cleanup_paths $suite_log"
    ( cd "$repo_root" && swift test \
        --filter AdversarialTests --filter MetamorphicTests --filter EgressCorpusTests ) \
        2>&1 | tee "$suite_log"
    # `tee` is last in the pipeline, so under `set -o pipefail` a failing
    # `swift test` still fails the script.
    bash "$repo_root/.github/assert-tests-ran.sh" "$suite_log" \
        "adversarial corpus + metamorphic + egress"
    tests_ran="passed"
fi

# ── 2 & 3. Render every artifact ─────────────────────────────────────────────
say "Rendering artifacts"
( cd "$repo_root" && swift run TainlockScorecard write "$output_dir" )

# ── 5. Prove the determinism claim rather than repeating it ──────────────────
say "Reproducibility check (render twice, compare bytes)"
second_pass="$(mktemp -d)"
cleanup_paths="$cleanup_paths $second_pass"
( cd "$repo_root" && swift run TainlockScorecard write "$second_pass" >/dev/null )

reproducible=0
for artifact in SCORECARD.md scorecard.json BENCHMARK.md benchmark-results.json; do
    if cmp -s "$output_dir/$artifact" "$second_pass/$artifact"; then
        echo "  ok         $artifact"
    else
        echo "  DIFFERS    $artifact" >&2
        diff "$output_dir/$artifact" "$second_pass/$artifact" | head -20 >&2 || true
        reproducible=1
    fi
done
if [ "$reproducible" -ne 0 ]; then
    echo "error: artifacts are NOT reproducible across runs on this machine." >&2
    echo "Something in the render path varies between two runs — a clock, a" >&2
    echo "counter, or hash/set iteration order." >&2
    exit 1
fi
# Be precise about what that just proved. Both passes ran on ONE machine, in the
# SAME second, under the same locale, environment, and toolchain — so this
# establishes same-machine determinism and nothing wider. A render that varied
# with the locale, the checkout path, or the toolchain version would pass this
# check forever. Cross-machine agreement is a claim only two people comparing
# their outputs can settle, which is why benchmark-environment.json records what
# produced these bytes.

# ── 4. Record what produced them ─────────────────────────────────────────────
# Everything here is a fact about THIS machine and THIS checkout, which is
# precisely why it is not in the artifacts themselves.
say "Recording the environment"
# `| head -1` under `set -o pipefail` can fail the whole script on SIGPIPE if the
# toolchain banner is long enough to keep writing after head exits. Read it all
# and trim in the shell instead — the banner is two lines, not a stream.
swift_version="$(swift --version 2>&1)"
swift_version="${swift_version%%$'\n'*}"
commit="$(cd "$repo_root" && git rev-parse HEAD 2>/dev/null || echo unknown)"
dirty="false"
if [ -n "$(cd "$repo_root" && git status --porcelain 2>/dev/null || true)" ]; then
    dirty="true"
fi
# Values cross into python3 as ARGV, never spliced into the script text: this
# has to run on the bash 3.2 that ships with macOS (no `${var@Q}`), and a
# toolchain banner containing a quote must not be able to produce a malformed
# document — or worse, to inject code into the generator.
python3 - \
    "$output_dir/benchmark-environment.json" \
    "$output_dir/benchmark-results.json" \
    "$commit" "$dirty" "$tests_ran" "$swift_version" <<'PY'
import json, platform, sys

out_path, results_path, commit, dirty, tests_ran, toolchain = sys.argv[1:7]
with open(results_path) as handle:
    results = json.load(handle)

document = {
    "note": "Environment facts for the run that produced BENCHMARK.md and "
            "benchmark-results.json. Kept OUT of those files on purpose: they "
            "contain no clock, locale, or machine facts, which is what lets two "
            "people on two machines diff them and get nothing.",
    "corpusVersion": results["corpusVersion"],
    "egressCorpusVersion": results["egressCorpusVersion"],
    "resultsSchemaVersion": results["schemaVersion"],
    "policyUnderTest": results["policyUnderTest"],
    "commit": commit,
    "workingTreeDirty": dirty == "true",
    "regressionSuites": tests_ran,
    "toolchain": toolchain,
    "platform": {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
    },
    "reproduceWith": "Scripts/reproduce-benchmark.sh",
}
with open(out_path, "w") as handle:
    json.dump(document, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY

cat "$output_dir/benchmark-environment.json"

say "Done"
cat <<EOF
Reproduced into: $output_dir
  SCORECARD.md / scorecard.json                coverage from declared labels
  BENCHMARK.md / benchmark-results.json        results measured by replay
  benchmark-environment.json                   what produced them

Regression suites: $tests_ran
All four artifacts rendered identically twice on this machine.

Now go and try to break it:  swift run TainlockBreakMe
EOF
