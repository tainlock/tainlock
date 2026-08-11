#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# assert-tests-ran.sh — fail a CI step whose `swift test --filter` matched
# nothing.
#
# WHY THIS EXISTS. `swift test --filter NoSuchSuite` prints
# "Test run with 0 tests in 0 suites passed" and EXITS 0. Every filtered gate in
# this workflow is a security gate — the adversarial corpus, the metamorphic
# sweep, the enforced performance budget, the invariant properties — and each
# names its suites as a regex string that nothing keeps in sync with the source.
# Rename a suite, or typo a filter, and the job goes green while asserting
# NOTHING. That is the worst failure mode a security gate can have: it does not
# fail loudly, it succeeds emptily, and the badge keeps saying the corpus passed.
#
# The check is deliberately "> 0" rather than a hardcoded expected count: a
# count would drift with every added test and would itself need maintaining,
# while zero is the one number that can never be legitimate for a gate that
# names a suite.
#
# Usage: assert-tests-ran.sh <log-file> <human-readable gate name>

set -euo pipefail

log="${1:?usage: assert-tests-ran.sh <log-file> <gate name>}"
gate="${2:-filtered test run}"

if [ ! -s "$log" ]; then
    echo "::error::${gate}: no test output was captured — the gate cannot be shown to have run"
    exit 1
fi

# Swift Testing's summary line: "Test run with N tests in M suites passed ...".
# Take the LAST one: a run can print per-suite lines before the final summary.
count="$(grep -oE 'Test run with [0-9]+ test' "$log" | tail -1 | grep -oE '[0-9]+' || true)"

if [ -z "$count" ]; then
    echo "::error::${gate}: no Swift Testing summary line found in the output —" \
         "the filter may have matched nothing, or the runner failed before testing"
    exit 1
fi

if [ "$count" -eq 0 ]; then
    echo "::error::${gate}: the --filter matched 0 tests. This gate ran nothing and" \
         "would have passed vacuously. Fix the filter or the suite name."
    exit 1
fi

echo "${gate}: ${count} tests ran."
