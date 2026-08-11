#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# The negative-compile harness: proves the type-level misuse guarantees the
# API documents ("does not compile") are real, and stay real.
#
# Every fixture in Tests/NegativeCompile/Fixtures/ is a program that MUST
# fail to type-check, annotated with the exact diagnostic it must fail WITH:
#
#     // expected-error {{substring of the compiler diagnostic}}
#
# The harness asserts BOTH halves: the fixture does not compile, AND every
# annotated substring appears in the compiler's output — a fixture failing
# for any other reason (a typo, a moved module, an unrelated diagnostic) is
# reported as a harness failure, not counted as a pass. A fixture with no
# annotation is likewise an error: an unasserted failure is a claim.
#
# A positive control compiles a known-good program under the exact same
# invocation first, so a broken include path (which would make every fixture
# "fail" with 'no such module') can never be mistaken for the guarantees
# holding.
#
# Distinct from Tests/SentinelAuditTests/Fixtures/Misuse — those are inputs
# the SENTA lint must FLAG (they compile fine); these are programs the
# COMPILER must refuse.
#
# Usage: Scripts/check-negative-compile.sh [--self-test]
# Requires: `swift build` output (the script builds the core module itself if
# missing). The module directory is asked of the build system, never assumed:
# the classic layout keeps swiftmodules in <bin-path>/Modules, the Xcode 27
# build system puts them in the bin path itself, and hardcoding either shape
# is how this harness once reported HARNESS BROKEN on a healthy checkout the
# day the toolchain moved. Exit 0 all guarantees hold; exit 1 otherwise.
#
# --self-test replays deliberately BROKEN setups — a fixture that compiles,
# one that fails for a different reason than it asserts, one whose annotation
# would match the compiler's echo of its own source line, and a broken module
# path that must die at the positive control — and requires the harness to
# reject every one with its distinct verdict. CI runs it before the real
# check: a harness nobody has watched fail is a claim, not a check.

set -euo pipefail

cd "$(dirname "$0")/.."

FIXTURES_DIR="${SENTINEL_NEGCOMPILE_FIXTURES:-Tests/NegativeCompile/Fixtures}"
SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"

# Where the built swiftmodules live, asked of the build system rather than
# assumed: SwiftPM's classic layout is <bin-path>/Modules; the Xcode 27 build
# system has no Modules subdirectory and puts the swiftmodules in the bin
# path itself. Probing the answer keeps the harness green under both without
# guessing which toolchain is selected.
resolve_modules_dir() {
    local bin
    bin="$(swift build --show-bin-path)"
    if [ -d "$bin/Modules" ]; then
        echo "$bin/Modules"
    else
        echo "$bin"
    fi
}

if [ -n "${SENTINEL_NEGCOMPILE_MODULES:-}" ]; then
    # Overridable so --self-test can watch the positive control catch a broken
    # module path; taken verbatim — no probing, no building — because the
    # override exists precisely to point the harness somewhere wrong.
    MODULES_DIR="$SENTINEL_NEGCOMPILE_MODULES"
else
    # The fixtures type-check against the built Sentinel and SentinelFM
    # modules (SentinelFM hosts the AppIntentsControl fixture; building it
    # builds Sentinel transitively). Presence of the swiftmodule is the
    # check — the bin directory itself can exist empty before a build.
    MODULES_DIR="$(resolve_modules_dir)"
    if [ ! -e "$MODULES_DIR/SentinelFM.swiftmodule" ]; then
        echo "· building SentinelFM (modules not found at $MODULES_DIR)"
        swift build --target SentinelFM
        MODULES_DIR="$(resolve_modules_dir)"
    fi
fi

typecheck() {
    # Swift 6 language mode, matching the package: the Sendable fixture's
    # diagnostic is a warning in Swift 5 mode, which would fail the harness
    # honestly but confusingly.
    xcrun swiftc -typecheck -swift-version 6 -sdk "$SDK_PATH" \
        -I "$MODULES_DIR" "$1" 2>&1
}

# ---- Self-test: watch the harness itself fail -------------------------------
if [ "${1:-}" = "--self-test" ]; then
    selftest_dir="$(mktemp -d -t sentinel-negcompile-selftest)"
    trap 'rm -rf "$selftest_dir"' EXIT

    # (a) A fixture that COMPILES despite claiming it must not.
    cat > "$selftest_dir/CompilesDespiteClaim.swift" <<'EOF'
// expected-error {{this diagnostic will never be produced}}
import Sentinel
func fine(value: Tainted<String>) -> TrustLevel { value.trust }
EOF

    # (b) A fixture that fails, but for a DIFFERENT reason than it asserts.
    cat > "$selftest_dir/WrongReason.swift" <<'EOF'
// expected-error {{a diagnostic about something else entirely}}
import Sentinel
func broken() { thisFunctionDoesNotExist() }
EOF

    # (c) A wrong-reason fixture whose annotation CONTAINS 'error:' — the
    # compiler echoes the source line back, so a diagnostic filter looser
    # than the `file:line:col: error:` shape lets the annotation match its
    # own echo and pass. This exact shape slipped the first filter.
    cat > "$selftest_dir/EchoedAnnotation.swift" <<'EOF'
import Sentinel
func broken() { thisFunctionDoesNotExist() } // expected-error {{error: only this annotation says this}}
EOF

    out="$(SENTINEL_NEGCOMPILE_FIXTURES="$selftest_dir" "$0" 2>&1)" && {
        echo "✗ SELF-TEST FAILED: the harness accepted deliberately broken fixtures"
        echo "$out"
        exit 1
    }
    for verdict in \
        "CompilesDespiteClaim.swift: COMPILED" \
        "WrongReason.swift: failed to compile, but NOT" \
        "EchoedAnnotation.swift: failed to compile, but NOT"; do
        if ! grep -qF "$verdict" <<< "$out"; then
            echo "✗ SELF-TEST FAILED: expected the per-fixture verdict"
            echo "  \"$verdict\" and did not find it"
            echo "$out"
            exit 1
        fi
    done

    # (d) A broken module path: the positive control must fail the run
    # BEFORE any fixture renders a verdict, or an environment where nothing
    # compiles would count every fixture as "refused to compile".
    out="$(SENTINEL_NEGCOMPILE_MODULES="$selftest_dir" "$0" 2>&1)" && {
        echo "✗ SELF-TEST FAILED: a broken module path did not fail the harness"
        echo "$out"
        exit 1
    }
    if ! grep -q "HARNESS BROKEN: the positive control failed" <<< "$out"; then
        echo "✗ SELF-TEST FAILED: the broken module path failed, but not via"
        echo "  the positive control's verdict"
        echo "$out"
        exit 1
    fi

    echo "✓ self-test: the harness rejects a compiling fixture, a wrong-reason"
    echo "  failure, an annotation matching its own echo, and a broken module path"
    exit 0
fi

# ---- Positive control -------------------------------------------------------
control="$(mktemp -t sentinel-negcompile-control).swift"
cat > "$control" <<'EOF'
import Sentinel
import SentinelFM
func control(sentinel: Sentinel, body: Tainted<String>) async throws {
    try await sentinel.guardAction(
        intent: "op", capabilities: [], deriving: body, summary: "?") { }
}
// Exercises SentinelFM so a missing adapter module dies HERE, not as a
// wrong-reason fixture failure.
let mapped = IntentControlMapping.control(for: .allow)
EOF
if ! control_out="$(typecheck "$control")"; then
    echo "✗ HARNESS BROKEN: the positive control failed to compile — the"
    echo "  invocation cannot see the Sentinel/SentinelFM modules, so no"
    echo "  fixture result below would mean anything. Compiler output:"
    echo "$control_out"
    rm -f "$control"
    exit 1
fi
rm -f "$control"
echo "✓ positive control compiles (module path and invocation are sound)"

# ---- Fixtures ---------------------------------------------------------------
status=0
shopt -s nullglob
fixtures=("$FIXTURES_DIR"/*.swift)
if [ "${#fixtures[@]}" -eq 0 ]; then
    echo "✗ HARNESS BROKEN: no fixtures found in $FIXTURES_DIR"
    exit 1
fi

for fixture in "${fixtures[@]}"; do
    name="$(basename "$fixture")"

    # Extract every `// expected-error {{...}}` annotation.
    expected=()
    while IFS= read -r line; do
        expected+=("$line")
    done < <(sed -n 's/.*expected-error {{\(.*\)}}.*/\1/p' "$fixture")

    if [ "${#expected[@]}" -eq 0 ]; then
        echo "✗ $name: no expected-error annotation — an unasserted"
        echo "  negative fixture is a claim, not a check"
        status=1
        continue
    fi

    if out="$(typecheck "$fixture")"; then
        echo "✗ $name: COMPILED — the documented \"does not compile\""
        echo "  guarantee no longer holds"
        status=1
        continue
    fi

    # Match only against real compiler diagnostic lines — the
    # `file:line:col: error:` shape — never the echoed source context: the
    # new diagnostic style prints the fixture's own lines back, so a looser
    # match lets an annotation satisfy ITSELF. Matching on bare 'error:' was
    # the first version of this bug (caught by --self-test during
    # development); an annotation whose asserted substring itself contains
    # 'error:' reopened it through the echo (caught by external review —
    # self-test leg (c) pins it). Location-less diagnostics ('error: no such
    # module …' from a broken include path) are deliberately excluded: that
    # is the environmental case the positive control owns, so no fixture may
    # assert one.
    diag_lines="$(grep -E ':[0-9]+:[0-9]+: error:' <<< "$out" || true)"

    fixture_ok=1
    for substring in "${expected[@]}"; do
        if ! grep -qF "$substring" <<< "$diag_lines"; then
            echo "✗ $name: failed to compile, but NOT for the asserted reason."
            echo "  missing diagnostic: $substring"
            echo "  actual compiler output:"
            sed 's/^/    /' <<< "$out" | head -12
            status=1
            fixture_ok=0
        fi
    done
    if [ "$fixture_ok" -eq 1 ]; then
        echo "✓ $name refuses to compile with the asserted diagnostic"
    fi
done

if [ "$status" -ne 0 ]; then
    echo
    echo "negative-compile check FAILED"
fi
exit "$status"
