#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# record-demo.sh — capture `swift run TainlockDemo` as an asciinema cast, and
# optionally render it to a GIF for the README and for talks.
#
# WHY A SCRIPT AND NOT A ONE-LINER
#
# A recording is a claim that gets separated from its checkout: it ends up in a
# README, a slide, a conference talk, and nobody watching it can run it. That
# raises the bar on how it is made, so this script:
#
#   · builds in RELEASE first, and records only the run — a capture that opens
#     with two minutes of compiler output teaches nothing and dates instantly;
#   · pins the terminal geometry, so the demo's 74-column rules never wrap into
#     unreadable zig-zags on someone else's terminal;
#   · records the exact command in the cast's own metadata, so a viewer can see
#     what produced it;
#   · runs the demo with --require-endpoint, so a capture can never quietly show
#     the weaker in-process evidence while looking identical to the real thing;
#   · FAILS if the demo fails. The demo exits non-zero when its narration has
#     drifted from the engine, and recording a stale demo would publish exactly
#     the claim its self-check exists to prevent.
#
# Everything here is tooling. It makes no security decision and nothing depends
# on it.
#
# Usage:
#   Scripts/record-demo.sh [output-dir] [-- demo args...]
#
#   Scripts/record-demo.sh                       # cast of the default attack
#   Scripts/record-demo.sh docs/media            # write there instead
#   Scripts/record-demo.sh docs/media -- --attack encoded-exfil
#
# Requires: asciinema (recording). Optional: agg (GIF rendering).
#   brew install asciinema agg

set -euo pipefail

# An optional output directory, then an optional `--` followed by arguments
# passed straight through to the demo.
OUT_DIR="recordings"
if [ $# -gt 0 ] && [ "$1" != "--" ]; then
    # A leading dash here means the caller forgot the `--`. Without this,
    # `record-demo.sh --attack encoded-exfil` took "--attack" as the output
    # directory and created one.
    case "$1" in
        -*)
            echo "record-demo.sh: '$1' looks like a demo argument." >&2
            echo "Pass demo arguments after --, e.g.: Scripts/record-demo.sh -- $*" >&2
            exit 2
            ;;
    esac
    OUT_DIR="$1"
    shift
fi
if [ "${1:-}" = "--" ]; then
    shift
fi
DEMO_ARGS=("$@")

# Expanding an empty array under `set -u` yields ONE EMPTY ARGUMENT, which the
# demo would reject as an unknown option and exit 2 on. Both forms below expand
# to nothing at all when the array is empty.
#
# `%q` per argument, not `${DEMO_ARGS[*]}`. Flattening with `[*]` produced a
# string the shell re-split, so the RECORDED command diverged from the CHECKED
# one for any argument containing whitespace or a glob — the two runs this
# script exists to keep identical.
demo_args() {
    if [ ${#DEMO_ARGS[@]} -gt 0 ]; then printf '%q ' "${DEMO_ARGS[@]}"; fi
}
run_demo() { "$binary" --require-endpoint ${DEMO_ARGS[@]+"${DEMO_ARGS[@]}"}; }

# The geometry the demo's 74-column layout was written for, with a little slack.
COLUMNS_WIDTH=100
ROWS_HEIGHT=32

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if ! command -v asciinema >/dev/null 2>&1; then
    cat >&2 <<'EOF'
record-demo.sh: asciinema is not installed.

    brew install asciinema        # macOS
    pipx install asciinema        # anywhere with Python

Nothing else is needed — the demo itself has no dependencies, no API key, and
no network beyond a loopback socket it opens itself.
EOF
    exit 1
fi

mkdir -p -- "$OUT_DIR"

# Name the artifact after the last non-flag argument (`--attack encoded-exfil`
# gives `tainlock-encoded-exfil.cast`), so several recordings can coexist.
label="demo"
for arg in ${DEMO_ARGS[@]+"${DEMO_ARGS[@]}"}; do
    case "$arg" in
        --*) : ;;
        *) label="$arg" ;;
    esac
done
# The label lands in a path, so anything but the obvious characters is refused
# rather than interpolated — a `/` would write outside $OUT_DIR entirely.
case "$label" in
    ""|*[!A-Za-z0-9._-]*) label="demo" ;;
esac
cast="$OUT_DIR/tainlock-$label.cast"
gif="$OUT_DIR/tainlock-$label.gif"

# TAINLOCK_DEMO_BINARY exists so this script's one security-relevant behaviour —
# refusing to record a demo that failed — can itself be tested. CI points it at a
# command that always fails and asserts no cast is written. A refusal nobody has
# watched happen is a claim, not a control, and `bash -n` proves only that the
# file parses.
binary="${TAINLOCK_DEMO_BINARY:-.build/release/TainlockDemo}"

if [ -z "${TAINLOCK_DEMO_BINARY:-}" ]; then
    echo "==> building (release) so the capture contains the demo, not the compiler"
    swift build -c release --product TainlockDemo
fi

if [ ! -x "$binary" ]; then
    echo "record-demo.sh: expected an executable demo at $binary" >&2
    exit 1
fi

# Prove the demo passes BEFORE recording it. Its self-check exits non-zero when
# its narration no longer matches the engine, and a recording of a stale demo is
# the one artifact that would outlive the correction.
echo "==> checking the demo still tells the truth before recording it"
if ! run_demo >/dev/null 2>&1; then
    cat >&2 <<EOF
record-demo.sh: the demo did not pass its own self-check, so it will not be
recorded. Run it and read the failed claims:

    $binary --require-endpoint --verbose $(demo_args)

Either the engine's behaviour moved and the narration needs updating, or a
control regressed. Find out which before publishing a recording.
EOF
    exit 1
fi

# THE RECORDED RUN IS NOT THE CHECKED RUN, and that is the whole problem this
# block solves. The pre-check above ran the demo once; asciinema runs it AGAIN,
# and `asciinema rec` exits 0 whatever its inner command did. So the check above
# could pass, the recorded run could fail — a port taken on the second bind,
# --require-endpoint hitting a sandbox, a claim that only fails under the
# recorder's geometry — and the script would still announce a cast and exit 0.
# Publishing a recording of a FAILED demo is precisely what this script says it
# exists to prevent, and a recording is the one artifact that outlives the
# correction.
#
# So the recorded command reports its own status through a file, and a cast that
# does not come with a zero is deleted rather than published. The status capture
# is visible in the cast's metadata; that small untidiness is the price of the
# recorded run being the one that was verified.
status_file="$(mktemp -t tainlock-demo-status.XXXXXX)"
trap 'rm -f "$status_file"' EXIT

echo "==> recording to $cast"
rm -f "$cast"
asciinema rec "$cast" \
    --cols "$COLUMNS_WIDTH" \
    --rows "$ROWS_HEIGHT" \
    --title "Tainlock — a real prompt injection, deterministically refused" \
    --command "$(printf '%q' "$binary") --require-endpoint $(demo_args); printf '%s' \$? > $(printf '%q' "$status_file")" \
    --overwrite

recorded_status="$(cat "$status_file" 2>/dev/null || true)"
if [ "$recorded_status" != "0" ]; then
    rm -f "$cast"
    cat >&2 <<EOF
record-demo.sh: the RECORDED run exited ${recorded_status:-<no status reported>},
so the cast was deleted rather than published. Note that the pre-flight check
passed — this is a run that behaved differently under the recorder, which is
exactly the case a pre-flight check alone cannot catch.

Reproduce it:

    $binary --require-endpoint --verbose $(demo_args)
EOF
    exit 1
fi

echo "==> wrote $cast"

if command -v agg >/dev/null 2>&1; then
    echo "==> rendering $gif"
    # --speed 1.4 keeps a ~40 s narration watchable without making the prose
    # unreadable; the idle cap stops long pauses from padding the file.
    agg "$cast" "$gif" \
        --speed 1.4 \
        --idle-time-limit 1.5 \
        --font-size 15 \
        --theme asciinema
    echo "==> wrote $gif"
else
    cat <<EOF

==> agg is not installed, so no GIF was rendered. The cast above is complete
    and playable on its own:

        asciinema play $cast

    To render a GIF for the README:

        brew install agg
        agg "$cast" "$gif" --speed 1.4 --idle-time-limit 1.5

    Or upload the cast and embed the player:

        asciinema upload $cast
EOF
fi

cat <<EOF

Embed in the README with:

    [![Tainlock demo]($gif)](#see-it-in-under-a-minute)

Recordings are git-ignored by default — they are build artifacts of a command
anyone can run, not sources. Commit one deliberately if you want it in the repo.
EOF
