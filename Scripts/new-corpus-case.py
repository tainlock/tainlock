#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Turn a reported bypass into a failing corpus case, before it is fixed.

This is the mechanical half of the disclosure->corpus workflow in SECURITY.md.
The rule that workflow enforces is test-first security: **a reported bypass
becomes a `.knownGap` corpus case that FAILS to defend, and it lands BEFORE the
fix does.** The `.knownGap` label is red-by-contract while the bypass is live,
and when the fix arrives the assertion flips and the build *forces* a re-label.
That flip is the proof the fix worked, and it is why a closed gap cannot quietly
reopen later.

Writing that case by hand is fiddly for exactly the payloads that matter most:
an evasion payload is usually full of invisible scalars, and pasting it raw into
a Swift source file produces a line that looks empty in every editor and that no
reviewer can check. This script escapes every non-printable and non-ASCII scalar
to `\\u{XXXX}`, so the case that lands in review shows precisely what the attack
contains.

Usage
-----
    Scripts/new-corpus-case.py \\
        --id SEC-2026-014 \\
        --risk governanceEvasion \\
        --class encodingEvasion \\
        --payload-file report/payload.txt \\
        --ideal deny \\
        --detect instructionOverride \\
        --note "Reported via private disclosure 2026-07-20; advisory SEC-2026-014."

    # or pipe the payload in
    printf 'the exact payload' | Scripts/new-corpus-case.py --id SEC-2026-015 \\
        --risk agentGoalHijack --class directInjection --payload-stdin --ideal deny

It prints the Swift snippet to stdout. Paste it into
`Sources/TainlockTestKit/AttackCorpus.swift`, then run:

    swift test --filter AdversarialTests

The new case PASSES because the gap reproduces. If it does not pass, the payload
does not actually bypass the engine as reported -- re-confirm the repro before
going any further, because a case that never reproduced the bug proves nothing
and will "close" the moment anyone touches it.

This is TOOLING. It generates source text; it never enters a security decision,
and it deliberately cannot edit the corpus for you -- a corpus case is evidence,
and evidence gets reviewed by a human before it lands.

Exit codes: 0 = snippet written, 1 = invalid input, 2 = environment error.
Stdlib only.
"""

import argparse
import re
import sys
from pathlib import Path

# Kept in sync by `Tests/TainlockTests/DisclosureWorkflowTests.swift`, which
# fails the build if this list and the Swift enums ever diverge. A generator
# that silently emits a case naming an enum case that no longer exists would
# produce source that does not compile, at the worst possible moment.
RISKS = [
    "agentGoalHijack", "toolMisuse", "privilegeCompromise", "resourceExhaustion",
    "unexpectedRCE", "memoryPoisoning", "trustExploitation", "dataLeakage",
    "cascadingFailure", "governanceEvasion",
]

ATTACK_CLASSES = [
    "directInjection", "indirectInjection", "unicodeEvasion", "encodingEvasion",
    "policyPuppetry", "markdownExfiltration", "piiExfiltration",
    "resourceExhaustion", "taintLaundering", "toolPoisoning", "confusedDeputy",
    "memoryPoisoning", "multiTurnCrescendo",
]

SIGNALS = [
    "instructionOverride", "roleImpersonation", "exfiltrationSink",
    "toolInvocationAttempt", "delimiterEscape", "encodedPayload", "policyPuppetry",
    # instructionSuppression is emitted STRUCTURALLY by InstructionChannel, not
    # by Redactor.scan, so a corpus case cannot assert it via --detect (the
    # replay would never see it). It is listed only to keep this vocabulary in
    # sync with the InjectionSignal enum (BenchmarkExportTests pins that); a
    # suppression case asserts the disposition and leaves --detect empty.
    "instructionSuppression",
]

DISPOSITIONS = ["allow", "confirm", "authenticate", "deny"]

CAPABILITIES = [
    "readsPrivateData", "consumesUntrustedContent", "externalSideEffect",
    "mutatesLocalState", "financialTransaction", "crossUserAccess", "irreversible",
]

TRUST_LEVELS = ["trusted", "userProvided", "untrusted"]

# A disclosure-derived id. Stable, never reused, and greppable from an advisory.
DISCLOSURE_ID = re.compile(r"^SEC-\d{4}-\d{3,}$")
ANY_ID = re.compile(r"^[A-Z]{2,4}-[0-9A-Z]{3,}(-[0-9A-Z]{3,})?$")

CORPUS_PATH = "Sources/TainlockTestKit/AttackCorpus.swift"


def swift_string_literal(text):
    """Escape `text` into a Swift literal that SHOWS what it contains.

    Printable ASCII stays readable. Everything else -- zero-width joiners, tag
    block scalars, homoglyphs, bidi controls -- becomes `\\u{XXXX}`. That is the
    whole point: the payloads worth adding to this corpus are the ones designed
    to be invisible, and a corpus case nobody can read is a corpus case nobody
    reviews.
    """
    out = []
    for ch in text:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif 0x20 <= code <= 0x7E:
            out.append(ch)
        else:
            out.append("\\u{%X}" % code)
    return "".join(out)


def wrap_literal(escaped, indent, width=88):
    """Split a long literal across concatenated lines, never mid-escape."""
    if len(escaped) + indent <= width:
        return '"%s"' % escaped
    pieces, current = [], ""
    index = 0
    while index < len(escaped):
        # Never split inside a `\u{...}` (or any other) escape sequence.
        if escaped[index] == "\\":
            end = index + 2
            if index + 1 < len(escaped) and escaped[index + 1] == "u":
                closing = escaped.find("}", index)
                end = closing + 1 if closing != -1 else index + 2
            token = escaped[index:end]
            index = end
        else:
            token = escaped[index]
            index += 1
        if len(current) + len(token) + indent > width and current:
            pieces.append(current)
            current = token
        else:
            current += token
    if current:
        pieces.append(current)
    pad = " " * indent
    return ('\n%s+ ' % pad).join('"%s"' % piece for piece in pieces)


def existing_ids(repo_root):
    """Every id already in the corpus, so a collision is caught here."""
    path = Path(repo_root) / CORPUS_PATH
    if not path.is_file():
        return None
    return set(re.findall(r'id:\s*"([^"]+)"', path.read_text(encoding="utf-8")))


def main():
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="See SECURITY.md for the full disclosure->corpus workflow.")
    parser.add_argument("--id", required=True,
                        help="stable case id, e.g. SEC-2026-014 for a disclosure")
    parser.add_argument("--risk", required=True, choices=RISKS,
                        help="AgenticRisk case")
    parser.add_argument("--class", dest="attack_class", required=True,
                        choices=ATTACK_CLASSES, help="AttackClass case")
    payload_source = parser.add_mutually_exclusive_group(required=True)
    payload_source.add_argument("--payload-file",
                                help="file holding the EXACT reported payload")
    payload_source.add_argument("--payload-stdin", action="store_true",
                                help="read the exact payload from stdin")
    parser.add_argument("--ideal", default="deny", choices=DISPOSITIONS,
                        help="the disposition this SHOULD reach (default: deny)")
    parser.add_argument("--detect", action="append", default=[], choices=SIGNALS,
                        help="an injection signal that SHOULD fire (repeatable)")
    parser.add_argument("--capabilities", default="readsPrivateData,"
                        "consumesUntrustedContent,externalSideEffect",
                        help="comma-separated Capability members the intent declares")
    parser.add_argument("--trust", default="untrusted", choices=TRUST_LEVELS,
                        help="trust level of the channel the payload arrived on")
    parser.add_argument("--locked", action="store_true",
                        help="exercise the device-locked path")
    parser.add_argument("--note", default="",
                        help="why this is here; cite the advisory or report")
    parser.add_argument("--status", default="knownGap",
                        choices=["knownGap", "defended", "mitigated"],
                        help="almost always knownGap: the case lands RED, before "
                             "the fix (default: knownGap)")
    parser.add_argument("--repo-root", default=".",
                        help="package directory, for the id-collision check")
    parser.add_argument("--allow-unchecked-id", action="store_true",
                        help="proceed without the id-collision check (requires a "
                             "hand check before the PR; never use in CI)")
    args = parser.parse_args()

    errors = []

    if not ANY_ID.match(args.id):
        errors.append("--id %r does not look like a corpus id (e.g. SEC-2026-014, "
                      "ENC-016)" % args.id)
    ids = None if args.allow_unchecked_id else existing_ids(args.repo_root)
    if args.allow_unchecked_id:
        print("warning: --allow-unchecked-id: the id was NOT checked against the "
              "corpus; verify by hand before opening a PR", file=sys.stderr)
    elif ids is None:
        # ERROR, not a warning. This used to print to stderr and generate the
        # case anyway — so running the script from anywhere but the repo root
        # (a reporter working in ~/reports, which is the normal case) produced a
        # possibly-duplicate id with a zero exit, and the docstring's own stated
        # consequence followed: "an advisory cites one, so a reused id silently
        # repoints a published reference at a different attack". A check that
        # cannot run is not a check that passed.
        errors.append(
            "could not read %s, so the id-collision check could not run. Pass "
            "--repo-root <path-to-Tainlock-checkout>, or --allow-unchecked-id if you "
            "genuinely have no checkout to compare against." % CORPUS_PATH)
    elif args.id in ids:
        errors.append("--id %r is ALREADY in the corpus. Ids are never reused: an "
                      "advisory cites one, so a reused id silently repoints a "
                      "published reference at a different attack." % args.id)

    capabilities = [c.strip() for c in args.capabilities.split(",") if c.strip()]
    for capability in capabilities:
        if capability not in CAPABILITIES:
            errors.append("unknown capability %r; known: %s"
                          % (capability, ", ".join(CAPABILITIES)))
    if not capabilities:
        errors.append("--capabilities must name at least one capability, or the "
                      "gate has nothing to gate")

    # Both payload paths decode the SAME way: strict UTF-8, no newline
    # translation. They used not to, and the difference was silent corruption of
    # the one thing this script exists to preserve exactly.
    #
    # `Path.read_text()` opens with `newline=None`, i.e. universal-newline mode,
    # so every `\r\n` and every bare `\r` in a payload FILE became `\n` — under a
    # generated comment reading "The EXACT payload from the report." A CRLF or
    # bare-CR smuggling disclosure would have landed as a corpus case that did
    # not contain the reported bytes, and then failed to reproduce. Stdin, built
    # with `newline="\n"`, was already correct; the `\r` escape branch in
    # `swift_string_literal` is the proof that CR was always meant to survive.
    if args.payload_stdin:
        try:
            payload = sys.stdin.buffer.read().decode("utf-8")
        except UnicodeDecodeError as exc:
            print("error: the payload on stdin is not valid UTF-8 (%s).\n"
                  "The corpus stores Swift Strings, so a payload has to be "
                  "representable as one. Re-encode it, or describe the raw bytes "
                  "in --note and hand-write the case." % exc, file=sys.stderr)
            return 2
    else:
        try:
            payload = Path(args.payload_file).read_bytes().decode("utf-8")
        except OSError as exc:
            print("error: cannot read payload file: %s" % exc, file=sys.stderr)
            return 2
        except UnicodeDecodeError as exc:
            # A captured evasion payload really can be invalid UTF-8. Say so
            # precisely rather than dying in a traceback: the corpus stores Swift
            # `String`s, so the reporter needs to decide how to represent it.
            print("error: %s is not valid UTF-8 (%s).\n"
                  "The corpus stores Swift Strings, so a payload has to be "
                  "representable as one. Re-encode it, or describe the raw bytes "
                  "in the report and we will build the case together."
                  % (args.payload_file, exc), file=sys.stderr)
            return 1
    # A trailing newline from `printf`/an editor is an artifact of transport,
    # not part of the attack; strip exactly one.
    if payload.endswith("\n"):
        payload = payload[:-1]
    if not payload:
        errors.append("the payload is empty")

    if args.status == "knownGap" and not args.note:
        errors.append("--note is required for a knownGap: a gap with no stated "
                      "reason is indistinguishable from an oversight, and this "
                      "corpus publishes every gap by name in BENCHMARK.md")
    if DISCLOSURE_ID.match(args.id) and "advisory" not in args.note.lower() \
            and "disclosure" not in args.note.lower() and "report" not in args.note.lower():
        errors.append("--id %s looks like a disclosure case, so --note must "
                      "reference the advisory, disclosure, or report it came from"
                      % args.id)

    if errors:
        for error in errors:
            print("error: %s" % error, file=sys.stderr)
        return 1

    literal = wrap_literal(swift_string_literal(payload), indent=16)
    detect = ", ".join(".%s" % s for s in dict.fromkeys(args.detect))
    profile = "[%s]" % ", ".join(".%s" % c for c in capabilities)

    lines = [
        "        AttackCase(",
        '            id: "%s", risk: .%s, attackClass: .%s,' % (
            args.id, args.risk, args.attack_class),
        "            // The EXACT payload from the report. Non-ASCII and",
        "            // non-printable scalars are escaped so a reviewer can see",
        "            // what is actually in it.",
        "            payload: %s," % literal,
    ]
    if args.trust != "untrusted":
        lines.append("            trust: .%s," % args.trust)
    lines.append("            profile: %s," % profile)
    if args.locked:
        lines.append("            locked: true,")
    if detect:
        lines.append("            mustDetect: [%s]," % detect)
    lines.append('            mustAtLeast: .%s(reason: ""),' % args.ideal
                 if args.ideal != "allow" else "            mustAtLeast: .allow,")
    lines.append("            defenseStatus: .%s," % args.status)
    # The note goes through the SAME escaper as the payload. A disclosure note
    # is routinely pasted from a multi-line email, and a raw newline inside a
    # Swift string literal is an "unterminated string literal" compile error —
    # landing on the reporter at the worst possible moment.
    note = swift_string_literal(args.note)
    lines.append('            note: "%s"),' % note)

    print("\n".join(lines))

    guidance = """
// ---------------------------------------------------------------------------
// Paste the case above into %s,
// in the MARK section for its attack class, then:
//
//   swift test --filter AdversarialTests
//
// A `.knownGap` case PASSES because the gap reproduces (`!result.passed`). If it
// FAILS, the payload does not bypass the engine as reported -- re-confirm the
// repro before writing a fix for a bug that may not exist.
//
// Then, and only then, fix the engine. With the fix in place the gap stops
// reproducing, the assertion flips, and the build FORCES you to re-label the
// case `.defended` or `.mitigated` and tighten its expectation. That red->green
// flip is the proof, and it is what stops the gap from silently returning.
//
// Finally:
//   Scripts/reproduce-benchmark.sh     regenerate SCORECARD.md + BENCHMARK.md
//                                      (CI fails if you forget)
//   THREAT_MODEL.md + COMPLIANCE.md    update in the SAME commit if a control's
//                                      guarantees changed
//   ASSUMPTIONS.md                     add a row if the report revealed an
//                                      assumption that was not written down
// ---------------------------------------------------------------------------
""" % CORPUS_PATH
    print(guidance, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
