#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tainlock license-header guard.

Asserts that every tracked code file carries the project's SPDX license
identifier, so the licensing of each source artifact — the adversarial corpus
included — is machine-checkable instead of implied by the repository root.

The invariants, each proven by --self-test before the real check runs in CI:

  1. Every tracked .swift/.py/.sh file contains the exact line
     `SPDX-License-Identifier: Apache-2.0` (after its comment leader) within
     the first SCAN_WINDOW lines. The scan is BOUNDED on purpose: an SPDX
     mention buried deep in a doc comment must not satisfy the check.
  2. The IDENTIFIER is asserted, not the presence of an SPDX line: a file
     declaring any other identifier (e.g. MIT) FAILS, even if a correct line
     is also present — a contradiction is a human's call, never auto-resolved.
  3. --fix and the check share one predicate in one process, so the writer
     and the verifier cannot drift. --fix re-checks what it wrote and exits
     nonzero if the result still fails. Fixing is idempotent.
  4. Placement never breaks a file's own first-line contract: a shebang stays
     line 1, `// swift-tools-version` stays line 1 (SwiftPM requires it), a
     UTF-8 BOM is preserved. CRLF files keep CRLF.
  5. Fail closed on ambiguity: a file that does not decode as UTF-8 is
     reported as a failure and --fix refuses to touch it. A file with a
     conflicting identifier is reported, never rewritten.
  6. The file set is `git ls-files` — tracked files only, so gitignored
     generated artifacts are never judged and a fresh CI checkout sees
     exactly the same set as a local run.

Scope is CODE files (.swift, .py, .sh) deliberately: Markdown, YAML, and JSON
carry the repository license without per-file headers. This script is TOOLING,
not runtime code: it never enters a security decision.

Usage:
  Scripts/check-license-headers.py               # check this checkout
  Scripts/check-license-headers.py --fix         # add missing headers, re-check
  Scripts/check-license-headers.py --self-test   # prove the guard fires
"""

import argparse
import subprocess
import sys
from pathlib import Path

EXPECTED_IDENTIFIER = "Apache-2.0"
SPDX_TAG = "SPDX-License-Identifier:"
SCAN_WINDOW = 5

COMMENT_LEADERS = {
    ".swift": "//",
    ".py": "#",
    ".sh": "#",
}

UTF8_BOM = b"\xef\xbb\xbf"


def spdx_line(leader: str) -> str:
    return f"{leader} {SPDX_TAG} {EXPECTED_IDENTIFIER}"


def check_text(text: str, leader: str):
    """Return (ok, reason). Judges only the first SCAN_WINDOW lines."""
    window = text.splitlines()[:SCAN_WINDOW]
    found_correct = False
    for line in window:
        stripped = line.strip()
        if SPDX_TAG not in stripped:
            continue
        # Whatever follows the tag is the declared identifier; assert it
        # exactly. "Apache-2.0 WITH anything" is a different declaration.
        declared = stripped.split(SPDX_TAG, 1)[1].strip()
        if declared != EXPECTED_IDENTIFIER:
            return (False, f"declares {declared!r}, expected {EXPECTED_IDENTIFIER!r}")
        expected = f"{leader} {SPDX_TAG} {EXPECTED_IDENTIFIER}"
        if stripped != expected:
            return (False, f"malformed SPDX line {stripped!r}, expected {expected!r}")
        found_correct = True
    if found_correct:
        return (True, "")
    return (False, f"no SPDX line in the first {SCAN_WINDOW} lines")


def fixed_bytes(raw: bytes, leader: str):
    """Return repaired bytes, or None when repair is not this script's call.

    None means: the file already passes, does not decode as UTF-8, or carries
    a conflicting identifier (invariant 5).
    """
    bom = raw.startswith(UTF8_BOM)
    body = raw[len(UTF8_BOM):] if bom else raw
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    ok, reason = check_text(text, leader)
    if ok or reason.startswith(("declares", "malformed")):
        return None

    lines = text.splitlines(keepends=True)
    newline = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    header = spdx_line(leader) + newline

    insert_at = 0
    if lines:
        first = lines[0]
        # A shebang and SwiftPM's tools-version comment are first-line
        # contracts this script must not break (invariant 4).
        if first.startswith("#!") or first.lstrip().startswith("// swift-tools-version"):
            insert_at = 1
            if not first.endswith("\n"):
                lines[0] = first + newline
    repaired = "".join(lines[:insert_at]) + header + "".join(lines[insert_at:])
    out = repaired.encode("utf-8")
    return UTF8_BOM + out if bom else out


def check_file(path: Path, fix: bool):
    leader = COMMENT_LEADERS[path.suffix]
    raw = path.read_bytes()
    body = raw[len(UTF8_BOM):] if raw.startswith(UTF8_BOM) else raw
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return (False, "not valid UTF-8 — refusing to judge or rewrite")
    ok, reason = check_text(text, leader)
    if ok:
        return (True, "")
    if fix:
        repaired = fixed_bytes(raw, leader)
        if repaired is not None:
            path.write_bytes(repaired)
            ok2, reason2 = check_text(
                (repaired[len(UTF8_BOM):] if repaired.startswith(UTF8_BOM) else repaired).decode("utf-8"),
                leader,
            )
            return (ok2, "" if ok2 else f"still failing after fix: {reason2}")
    return (False, reason)


def tracked_code_files(root: Path):
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--", "*.swift", "*.py", "*.sh"],
        check=True, capture_output=True,
    ).stdout
    return [root / p.decode("utf-8") for p in out.split(b"\0") if p]


def run_check(root: Path, fix: bool) -> int:
    failures = []
    files = tracked_code_files(root)
    for path in files:
        if not path.exists():  # tracked but deleted in the working tree
            continue
        ok, reason = check_file(path, fix)
        if not ok:
            failures.append((path.relative_to(root), reason))
    if failures:
        print(f"license-header check FAILED ({len(failures)} of {len(files)} files):")
        for rel, reason in failures:
            print(f"  {rel}: {reason}")
        return 1
    print(f"license-header check passed ({len(files)} files).")
    return 0


# ---------------------------------------------------------------------------
# Self-test: every invariant above, exercised on hostile inputs. CI runs this
# BEFORE the real check — a guard nobody has watched fail is a claim.
# ---------------------------------------------------------------------------

def self_test() -> int:
    failures = []

    def expect(name, cond):
        if not cond:
            failures.append(name)

    ok_line = "// SPDX-License-Identifier: Apache-2.0\n"

    # Invariant 1: presence within the window; absence fails; the window is bounded.
    expect("valid header passes", check_text(ok_line + "import Foundation\n", "//")[0])
    expect("missing header fails", not check_text("import Foundation\n", "//")[0])
    buried = "//\n//\n//\n//\n//\n" + ok_line
    expect("SPDX past the scan window fails", not check_text(buried, "//")[0])

    # Invariant 2: the identifier is asserted, not SPDX presence.
    expect("MIT identifier fails",
           not check_text("// SPDX-License-Identifier: MIT\n", "//")[0])
    expect("license-exception suffix fails",
           not check_text("// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception\n", "//")[0])
    expect("correct-plus-conflicting fails",
           not check_text(ok_line + "// SPDX-License-Identifier: MIT\n", "//")[0])
    expect("wrong comment leader fails",
           not check_text("# SPDX-License-Identifier: Apache-2.0\n", "//")[0])

    # Invariant 3: fix output passes the same predicate; fixing is idempotent.
    for name, raw, leader in [
        ("plain swift", b"import Foundation\n", "//"),
        ("empty file", b"", "//"),
        ("shebang script", b"#!/bin/sh\necho hi\n", "#"),
        ("tools-version manifest", b"// swift-tools-version: 6.2\nimport PackageDescription\n", "//"),
        ("BOM file", UTF8_BOM + b"import Foundation\n", "//"),
        ("CRLF file", b"import Foundation\r\nlet x = 1\r\n", "//"),
        ("degenerate unicode line", b"let s = \"\xe2\x80\x8b\xe2\x80\xaee\xcc\x81\"\n", "//"),
    ]:
        repaired = fixed_bytes(raw, leader)
        expect(f"fix repairs: {name}", repaired is not None)
        if repaired is None:
            continue
        body = repaired[len(UTF8_BOM):] if repaired.startswith(UTF8_BOM) else repaired
        expect(f"fix result passes: {name}", check_text(body.decode("utf-8"), leader)[0])
        expect(f"fix is idempotent: {name}", fixed_bytes(repaired, leader) is None)

    # Invariant 4: first-line contracts survive the fix.
    fixed_shebang = fixed_bytes(b"#!/bin/sh\necho hi\n", "#")
    expect("shebang stays line 1", fixed_shebang.startswith(b"#!/bin/sh\n"))
    fixed_manifest = fixed_bytes(b"// swift-tools-version: 6.2\nimport PackageDescription\n", "//")
    expect("tools-version stays line 1", fixed_manifest.startswith(b"// swift-tools-version"))
    fixed_bom = fixed_bytes(UTF8_BOM + b"import Foundation\n", "//")
    expect("BOM is preserved", fixed_bom.startswith(UTF8_BOM))
    fixed_crlf = fixed_bytes(b"import Foundation\r\nlet x = 1\r\n", "//")
    expect("CRLF file gets a CRLF header", fixed_crlf.startswith(ok_line.rstrip("\n").encode("utf-8") + b"\r\n"))
    expect("CRLF header passes the check",
           check_text(fixed_crlf.decode("utf-8"), "//")[0])

    # Invariant 5: fail closed — no rewrite of undecodable or conflicting files.
    expect("non-UTF-8 is not rewritten", fixed_bytes(b"\xff\xfe\x00 junk", "//") is None)
    expect("conflicting identifier is not rewritten",
           fixed_bytes(b"// SPDX-License-Identifier: MIT\n", "//") is None)
    expect("malformed SPDX line is not rewritten",
           fixed_bytes(b"/* SPDX-License-Identifier: Apache-2.0 */\n", "//") is None)

    # Over-blocking counterweight: a real header in each covered language passes.
    expect("python header passes", check_text("# SPDX-License-Identifier: Apache-2.0\n", "#")[0])
    expect("shebang-then-header passes",
           check_text("#!/bin/sh\n# SPDX-License-Identifier: Apache-2.0\n", "#")[0])

    if failures:
        print("license-header guard self-test FAILED:")
        for name in failures:
            print(f"  {name}")
        return 1
    print("license-header guard self-test passed.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", nargs="?", default=".", help="repository root")
    parser.add_argument("--fix", action="store_true", help="insert missing headers, then re-check")
    parser.add_argument("--self-test", action="store_true", help="prove the guard fires on violations")
    args = parser.parse_args()
    if args.self_test:
        sys.exit(self_test())
    sys.exit(run_check(Path(args.root).resolve(), fix=args.fix))


if __name__ == "__main__":
    main()
