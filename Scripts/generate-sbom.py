#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate a Software Bill of Materials for the Tainlock package.

Output is SPDX 2.3 JSON covering:
  - the root package (version from `git describe`, license from LICENSE),
  - every SwiftPM target, classified by the SAME role table the dependency
    guard enforces (Scripts/check-dependencies.py — one source of truth;
    an unclassified target fails SBOM generation exactly as it fails the
    guard),
  - every external dependency with its resolved semantic version AND the
    exact git revision pinned in Package.resolved,
  - the full internal dependency graph, with external edges typed honestly:
    a compiler-plugin edge is BUILD_DEPENDENCY_OF (never linked), a test
    edge is TEST_DEPENDENCY_OF, and anything else would be DEPENDS_ON —
    which the dependency guard independently refuses to let exist.

Deterministic by construction: no wall clock (the `created` stamp comes
from SOURCE_DATE_EPOCH or the HEAD commit time), no locale, sorted keys and
sorted collections — the same commit renders byte-identical output, so CI
can diff two runs as a self-check.

Machine-independent by construction too (P58): the repository location is
read from `git remote get-url origin`, which differs by how a checkout was
cloned. CI's checkout reports `https://github.com/<owner>/<repo>`; a
maintainer who cloned over SSH has `git@github.com:<owner>/<repo>.git`.
Copied verbatim, the SSH form gave an invalid SPDX download location AND a
different SBOM from CI's for the same commit, and the SBOM is part of the
signed release set. `normalize_origin` renders every recognised form as the
https one (no `.git`, no credentials, no port); anything unrecognised
renders NOASSERTION, as a missing remote always has. A final validator
refuses to write a downloadLocation or documentNamespace that is not of
the expected form, so an edit that bypasses the normaliser fails closed.

This is TOOLING: it renders facts about the build, it never enters a
security decision.

Usage:
  Scripts/generate-sbom.py [--output sbom.spdx.json] [--package-path .]
  Scripts/generate-sbom.py --self-test    # prove the origin rules hold

Exit codes: 0 = written, 1 = inconsistency detected, 2 = environment error.
Stdlib only; requires python3, git, and the Swift toolchain.
"""

import argparse
import datetime
import importlib.util
import json
import os
import re
import subprocess
import urllib.parse
import sys
from pathlib import Path

TOOL_NAME = "tainlock-generate-sbom"
TOOL_VERSION = "1.0.0"

# License facts. The root LICENSE file is Apache-2.0; swift-syntax ships
# Apache-2.0 with the Swift runtime library exception (SPDX: Swift-exception).
ROOT_LICENSE = "Apache-2.0"
DEPENDENCY_LICENSES = {
    "swift-syntax": "Apache-2.0 WITH Swift-exception",
}


def load_guard_policy(scripts_dir):
    """Import the dependency guard's policy tables (hyphenated filename)."""
    path = scripts_dir / "check-dependencies.py"
    spec = importlib.util.spec_from_file_location("tainlock_dep_guard", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                          check=True, timeout=300).stdout.strip()


def spdx_id(kind, name):
    safe = "".join(c if c.isalnum() or c in ".-" else "-" for c in name)
    return f"SPDXRef-{kind}-{safe}"


def build_document(manifest, resolved, guard, version, commit, origin, created):
    target_names = {t["name"] for t in manifest.get("targets", [])}
    unclassified = sorted(target_names - set(guard.TARGET_ROLES))
    if unclassified:
        raise SystemExit(f"error: targets {unclassified} are not classified "
                         f"in Scripts/check-dependencies.py — classify them "
                         f"before generating an SBOM")
    vanished = sorted(set(guard.TARGET_ROLES) - target_names)
    if vanished:
        raise SystemExit(f"error: classified targets {vanished} no longer "
                         f"exist in the manifest — an SBOM rendered from a "
                         f"role table that disagrees with the package would "
                         f"misdescribe it")

    pins = {p["identity"]: p for p in resolved.get("pins", [])}

    root_id = spdx_id("Package", manifest["name"])
    download = f"git+{origin}@{commit}" if origin else "NOASSERTION"

    packages = [{
        "SPDXID": root_id,
        "name": manifest["name"],
        "versionInfo": version,
        "downloadLocation": download,
        "licenseConcluded": ROOT_LICENSE,
        "licenseDeclared": ROOT_LICENSE,
        "copyrightText": "NOASSERTION",
        "supplier": "NOASSERTION",
        "filesAnalyzed": False,
        "primaryPackagePurpose": "LIBRARY",
        "comment": "Swift package (source distribution). The release "
                   "artifact consumers verify is the source archive — see "
                   "VERIFYING.md.",
    }]
    relationships = [{
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": root_id,
    }]

    # One SPDX package per SwiftPM target, carrying its audited role.
    for target in sorted(manifest["targets"], key=lambda t: t["name"]):
        name = target["name"]
        role, ttype = guard.TARGET_ROLES[name]
        tid = spdx_id("Target", name)
        packages.append({
            "SPDXID": tid,
            "name": name,
            "versionInfo": version,
            "downloadLocation": download,
            "licenseConcluded": ROOT_LICENSE,
            "licenseDeclared": ROOT_LICENSE,
            "copyrightText": "NOASSERTION",
            "supplier": "NOASSERTION",
            "filesAnalyzed": False,
            "comment": f"SwiftPM target (type: {ttype}; audited role: {role})."
                       f" Roles are enforced by Scripts/check-dependencies.py"
                       f" and documented in SUPPLY_CHAIN.md.",
        })
        relationships.append({
            "spdxElementId": root_id,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": tid,
        })

    # The dependency graph, honestly typed. Walked BEFORE the external
    # packages are rendered so each package's description can be derived
    # from the edges it actually has, never asserted from hope.
    relationship_for_role = {"macro": "BUILD_DEPENDENCY_OF",
                             "test": "TEST_DEPENDENCY_OF"}
    external_usage = {}  # package identity -> set of relationship types
    for target in sorted(manifest["targets"], key=lambda t: t["name"]):
        name = target["name"]
        tid = spdx_id("Target", name)
        for dep in target.get("dependencies", []):
            kind, payload = next(iter(dep.items()))
            if kind in ("byName", "target") and payload[0] in target_names:
                relationships.append({
                    "spdxElementId": tid,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": spdx_id("Target", payload[0]),
                })
            elif kind == "product":
                package = payload[1]
                if package not in pins:
                    raise SystemExit(f"error: target '{name}' references "
                                     f"product from '{package}' which has no "
                                     f"pin in Package.resolved")
                role = guard.TARGET_ROLES[name][0]
                rel = relationship_for_role.get(role, "DEPENDS_ON")
                external_usage.setdefault(package, set()).add(rel)
                relationships.append({
                    "spdxElementId": spdx_id("Package", package),
                    "relationshipType": rel,
                    "relatedSpdxElement": tid,
                })
            else:
                raise SystemExit(f"error: target '{name}' has a dependency "
                                 f"shape this generator does not understand: "
                                 f"{dep!r} — teach it before shipping an SBOM")

    # External dependency packages, pinned to the resolved revision. The
    # comment states what the GRAPH shows: hardcoding "compile-time only"
    # here would let this document contradict its own relationships the day
    # a runtime edge appears (the guard refuses that day separately — but a
    # diligence artifact must not depend on another tool to be truthful).
    compile_time_only = {"BUILD_DEPENDENCY_OF", "TEST_DEPENDENCY_OF"}
    for identity in sorted(pins):
        pin = pins[identity]
        state = pin.get("state", {})
        pin_version = state.get("version", "NOASSERTION")
        revision = state.get("revision", "")
        location = pin.get("location", "")
        license_expr = DEPENDENCY_LICENSES.get(identity, "NOASSERTION")
        purl_host = location.removeprefix("https://").removesuffix(".git")
        uses = external_usage.get(identity, set())
        if not uses:
            usage_comment = ("Declared but referenced by no target in this "
                            "manifest.")
        elif uses <= compile_time_only:
            usage_comment = ("Compile-time-only dependency: links into the "
                            ".macro compiler plugin the build host runs "
                            "and/or test bundles, never into a runtime "
                            "product.")
        else:
            usage_comment = ("WARNING: this dependency has DEPENDS_ON edges "
                            "into runtime target(s) — it links into "
                            "consuming apps. See the relationships for "
                            "which targets.")
        packages.append({
            "SPDXID": spdx_id("Package", identity),
            "name": identity,
            "versionInfo": pin_version,
            "downloadLocation": f"git+{location}@{revision}",
            "licenseConcluded": license_expr,
            "licenseDeclared": license_expr,
            "copyrightText": "NOASSERTION",
            "supplier": "NOASSERTION",
            "filesAnalyzed": False,
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:swift/{purl_host}@{pin_version}",
            }],
            "comment": usage_comment + " Pinned by git revision in "
                                       "Package.resolved.",
        })

    # De-duplicate + stable order.
    relationships = sorted(
        {json.dumps(r, sort_keys=True) for r in relationships})
    relationships = [json.loads(r) for r in relationships]

    namespace_base = origin.removesuffix(".git") if origin \
        else f"https://spdx.invalid/{manifest['name']}"
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{manifest['name']}-{version}",
        "documentNamespace": f"{namespace_base}/spdx/{version}/{commit}",
        "creationInfo": {
            "created": created,
            "creators": [f"Tool: {TOOL_NAME}-{TOOL_VERSION}"],
            "comment": "Generated from Package.swift (swift package "
                       "dump-package) and the committed Package.resolved. "
                       "Deterministic: the same commit renders byte-identical "
                       "output.",
        },
        "packages": packages,
        "relationships": relationships,
    }

    # Internal consistency: every relationship endpoint must exist.
    ids = {p["SPDXID"] for p in packages} | {"SPDXRef-DOCUMENT"}
    if len(ids) != len(packages) + 1:
        raise SystemExit("error: duplicate SPDXIDs in generated document")
    for rel in relationships:
        for key in ("spdxElementId", "relatedSpdxElement"):
            if rel[key] not in ids:
                raise SystemExit(f"error: relationship references unknown "
                                 f"element '{rel[key]}'")
    return document


_SCP = re.compile(r"(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+):(?!//)(\S+)")
_SAFE_PATH = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+")
_DOWNLOAD = re.compile(r"git\+https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+@[0-9a-f]{40}")
_NAMESPACE = re.compile(r"https://[A-Za-z0-9.-]+/\S+")


def normalize_origin(origin):
    """The https form of a git remote, or "" when the form is not recognised.

    `git@host:owner/repo.git`, `ssh://[user@]host[:port]/owner/repo.git`,
    `git://…` and `http(s)://[user:pass@]host[:port]/owner/repo(.git)` all
    become `https://host/owner/repo`. Credentials and ports are dropped (a
    credential must never reach an SBOM), `.git` and trailing slashes are
    stripped, and a local path, `file://`, or anything else yields "" — the
    caller renders that as NOASSERTION. Idempotent.
    """
    o = origin.strip()
    if not o:
        return ""
    if "://" not in o:
        m = _SCP.fullmatch(o)
        if not m:
            return ""
        host, path = m.group(1), m.group(2)
    else:
        try:
            u = urllib.parse.urlsplit(o)
        except ValueError:
            return ""
        if u.scheme not in ("https", "http", "ssh", "git", "git+ssh", "ssh+git"):
            return ""
        host, path = u.hostname, u.path
        if not host:
            return ""
    path = path.strip("/")
    path = path[:-len(".git")] if path.endswith(".git") else path
    path = path.rstrip("/")
    if not _SAFE_PATH.fullmatch(path) or ".." in path.split("/"):
        return ""
    return f"https://{host.lower()}/{path}"


def location_errors(document):
    """Every downloadLocation / documentNamespace not of the expected form."""
    errors = []
    for package in document.get("packages", []):
        loc = package.get("downloadLocation", "")
        if loc != "NOASSERTION" and not _DOWNLOAD.fullmatch(loc):
            errors.append(f"{package.get('name')}: downloadLocation {loc!r} "
                          f"is neither NOASSERTION nor git+https://…@<sha>")
    namespace = document.get("documentNamespace", "")
    if not _NAMESPACE.fullmatch(namespace):
        errors.append(f"documentNamespace {namespace!r} is not an https URI")
    return errors


def self_test():
    """The origin rules, and the validator refusing what they exist to stop."""
    failures = []

    def expect(name, condition):
        if not condition:
            failures.append(name)

    canonical = "https://github.com/tainlock/tainlock"
    for raw in ["git@github.com:tainlock/tainlock.git",
                "git@github.com:tainlock/tainlock",
                "github.com:tainlock/tainlock.git",
                "ssh://git@github.com/tainlock/tainlock.git",
                "ssh://git@github.com:22/tainlock/tainlock.git",
                "https://github.com/tainlock/tainlock",
                "https://github.com/tainlock/tainlock.git",
                "https://github.com/tainlock/tainlock/",
                "https://x-access-token:SECRET@github.com/tainlock/tainlock.git",
                "https://GitHub.com/tainlock/tainlock",
                "git://github.com/tainlock/tainlock.git"]:
        got = normalize_origin(raw)
        expect(f"{raw!r} normalises to the https form (got {got!r})", got == canonical)
        expect(f"{raw!r}: normalising twice changes nothing", normalize_origin(got) == got)
    expect("a credential never survives normalisation",
           "SECRET" not in normalize_origin("https://u:SECRET@github.com/a/b.git"))
    for raw in ["", "/Users/someone/src/tainlock", "../tainlock", "file:///tmp/x.git",
                "C:/src/tainlock", "ftp://host/a/b", "https://github.com/", "github.com",
                "https://github.com/a/../b"]:
        expect(f"{raw!r} renders NOASSERTION (normalises to \"\")", normalize_origin(raw) == "")

    sha = "0123456789abcdef0123456789abcdef01234567"

    def doc(origin_text, namespace):
        return {"documentNamespace": namespace,
                "packages": [{"name": "Tainlock",
                              "downloadLocation": f"git+{origin_text}@{sha}"}]}
    # The validator is what makes a bypassed normaliser fail closed: feed it the
    # forms the normaliser exists to remove, and each must be refused.
    for bad in ["git@github.com:tainlock/tainlock.git",
                "ssh://git@github.com/tainlock/tainlock.git",
                "https://u:SECRET@github.com/tainlock/tainlock"]:
        expect(f"validator refuses downloadLocation git+{bad}@…",
               location_errors(doc(bad, canonical + "/spdx/v/" + sha)) != [])
    expect("validator refuses an scp-form documentNamespace",
           location_errors(doc(canonical, "git@github.com:tainlock/tainlock/spdx/v/" + sha)) != [])
    expect("validator accepts the normalised form",
           location_errors(doc(canonical, canonical + "/spdx/v/" + sha)) == [])
    expect("validator accepts NOASSERTION and the spdx.invalid namespace",
           location_errors({"documentNamespace": "https://spdx.invalid/Tainlock/spdx/v/" + sha,
                            "packages": [{"name": "x", "downloadLocation": "NOASSERTION"}]}) == [])
    expect("validator accepts a resolved dependency location (with .git)",
           location_errors({"documentNamespace": canonical + "/spdx/v/" + sha,
                            "packages": [{"name": "swift-syntax", "downloadLocation":
                                          f"git+https://github.com/swiftlang/swift-syntax.git@{sha}"}]}) == [])
    for f in failures:
        print(f"self-test FAIL: {f}")
    if failures:
        sys.exit(1)
    print("generate-sbom self-test passed: every origin form maps as specified, "
          "and the validator refuses the forms the normaliser removes.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--package-path", default=".")
    parser.add_argument("--output", default="-",
                        help="output file (default: stdout)")
    parser.add_argument("--self-test", action="store_true",
                        help="prove the origin normalisation and validator")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return

    package_dir = Path(args.package_path).resolve()
    scripts_dir = Path(__file__).resolve().parent
    try:
        guard = load_guard_policy(scripts_dir)
    except Exception as exc:  # broken guard file = broken environment
        print(f"error: could not load Scripts/check-dependencies.py "
              f"(the SBOM's single source of truth for roles): {exc}",
              file=sys.stderr)
        sys.exit(2)

    try:
        manifest = json.loads(run(["swift", "package", "dump-package",
                                   "--package-path", str(package_dir)],
                                  cwd=package_dir))
        resolved = json.loads((package_dir / "Package.resolved").read_text())
        commit = run(["git", "rev-parse", "HEAD"], cwd=package_dir)
        version = run(["git", "describe", "--tags", "--always", "--dirty"],
                      cwd=package_dir)
        commit_time = int(run(["git", "log", "-1", "--format=%ct"],
                              cwd=package_dir))
    except FileNotFoundError as exc:
        print(f"error: required tool not found: {exc}", file=sys.stderr)
        sys.exit(2)
    except (subprocess.CalledProcessError, OSError,
            json.JSONDecodeError, ValueError) as exc:
        print(f"error: could not gather package facts: {exc}", file=sys.stderr)
        sys.exit(2)

    # An SBOM rendered over a manifest that VIOLATES the dependency policy
    # would describe a package whose headline property is false. Same rules,
    # same code, same verdict as CI's guard run — refuse, don't narrate.
    guard_errors = guard.run_checks(manifest, resolved)
    if guard_errors:
        for error in guard_errors:
            print(f"error: {error}", file=sys.stderr)
        print("error: dependency policy violations — refusing to render an "
              "SBOM for a package that breaks the policy it would document",
              file=sys.stderr)
        sys.exit(1)

    try:
        origin = normalize_origin(
            run(["git", "remote", "get-url", "origin"], cwd=package_dir))
    except subprocess.CalledProcessError:
        origin = ""  # no remote: downloadLocation degrades to NOASSERTION

    try:
        epoch = int(os.environ.get("SOURCE_DATE_EPOCH", commit_time))
    except ValueError:
        print("error: SOURCE_DATE_EPOCH is set but is not an integer",
              file=sys.stderr)
        sys.exit(2)
    created = datetime.datetime.fromtimestamp(
        epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    document = build_document(manifest, resolved, guard, version, commit,
                              origin, created)
    errors = location_errors(document)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        print("error: refusing to write an SBOM whose locations are not of the "
              "expected form (see normalize_origin)", file=sys.stderr)
        sys.exit(1)
    rendered = json.dumps(document, indent=2, sort_keys=True) + "\n"

    if args.output == "-":
        sys.stdout.write(rendered)
    else:
        Path(args.output).write_text(rendered)
        print(f"wrote {args.output} ({len(document['packages'])} packages, "
              f"{len(document['relationships'])} relationships)")


if __name__ == "__main__":
    main()
