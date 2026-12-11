#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tainlock dependency guard.

Enforces the package's dependency policy (SUPPLY_CHAIN.md) against the real
manifest (`swift package dump-package`) and the committed `Package.resolved`:

  1. The package-level dependency list is EXACTLY the allowlist below
     (today: swift-syntax, source-control, pinned to its known URL).
  2. Every target is explicitly classified in TARGET_ROLES. An unknown target
     FAILS the check — a new target must be classified here (and audited in
     SUPPLY_CHAIN.md) before CI goes green. Fail closed, never guess.
  3. External products may be referenced ONLY by the targets named in
     EXTERNAL_PRODUCTS_ALLOWED (the `.macro` compiler plugin and the macro
     expansion tests), and only from allowlisted packages.
  4. The runtime trusted computing base ("runtime-core": Tainlock,
     TainlockDetect) has an EXACT, frozen internal dependency edge set and a
     link closure that contains no external product, no macro target, and no
     target outside the core set.
  5. Every target's dependency list is checked DIRECTLY for external
     products (rule 3 applies to all targets, so nothing can transitively
     inherit an external product either — SwiftPM requires a product to be
     declared on the target that links it). The explicit closure walk is
     applied to the runtime core, where the frozen edge set is the point.
     Macro targets are a compile-time boundary: the compiler runs them on
     the build host, they are never linked, so the core walk does not
     descend into them — and flipping a macro target's type to a linkable
     type is caught by the role/type pin. Build-tool plugin usages are
     refused outright until classified, and so are the dependency channels
     that never touch a dependency list: build settings outside the
     allowlist below (linkerSettings/.unsafeFlags splice third-party code
     into every consumer's link line) and source-layout overrides
     (`path`/`sources` repointing what code a target compiles).
  6. `Package.resolved` pins exactly the allowlisted identities, each with
     both a semantic version and a full 40-hex git revision.
  7. `Package.swift` is a CONSTANT, not a program. Everything above reads one
     evaluation of a manifest SwiftPM compiles and runs, and a manifest that
     branches on the environment or the host produces a different graph for a
     consumer than it does here — while the JSON dump records nothing about
     having branched. Checked two ways: the source is refused if it reads
     ProcessInfo/getenv/CommandLine/FileManager or uses `#if`, and the dump is
     taken twice under different environments and must agree. The source scan
     is the load-bearing half; environment perturbation cannot change the host
     OS, so it alone would miss `#if os(...)`.
  8. The products list is pinned EXACTLY (name, kind, member targets), and no
     product may export a tooling-library, tooling-executable, macro, or test
     target. Rule 3 judges what a target REFERENCES; this rule judges what the
     package EXPORTS — without it, one manifest line
     (`.library(name: ..., targets: ["TainlockSyntaxLint"])`) would ship
     swift-syntax into every consumer's link line while every other rule
     stayed green, because a `regular`-type tooling target in a library
     product is something SwiftPM happily builds (unlike a `.macro` target,
     which SwiftPM itself refuses to export).

This script is TOOLING, not runtime code: it never enters a security
decision. It guards the property that the runtime decision path contains
zero third-party code.

Usage:
  Scripts/check-dependencies.py               # run against this checkout
  Scripts/check-dependencies.py --self-test   # prove the guard fires on
                                              # deliberately violating
                                              # manifests (run in CI first)

Exit codes: 0 = policy holds, 1 = violation(s), 2 = environment/usage error.
Stdlib only; requires python3 and (for the real run) the Swift toolchain.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# --- Policy -----------------------------------------------------------------

# Package-level dependency allowlist: identity -> expected clone URL.
# swift-syntax is compile-time only (the .macro plugin the compiler runs on
# the build host); it never links into a product. See SUPPLY_CHAIN.md for the
# written justification this allowlist entry requires.
ALLOWED_PACKAGE_DEPENDENCIES = {
    "swift-syntax": "https://github.com/swiftlang/swift-syntax.git",
}

# Every target, explicitly classified. role -> meaning:
#   runtime-core        the deterministic security path (the runtime TCB)
#   runtime             other library code that links into consuming apps
#   tooling-executable  internal executables (scorecard, fuzzer, audit CLI);
#                       never a product, never a security decision
#   tooling-library     host-side tooling libraries (the shared syntax-lint
#                       tables, the tainlock-audit scanner); may reference
#                       swift-syntax, and are therefore FORBIDDEN as a
#                       dependency of any runtime target — only macro,
#                       tooling, plugin, and test targets may reach them
#                       (enforced below; the transitive edge is exactly how
#                       swift-syntax could otherwise sneak into an app's
#                       link line without a direct product reference)
#   command-plugin      SwiftPM command plugin; runs sandboxed on the build
#                       host at the USER's request, never linked
#   macro               compiler plugin; runs on the build host, never linked
#   test                test bundles
# The expected SwiftPM target type is pinned alongside the role so a type
# flip (e.g. macro -> regular, which WOULD create a link edge) fails here.
TARGET_ROLES = {
    "Tainlock":             ("runtime-core", "regular"),
    "TainlockDetect":       ("runtime-core", "regular"),
    "TainlockTestKit":      ("runtime", "regular"),
    "TainlockFM":           ("runtime", "regular"),
    "TainlockExport":       ("runtime", "regular"),
    "TainlockConsole":      ("runtime", "regular"),
    "TainlockMacros":       ("runtime", "regular"),
    "TainlockExamples":     ("runtime", "regular"),
    "TainlockScorecard":    ("tooling-executable", "executable"),
    "TainlockConformance":  ("tooling-executable", "executable"),
    "TainlockFuzz":         ("tooling-executable", "executable"),
    "TainlockBreakMe":      ("tooling-executable", "executable"),
    "TainlockDemo":         ("tooling-executable", "executable"),
    "TainlockAuditTool":    ("tooling-executable", "executable"),
    "TainlockSyntaxLint":   ("tooling-library", "regular"),
    "TainlockAuditCore":    ("tooling-library", "regular"),
    # Host-side measurement tooling for the empirical annex. Classified
    # tooling-library so no runtime target may depend on it: what it produces
    # are measurements of an on-device model, which must never be reachable
    # from — or confusable with — the deterministic decision path.
    "TainlockEvalCore":     ("tooling-library", "regular"),
    "TainlockEval":         ("tooling-executable", "executable"),
    "TainlockAuditPlugin":  ("command-plugin", "plugin"),
    "TainlockMacrosPlugin": ("macro", "macro"),
    "TainlockTests":        ("test", "test"),
    "TainlockBenchmarks":   ("test", "test"),
    "TainlockFMTests":      ("test", "test"),
    "TainlockExportTests":  ("test", "test"),
    "TainlockConsoleTests": ("test", "test"),
    "TainlockMacrosTests":  ("test", "test"),
    "TainlockAuditTests":   ("test", "test"),
    "TainlockEvalTests":    ("test", "test"),
}

# The ONLY targets that may reference external products, and from which
# packages. Empty for everything else — including every runtime target and
# every internal executable.
EXTERNAL_PRODUCTS_ALLOWED = {
    "TainlockMacrosPlugin": {"swift-syntax"},
    "TainlockMacrosTests": {"swift-syntax"},
    "TainlockSyntaxLint": {"swift-syntax"},
    "TainlockAuditCore": {"swift-syntax"},
}

# Roles allowed to DEPEND ON a tooling-library target. Anything else — every
# runtime role above all — is refused: a tooling library carries swift-syntax,
# so a runtime edge onto one would link third-party code into consuming apps
# while rule 3 (which only sees direct product references) stayed green.
TOOLING_LIBRARY_CONSUMER_ROLES = {
    "tooling-library", "tooling-executable", "command-plugin", "macro", "test",
}

# Rule 8: the products list, pinned exactly — name -> (kind, member targets).
# A product is what a CONSUMER can link, so this list is the package's entire
# export surface; growing it is a reviewed act. Kind is the first key of the
# manifest's product `type` object ("library" / "plugin").
EXPECTED_PRODUCTS = {
    "Tainlock":            ("library", frozenset({"Tainlock"})),
    "TainlockTestKit":     ("library", frozenset({"TainlockTestKit"})),
    "TainlockDetect":      ("library", frozenset({"TainlockDetect"})),
    "TainlockFM":          ("library", frozenset({"TainlockFM"})),
    "TainlockExport":      ("library", frozenset({"TainlockExport"})),
    "TainlockConsole":     ("library", frozenset({"TainlockConsole"})),
    "TainlockMacros":      ("library", frozenset({"TainlockMacros"})),
    "TainlockAuditPlugin": ("plugin", frozenset({"TainlockAuditPlugin"})),
}

# Rule 8's role leg: which target roles a product of each kind may export.
# Everything absent — tooling-library above all (it carries swift-syntax),
# plus tooling executables, macro plugins, and test bundles — must never
# appear in any product. This runs on the ACTUAL product list independently
# of the exact pin, so a careless edit to EXPECTED_PRODUCTS still cannot
# quietly export swift-syntax.
PRODUCT_MEMBER_ROLES_ALLOWED = {
    "library": {"runtime-core", "runtime"},
    "plugin": {"command-plugin"},
}

# The runtime TCB's internal dependency edges, frozen. Growing this set is a
# deliberate, reviewed act: it changes what code can influence a security
# decision.
RUNTIME_CORE_DEPS = {
    "Tainlock": frozenset(),
    "TainlockDetect": frozenset({"Tainlock"}),
}

# Build-setting kinds the guard understands and allows, on ANY target.
# Everything else is refused until classified here, because settings are a
# dependency channel that never touches the dependency list: linkerSettings
# (.linkedLibrary / .linkedFramework / .unsafeFlags) splice third-party
# binary code into the link line of every CONSUMER of the target — exactly
# the edge this guard exists to see — without a single package dependency
# appearing in the manifest. swiftLanguageMode is the only setting this
# package uses.
ALLOWED_SETTING_KINDS = {"swiftLanguageMode"}

GIT_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")


# --- Manifest model ---------------------------------------------------------

def _fail(errors, message):
    errors.append(message)


def parse_target_dependency(dep, target_names, errors, context):
    """Normalize one manifest dependency entry.

    Returns ("target", name) or ("product", product_name, package_identity),
    or None after recording an error. Unknown shapes fail closed: a
    dependency kind this guard does not understand is a policy violation
    until the guard is taught to classify it.
    """
    if not isinstance(dep, dict) or len(dep) != 1:
        _fail(errors, f"{context}: unrecognized dependency shape {dep!r}")
        return None
    kind, payload = next(iter(dep.items()))
    if not isinstance(payload, list) or not payload:
        _fail(errors, f"{context}: unrecognized dependency payload {dep!r}")
        return None
    if kind == "byName":
        name = payload[0]
        if name in target_names:
            return ("target", name)
        # byName that names no target resolves to a product of some
        # dependency package — an external edge smuggled without naming its
        # package. Refuse it outright.
        _fail(errors, f"{context}: byName dependency '{name}' matches no "
                      f"target — an external product must be declared with "
                      f".product(name:package:) and allowlisted")
        return None
    if kind == "target":
        name = payload[0]
        if name in target_names:
            return ("target", name)
        _fail(errors, f"{context}: target dependency '{name}' does not exist")
        return None
    if kind == "product":
        if len(payload) < 2:
            _fail(errors, f"{context}: unrecognized dependency payload {dep!r}")
            return None
        product_name, package = payload[0], payload[1]
        if package is None:
            _fail(errors, f"{context}: product '{product_name}' does not name "
                          f"its package — refuse ambiguous external edges")
            return None
        return ("product", product_name, package)
    _fail(errors, f"{context}: unknown dependency kind '{kind}' — classify it "
                  f"in Scripts/check-dependencies.py before use")
    return None


def check_package_dependencies(manifest, errors):
    """Rule 1: the package dependency list is exactly the allowlist."""
    seen = set()
    for entry in manifest.get("dependencies", []):
        if not isinstance(entry, dict) or len(entry) != 1:
            _fail(errors, f"package dependencies: unrecognized entry {entry!r}")
            continue
        kind, payload = next(iter(entry.items()))
        if kind != "sourceControl":
            # fileSystem / registry / anything new: refuse until classified.
            _fail(errors, f"package dependencies: kind '{kind}' is not "
                          f"allowed (only pinned sourceControl entries are)")
            continue
        if not isinstance(payload, list):
            _fail(errors, f"package dependencies: unrecognized entry {entry!r}")
            continue
        for dep in payload:
            if not isinstance(dep, dict):
                _fail(errors, f"package dependencies: unrecognized entry "
                              f"{dep!r}")
                continue
            identity = dep.get("identity")
            seen.add(identity)
            if identity not in ALLOWED_PACKAGE_DEPENDENCIES:
                _fail(errors, f"package dependency '{identity}' is not on the "
                              f"allowlist — the runtime TCB stays zero-third-"
                              f"party; see SUPPLY_CHAIN.md before adding any "
                              f"dependency")
                continue
            location = dep.get("location")
            remotes = location.get("remote") if isinstance(location, dict) else None
            url = None
            if isinstance(remotes, list) and remotes \
                    and isinstance(remotes[0], dict):
                url = remotes[0].get("urlString")
            expected = ALLOWED_PACKAGE_DEPENDENCIES[identity]
            if url != expected:
                _fail(errors, f"package dependency '{identity}' resolves from "
                              f"'{url}', expected '{expected}'")
    missing = set(ALLOWED_PACKAGE_DEPENDENCIES) - seen
    if missing:
        _fail(errors, f"allowlisted dependencies missing from the manifest: "
                      f"{sorted(missing)} — prune the allowlist in the same "
                      f"change that removes a dependency")


def check_targets(manifest, errors):
    """Rules 2-5. Returns {target: set(internal deps)} for closure checks."""
    targets = manifest.get("targets", [])
    target_names = {t.get("name") for t in targets}

    for name in target_names:
        if name not in TARGET_ROLES:
            _fail(errors, f"target '{name}' is not classified in "
                          f"TARGET_ROLES — classify it (and audit it in "
                          f"SUPPLY_CHAIN.md) before CI can pass")
    for name in set(TARGET_ROLES) - target_names:
        _fail(errors, f"classified target '{name}' no longer exists — remove "
                      f"it from TARGET_ROLES in the same change")

    internal_deps = {}
    types = {}
    for target in targets:
        name = target.get("name")
        ttype = target.get("type")
        types[name] = ttype
        role = TARGET_ROLES.get(name)
        if role is not None and ttype != role[1]:
            _fail(errors, f"target '{name}' changed type from '{role[1]}' to "
                          f"'{ttype}' — a type change alters what links into "
                          f"consumers and must be re-reviewed")

        # Build-tool/prebuild plugins run arbitrary code on the build host —
        # the same class of edge as the macro plugin, but this package uses
        # none. Refuse ANY plugin usage until it is deliberately classified
        # here; without this sweep an allowlisted dependency that vends a
        # plugin would be invisible to the role/type/closure analysis.
        if target.get("pluginUsages"):
            _fail(errors, f"target '{name}' declares pluginUsages "
                          f"{target['pluginUsages']!r} — build plugins are "
                          f"not allowed; classify the usage in "
                          f"Scripts/check-dependencies.py before use")

        # Build settings are a dependency channel that bypasses the
        # dependency list entirely — a `.linkedLibrary` on a library target
        # propagates to the link line of every consuming app with zero
        # entries anywhere else in the manifest. Allowlist, never guess.
        for setting in target.get("settings") or []:
            kind = setting.get("kind") if isinstance(setting, dict) else None
            if not isinstance(kind, dict) or len(kind) != 1:
                _fail(errors, f"target '{name}': unrecognized build-setting "
                              f"shape {setting!r}")
                continue
            (setting_kind,) = kind
            if setting_kind not in ALLOWED_SETTING_KINDS:
                _fail(errors, f"target '{name}' declares build setting "
                              f"'{setting_kind}' — not on the setting "
                              f"allowlist (linker/unsafe flags splice "
                              f"third-party code into consumers without any "
                              f"declared dependency); classify it in "
                              f"Scripts/check-dependencies.py before use")

        # Source-layout overrides repoint what code a target compiles (the
        # manifest-visible half of vendoring a blob into the TCB). This
        # package uses the conventional layout everywhere, so ANY override
        # is refused until reviewed.
        for key in ("path", "sources"):
            if target.get(key) is not None:
                _fail(errors, f"target '{name}' overrides '{key}' "
                              f"({target[key]!r}) — repointing a target's "
                              f"sources is a reviewed act; classify it in "
                              f"Scripts/check-dependencies.py before use")

        internal_deps[name] = set()
        for dep in target.get("dependencies", []):
            parsed = parse_target_dependency(dep, target_names, errors,
                                             f"target '{name}'")
            if parsed is None:
                continue
            if parsed[0] == "target":
                internal_deps[name].add(parsed[1])
                # Tooling libraries carry swift-syntax; only host-side roles
                # may depend on them. A runtime edge here is the transitive
                # smuggling path rule 3's direct-product check cannot see.
                dep_role = TARGET_ROLES.get(parsed[1])
                my_role = TARGET_ROLES.get(name)
                if dep_role is not None and dep_role[0] == "tooling-library" \
                        and my_role is not None \
                        and my_role[0] not in TOOLING_LIBRARY_CONSUMER_ROLES:
                    _fail(errors, f"target '{name}' ({my_role[0]}) depends on "
                                  f"tooling library '{parsed[1]}' — tooling "
                                  f"libraries carry swift-syntax and may only "
                                  f"be reached by host-side tooling roles "
                                  f"{sorted(TOOLING_LIBRARY_CONSUMER_ROLES)}, "
                                  f"never by anything that links into "
                                  f"consuming apps")
            else:
                _, product, package = parsed
                allowed = EXTERNAL_PRODUCTS_ALLOWED.get(name, set())
                if package not in allowed:
                    _fail(errors, f"target '{name}' references external "
                                  f"product '{product}' from '{package}' — "
                                  f"external products are allowed only in "
                                  f"{sorted(EXTERNAL_PRODUCTS_ALLOWED)}")
                elif package not in ALLOWED_PACKAGE_DEPENDENCIES:
                    _fail(errors, f"target '{name}': product '{product}' "
                                  f"comes from non-allowlisted package "
                                  f"'{package}'")

    # Link closures. Macro targets are not linked, so the walk records but
    # does not descend into them; their own external products were already
    # judged above under rule 3.
    def link_closure(name):
        closure, macro_edges, stack = set(), set(), [name]
        while stack:
            current = stack.pop()
            for dep in internal_deps.get(current, ()):
                if types.get(dep) == "macro":
                    macro_edges.add(dep)
                    continue
                if dep not in closure:
                    closure.add(dep)
                    stack.append(dep)
        return closure, macro_edges

    for name, expected in RUNTIME_CORE_DEPS.items():
        if name not in internal_deps:
            continue  # existence failure already recorded
        actual = internal_deps[name]
        if actual != set(expected):
            _fail(errors, f"runtime-core target '{name}' has dependency edges "
                          f"{sorted(actual)}, frozen policy expects "
                          f"{sorted(expected)} — growing the TCB is a "
                          f"reviewed act, not a convenience")
        closure, macro_edges = link_closure(name)
        if macro_edges:
            _fail(errors, f"runtime-core target '{name}' reaches macro "
                          f"target(s) {sorted(macro_edges)}")
        outside = closure - set(RUNTIME_CORE_DEPS)
        if outside:
            _fail(errors, f"runtime-core target '{name}' link closure leaves "
                          f"the core set: {sorted(outside)}")

    return internal_deps


def check_products(manifest, errors):
    """Rule 8: the export surface is pinned; no product ships tooling code."""
    seen = set()
    for product in manifest.get("products", []):
        if not isinstance(product, dict):
            _fail(errors, f"products: unrecognized entry {product!r}")
            continue
        name = product.get("name")
        seen.add(name)
        ptype = product.get("type")
        if not isinstance(ptype, dict) or len(ptype) != 1:
            _fail(errors, f"product '{name}': unrecognized type {ptype!r}")
            continue
        (kind,) = ptype
        members = product.get("targets")
        if not isinstance(members, list):
            _fail(errors, f"product '{name}': unrecognized targets "
                          f"{members!r}")
            continue

        # The exact pin: name, kind, and member targets all must match.
        expected = EXPECTED_PRODUCTS.get(name)
        if expected is None:
            _fail(errors, f"product '{name}' is not in the pinned product "
                          f"list — the export surface is frozen; adding a "
                          f"product is a reviewed act (SUPPLY_CHAIN.md)")
        else:
            if kind != expected[0]:
                _fail(errors, f"product '{name}' changed kind from "
                              f"'{expected[0]}' to '{kind}' — a kind change "
                              f"alters what consumers link and must be "
                              f"re-reviewed")
            if set(members) != set(expected[1]):
                _fail(errors, f"product '{name}' exports targets "
                              f"{sorted(members)}, pinned policy expects "
                              f"{sorted(expected[1])}")

        # The role leg, independent of the pin: even a product someone just
        # added to EXPECTED_PRODUCTS may not export a host-side target.
        allowed_roles = PRODUCT_MEMBER_ROLES_ALLOWED.get(kind, set())
        for member in members:
            role = TARGET_ROLES.get(member)
            if role is None:
                continue  # unclassified target already failed rule 2
            if role[0] not in allowed_roles:
                detail = ("tooling-library targets carry swift-syntax and "
                          if role[0] == "tooling-library" else "")
                _fail(errors, f"product '{name}' ({kind}) exports target "
                              f"'{member}' with role '{role[0]}' — "
                              f"{detail}a '{role[0]}' target must never be "
                              f"exported as a product (allowed roles for a "
                              f"{kind} product: {sorted(allowed_roles)})")

    missing = set(EXPECTED_PRODUCTS) - seen
    if missing:
        _fail(errors, f"pinned products missing from the manifest: "
                      f"{sorted(missing)} — prune EXPECTED_PRODUCTS in the "
                      f"same change that removes a product")


def check_resolved(resolved, errors):
    """Rule 6: pins are exactly the allowlist, versioned AND revision-pinned."""
    if not isinstance(resolved, dict):
        _fail(errors, "Package.resolved: top level is not an object")
        return
    pins = resolved.get("pins")
    if pins is None:
        if "object" in resolved:
            # v1 layout ({"object": {"pins": ...}}) — a current toolchain
            # writes v2/v3. Name the actual problem instead of "no pins".
            _fail(errors, f"Package.resolved: pre-'pins' format (version "
                          f"{resolved.get('version')!r}) — regenerate with "
                          f"'swift package resolve' on a current toolchain")
        else:
            _fail(errors, "Package.resolved: no 'pins' array")
        return
    if not isinstance(pins, list):
        _fail(errors, "Package.resolved: 'pins' is not a list")
        return
    seen = set()
    for pin in pins:
        if not isinstance(pin, dict):
            _fail(errors, f"Package.resolved: pin entry is not an object: "
                          f"{pin!r}")
            continue
        identity = pin.get("identity")
        seen.add(identity)
        if identity not in ALLOWED_PACKAGE_DEPENDENCIES:
            _fail(errors, f"Package.resolved pins non-allowlisted package "
                          f"'{identity}'")
            continue
        if pin.get("kind") != "remoteSourceControl":
            _fail(errors, f"Package.resolved: pin '{identity}' has kind "
                          f"'{pin.get('kind')}', expected remoteSourceControl")
        if pin.get("location") != ALLOWED_PACKAGE_DEPENDENCIES[identity]:
            _fail(errors, f"Package.resolved: pin '{identity}' location "
                          f"'{pin.get('location')}' does not match the "
                          f"allowlisted URL")
        state = pin.get("state")
        if not isinstance(state, dict):
            state = {}
        revision = state.get("revision")
        if not isinstance(revision, str) or not GIT_REVISION_RE.match(revision):
            _fail(errors, f"Package.resolved: pin '{identity}' lacks a full "
                          f"40-hex git revision (got {revision!r})")
        if not state.get("version"):
            _fail(errors, f"Package.resolved: pin '{identity}' lacks a "
                          f"semantic version")
    missing = set(ALLOWED_PACKAGE_DEPENDENCIES) - seen
    if missing:
        _fail(errors, f"Package.resolved is missing pins for {sorted(missing)}"
                      f" — commit the resolved pins for every dependency")


def run_checks(manifest, resolved):
    errors = []
    check_package_dependencies(manifest, errors)
    check_targets(manifest, errors)
    check_products(manifest, errors)
    check_resolved(resolved, errors)
    return errors


# --- Self-test --------------------------------------------------------------
# A guard nobody has watched fail is a claim, not a control. Each fixture is
# a deliberate policy violation; the self-test asserts the guard REJECTS
# every one of them (and accepts the known-good baseline). CI runs this
# before the real check.

def _baseline_manifest():
    def t(name, ttype, deps):
        return {"name": name, "type": ttype, "dependencies": deps}

    def by(name):
        return {"byName": [name, None]}

    def prod(name, package):
        return {"product": [name, package, None, None]}

    def p(name, kind, targets):
        ptype = {"library": ["automatic"]} if kind == "library" else {kind: None}
        return {"name": name, "type": ptype, "targets": targets}

    return {
        "name": "Tainlock",
        "dependencies": [{"sourceControl": [{
            "identity": "swift-syntax",
            "location": {"remote": [{"urlString":
                "https://github.com/swiftlang/swift-syntax.git"}]},
        }]}],
        "products": [
            p("Tainlock", "library", ["Tainlock"]),
            p("TainlockTestKit", "library", ["TainlockTestKit"]),
            p("TainlockDetect", "library", ["TainlockDetect"]),
            p("TainlockFM", "library", ["TainlockFM"]),
            p("TainlockExport", "library", ["TainlockExport"]),
            p("TainlockMacros", "library", ["TainlockMacros"]),
            p("TainlockConsole", "library", ["TainlockConsole"]),
            p("TainlockAuditPlugin", "plugin", ["TainlockAuditPlugin"]),
        ],
        "targets": [
            t("Tainlock", "regular", []),
            t("TainlockDetect", "regular", [by("Tainlock")]),
            t("TainlockTestKit", "regular", [by("Tainlock"), by("TainlockDetect")]),
            t("TainlockFM", "regular", [by("Tainlock"), by("TainlockDetect")]),
            t("TainlockExport", "regular", [by("Tainlock"), by("TainlockDetect")]),
            t("TainlockExamples", "regular",
              [by("Tainlock"), by("TainlockDetect"), by("TainlockTestKit"), by("TainlockFM")]),
            t("TainlockScorecard", "executable", [by("TainlockTestKit")]),
            t("TainlockConformance", "executable", [by("TainlockTestKit")]),
            t("TainlockFuzz", "executable", [by("Tainlock"), by("TainlockDetect")]),
            t("TainlockBreakMe", "executable",
              [by("Tainlock"), by("TainlockDetect"), by("TainlockTestKit")]),
            t("TainlockDemo", "executable",
              [by("Tainlock"), by("TainlockDetect"), by("TainlockTestKit")]),
            t("TainlockConsole", "regular", [by("Tainlock")]),
            t("TainlockEvalCore", "regular",
              [by("Tainlock"), by("TainlockDetect"), by("TainlockTestKit")]),
            t("TainlockEval", "executable",
              [by("TainlockEvalCore"), by("TainlockDetect"), by("TainlockTestKit")]),
            t("TainlockSyntaxLint", "regular", [prod("SwiftSyntax", "swift-syntax")]),
            t("TainlockAuditCore", "regular",
              [by("TainlockSyntaxLint"), prod("SwiftSyntax", "swift-syntax"),
               prod("SwiftParser", "swift-syntax")]),
            t("TainlockAuditTool", "executable", [by("TainlockAuditCore")]),
            t("TainlockAuditPlugin", "plugin", [by("TainlockAuditTool")]),
            t("TainlockMacrosPlugin", "macro",
              [by("TainlockSyntaxLint"), prod("SwiftSyntax", "swift-syntax")]),
            t("TainlockMacros", "regular", [by("Tainlock"), by("TainlockMacrosPlugin")]),
            t("TainlockTests", "test",
              [by("Tainlock"), by("TainlockTestKit"), by("TainlockDetect"),
               by("TainlockExamples")]),
            t("TainlockBenchmarks", "test", [by("Tainlock"), by("TainlockDetect")]),
            t("TainlockFMTests", "test", [by("TainlockFM"), by("Tainlock"), by("TainlockDetect")]),
            t("TainlockExportTests", "test", [by("TainlockExport"), by("Tainlock"), by("TainlockDetect")]),
            t("TainlockMacrosTests", "test",
              [by("TainlockMacros"), by("TainlockMacrosPlugin"),
               by("TainlockSyntaxLint"), by("Tainlock"),
               prod("SwiftSyntaxMacros", "swift-syntax")]),
            t("TainlockAuditTests", "test",
              [by("TainlockAuditCore"), by("TainlockSyntaxLint")]),
            t("TainlockConsoleTests", "test",
              [by("TainlockConsole"), by("Tainlock"), by("TainlockDetect")]),
            t("TainlockEvalTests", "test",
              [by("TainlockEvalCore"), by("Tainlock"), by("TainlockTestKit")]),
        ],
    }


def _baseline_resolved():
    return {"version": 3, "pins": [{
        "identity": "swift-syntax",
        "kind": "remoteSourceControl",
        "location": "https://github.com/swiftlang/swift-syntax.git",
        "state": {"revision": "79e4b74a295b6eb74a8b585e3a39d29e70c1dbd1",
                  "version": "603.0.2"},
    }]}


def _target(manifest, name):
    return next(t for t in manifest["targets"] if t["name"] == name)


def self_test():
    failures = []

    def expect(label, want_rejected, mutate_manifest=None, mutate_resolved=None,
               must_match=None):
        """Run the guard on a mutated fixture and assert the verdict.

        `must_match` pins WHICH rule rejected: a fixture that is refused for
        an incidental reason (a second rule tripping over the same mutation)
        would otherwise keep passing after the rule it exists to watch is
        deleted — coverage that evaporates exactly when it is needed.
        """
        manifest = _baseline_manifest()
        resolved = _baseline_resolved()
        if mutate_manifest:
            mutate_manifest(manifest)
        if mutate_resolved:
            mutate_resolved(resolved)
        errors = run_checks(manifest, resolved)
        rejected = bool(errors)
        if rejected != want_rejected:
            verdict = "rejected" if rejected else "ACCEPTED"
            failures.append(f"self-test '{label}': guard {verdict}, expected "
                            f"{'rejection' if want_rejected else 'acceptance'};"
                            f" errors={errors}")
            return
        if must_match is not None and not any(must_match in e for e in errors):
            failures.append(f"self-test '{label}': rejected, but not by the "
                            f"rule under test — no error contains "
                            f"{must_match!r}; errors={errors}")
            return
        print(f"  ok: {label}")

    expect("known-good baseline is accepted", want_rejected=False)

    # -- rule 1: package dependency list ------------------------------------
    expect("new package-level dependency", True, mutate_manifest=lambda m:
        m["dependencies"].append({"sourceControl": [{
            "identity": "evil-lib",
            "location": {"remote": [{"urlString": "https://example.com/evil-lib.git"}]}}]}),
        must_match="is not on the allowlist")

    expect("allowlisted dependency fetched from a different URL", True,
        mutate_manifest=lambda m: m["dependencies"][0]["sourceControl"][0]
            ["location"]["remote"][0].update(
                {"urlString": "https://evil.example.com/swift-syntax.git"}),
        must_match="resolves from")

    expect("local fileSystem override of the allowlisted package", True,
        mutate_manifest=lambda m: m.update({"dependencies": [
            {"fileSystem": [{"identity": "swift-syntax",
                             "path": "../swift-syntax"}]}]}),
        must_match="kind 'fileSystem' is not allowed")

    expect("allowlisted dependency missing from the manifest", True,
        mutate_manifest=lambda m: m.update({"dependencies": []}),
        must_match="missing from the manifest")

    # -- rules 2+5: classification, settings, plugins, layout ----------------
    expect("unclassified new target", True, mutate_manifest=lambda m:
        m["targets"].append({"name": "TainlockHelper", "type": "regular",
                             "dependencies": []}),
        must_match="not classified in")

    expect("classified target vanished from the manifest", True,
        mutate_manifest=lambda m: m["targets"].remove(
            _target(m, "TainlockExamples")),
        must_match="no longer exists")

    expect("macro plugin type flipped to a linkable type", True,
        mutate_manifest=lambda m:
            _target(m, "TainlockMacrosPlugin").update({"type": "regular"}),
        must_match="changed type from")

    expect("command plugin type flipped to a linkable type", True,
        mutate_manifest=lambda m:
            _target(m, "TainlockAuditPlugin").update({"type": "regular"}),
        must_match="changed type from")

    expect("runtime target grows an edge onto a tooling library", True,
        mutate_manifest=lambda m: _target(m, "TainlockExamples")["dependencies"]
            .append({"byName": ["TainlockAuditCore", None]}),
        must_match="tooling libraries carry swift-syntax")

    expect("runtime-core target grows an edge onto a tooling library", True,
        mutate_manifest=lambda m: _target(m, "TainlockDetect")["dependencies"]
            .append({"byName": ["TainlockSyntaxLint", None]}),
        must_match="tooling libraries carry swift-syntax")

    expect("build-tool plugin usage on a core target", True,
        mutate_manifest=lambda m: _target(m, "TainlockDetect").update(
            {"pluginUsages": [{"plugin": ["EvilPlugin", "evil-pkg"]}]}),
        must_match="build plugins are not allowed")

    expect("linkedLibrary setting on a core target", True,
        mutate_manifest=lambda m: _target(m, "Tainlock").update(
            {"settings": [{"kind": {"linkedLibrary": {"_0": "evilthirdparty"}},
                           "tool": "linker"}]}),
        must_match="not on the setting allowlist")

    expect("unsafeFlags linker setting on a runtime target", True,
        mutate_manifest=lambda m: _target(m, "TainlockFM").update(
            {"settings": [{"kind": {"unsafeFlags": {"_0": ["-L/opt/evil", "-levil"]}},
                           "tool": "linker"}]}),
        must_match="not on the setting allowlist")

    expect("core target source root repointed via path", True,
        mutate_manifest=lambda m: _target(m, "Tainlock").update(
            {"path": "Vendor/thirdparty-blob"}),
        must_match="overrides 'path'")

    # -- rule 3: external products ------------------------------------------
    expect("external product linked into Tainlock (runtime-core)", True,
        mutate_manifest=lambda m: _target(m, "Tainlock")["dependencies"]
            .append({"product": ["SwiftSyntax", "swift-syntax", None, None]}),
        must_match="external products are allowed only in")

    expect("external product smuggled via byName into TainlockDetect", True,
        mutate_manifest=lambda m: _target(m, "TainlockDetect")["dependencies"]
            .append({"byName": ["ArgumentParser", None]}),
        must_match="matches no target")

    expect("external product added to an internal executable", True,
        mutate_manifest=lambda m: _target(m, "TainlockFuzz")["dependencies"]
            .append({"product": ["ArgumentParser", "swift-argument-parser", None, None]}),
        must_match="external products are allowed only in")

    expect("product dependency that names no package", True,
        mutate_manifest=lambda m: _target(m, "TainlockFM")["dependencies"]
            .append({"product": ["Mystery", None, None, None]}),
        must_match="does not name its package")

    expect("unknown dependency kind", True,
        mutate_manifest=lambda m: _target(m, "TainlockFM")["dependencies"]
            .append({"innovativeNewEdge": ["X"]}),
        must_match="unknown dependency kind")

    expect("malformed dependency entry", True,
        mutate_manifest=lambda m: _target(m, "TainlockFM")["dependencies"]
            .append({"byName": ["A", None], "target": ["B", None]}),
        must_match="unrecognized dependency shape")

    # -- rule 4: the frozen core --------------------------------------------
    expect("runtime-core dependency edge grows (TainlockDetect -> TainlockFM)",
        True, mutate_manifest=lambda m:
            _target(m, "TainlockDetect")["dependencies"]
                .append({"byName": ["TainlockFM", None]}),
        must_match="frozen policy expects")

    expect("runtime-core target reaches a macro target", True,
        mutate_manifest=lambda m: _target(m, "Tainlock")["dependencies"]
            .append({"byName": ["TainlockMacrosPlugin", None]}),
        must_match="reaches macro target")

    # -- rule 8: the pinned export surface ----------------------------------
    # The exact bypass a later review pass demonstrated: one product line wraps
    # the tooling libraries and ships swift-syntax to every consumer, while
    # rules 1-7 (which never read the products list) all stay green.
    expect("library product exports the swift-syntax tooling libraries", True,
        mutate_manifest=lambda m: m["products"].append(
            {"name": "TainlockAuditKit",
             "type": {"library": ["automatic"]},
             "targets": ["TainlockSyntaxLint", "TainlockAuditCore"]}),
        must_match="must never be exported as a product")

    expect("unpinned product over a runtime target", True,
        mutate_manifest=lambda m: m["products"].append(
            {"name": "TainlockExtras",
             "type": {"library": ["automatic"]},
             "targets": ["TainlockExamples"]}),
        must_match="not in the pinned product list")

    expect("pinned product grows an extra member target", True,
        mutate_manifest=lambda m: next(
            prod for prod in m["products"] if prod["name"] == "Tainlock"
        )["targets"].append("TainlockSyntaxLint"),
        must_match="pinned policy expects")

    expect("plugin product flipped to a library kind", True,
        mutate_manifest=lambda m: next(
            prod for prod in m["products"] if prod["name"] == "TainlockAuditPlugin"
        ).update({"type": {"library": ["automatic"]}}),
        must_match="changed kind from")

    expect("pinned product vanished from the manifest", True,
        mutate_manifest=lambda m: m.update({"products": [
            prod for prod in m["products"] if prod["name"] != "Tainlock"]}),
        must_match="pinned products missing")

    # -- rule 6: resolved pins ----------------------------------------------
    expect("resolved pins a non-allowlisted package", True,
        mutate_resolved=lambda r: r["pins"].append({
            "identity": "evil-lib", "kind": "remoteSourceControl",
            "location": "https://example.com/evil-lib.git",
            "state": {"revision": "a" * 40, "version": "1.0.0"}}),
        must_match="pins non-allowlisted package")

    expect("resolved pin has the wrong kind", True,
        mutate_resolved=lambda r: r["pins"][0].update({"kind": "localSourceControl"}),
        must_match="expected remoteSourceControl")

    expect("resolved pin points at a different URL", True,
        mutate_resolved=lambda r: r["pins"][0].update(
            {"location": "https://evil.example.com/swift-syntax.git"}),
        must_match="does not match the allowlisted URL")

    expect("resolved pin lost its revision", True,
        mutate_resolved=lambda r: r["pins"][0]["state"].pop("revision"),
        must_match="lacks a full")

    expect("resolved pin revision truncated", True,
        mutate_resolved=lambda r:
            r["pins"][0]["state"].update({"revision": "79e4b74"}),
        must_match="lacks a full")

    expect("resolved pin lost its semantic version", True,
        mutate_resolved=lambda r: r["pins"][0]["state"].pop("version"),
        must_match="lacks a semantic version")

    expect("resolved pin missing entirely", True,
        mutate_resolved=lambda r: r["pins"].clear(),
        must_match="missing pins for")

    expect("resolved file in the pre-'pins' v1 layout", True,
        mutate_resolved=lambda r: (r.clear(), r.update(
            {"version": 1, "object": {"pins": []}}))[-1],
        must_match="pre-'pins' format")

    # -- rule 7: the manifest must be a constant ----------------------------
    # These run against real files rather than the dict fixtures, because the
    # check reads Package.swift as SOURCE — the whole point is that the JSON
    # dump cannot show you this class of defect.
    def expect_manifest(label, source, want_rejected, must_match=None):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "Package.swift").write_text(source, encoding="utf-8")
            errors = check_manifest_is_static(Path(directory))
        rejected = bool(errors)
        if rejected != want_rejected:
            verdict = "rejected" if rejected else "ACCEPTED"
            failures.append(f"self-test '{label}': guard {verdict}, expected "
                            f"{'rejection' if want_rejected else 'acceptance'};"
                            f" errors={errors}")
            return
        if must_match is not None and not any(must_match in e for e in errors):
            failures.append(f"self-test '{label}': rejected, but not by the "
                            f"rule under test — no error contains "
                            f"{must_match!r}; errors={errors}")
            return
        print(f"  ok: {label}")

    static_manifest = (
        '// swift-tools-version: 6.2\n'
        'import PackageDescription\n'
        'let package = Package(name: "Tainlock", targets: [.target(name: "Tainlock")])\n')
    expect_manifest("a plain literal manifest is accepted", static_manifest,
                    want_rejected=False)

    # The exact bypass a later review pass demonstrated: dependency list, URL, and
    # Package.resolved all untouched; only the EVALUATION differs.
    expect_manifest(
        "manifest branching on the environment",
        static_manifest.replace(
            'targets: [.target(name: "Tainlock")]',
            'targets: [.target(name: "Tainlock", dependencies: '
            'ProcessInfo.processInfo.environment["GITHUB_ACTIONS"] != nil ? [] '
            ': [.product(name: "SwiftSyntax", package: "swift-syntax")])]'),
        want_rejected=True, must_match="reads ProcessInfo")

    # The variant environment perturbation CANNOT catch — you cannot perturb
    # the host OS — which is why the source scan exists alongside it.
    expect_manifest(
        "manifest branching on the host platform",
        '// swift-tools-version: 6.2\n'
        'import PackageDescription\n'
        '#if os(Linux)\n'
        'let extraDeps: [Target.Dependency] = [.product(name: "SwiftSyntax", package: "swift-syntax")]\n'
        '#else\n'
        'let extraDeps: [Target.Dependency] = []\n'
        '#endif\n'
        'let package = Package(name: "Tainlock", targets: '
        '[.target(name: "Tainlock", dependencies: extraDeps)])\n',
        want_rejected=True, must_match="conditional compilation")

    expect_manifest(
        "manifest reading getenv",
        static_manifest.replace('let package', 'let flag = getenv("CI")\nlet package'),
        want_rejected=True, must_match="getenv")

    if failures:
        for failure in failures:
            print(f"error: {failure}", file=sys.stderr)
        return 1
    print("self-test passed: guard rejects every deliberate violation")
    return 0


# --- Entry point ------------------------------------------------------------

# --- Rule 7: the manifest must be a CONSTANT, not a program -----------------
#
# Everything above reads `swift package dump-package`, which is honest JSON —
# but it is ONE EVALUATION of a Swift program that SwiftPM compiles and runs.
# A manifest may read the environment or branch on the host, and nothing in the
# JSON records that it did. A later review pass demonstrated the bypass:
#
#     let underGuard = ProcessInfo.processInfo.environment["GITHUB_ACTIONS"] != nil
#     .target(name: "Tainlock",
#             dependencies: underGuard ? [] : [.product(name: "SwiftSyntax", …)]),
#
# The package dependency list, its URL, and Package.resolved are all untouched,
# so rules 1 and 6 pass; under CI the runtime core's edge set is empty, so rules
# 4 and 5 pass. CI prints "runtime TCB has zero third-party code" while every
# consumer building outside GitHub Actions links swift-syntax into `Tainlock`.
#
# Two layers, because neither alone is enough. The differential dump in `main`
# catches the environment channel but CANNOT catch `#if os(Linux)` — you cannot
# perturb the host OS. The source scan below catches both, by refusing the
# constructs outright. Tainlock's manifest is already a plain literal, so this
# costs nothing today and closes the channel permanently.

# Constructs that make a manifest's output depend on where it is evaluated.
NON_STATIC_MANIFEST_PATTERNS = [
    (re.compile(r"\bProcessInfo\b"), "reads ProcessInfo"),
    (re.compile(r"\bgetenv\b"), "reads the environment via getenv"),
    (re.compile(r"\bCommandLine\b"), "reads CommandLine"),
    (re.compile(r"\bFileManager\b"), "inspects the filesystem"),
    (re.compile(r"^\s*#if\b", re.MULTILINE), "uses conditional compilation"),
    (re.compile(r"^\s*#elseif\b", re.MULTILINE), "uses conditional compilation"),
]


def check_manifest_is_static(package_dir):
    """Refuse a manifest whose evaluation could depend on the environment."""
    errors = []
    manifest_path = Path(package_dir) / "Package.swift"
    try:
        source = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"Package.swift could not be read ({exc}); the guard cannot "
                f"confirm the manifest is a constant"]
    for pattern, description in NON_STATIC_MANIFEST_PATTERNS:
        if pattern.search(source):
            errors.append(
                f"Package.swift {description}, so its dependency graph can "
                f"differ between this machine and a consumer's. The manifest "
                f"must be a constant — this guard's whole verdict rests on the "
                f"dump it produces being the dump everyone gets.")
    return errors


def perturbed_environment():
    """An environment a manifest would read differently, if it read one."""
    env = dict(os.environ)
    # Flip the CI markers a conditional manifest would most plausibly key on,
    # in whichever direction they currently are.
    for marker in ("CI", "GITHUB_ACTIONS", "GITHUB_WORKFLOW", "RUNNER_OS"):
        if marker in env:
            del env[marker]
        else:
            env[marker] = "tainlock-dependency-guard-probe"
    return env


def dump_package(package_dir, env=None):
    """`swift package dump-package`, optionally under a modified environment."""
    return subprocess.run(
        ["swift", "package", "dump-package", "--package-path", str(package_dir)],
        capture_output=True, text=True, check=True, timeout=300, env=env).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true",
                        help="run the guard against deliberately violating "
                             "manifest fixtures; they must all be rejected")
    parser.add_argument("--package-path", default=".",
                        help="package directory (default: current directory)")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())

    package_dir = Path(args.package_path)
    resolved_path = package_dir / "Package.resolved"
    if not resolved_path.is_file():
        print("error: Package.resolved is missing — resolved pins must be "
              "committed", file=sys.stderr)
        sys.exit(1)

    manifest_errors = check_manifest_is_static(package_dir)

    try:
        dump = dump_package(package_dir)
        # Rule 7's differential half. Cheap, and it catches the environment
        # channel that a source scan alone could still miss (a helper file, a
        # future construct nobody listed).
        perturbed = dump_package(package_dir, env=perturbed_environment())
    except FileNotFoundError:
        print("error: swift toolchain not found", file=sys.stderr)
        sys.exit(2)
    except subprocess.CalledProcessError as exc:
        print(f"error: swift package dump-package failed:\n{exc.stderr}",
              file=sys.stderr)
        sys.exit(2)

    try:
        manifest = json.loads(dump)
        perturbed_manifest = json.loads(perturbed)
        resolved = json.loads(resolved_path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        print(f"error: could not parse inputs: {exc}", file=sys.stderr)
        sys.exit(1)

    if manifest != perturbed_manifest:
        manifest_errors.append(
            "the manifest evaluates DIFFERENTLY under a perturbed environment, "
            "so this guard's verdict would not hold for anyone building "
            "elsewhere. Package.swift must be a constant.")

    errors = manifest_errors + run_checks(manifest, resolved)
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        print(f"\ndependency policy: {len(errors)} violation(s). The policy "
              f"lives in Scripts/check-dependencies.py and is documented in "
              f"SUPPLY_CHAIN.md.", file=sys.stderr)
        sys.exit(1)

    print("dependency policy holds: runtime TCB has zero third-party code; "
          "the only external dependency (swift-syntax) is compile-time only "
          "and pinned in Package.resolved.")


if __name__ == "__main__":
    main()
