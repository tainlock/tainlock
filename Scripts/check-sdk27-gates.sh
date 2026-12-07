#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Probes the two compile gates that decide whether SDK-27 code is compiled at
# all on the current toolchain, so that a lane cannot pass VACUOUSLY. If a
# gate is closed, the files behind it compile to nothing, and `swift build` /
# `swift test` are just as green as if they had been verified.
#
#   sdk27     canImport(FoundationModels) && canImport(_CoreSpotlight_FoundationModels)
#             The package's SDK-27 discriminator (GuardedLanguageModel.swift,
#             its tests, the EvalCore GenerationOptions spelling).
#   fm-2.1.14 canImport(FoundationModels, _version: 2.1.14)
#             The FoundationModels module version the 27.2 SDK ships on every
#             platform. The P52-F2 data-payload arms sit behind it.
#
# A NEGATIVE CONTROL runs first: the probe must still be able to say "absent",
# or an "open" verdict proves nothing. `-typecheck` is load-bearing, because
# `-parse` does not resolve canImport (measured under Xcode 26.5).
#
# Usage:
#   Scripts/check-sdk27-gates.sh --require   # exit 1 unless BOTH gates are open
#   Scripts/check-sdk27-gates.sh --report    # print each gate's state; exit 0
#                                            # (the 27.0/27.1 probe workflow)
#
# Tooling only. Never a runtime security decision.

set -euo pipefail

mode="${1:-}"
case "${mode}" in
  --require|--report) ;;
  *) echo "usage: $0 --require | --report" >&2; exit 2 ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

probe() {  # probe <name> <condition>  → prints OPEN or CLOSED
  printf '#if %s\n#else\n#error("closed")\n#endif\n' "$2" > "${work}/$1.swift"
  if xcrun swiftc -typecheck "${work}/$1.swift" >/dev/null 2>&1; then
    echo OPEN
  else
    echo CLOSED
  fi
}

control="$(probe control 'canImport(ThisOverlayDoesNotExist_TainlockControl)')"
if [ "${control}" != "CLOSED" ]; then
  echo "probe control FAILED: a module that cannot exist reads as present, so the probe proves nothing" >&2
  exit 1
fi
echo "probe control: an absent module reads as absent"

sdk27="$(probe sdk27 'canImport(FoundationModels) && canImport(_CoreSpotlight_FoundationModels)')"
fm2114="$(probe fm2114 'canImport(FoundationModels, _version: 2.1.14)')"
echo "sdk27-gate: ${sdk27}"
echo "fm-2.1.14-gate: ${fm2114}"

if [ "${mode}" = "--require" ]; then
  if [ "${sdk27}" != "OPEN" ] || [ "${fm2114}" != "OPEN" ]; then
    echo "a required SDK-27 gate is CLOSED on this toolchain: the code behind it would compile to nothing and this lane would report success" >&2
    exit 1
  fi
fi
