# Tainlock — Governance

How this project is run today, stated plainly rather than aspirationally.
The honest-limits principle applies to process exactly as it applies to
controls: this document describes the governance that exists, not the
governance a larger project would have.

## Current reality: single maintainer

Tainlock has **one maintainer** — Sanjay Kumar, whose LinkedIn and Medium
accounts carry the name Sanjay Chauhan — who is also, to date, the sole
author. Every commit in the history carries the same author email
(`git log --format='%ae' | sort -u` prints one line), so the provenance of
the existing code is attributable without a sign-off trail (contributions
going forward are covered by the DCO;
see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

That means, honestly:

- **Decisions are BDFL decisions.** Design questions, releases, disclosure
  handling, and the contents of the four non-negotiable principles are decided
  by the maintainer. There is no committee to appeal to.
- **The bus factor is 1.** The compensating controls are the ones an outside
  party can verify without the maintainer: the deterministic build and test
  artifacts ([`Scripts/reproduce-benchmark.sh`](Scripts/reproduce-benchmark.sh)),
  signed releases with a committed trust anchor
  ([`VERIFYING.md`](VERIFYING.md)), and documentation written so the project
  is auditable — and forkable under Apache-2.0 — without private context.

## What does not change with governance

The four principles in [`ARCHITECTURE.md`](ARCHITECTURE.md) and
[`CONTRIBUTING.md`](CONTRIBUTING.md) — deterministic security path, honest
limits, fail closed, developer-in-threat-model — are load-bearing for every
published guarantee. A future maintainer team inherits them; a change to them
is a change to what Tainlock *is*, not a governance action.

## Path to additional maintainers

The intended criteria for granting commit rights, written down now so they are
not invented under pressure later:

1. A sustained record of merged contributions that survived the adversarial
   bar — corpus cases, control hardening, or disclosure fixes — across at
   least several months.
2. Demonstrated fluency in the honest-limits discipline: docstrings and docs
   that state what a control does NOT guarantee, unprompted.
3. DCO-signed history for every contribution.
4. Agreement, in writing, to the four principles and to the security policy in
   [`SECURITY.md`](SECURITY.md).

Adding a maintainer is announced in the release notes of the next release.
Until at least two maintainers exist, the single-maintainer limits above stand.

## Branch protection & repository configuration

The canonical repository is configured — and any future hosting must be
configured — with:

- protected default branch (`main`): no force pushes, no branch deletion;
- the maintainer pushes directly to `main`. There is no second reviewer to
  route a pull request through, and a requirement nobody else can satisfy
  would be a rule in name only. Contributions from anyone else arrive by
  pull request ([`CONTRIBUTING.md`](CONTRIBUTING.md));
- CI runs the full `ci.yml` matrix (build/test on both toolchains, red-team
  corpus replay, fuzz, thread sanitizer, supply-chain guard, governance
  checks) on every push and every pull request. It does not block a push to
  `main`, but it gates a release: no tag is cut until the release commit's
  run is green ([`RELEASING.md`](RELEASING.md), precondition 2);
- releases only from signed tags per [`RELEASING.md`](RELEASING.md);
- GitHub Actions pinned by full commit SHA
  ([`SUPPLY_CHAIN.md`](SUPPLY_CHAIN.md) §5).

Stated honestly: hosting-platform settings are not verifiable from a checkout.
This section is the **required configuration**, enforced by maintainer
discipline; the verifiable controls (signed tags, deterministic artifacts,
the CI workflow file itself) are the parts an outsider can check.

## Licensing rationale

Tainlock is licensed **Apache-2.0**, deliberately, for reasons worth recording:

- **The express patent grant** (Apache-2.0 §3) is the property corporate
  adopters' legal review looks for in security infrastructure. MIT's
  silence on patents is an open question in that review; Apache-2.0 answers
  the question in the license text.
- **Explicit contribution licensing** (§5) plus the DCO gives clean,
  transferable IP without CLA friction.
- **The defensive-termination clause** (§3) discourages patent aggression by
  users of the code.

Every tracked code file carries an `SPDX-License-Identifier: Apache-2.0`
header, enforced by
[`Scripts/check-license-headers.py`](Scripts/check-license-headers.py) in CI.
That includes the **adversarial corpus and egress vectors** — they are
first-class licensed artifacts, not incidental test data, because reuse and
citation of the corpus is wanted, not merely tolerated.

The project's naming policy lives in [`TRADEMARK.md`](TRADEMARK.md); the
attribution notice in [`NOTICE`](NOTICE).
