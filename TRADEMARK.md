# Sentinel — Name & Trademark Policy

This document states the project's naming policy. Honest limit first:
**"Sentinel" is not a registered trademark.** What follows asserts the
project's goodwill in its name and sets expectations for its use; it is a
policy, not a registration, and it grants no rights beyond those in the
Apache-2.0 [`LICENSE`](LICENSE) (which, per its §6, does not grant trademark
rights).

## The qualified name

"Sentinel" is a crowded name in security software. To stay findable and to
avoid implying any relation to unrelated products, the project's public,
qualified name is:

> **Sentinel for Apple Intelligence**

Use the qualified form in titles, announcements, package registries, and
anywhere the bare word would be ambiguous. Inside this repository and in code
(`import Sentinel`), the short form is fine — context disambiguates.

## What you may do without asking

- Use the name truthfully to refer to this project: "built on Sentinel for
  Apple Intelligence", "compatible with Sentinel", "we evaluated Sentinel".
- Make **conformance claims against the specification** ([`SPEC.md`](SPEC.md)):
  an independent implementation may truthfully state that it implements the
  Sentinel policy model / `PolicyDocument` wire format, naming the spec
  version it conforms to.
- Reuse and cite the adversarial corpus under Apache-2.0, crediting the
  project.

## What requires renaming

- **Forks that diverge** must ship under a different name. A fork that keeps
  the name inherits the project's published guarantees without its review
  process — exactly the confusion this policy exists to prevent. "Based on
  Sentinel for Apple Intelligence" in the description is welcome; "Sentinel"
  as the product name is not.
- Anything implying endorsement, certification, or origin — "Sentinel
  Certified", "official Sentinel plugin" — absent a written agreement with
  the maintainer ([`GOVERNANCE.md`](GOVERNANCE.md)).

## Questions

Open an issue, or for anything sensitive use the contact in
[`SECURITY.md`](SECURITY.md).
