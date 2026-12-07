---
adr: 2
title: Development dependencies conditional on git-tag context
status: Accepted
date: 2026-04-19
---

## Context

The package needs development tooling — the `VendirSync` vendoring tool and
`swift-docc-plugin` — whose dependencies must never reach consumers. SwiftPM
has no development-only dependency concept: anything in the manifest enters
the graph of every consumer resolving the package, tagged release or not.
Alternatives considered: accept the pollution (zero runtime dependencies is
constitutional, so no); or move the tooling into a separate repository
(rejected — the vendoring tool is tightly coupled to this package's layout and
lives beside what it generates).

## Decision

Gate development dependencies behind `Context.gitInformation?.currentTag` in
`Package.swift`: when the package is resolved at a tagged release — the only
sane way for a consumer to depend on it — the development targets and their
dependencies are absent from the manifest entirely. Consumers resolving a tag
receive zero transitive dependencies.

## Consequences

The zero-runtime-dependency constitutional invariant is machine-enforced by
the resolution mechanism rather than by reviewer vigilance. The cost is a
manifest whose shape depends on git context, which surprises first-time
readers — mitigated by documenting the pattern in `AGENTS.md` and here.
Recorded 2026-12-05, dated to the commit that introduced the guard
(`560fd1d9a6`, #8, 2026-04-19).
