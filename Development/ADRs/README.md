# Architecture Decision Records

One file per durable decision, named `NNNN-<slug>.md`. A decision that no
longer holds in whole or in part is marked `Superseded` and points at the
record that replaced it, rather than being edited or deleted; the replacing
record says what still stands. Two kinds of fix are allowed and they are
not the same: cosmetic edits — typos, formatting, a stale pointer — go in
place; a factual correction — the record said something that was wrong — is
appended as a dated `## Correction` section naming what was wrong,
so the record shows when the drift was noticed rather than reading as if it
had always known. The decision text itself is never edited.

Cite source by symbol name or document section, not `file:line` — line numbers
churn under edits; a symbol survives them.

A choice belongs here when it stays true after the feature that prompted it has
shipped and the surrounding code has moved on. Feature-local choices that die
with their feature stay in that feature's plan under `../Specs/`.

Each record opens with YAML frontmatter:

```yaml
---
adr: 1
title: Three-product split
status: Accepted          # Proposed | Accepted | Superseded
date: 2026-01-18
---
```

Then: **Context** (what forced the decision), **Decision**, **Alternatives
considered and rejected**, **Consequences**. Keep each to a paragraph.

The table below is generated from those frontmatter blocks. Do not hand-edit it.

<!-- BEGIN GENERATED INDEX -->
| # | Decision | Status | Date |
|---|---|---|---|
| 0001 | [Three-product split — raw C bindings consumable separately from the idiomatic Swift API](0001-three-product-split.md) | Accepted | 2026-01-18 |
| 0002 | [Development dependencies conditional on git-tag context](0002-conditional-development-dependencies.md) | Accepted | 2026-04-19 |
| 0003 | [Algorithm selection triple-encoded across Configure flags, vendir excludes, and configuration defines](0003-algorithm-selection-triple-encoded.md) | Accepted | 2026-05-02 |
| 0004 | [Planning artifacts consolidated under Development/ with a checked, self-contained workflow](0004-planning-artifacts-consolidated-under-development.md) | Accepted | 2026-12-05 |
| 0005 | [Vendoring verification compressed to a signed-tag trust anchor, three machine checks, and human review](0005-vendoring-verification-architecture.md) | Accepted | 2026-12-20 |
<!-- END GENERATED INDEX -->
