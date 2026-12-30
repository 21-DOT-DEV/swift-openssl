# VendirSync

Development tool that orchestrates swift-openssl's vendoring of upstream
OpenSSL source. Replaces the legacy `subtree.yaml` + `swift-plugin-subtree`
workflow.

> **Status:** Internal to swift-openssl. Planned for extraction into a
> standalone `swift-vendir` package.
>
> **Platforms:** macOS + Linux only (uses `Process`). The target builds to
> a no-op stub on iOS/tvOS/watchOS/visionOS so xcodebuild's multi-platform
> jobs don't fail.

## What it does

Every run has three operational phases before its mode-specific completion:

1. **PreSync** — clones (or refreshes) `.vendir-cache/openssl/` to the ref
   pinned in [`vendir-upstream.json`](../../scripts/vendir-upstream.json),
   re-clones a same-ref cache whose sha no longer matches the recorded pin,
   resets the tool-owned cache to a pristine checkout, then verifies that the
   resulting upstream sha and both commit timestamp representations match the
   pin exactly.
2. **Vendir sync** — invokes `vendir sync` against
   [`vendir.yml`](../../vendir.yml), which copies filtered subsets of the
   cache into `Sources/libcrypto/` and `Sources/libssl/`. Before this mutation
   starts, VendirSync copies those two source roots to a temporary backup so
   failure can restore the exact pre-run tree.
3. **Restore** — in default mode, runs `git restore --source=HEAD --worktree`
   against every path listed in
   [`vendir-preserve.txt`](../../scripts/vendir-preserve.txt) (245 files: 241
   configure-generated artifacts + 4 Placeholder stubs that vendir would
   otherwise wipe). The worktree-only form deliberately does not rewrite the
   index. In `--regenerate` mode, restores only the 4 Placeholder stubs
   because the generated artifacts are rebuilt fresh.

In `--regenerate` mode, OpenSSL's Configure + make run against the cache
*before* the vendir mutation phase. Generation uses a deliberately minimal
environment: the pinned commit's UTC timestamp as `SOURCE_DATE_EPOCH`, its UTC
year as `OSSL_COPYRIGHT_YEAR`, `TZ=UTC` for generators that still read raw
`localtime()`, `LC_ALL=C`, and no user-controlled Perl variables such as
`PERL5OPT` or `PERL5LIB`. Installation then passes every generated file
through `CopyrightClamp`, which lowers any later wall-clock copyright year to
the pin year without raising older years. The small generated-artifact set is
staged outside the cache and the cache is restored to pristine upstream
contents, so vendir cannot copy Makefile byproducts through its broad
upstream-source include patterns. A template or flag failure leaves the
working tree untouched. The mutation phase itself is vendir sync,
Placeholder restore, then artifact installation. If any of those steps fails,
VendirSync restores the complete pre-mutation `Sources/libcrypto` and
`Sources/libssl` trees from the snapshot.

A successful run — or a failure whose rollback succeeds — discards the
temporary snapshot. If rollback itself fails, the snapshot is retained and
the error message prints its path for manual recovery.

## Quickstart

```bash
# Default sync — idempotent against committed state
swift run VendirSync

# Bump upstream version
$EDITOR scripts/vendir-upstream.json                  # change immutable ref + reviewed sha/commit timestamp
# Edit vendir.yml only when upstream file selection changes.
swift run VendirSync                                  # → drift error
swift run VendirSync --regenerate                     # produces new artifacts
git status --short                                    # review, including untracked additions
git add scripts/vendir-upstream.json scripts/vendir-preserve.txt \
    Sources/libcrypto Sources/libssl                  # add vendir.yml if file selection changed
git status --short                                    # no intended addition stays untracked
git diff --cached                                     # verify exactly what will be committed
git commit -m "Bump openssl to <new-tag>"

# Run the unit tests
swift test
```

## Common workflows

### Routine sync (no upstream changes)

```bash
swift run VendirSync
```

Expected output:

```
[1/3] PreSync: cache already at openssl-4.1.1, skipping fetch
[2/3] vendir sync
[3/3] restore: 245 preserved path(s) from scripts/vendir-preserve.txt
[4/4] drift check: upstream sha matches last regenerate
VendirSync: done
```

Working tree should be clean afterward (`git status` shows nothing
modified). The default sync is idempotent against committed state — that's
how you know it's working correctly.

### Bumping the upstream openssl version

End-to-end procedure for going from `openssl-X.Y.Z` to `openssl-A.B.C`:

```bash
# 1. Resolve the tag's reviewed commit evidence in a scratch clone
git ls-remote https://github.com/openssl/openssl \
    'refs/tags/openssl-A.B.C^{}'               # remote sha cross-check
work=$(mktemp -d) && git clone --depth 1 --branch openssl-A.B.C \
    https://github.com/openssl/openssl "$work/openssl"
git -C "$work/openssl" rev-parse HEAD                 # sha
TZ=UTC git -C "$work/openssl" show -s --format=%cd \
    --date=format-local:'%Y-%m-%dT%H:%M:%SZ' HEAD      # committedAt
git -C "$work/openssl" show -s --format=%ct HEAD      # committedAtEpoch

# 2. Edit the pin: ref, sha, committedAt, and committedAtEpoch in
#    scripts/vendir-upstream.json. The ref must be an immutable tag, not a
#    moving branch. PreSync fetches the ref, verifies sha and both commit
#    timestamp representations exactly, and refuses to rewrite them. Edit
#    vendir.yml only when the new upstream's file selection changes.
$EDITOR scripts/vendir-upstream.json

# 3. Run sync — PreSync re-clones the cache at the new ref;
#    drift check fires because lastRegenSha != new sha
swift run VendirSync                  # exits 1 with drift message

# 4. Regenerate configure-generated artifacts at the new upstream
swift run VendirSync --regenerate     # exits 0; updates lastRegenSha

# 5. Verify
swift build && swift test

# 6. Review status first — upstream bumps often add untracked files that
#    neither `git diff` nor `git commit -am` will include
git status --short

# 7. Stage the mechanical bump and any deliberate repair paths explicitly;
#    then confirm no intended addition remains untracked
git add scripts/vendir-upstream.json scripts/vendir-preserve.txt \
    Sources/libcrypto Sources/libssl
# Add vendir.yml too when the bump changed file-selection rules.
git status --short

# 8. Inspect exactly what will be committed
git diff --cached

# 9. Commit
git commit -m "Bump openssl to A.B.C"
```

If `swift build` fails during step 5 with missing identifiers (e.g.,
`OSSL_CMP_PKISTATUS_*`), check whether upstream added a generated-file
template whose output is absent from `vendir-preserve.txt` (`.h.in`, `.c.in`,
or `.inc.in`); add it and rerun
`--regenerate`. Otherwise, an algorithm-flag mismatch between
`Configure.flags` and the new upstream's expectations may need investigation
in [`Sources/VendirSync/Regenerate.swift`](Regenerate.swift).

### Modifying the algorithm-disable list

The procedure lives in
[`Development/Guides/algorithm-selection.md`](../../Development/Guides/algorithm-selection.md)
— it is stable operational knowledge consolidated there; this README keeps the
sync-and-regenerate runbook itself.

### Adding a new configure-generated file

If a newer OpenSSL release introduces a new generated-file template
(`.h.in`, `.c.in`, or `.inc.in`) that the build needs:

1. Add its expected post-extraction path to
   [`vendir-preserve.txt`](../../scripts/vendir-preserve.txt) (in the appropriate
   grouping section).
2. Run `swift run VendirSync --regenerate`.
3. Verify the new file appears under `Sources/libcrypto/`.

Conversely, if upstream removes a generated file: remove its entry from
`vendir-preserve.txt` before the next regen. In `--regenerate` mode the
stale entry is not restored, so the failure surfaces when `make` cannot
build the removed target or when the copy step cannot find it. In default
mode, restore resurrects the stale copy only while it remains in HEAD.
Once any manifest entry is absent from HEAD, the single `git restore
--source=HEAD --worktree` pathspec fails atomically: no preserve-list paths
are restored, the mutation rollback restores the source roots, and the tool
exits. Removing the stale entry is the fix.

## Drift detection

After every default sync, VendirSync compares the upstream sha (current
clone HEAD) against the `lastRegenSha` field in `vendir-upstream.json`:

| State | Behavior | Exit |
|---|---|---|
| `lastRegenSha` unset (first run, bootstrap) | Skips check with informational message. | 0 |
| `sha == lastRegenSha` | Prints "drift check: upstream sha matches last regenerate". | 0 |
| `sha != lastRegenSha` | Prints both shas + "Run `swift run VendirSync --regenerate`". | 1 |

The drift check is the safety net catching the "I bumped the sidecar ref
but forgot to regenerate" failure mode. It leverages git's tree hashing —
no parallel hash snapshot file is maintained.

## File reference

| File | Owner | Lifecycle |
|---|---|---|
| [`vendir.yml`](../../vendir.yml) | vendir CLI | Hand-edited when upstream file selection changes. Read by `vendir sync` directly; the upstream pin does not live here because the source is the tool-managed `directory:` cache. |
| [`vendir-upstream.json`](../../scripts/vendir-upstream.json) | Hand-curated pin + VendirSync | `url`/`ref`/`sha`/`committedAt`/`committedAtEpoch` hand-edited from reviewed upstream evidence on bumps; `ref` is expected to name an immutable tag, and PreSync cross-checks both timestamp representations against the fetched commit. `lastRegenSha` machine-written after successful regeneration. Optional legacy `fetchedAt` is never rewritten. |
| [`vendir-preserve.txt`](../../scripts/vendir-preserve.txt) | Hand-curated | Adjusted only when upstream's generated set changes (rare). |
| `vendir.lock.yml` | vendir CLI | Auto-generated, gitignored. Information-free under `directory:` source — real provenance lives in `vendir-upstream.json`. |
| `.vendir-cache/openssl/` | PreSync | Gitignored. Single shallow clone reused by all `directory:` sources in vendir.yml; reset and cleaned before every use, re-cloned when the ref or recorded sha no longer matches. |
| `swift-openssl-vendir-backup-*` | VendirSync | Temporary exact copies of the vendored source roots, created outside the repository before mutation and discarded after success or successful rollback. Retained only when rollback itself fails, with the path reported in the error. |
| `swift-openssl-vendir-generated-*` | VendirSync | Temporary `--regenerate` staging for the small generated-artifact set. Kept outside the repository and outside the upstream cache so vendir never consumes Makefile byproducts; discarded after every run, including failed ones. |

## Architecture

Library + thin executable shell:

```
Sources/
├── VendirSyncLib/                ← testable logic + small process helpers
│   ├── UpstreamConfig.swift      ← Codable schema + drift/pin validation
│   ├── Configure.swift           ← target, flags, generation environment, manifest logic
│   ├── ManagedSourcesBackup.swift ← exact source-root snapshot, restore, discard
│   ├── RegenerationWorkflow.swift ← mutation ordering + rollback policy
│   ├── CopyrightClamp.swift       ← copyright normalization + atomic artifact install
│   └── ProcessCapture.swift      ← deadlock-safe output capture
└── VendirSync/                   ← executable shell, process orchestration
    ├── main.swift                ← entry point, helpers, argument parsing
    ├── PreSync.swift             ← git clone/fetch + pin verification
    └── Regenerate.swift          ← Configure + make orchestration
```

Logic lives in `VendirSyncLib` so it can be exercised by unit tests
without invoking the real vendir, Configure, or make pipeline. Tests in
[`Tests/VendirSyncLibTests/`](../../Tests/VendirSyncLibTests/) cover:

- `UpstreamConfig` decode/round-trip, both no-baseline shapes, the
  match/drifted `driftState` outcomes, and every exact pin-validation
  mismatch shape (sha, commit epoch, stale/malformed/missing ISO timestamp).
  Equivalent numeric-offset ISO representations are accepted semantically.
- `Configure.upstreamPath` for each prefix-rewrite rule.
- `Configure.parsePreserveManifest` against synthetic + the real
  production manifest.
- `Configure.generatedFileMap` produces the expected 241 entries and does
  not reintroduce generated `mlx_` artifacts that vendir's algorithm filters
  exclude.
- `Configure.restorePaths` for both restore modes, including the production
  manifest's four-entry regenerate selection.
- `Configure.utcYear` at the UTC year boundary and the exact deterministic
  generation environment, including pinned `TZ` and omitted Perl injection
  variables.
- `CopyrightClamp` rewrites only copyright-bearing lines, clamps future
  years and hyphen/en-dash/em-dash ranges down to the pin year without
  raising older years, and preserves CRLF, BOM-bearing UTF-8, or non-UTF-8
  input. Its install path preserves the source POSIX mode and fails closed
  for non-regular-file sources such as directories and symlinks.
- `ManagedSourcesBackup` restores the exact pre-mutation tree, removes a
  managed root that was absent when the snapshot was taken, discards its
  temporary copy, and reports the retained path when restore fails.
- `RegenerationWorkflow` proves generated-artifact build and rollback
  preparation complete before any source mutation, mutation failure invokes
  rollback, and rollback failure reports both errors.
- `ProcessCapture` drains output larger than a pipe before waiting for the
  child to exit.
- `Configure.flags` hygiene (no duplicates, `no-*` convention).

## Troubleshooting

### "vendir.yml not found in current working tree"

You're running `swift run VendirSync` from outside the repo. Run it from
the swift-openssl directory or any subdirectory.

### "Configure exited …" during `--regenerate`

Most often: a flag mismatch with the new upstream's expected option set.
Check the output for `unknown option`. Edit `Configure.flags` in
[`Sources/VendirSyncLib/Configure.swift`](../VendirSyncLib/Configure.swift)
to remove the deprecated flag, then retry. Configure and `make` run before
`vendir sync`, so this failure does not wipe or partially rewrite the
vendored working tree.

### `--regenerate` fails during or after `vendir sync`

Once generated artifacts have built successfully, the mutation phase begins:
`vendir sync`, Placeholder restore, then artifact installation. If any of
those steps fails, VendirSync restores the complete pre-mutation
`Sources/libcrypto` and `Sources/libssl` trees from the temporary snapshot —
including untracked files that were present before the attempt and excluding
files introduced by the failed attempt. The git index is not used for that
rollback and is not modified by it.

The simplest recovery is usually to fix the failure and rerun
`swift run VendirSync --regenerate`. If rollback itself fails, the error
message prints the retained snapshot path; preserve that directory until the
source roots have been manually recovered or the failure has been reviewed.
Do not discard it merely because the command exited nonzero.

Abandoning the attempt after a successful automatic rollback normally means
reverting only the non-source inputs: the pin file
(`scripts/vendir-upstream.json`) may already describe the new upstream, and
related workflows may also have edited `vendir.yml`,
`scripts/vendir-preserve.txt`, or
`Sources/VendirSyncLib/Configure.swift`. When the attempt began from a clean
HEAD and nothing has been staged, that narrower rollback shape is:

```bash
git restore --source=HEAD --worktree -- vendir.yml scripts/vendir-upstream.json \
    scripts/vendir-preserve.txt Sources/VendirSyncLib/Configure.swift
```

The cache re-clones at the reverted pin on the next run. If anything was
staged or intentionally uncommitted before the attempt, inspect `git status`
and adapt that command rather than running it verbatim.

If the mutation itself succeeded but you later abandon the bump, no rollback
snapshot remains: successful regeneration discards it. In that case a clean,
nothing-staged full rollback also needs the source trees and their untracked
additions:

```bash
git restore --source=HEAD --worktree -- vendir.yml scripts/vendir-upstream.json \
    scripts/vendir-preserve.txt Sources/VendirSyncLib/Configure.swift \
    Sources/libcrypto Sources/libssl
git clean -nd Sources/libcrypto Sources/libssl  # review what will be removed
git clean -fd Sources/libcrypto Sources/libssl
```

### PreSync reports a fetched-commit mismatch

`scripts/vendir-upstream.json` does not match the commit the pinned ref
resolves to, or its two commit-timestamp representations disagree with that
commit. The tool prints each mismatching pinned value beside the fetched or
canonical replacement, then exits without rewriting the file. Resolve the
immutable tag's evidence again with the commands in the bump procedure above
and correct `sha`, `committedAt`, and `committedAtEpoch` in a reviewed edit.

### Drift check fires but no upstream change happened

`vendir-upstream.json`'s `sha` field was somehow updated without
`lastRegenSha` being refreshed. Run `--regenerate` to align them, or
manually edit `lastRegenSha` to match `sha` if you've verified
configure-generated artifacts are correct as committed.

### `swift build` fails with missing OpenSSL identifiers after a bump

The `.h.in` templates changed in upstream. Run
`swift run VendirSync --regenerate` and rebuild.

### Stale `.vendir-tmp-*/` directories at repo root

`vendir sync` was interrupted before atomic-replace completed. Safe to
delete: `rm -rf .vendir-tmp-*/`. They're already gitignored.

### Default sync wiped my `--regenerate` output

Expected. The default sync's restore step pulls all 245 preserve-list
paths from git HEAD, overwriting un-committed `--regenerate` output. The
intended workflow is: run `--regenerate`, review the diff, commit. Don't
run a default sync between regenerate and commit.

### iOS/tvOS/watchOS/visionOS build failures referencing VendirSync

If you see compile errors in `Sources/VendirSync/main.swift` from
xcodebuild for non-macOS platforms, the conditional-compilation gates in
the `Sources/VendirSync/*.swift` files were broken. Each file must wrap
its body in `#if os(macOS) || os(Linux)`. See `main.swift`'s `#else`
stub for the pattern.

## Related docs

- [`vendir.yml`](../../vendir.yml) — declarative vendoring config (read by vendir).
- [`AGENTS.md`](../../AGENTS.md) — repository-level extraction flow, bump tiering, and vendored-tree boundary rules.
- [`Sources/AGENTS.md`](../AGENTS.md) — Swift target boundaries.
- [Carvel vendir docs](https://carvel.dev/vendir/docs/v0.45.x/) — upstream tool documentation.

## Configure-generated files (live under `Sources/libcrypto/`)

These files do NOT exist in the upstream tree — they are generated by
OpenSSL's Perl-based Configure plus explicit `make` targets for every
manifest-mapped artifact, run by `swift run VendirSync --regenerate` against
the `.vendir-cache/` checkout. Routine syncs restore the committed copies via
`scripts/vendir-preserve.txt`; regeneration installs the freshly built ones:

- `Sources/libcrypto/include/openssl/configuration.h` — build configuration + `OPENSSL_NO_*` defines
- `Sources/libcrypto/include/openssl/*.h` — headers generated from `.h.in` templates (`cmp.h`, `ssl.h`, `asn1.h`, `bio.h`, `x509.h`, etc.)
- `Sources/libcrypto/src/crypto/buildinf.h` — build info (compiler, date, platform)
- `Sources/libcrypto/providers/providers/fips/include/fips/fipsindicator.h` — FIPS indicator macros
- Generated `.c` and `.inc` files under `providers/` — produced from `.c.in` / `.inc.in` templates or OpenSSL's parameter-name generators

**Never commit Configure outputs anywhere but `Sources/libcrypto/`.**

## Inspecting the full upstream tree

The complete upstream source — including internal headers the sync excludes —
is maintained at the pinned ref in `.vendir-cache/openssl/` (the directory is
gitignored). PreSync reuses the clone when its tag and sha still match the
pin, re-clones after a pin move, and resets it to a pristine checkout before
use. This replaces the legacy `Vendor/openssl` mirror, which was removed in
2026-12: a frozen copy goes stale at the next pin bump, while the cache
follows the pin.
