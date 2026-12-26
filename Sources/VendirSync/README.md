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

Three orchestrated phases on every run:

1. **PreSync** — clones (or refreshes) `.vendir-cache/openssl/` to the ref
   pinned in [`vendir-upstream.json`](../../scripts/vendir-upstream.json), then
   captures the resulting upstream sha + commit timestamp.
2. **Vendir sync** — invokes `vendir sync` against
   [`vendir.yml`](../../vendir.yml), which copies filtered subsets of the
   cache into `Sources/libcrypto/` and `Sources/libssl/`.
3. **Restore** — runs `git checkout HEAD --` against every path listed in
   [`vendir-preserve.txt`](../../scripts/vendir-preserve.txt) (104 files: 100
   configure-generated artifacts + 4 Placeholder stubs that vendir would
   otherwise wipe).

Plus an opt-in fourth phase (`--regenerate`) that runs OpenSSL's Configure
+ make against the cache to *produce* the configure-generated artifacts
fresh, rather than restoring them from HEAD.

## Quickstart

```bash
# Default sync — idempotent against committed state
swift run VendirSync

# Bump upstream version
$EDITOR vendir.yml                                    # change ref:
$EDITOR scripts/vendir-upstream.json                          # change ref to match
swift run VendirSync                                  # → drift error
swift run VendirSync --regenerate                     # produces new artifacts
git diff                                              # review
git commit -am "Bump openssl to <new-tag>"

# Run the unit tests (37 tests in 7 suites)
swift test
```

## Common workflows

### Routine sync (no upstream changes)

```bash
swift run VendirSync
```

Expected output:

```
[1/3] PreSync: cache already at openssl-3.6.2, skipping fetch
[2/3] vendir sync
[3/3] restore: 104 preserved path(s) from vendir-preserve.txt
[4/4] drift check: upstream sha matches last regenerate
VendirSync: done
```

Working tree should be clean afterward (`git status` shows nothing
modified). The default sync is idempotent against committed state — that's
how you know it's working correctly.

### Bumping the upstream openssl version

End-to-end procedure for going from `openssl-X.Y.Z` to `openssl-A.B.C`:

```bash
# 1. Edit both pin locations
sed -i.bak 's|openssl-X.Y.Z|openssl-A.B.C|' vendir.yml
sed -i.bak 's|openssl-X.Y.Z|openssl-A.B.C|' scripts/vendir-upstream.json
rm vendir.yml.bak scripts/vendir-upstream.json.bak

# 2. Run sync — PreSync re-clones the cache at the new ref;
#    drift check fires because lastRegenSha != new sha
swift run VendirSync                  # exits 1 with drift message

# 3. Regenerate configure-generated artifacts at the new upstream
swift run VendirSync --regenerate     # exits 0; updates lastRegenSha

# 4. Verify
swift build && swift test

# 5. Review diff (vendor sources + configure-generated files + lock file)
git diff
git status

# 6. Commit
git commit -am "Bump openssl to A.B.C"
```

If `swift build` fails after step 4 with missing identifiers (e.g.,
`OSSL_CMP_PKISTATUS_*`), the upstream bump changed a `.h.in` template that
our generated headers depend on — `--regenerate` already handled it.
Otherwise, an algorithm-flag mismatch between `Configure.flags` and the
new upstream's expectations may need investigation in
[`Sources/VendirSync/Regenerate.swift`](Regenerate.swift).

### Modifying the algorithm-disable list

The procedure lives in
[`Development/Guides/algorithm-selection.md`](../../Development/Guides/algorithm-selection.md)
— it is stable operational knowledge consolidated there; this README keeps the
sync-and-regenerate runbook itself.

### Adding a new configure-generated file

If a newer OpenSSL release introduces a new `.h.in` or `.c.in` template
that the build needs:

1. Add its expected post-extraction path to
   [`vendir-preserve.txt`](../../scripts/vendir-preserve.txt) (in the appropriate
   grouping section).
2. Run `swift run VendirSync --regenerate`.
3. Verify the new file appears under `Sources/libcrypto/`.

Conversely, if upstream removes a generated file: remove its entry from
`vendir-preserve.txt` before the next regen, otherwise the restore step
will fail trying to checkout a no-longer-tracked path.

## Drift detection

After every default sync, VendirSync compares the upstream sha (current
clone HEAD) against the `lastRegenSha` field in `vendir-upstream.json`:

| State | Behavior | Exit |
|---|---|---|
| `lastRegenSha` unset (first run, bootstrap) | Skips check with informational message. | 0 |
| `sha == lastRegenSha` | Prints "drift check: upstream sha matches last regenerate". | 0 |
| `sha != lastRegenSha` | Prints both shas + "Run `swift run VendirSync --regenerate`". | 1 |

The drift check is the safety net catching the "I bumped vendir.yml's ref
but forgot to regenerate" failure mode. It leverages git's tree hashing —
no parallel hash snapshot file is maintained.

## File reference

| File | Owner | Lifecycle |
|---|---|---|
| [`vendir.yml`](../../vendir.yml) | vendir CLI | Hand-edited on bumps. Read by `vendir sync` directly. |
| [`vendir-upstream.json`](../../scripts/vendir-upstream.json) | VendirSync | `url`/`ref` hand-edited on bumps. `sha`, `committedAt`, `committedAtEpoch`, `lastRegenSha` machine-written. |
| [`vendir-preserve.txt`](../../scripts/vendir-preserve.txt) | Hand-curated | Adjusted only when upstream's generated set changes (rare). |
| `vendir.lock.yml` | vendir CLI | Auto-generated, gitignored. Information-free under `directory:` source — real provenance lives in `vendir-upstream.json`. |
| `.vendir-cache/openssl/` | PreSync | Gitignored. Single shallow clone reused by all `directory:` sources in vendir.yml. |

## Architecture

Eventual shape — library plus thin executable shell. **Not yet wired**:
at this commit the executable still runs its own legacy orchestration
(`PreSync.swift` clone/fetch, `Regenerate.swift` Configure/make), and
none of the verified pipeline's entry points — `VerifiedCheckout.prepare`,
`Prefetch`, `PinMatch`, `Regeneration`, `ClosureScan` — is sequenced
into it. The executable does already consume the library's older
decision tables (`UpstreamConfig`, `Configure`'s manifest parsing and
path rewrites). Wiring the verified pipeline in, thinning `main.swift`
to the entry point, and retiring the legacy orchestration all belong
to task T031. Until then the pipeline is exercised only by its tests.

```
Sources/
├── VendirSyncLib/                ← testable implementation incl. the subprocess boundary
│   ├── UpstreamConfig.swift      ← Codable schema + driftState (legacy flow)
│   ├── Sidecar.swift             ← the migration's four-value handwritten pin record schema
│   ├── UpstreamPin.swift         ← adoption-record schema + interpolation shape validation
│   ├── ProcessRunner.swift       ← the single subprocess boundary
│   ├── GitIsolation.swift        ← the constructed environment every pipeline git invocation runs under
│   ├── Prefetch.swift            ← allowlist-guarded deletion, isolated clone, cleanliness tripwires
│   ├── PinMatch.swift            ← pin, sidecar, and fetched-object agreement; mints VerifiedCheckout
│   ├── Configure.swift           ← target, flags, path rewrites, manifest parsing
│   ├── ClosureScan.swift         ← the two-direction closure correspondence scan + exact pins
│   ├── UnifiedInfoWalk.swift     ← the pure-Swift walk over upstream's build graph
│   ├── Regeneration.swift        ← Configure/make/copy orchestration under the ordering contract
│   ├── GenerationEnvironment.swift ← the constructed minimal generation environment
│   └── CopyrightClamp.swift      ← generated-file copyright year clamp
└── VendirSync/                   ← executable shell, process orchestration
    ├── main.swift                ← entry point, helpers, argument parsing
    ├── PreSync.swift             ← git clone/fetch/timestamp capture
    └── Regenerate.swift          ← Configure + make orchestration
```

The library is exercised by unit tests with no executable involvement —
fixture repositories and instrumented trees substitute through the
filesystem, and the production control path carries no skip-verification
switch: the pin-match suites reach the cache only through the real
clone-and-verify door. The regeneration suites do mint the
`VerifiedCheckout` token directly — through its module-internal
initializer, the seam the type reserves for exactly this — because they
test the ordering contract around instrumented trees that are
deliberately not git clones; what no test does is flip production code
past a verification leg. Tests in
[`Tests/VendirSyncLibTests/`](../../Tests/VendirSyncLibTests/) cover:

- `UpstreamConfig` decode/round-trip and all four `driftState` cases.
- `Configure` — `upstreamPath` prefix rewrites, manifest parsing against
  synthetic and the real production manifest, flag hygiene.
- `ProcessRunner` — capture, failure mapping, the non-UTF-8 taxonomy.
- `GitIsolation` — the constructed environment's exact key set.
- `Prefetch` — the deletion guard's canonicalization and refusals, the
  clone-and-verify integration path against fixture repositories.
- `PinMatch` — shape validation and agreement tables; object
  verification against fixture clones through the real prefetch.
- `GenerationEnvironment` — construction, scrub reporting, epoch
  arithmetic.
- `CopyrightClamp` — end-years, start-years, bare years, inverted
  ranges, and the non-copyright numerics that must pass untouched.
- `UnifiedInfoWalk` — the build-graph walk against instrumented
  `configdata.pm` miniatures.
- `ClosureScan` — inventory, keying, ledger arithmetic, and the
  exclusion computation against fixture trees.
- `Regeneration` — the full ordering contract end to end: both pin
  directions, stage-ordered refusals, the clamp applied in the copy.

## Troubleshooting

### "vendir.yml not found in current working tree"

You're running `swift run VendirSync` from outside the repo. Run it from
the swift-openssl directory or any subdirectory.

### "Configure failed: …" during `--regenerate`

Most often: a flag mismatch with the new upstream's expected option set.
Check the output for `unknown option`. Edit `Configure.flags` in
[`Sources/VendirSyncLib/Configure.swift`](../VendirSyncLib/Configure.swift)
to remove the deprecated flag, then retry.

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

Expected. The default sync's restore step pulls all 104 preserve-list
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
OpenSSL's Perl-based Configure + `make build_all_generated`, run by
`swift run VendirSync --regenerate` against the `.vendir-cache/` checkout,
and restored on every sync via `scripts/vendir-preserve.txt`:

- `Sources/libcrypto/include/openssl/configuration.h` — build configuration + `OPENSSL_NO_*` defines
- `Sources/libcrypto/include/openssl/*.h` — headers generated from `.h.in` templates (`cmp.h`, `ssl.h`, `asn1.h`, `bio.h`, `x509.h`, etc.)
- `Sources/libcrypto/src/crypto/buildinf.h` — build info (compiler, date, platform)
- `Sources/libcrypto/providers/providers/fips/include/fips/fipsindicator.h` — FIPS indicator macros
- Generated `.c` files under `providers/` — produced from `.c.in` templates

**Never commit Configure outputs anywhere but `Sources/libcrypto/`.**

## Inspecting the full upstream tree

The complete upstream source — including internal headers the sync excludes —
is recreated at the pinned ref in `.vendir-cache/openssl/` on every sync run
(the directory is gitignored). This replaces the legacy `Vendor/openssl`
mirror, which was removed in 2026-12: a frozen copy goes stale at the next
pin bump, while the cache is always re-prefetched at the current one.
