// Prefetch — prepares the ephemeral upstream checkout the pipeline consumes.
//
// The pipeline carries no persistent cache for unexplained state to
// accumulate in: every run deletes the cache path unconditionally before
// fetching — the residue of a crashed run never inspected, never trusted,
// harmless by construction — and clones the pinned tag shallow and fresh.
// Because a maintainer's own git settings change checkout bytes without
// touching any object — host configuration through `core.autocrlf`, and
// host attributes through the per-user and system attributes files, each
// measured altering checkout bytes while the commit, the signature, and
// the epoch all still matched, the converted clone reporting clean —
// every git invocation here runs under the constructed isolation in
// `GitIsolation`, applied inside this module rather than left for the
// caller to remember: configuration and attributes both neutralized,
// repository-redirecting and command-carrying variables absent by
// construction, no template directory, no terminal prompting.
//
// The sidecar is pull-request-authored input the gate exists to judge,
// so the consumption contract is enforced at the consumption point: the
// values the clone interpolates are shape-validated inside `cloneFresh`
// before anything is deleted or fetched, not left for an upstream caller
// to validate first — the ordering cannot be gotten wrong because there
// is no ordering to get wrong.
//
// The shallow exact-tag clone carries everything authentication needs —
// the annotated tag object is present and peels to exactly the recorded
// commit. Verification here is the sidecar half: the checkout resolves to
// the sidecar's recorded commit, that commit's own committer timestamp
// equals the sidecar's recorded epoch — the hand-written value generation
// consumes, verified rather than trusted because a mistyped epoch would
// otherwise reproduce green, wrong in the same way on every host — and
// the working tree is exactly the commit's tree, because HEAD names the
// commit but says nothing about the bytes generation actually executes.
// The pin half — tag-object equality against the adoption record — is
// the pin match, a separate step.

import Foundation

#if os(macOS) || os(Linux)

public enum Prefetch {
    public enum Failure: Error, Equatable, Sendable {
        /// The fresh clone's HEAD is not the sidecar's recorded commit.
        /// Names do not bind objects — this is the binding.
        case commitMismatch(expected: String, actual: String)
        /// The commit's own committer timestamp disagrees with the
        /// hand-written epoch generation will consume.
        case epochMismatch(commitEpoch: Int, sidecarEpoch: Int)
        /// The checkout's working tree is not exactly the authenticated
        /// commit's tree: tracked content modified, files deleted, or
        /// untracked or ignored files planted. HEAD equality alone never
        /// proved this — an in-place edit to `Configure` or a planted
        /// `configdata.pm` leaves HEAD and the epoch untouched while
        /// changing the bytes generation would execute. The porcelain
        /// output is carried as audit evidence. The honest boundary:
        /// this is a tripwire against stale, crashed-run, or carelessly
        /// substituted caches — the freshness premise (unconditional
        /// deletion and re-clone every run) remains the primary defense,
        /// because a cache crafted with doctored git metadata could
        /// hide plants from status, and a host that lets an attacker
        /// write the cache mid-run is already lost.
        case dirtyWorkingTree(String)
        /// The clone itself failed — network, missing tag, or a rejected
        /// shallow fetch.
        case cloneFailed(String)
        /// The cache path the unconditional deletion would erase is not
        /// strictly beneath the repository's `.vendir-cache` root — the
        /// one directory the pipeline owns for exactly this purpose.
        /// The allowlist is the only sound shape: the cache lives inside
        /// the repository by design, so every descendant-shaped
        /// blocklist still permits deleting the repository's own `.git`
        /// or a working subtree, and a miswired caller is stopped before
        /// the delete, not after. Dot components in the spelling refuse
        /// here too: lexical standardization collapses them before
        /// resolution, while the kernel resolves them against the real
        /// filesystem — through whatever a symlink in between points at —
        /// so a dotted spelling is one the guard can never have checked
        /// the way the kernel will execute it.
        case unsafeCachePath(String)
        /// The deletion or cache-parent creation itself failed — a
        /// filesystem error in the guarded operation, typed so callers
        /// catching the family never meet a bare Foundation error
        /// leaking past the abstraction.
        case cacheOperationFailed(String)
        /// A sidecar value the clone interpolates failed shape
        /// validation. The validator is the pin match's shared decision
        /// table, but the failure is re-mapped into this family at the
        /// boundary so a caller catching `Prefetch.Failure` never has to
        /// know a second error enum exists.
        case malformedSidecarValue(field: String, value: String)
        /// The post-clone object lookups themselves failed — a corrupt
        /// or incomplete cache — which is neither a mismatch nor a clone
        /// failure. Callers catching the failure family must not have to
        /// know the runner's error type to tell the shapes apart, the
        /// same contract the pin match's revisionLookupFailed carries.
        case lookupFailed(String)

        /// The cache's repository-local configuration surface is not
        /// what a fresh clone writes — driver-indexed filter keys,
        /// include directives, local attributes, or a `.git` that is
        /// not the directory clone produces. Distinct from a dirty
        /// tree: the tree may be byte-perfect while the configuration
        /// around it is armed, and the check must fire before any
        /// invocation that could consult the configuration.
        case unsafeCacheConfiguration(String)
    }

    /// Canonicalize for the deletion comparison: resolve symlinks the
    /// way the kernel will when `removeItem` runs. The shallow Foundation
    /// resolver leaves `/var` unresolved against `/private/var`
    /// (measured), so the deepest *existing* ancestor is resolved with
    /// POSIX `realpath` and the not-yet-existent tail — the cache
    /// directory itself, which typically does not exist at check time —
    /// re-appended textually. Symlinks cannot hide in the tail at
    /// canonicalization time: its components do not exist yet. The
    /// guarantee holds past the check only because the consumer acts on
    /// this exact spelling throughout — creation, deletion, and clone
    /// all target the canonical path rather than re-deriving one — so
    /// nothing re-walks a differently-resolving spelling after the
    /// comparison has answered. The comparison is case-exact and
    /// deliberately never folded: `realpath` already answers in the
    /// filesystem's canonical case for the existing prefix, and folding
    /// both sides of a prefix test makes it *more* permissive, not less —
    /// on a case-sensitive filesystem a case-variant spelling names a
    /// different directory entirely, so a fold would admit paths outside
    /// the owned root while the deletion operates on the raw ones. The
    /// cost direction is a conservative over-refusal: on a
    /// case-insensitive filesystem a case-variant tail spelling refuses
    /// despite naming the same directory, and refusal is always the safe
    /// answer for a guard whose only caller spells the path exactly.
    static func canonicalizedForDeletionComparison(_ url: URL) -> String {
        let fileManager = FileManager.default
        var existing = url.standardizedFileURL
        var tail: [String] = []
        while !fileManager.fileExists(atPath: existing.path), existing.path != "/" {
            tail.insert(existing.lastPathComponent, at: 0)
            existing.deleteLastPathComponent()
        }
        var resolved = existing.path
        if let cPath = realpath(existing.path, nil) {
            resolved = String(cString: cPath)
            free(cPath)
        }
        for component in tail {
            // The root boundary needs no separator — `realpath("/")`
            // already ends in one, and a naive join would spell the
            // result `//tmp/...`. POSIX permits a leading double slash
            // to mean something other than the ordinary root, so the
            // artifact is not cosmetic: it silently defeats the equality
            // the comparison depends on, which the Linux gate
            // demonstrated by cloning past the guard.
            resolved += (resolved == "/" ? "" : "/") + component
        }
        return resolved
    }

    /// The pure predicate: true when the canonical cache path sits
    /// strictly beneath the canonical cache root. This is an allowlist,
    /// replacing what was a blocklist — and the blocklist's unsoundness
    /// was the review panel's demonstration: refusing `/`, the
    /// repository, and its ancestors still permitted `<repo>/.git` or
    /// any directory full of uncommitted work, because the cache lives
    /// inside the repository *by design*, so no descendant rule can
    /// ever be the answer. The only sound policy is the same one the
    /// rest of the design uses: the deletion may touch exactly the one
    /// directory the pipeline owns for exactly this purpose, and nothing
    /// else — strictly beneath, never the root itself. Every blocklist
    /// case falls out for free: a filesystem root, the repository, its
    /// ancestors, and its other children all lack the prefix alike.
    static func cacheSpellingIsWithinCacheRoot(cachePath: String, cacheRootPath: String) -> Bool {
        cachePath.hasPrefix(cacheRootPath + "/")
    }

    /// Delete the cache path unconditionally — never inspecting what is
    /// there — then clone the pinned tag shallow and fresh under the
    /// constructed git isolation. The deletion's target is guarded first:
    /// because the design deliberately deletes without inspection, the
    /// path must sit strictly beneath the repository's `.vendir-cache`
    /// root — the one directory the pipeline owns for exactly this
    /// purpose — an allowlist, because every descendant-shaped blocklist
    /// still permits deleting the repository's own `.git`. The sidecar
    /// values the clone consumes are shape-validated before either the
    /// deletion or the fetch — the consumption contract applied at the
    /// consumption point. Arguments are array elements never
    /// shell-interpolated, and `--` separates options from the
    /// positional operands so no value can be reparsed as an option.
    static func cloneFresh(
        cacheURL: URL,
        repoRoot: URL,
        sidecar: Sidecar,
        inheritedEnvironment: [String: String]
    ) throws {
        if let failure = PinMatch.validateSidecarShapes(sidecar: sidecar) {
            // The sidecar validator only ever produces the malformed-value
            // shape; re-map it into this family rather than leaking the
            // pin match's enum across the boundary. The switch is
            // deliberately exhaustive rather than a guard-else: a future
            // PinMatch.Failure case must break this compile, forcing the
            // re-map decision to be made for it explicitly instead of
            // silently passing through as the wrong family.
            switch failure {
            case .malformedPinValue(let field, let value):
                throw Failure.malformedSidecarValue(field: field, value: value)
            case .tagObjectMismatch, .peelMismatch, .sidecarRefMismatch,
                 .sidecarCommitMismatch, .flagMismatch, .revisionLookupFailed,
                 .unsafeCacheConfiguration:
                throw failure
            }
        }

        // Dot components refuse before anything is canonicalized: the
        // comparison standardizes them away lexically, but the kernel
        // resolves them against the real filesystem — and a symlink in
        // between makes those two resolutions differ. `.vendir-cache/
        // link/../victim` canonicalizes to `.vendir-cache/victim` and
        // passes the guard, while `removeItem` on the raw spelling walks
        // through whatever `link` points at first — measured end to end
        // by the review panel with a real deletion outside the cache
        // root. No legitimate spelling ever carries a dot, so refusal
        // costs nothing. The raw path is what the operations below would
        // receive, so the raw path is what is inspected.
        for component in cacheURL.path.split(separator: "/", omittingEmptySubsequences: true) {
            if component == "." || component == ".." {
                throw Failure.unsafeCachePath(cacheURL.path)
            }
        }

        // The repository root exists — it is the project — so it can be
        // resolved through the kernel directly, and it must be: the
        // comparison's lexical standardization collapses dots before
        // resolution, which is sound for the cache spelling only because
        // dots were just refused there. The root carries no such
        // refusal — a root spelled through a symlink with `..` after it
        // would collapse lexically to a different directory than the
        // kernel resolves — so the root is realpath'd first, after
        // which standardization has nothing left to collapse.
        let canonicalRepoRoot: String
        if let cRepoPath = realpath(repoRoot.path, nil) {
            canonicalRepoRoot = String(cString: cRepoPath)
            free(cRepoPath)
        } else {
            throw Failure.unsafeCachePath(repoRoot.path)
        }

        let cachePath = Self.canonicalizedForDeletionComparison(cacheURL)
        let canonicalRoot = Self.canonicalizedForDeletionComparison(
            URL(fileURLWithPath: canonicalRepoRoot)
        )
        // The join is root-aware for the same reason the helper's tail
        // join is: a repository at `/` would otherwise spell the root
        // `//.vendir-cache`, and POSIX permits a leading double slash to
        // mean something other than the ordinary root — the comparison
        // would then refuse every run, fail-closed but wrong.
        let cacheRootPath = canonicalRoot + (canonicalRoot == "/" ? "" : "/") + ".vendir-cache"
        guard cacheSpellingIsWithinCacheRoot(cachePath: cachePath, cacheRootPath: cacheRootPath) else {
            throw Failure.unsafeCachePath(cachePath)
        }

        // The operations act on the exact canonical spelling the guard
        // checked, never the raw input: with dots refused the two differ
        // only in symlinked prefix components, and acting on the checked
        // spelling is what makes the guard's answer the operation's
        // truth rather than merely a claim about it. Existence is lstat,
        // not fileExists: fileExists follows links, so a dangling
        // symlink at the cache leaf reads as absence, skips the
        // deletion, and wedges every subsequent run on git clone's
        // EEXIST — residue the unconditional-deletion design exists to
        // make harmless.
        let canonicalCacheURL = URL(fileURLWithPath: cachePath)
        var statBuffer = stat()
        let cacheExists = lstat(cachePath, &statBuffer) == 0
        let fileManager = FileManager.default
        do {
            if cacheExists {
                try fileManager.removeItem(at: canonicalCacheURL)
            }
            try fileManager.createDirectory(
                at: canonicalCacheURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
        } catch {
            throw Failure.cacheOperationFailed(error.localizedDescription)
        }
        try GitIsolation.withEnvironment(inherited: inheritedEnvironment) { environment in
            do {
                try ProcessRunner.requireOnPath(
                    "git",
                    args: [
                        "clone",
                        "--depth", "1",
                        "--branch", sidecar.ref,
                        "--template=",
                        "--",
                        sidecar.url,
                        cachePath,
                    ],
                    environment: environment
                )
            } catch let failure as ProcessFailure {
                throw Failure.cloneFailed(failure.result.stderr)
            }
        }
    }

    /// Resolve a path the way the kernel does — symlink-free, canonical
    /// case for every existing component — for path-identity comparisons.
    /// An unresolvable path answers as its raw spelling, which simply
    /// never compares equal to a real resolution: fail-closed by shape.
    static func realpathResolved(_ path: String) -> String {
        guard let cPath = realpath(path, nil) else { return path }
        defer { free(cPath) }
        return String(cString: cPath)
    }

    /// Assert `git -C` answers about the repository rooted exactly at
    /// `cachePath` — never about an enclosing repository found by upward
    /// discovery. Git's discovery has no ceiling: a cache that is not
    /// itself a repository makes every verification leg answer correctly
    /// about the wrong tree — in production, the project repository
    /// itself — so identity is asserted before any object question is
    /// asked. Returns nil when the identity holds; otherwise the
    /// evidence string, for the caller to wrap in its own failure
    /// family. Only the child's own failure is evidence: a defect in the
    /// capture machinery itself — non-UTF-8 output, a spawn failure —
    /// propagates as itself, exactly as on every sibling leg, because
    /// `CaptureFailure`'s contract is that machinery defects must never
    /// be mistaken for the answer the lookup never gave.
    static func repositoryIdentityFailure(
        cachePath: String,
        environment: [String: String]
    ) throws -> String? {
        let result: ProcessResult
        do {
            result = try ProcessRunner.requireOnPath(
                "git",
                args: GitIsolation.inspectionConfigOverrides + ["-C", cachePath, "rev-parse", "--show-toplevel"],
                environment: environment
            )
        } catch let failure as ProcessFailure {
            return "toplevel lookup failed: \(failure.result.stderr)"
        }
        let toplevel = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard realpathResolved(toplevel) == realpathResolved(cachePath) else {
            return "cache is not the repository root git answers about — toplevel resolves to \(toplevel)"
        }
        return nil
    }

    /// Assert the checkout resolves to the sidecar's recorded commit and
    /// that the commit's own committer timestamp equals the recorded
    /// epoch. Runs on the fresh clone before any sync or generation step,
    /// under the same constructed isolation as the clone itself.
    static func verify(
        cacheURL: URL,
        sidecar: Sidecar,
        inheritedEnvironment: [String: String]
    ) throws {
        // Before the first git invocation of any kind — even the
        // identity lookup: every git invocation loads the repository
        // configuration it then answers from, include directives
        // resolve at load time, and a lookup that misses can send git
        // to the network in a promisor-configured clone, where
        // transport helpers execute. The configuration surface is
        // parsed as bytes — never through git — because the whole
        // point is that git cannot safely be asked about it. A
        // `filter.<driver>.clean` key both executes inside the status
        // leg below and decides what that comparison sees; the driver
        // names are attacker-chosen, so no `-c` list can enumerate
        // them, and the only sound posture is refusing every key a
        // fresh clone never writes. The refusal reflects the state at
        // the time of the parse — nothing at this layer closes the
        // race between inspection and use, and the design does not
        // ask it to: production verifies the clone it itself just
        // wrote, so the window the legs tripwire is the one the
        // pipeline controls.
        if let evidence = GitIsolation.localConfigurationViolation(cachePath: cacheURL.path) {
            throw Failure.unsafeCacheConfiguration(evidence)
        }
        try GitIsolation.withEnvironment(inherited: inheritedEnvironment) { environment in
            if let evidence = try repositoryIdentityFailure(cachePath: cacheURL.path, environment: environment) {
                throw Failure.lookupFailed(evidence)
            }
            let revParse: ProcessResult
            do {
                revParse = try ProcessRunner.requireOnPath(
                    "git",
                    args: GitIsolation.inspectionConfigOverrides + ["-C", cacheURL.path, "rev-parse", "HEAD"],
                    environment: environment
                )
            } catch let failure as ProcessFailure {
                throw Failure.lookupFailed(failure.result.stderr)
            }
            let actualCommit = revParse.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            guard actualCommit == sidecar.sha else {
                throw Failure.commitMismatch(expected: sidecar.sha, actual: actualCommit)
            }

            let timestamp: ProcessResult
            do {
                timestamp = try ProcessRunner.requireOnPath(
                    "git",
                    args: GitIsolation.inspectionConfigOverrides + ["-C", cacheURL.path, "show", "-s", "--format=%ct", "HEAD"],
                    environment: environment
                )
            } catch let failure as ProcessFailure {
                throw Failure.lookupFailed(failure.result.stderr)
            }
            let trimmed = timestamp.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            // No sentinel: a git answering a timestamp lookup with
            // something unparseable is a corrupt or hostile cache, and
            // each verifier enforces its own preconditions rather than
            // relying on the caller having shape-validated first — a
            // `-1` fallback would compare equal to a negative sidecar
            // epoch and pass.
            guard let commitEpoch = Int(trimmed) else {
                throw Failure.lookupFailed("unparseable committer timestamp: \(trimmed)")
            }
            guard commitEpoch == sidecar.committedAtEpoch else {
                throw Failure.epochMismatch(commitEpoch: commitEpoch, sidecarEpoch: sidecar.committedAtEpoch)
            }

            // HEAD and the epoch name the commit; they say nothing about
            // the working tree generation actually executes. The tree
            // must be exactly the commit's tree — no modified tracked
            // content, no deletions, nothing untracked, and nothing
            // ignored either: upstream's own `.gitignore` covers the
            // generated shapes (`configdata.pm`, `Makefile`) a plant
            // would use, so `--ignored=matching` is part of the check,
            // not a nicety. In a fresh clone every entry is anomalous,
            // so empty output is the invariant.
            let status: ProcessResult
            do {
                status = try ProcessRunner.requireOnPath(
                    "git",
                    args: GitIsolation.inspectionConfigOverrides + [
                        "-C", cacheURL.path,
                        "status", "--porcelain", "--untracked-files=all", "--ignored=matching",
                    ],
                    environment: environment
                )
            } catch let failure as ProcessFailure {
                throw Failure.lookupFailed(failure.result.stderr)
            }
            let entries = status.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            guard entries.isEmpty else {
                throw Failure.dirtyWorkingTree(entries)
            }

            // Porcelain has a blind spot by design: a tracked file marked
            // `--skip-worktree` or `--assume-unchanged` reports clean no
            // matter what its bytes are — the index flags are the only
            // place the deception is visible. In the only legitimate
            // flow this cannot arise, because the clone was made fresh
            // moments ago; the leg is a tripwire for the crafted-cache
            // case, and cheap insurance at one extra invocation. Every
            // entry must be plain `H` — cached, unmodified, unflagged.
            let indexFlags: ProcessResult
            do {
                indexFlags = try ProcessRunner.requireOnPath(
                    "git",
                    args: GitIsolation.inspectionConfigOverrides + ["-C", cacheURL.path, "ls-files", "-v"],
                    environment: environment
                )
            } catch let failure as ProcessFailure {
                throw Failure.lookupFailed(failure.result.stderr)
            }
            let anomalies = indexFlags.stdout.split(separator: "\n").filter { !$0.hasPrefix("H ") }
            guard anomalies.isEmpty else {
                throw Failure.dirtyWorkingTree(anomalies.joined(separator: "\n"))
            }
        }
    }

    /// The complete prefetch: unconditional deletion, fresh isolated
    /// clone, then verification — refusing before any sync or generation
    /// step. A failure anywhere leaves the clone in place for the
    /// maintainer to inspect; the next run's unconditional deletion makes
    /// that convenience safe.
    static func prepare(
        cacheURL: URL,
        repoRoot: URL,
        sidecar: Sidecar,
        inheritedEnvironment: [String: String]
    ) throws {
        try cloneFresh(
            cacheURL: cacheURL,
            repoRoot: repoRoot,
            sidecar: sidecar,
            inheritedEnvironment: inheritedEnvironment
        )
        try verify(cacheURL: cacheURL, sidecar: sidecar, inheritedEnvironment: inheritedEnvironment)
    }
}

#endif
