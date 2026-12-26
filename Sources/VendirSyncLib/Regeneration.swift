// Regeneration — executes upstream's Configure and make in the verified
// ephemeral checkout and copies the generated artifacts into Sources/,
// under the ordering contract's three refusal stages.
//
// Stage shape: Configure runs first; the closure scan refuses after
// Configure and before make, nothing copied; make then produces the
// generated set; the copy step clamps copyright end-years and writes
// into the vendored tree. No cleaning step exists — the checkout is a
// fresh clone, pristine by construction, and the whole cache is deleted
// at the next run's start regardless. A failure anywhere before the copy
// leaves nothing in Sources/ touched.
//
// Every subprocess here — Configure, make, and the closure-scan
// extractor — spawns with the constructed minimal environment from
// `GenerationEnvironment`, inheriting nothing; the scrub report is
// printed once per run before the first spawn, every spawn in the run
// sharing the one constructed environment, so the ignoring is visible
// rather than silent.

import Foundation

#if os(macOS) || os(Linux)

public enum Regeneration {
    public enum Failure: Error, Equatable, Sendable {
        case configureFailed(String)
        case makeFailed(String)
        /// A preserve-manifest entry is outside the shape the copy step
        /// may consume — the manifest is pull-request-authored input,
        /// and its entries become make arguments and filesystem
        /// destinations, so the consumption contract applies to both.
        case malformedManifestEntry(String)
        /// A preserve-manifest entry that neither maps to an upstream
        /// generated file nor names an exact handwritten placeholder —
        /// silent dropping here is how a misspelled generated-file entry
        /// would stop being regenerated with no signal anywhere, the
        /// artifact going stale while everything reports green.
        case unaccountedManifestEntry(String)
        /// The manifest produced no generated files at all — a bare
        /// `make` would invoke upstream's default target, building far
        /// more than the measured generation-only recipes.
        case emptyGeneratedFileMap
        /// A generated artifact make should have produced cannot be
        /// read — distinguished from make's own failure because make
        /// exited zero: the recipe reported success yet the output is
        /// absent or unreadable, which upstream generation never does
        /// legitimately.
        case generatedArtifactUnreadable(String)
    }

    /// The on-progress callback shape — the executable shell prints,
    /// tests capture. Kept as a closure parameter rather than direct
    /// printing so the library stays silent under test.
    public typealias Reporter = (String) -> Void

    /// Run the generation pipeline inside the verified checkout and copy
    /// the generated artifacts into the vendored tree at `repoRoot`. The
    /// checkout arrives as a `VerifiedCheckout` — the type only the pin
    /// match can mint, and only after every verification leg has passed
    /// on this cache — so authentication before execution is enforced
    /// by the compiler rather than trusted to caller ordering, and the
    /// committer epoch generation consumes is one the verification
    /// proved equal to the checkout's own committer timestamp. The substitution seam for
    /// fixture tests is the filesystem itself: `repoRoot` and the
    /// checkout's cache name instrumented trees carrying a miniature
    /// Configure, configdata.pm, makefile, and vendored layout, while
    /// the ordering contract stays intact.
    public static func regenerate(
        repoRoot: URL,
        checkout: VerifiedCheckout,
        inheritedEnvironment: [String: String],
        report: Reporter
    ) throws {
        let cacheURL = checkout.cacheURL
        let sidecar = checkout.sidecar
        let environment = GenerationEnvironment.environment(
            sourceDateEpoch: sidecar.committedAtEpoch
        )
        let scrub = GenerationEnvironment.scrubReport(
            inherited: inheritedEnvironment,
            constructed: environment
        )
        for name in scrub.dropped {
            report("env-scrub: dropping inherited \(name)")
        }
        for name in scrub.replaced {
            report("env-scrub: replacing inherited \(name) with constructed value")
        }

        let manifestURL = repoRoot.appendingPathComponent("scripts/vendir-preserve.txt")
        let manifestText = try String(contentsOf: manifestURL, encoding: .utf8)

        // The consumption contract, before any upstream execution: the
        // manifest is pull-request-authored input whose entries become
        // make arguments and filesystem destinations. Validation is
        // total — every entry is either a shape-valid generated file or
        // an exact handwritten placeholder, because the compactMap-shaped
        // alternative silently drops whatever matches nothing, and a
        // misspelled generated-file entry dropped that way stops being
        // regenerated with no signal anywhere. A malformed entry refuses
        // the run before Configure ever starts, and an empty map refuses
        // because bare `make` is never the measured recipe.
        var copyMap: [(upstream: String, sourcesPath: String)] = []
        for entry in Configure.parsePreserveManifest(manifestText) {
            // The handwritten exemption is consulted before the mapping,
            // not in the mapping's nil branch: an entry the rewrite table
            // ever maps is upstream content by construction, and a
            // placeholder spelling that somehow mapped would become a
            // make target rather than the skip it is meant to be.
            if Configure.handwrittenPreserveEntries.contains(entry) { continue }
            guard let upstream = Configure.upstreamPath(forPreserveEntry: entry) else {
                throw Failure.unaccountedManifestEntry(entry)
            }
            guard ShapeValidation.isRelativeGeneratedPath(upstream) else {
                throw Failure.malformedManifestEntry(upstream)
            }
            guard entry.hasPrefix("Sources/"),
                  ShapeValidation.isRelativeGeneratedPath(entry)
            else {
                throw Failure.malformedManifestEntry(entry)
            }
            copyMap.append((upstream, entry))
        }
        guard !copyMap.isEmpty else { throw Failure.emptyGeneratedFileMap }

        // Stage boundary one: Configure is the first upstream execution.
        report("regen: running ./Configure \(Configure.target) + \(Configure.flags.count) flags")
        let configureResult = try ProcessRunner.run(
            executable: cacheURL.appendingPathComponent("Configure"),
            args: [Configure.target] + Configure.flags,
            cwd: cacheURL,
            environment: environment
        )
        guard configureResult.status == 0 else {
            throw Failure.configureFailed(configureResult.stdout + configureResult.stderr)
        }

        // Stage boundary two: the closure scan refuses after Configure and
        // before make — nothing copied, make never started.
        let scan = try ClosureScan.scanPositives(
            repoRoot: repoRoot,
            checkout: checkout,
            environment: environment,
            pipelineEnvironment: inheritedEnvironment,
            report: report
        )
        try ClosureScan.refuseIfViolation(positives: scan.positives, omissions: scan.omissions)

        // Stage boundary three: make, then copy with the clamp.
        let makeTargets = copyMap.map { $0.upstream }
        report("regen: make-ing \(makeTargets.count) generated files")
        let makeResult = try ProcessRunner.runOnPath(
            "make",
            args: makeTargets,
            cwd: cacheURL,
            environment: environment
        )
        guard makeResult.status == 0 else {
            throw Failure.makeFailed(makeResult.stdout + makeResult.stderr)
        }

        let pinYear = GenerationEnvironment.utcYear(ofEpoch: sidecar.committedAtEpoch)
        report("regen: copying \(copyMap.count) artifacts into Sources/ (copyright clamp year \(pinYear))")
        let fileManager = FileManager.default
        // Read and clamp every artifact before writing any: a missing or
        // unreadable source must leave the committed tree untouched —
        // all of it, not just the entries after the failure. The
        // interleaved alternative would leave a regenerated `buildinf.h`
        // beside a stale `configuration.h`, and `configuration.h`
        // carries the `OPENSSL_NO_*` third of the triple-encoded
        // algorithm selection — a half-applied regeneration is a quiet
        // desync, not a cosmetic one. The honest boundary: this is
        // all-or-nothing against read failures, not against write
        // failures — a write error mid-pass (a full disk) can still
        // half-apply, and true write transactionality is not worth the
        // staging machinery here.
        var staged: [(destination: URL, bytes: Data)] = []
        for (upstream, sourcesPath) in copyMap {
            let source = cacheURL.appendingPathComponent(upstream)
            // The unreadable case is a typed refusal rather than a bare
            // I/O error because make exited zero to get here — a recipe
            // reporting success while its output is absent is a
            // generation anomaly in its own right, and callers judging
            // failure shapes must not have to parse Foundation errors.
            let clamped: Data
            do {
                clamped = try CopyrightClamp.clampedCopyOfFile(at: source, pinYear: pinYear)
            } catch {
                throw Failure.generatedArtifactUnreadable(upstream)
            }
            staged.append((repoRoot.appendingPathComponent(sourcesPath), clamped))
        }
        for (destination, clamped) in staged {
            try fileManager.createDirectory(
                at: destination.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            // The atomic write performs the replacement on its own —
            // there is no delete step to half-fail inside of.
            try clamped.write(to: destination, options: .atomic)
        }
    }
}

#endif
