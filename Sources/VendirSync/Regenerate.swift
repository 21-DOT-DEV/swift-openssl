// Regenerate — runs OpenSSL's Configure + make against the cache to reproduce
// the configure-generated artifacts that vendir cannot extract from
// upstream (they're produced from `.h.in` / `.c.in` / `.inc.in` templates by
// upstream's own build system).
//
// Replaces the manual recipe formerly documented in `Vendor/AGENTS.md`. Run
// during bumps that change `.h.in` / `.c.in` / `.inc.in` templates; routine syncs use
// `git restore --source=HEAD --worktree` against the committed copies (see
// Restore in main.swift).
//
// Approach:
//   1. `git reset --hard` + `git clean -fdx` the cache to a pristine state.
//   2. `./Configure <target> <flags…>` in the cache via its
//      `#!/usr/bin/env perl` shebang (in-tree — matches the manual
//      recipe's path conventions).
//   3. `make <explicit generated-file targets>` in a minimal deterministic
//      environment: `SOURCE_DATE_EPOCH` from the upstream commit timestamp,
//      `OSSL_COPYRIGHT_YEAR` from its UTC year, `TZ=UTC` for generators that
//      still read raw localtime(), and no Perl/user-environment injection.
//   4. Stage the small generated-artifact set outside the cache and restore
//      the cache with `git reset --hard` + `git clean -fdx`, so vendir
//      consumes only the pristine upstream tree rather than Makefile
//      byproducts.
//   5. Only after those steps succeed does the caller mutate Sources/.
//      Configure or make failure therefore leaves the working tree untouched.
//   6. Copy each staged generated file → Sources/ at the path recorded in
//      `scripts/vendir-preserve.txt`, clamping copyright years and replacing
//      the destination atomically while preserving file metadata.
//
// Pure-logic portions (algorithm flag list, target string, UTC-year
// conversion, deterministic generation environment, path rewrites, manifest
// parsing) live in VendirSyncLib's `Configure.swift` so they're unit-testable
// without invoking external processes.

import Foundation

#if os(macOS) || os(Linux)

import VendirSyncLib

enum RegenerateFailure: Error, CustomStringConvertible {
    case configureFailed(status: Int32, output: String)
    case makeFailed(status: Int32, output: String)
    case commandFailed(command: String, status: Int32, output: String)

    var description: String {
        switch self {
        case .configureFailed(let status, let output):
            "Configure exited \(status):\n\(output)"
        case .makeFailed(let status, let output):
            "make exited \(status):\n\(output)"
        case .commandFailed(let command, let status, let output):
            "`\(command)` exited \(status):\n\(output)"
        }
    }
}

extension Configure {
    static func cleanCache(cacheURL: URL) throws {
        let resetCommand = "git -C \(cacheURL.path) reset --hard --quiet HEAD"
        let resetResult = try ProcessCapture.run(
            tool: "git",
            arguments: ["-C", cacheURL.path, "reset", "--hard", "--quiet", "HEAD"]
        )
        guard resetResult.status == 0 else {
            throw RegenerateFailure.commandFailed(command: resetCommand, status: resetResult.status, output: resetResult.output)
        }

        let cleanCommand = "git -C \(cacheURL.path) clean -fdx"
        let cleanResult = try ProcessCapture.run(
            tool: "git",
            arguments: ["-C", cacheURL.path, "clean", "-fdx"]
        )
        guard cleanResult.status == 0 else {
            throw RegenerateFailure.commandFailed(command: cleanCommand, status: cleanResult.status, output: cleanResult.output)
        }
        if !cleanResult.output.isEmpty {
            consoleWrite(cleanResult.output, terminator: "")
        }
    }

    private static func stageGeneratedArtifacts(
        from cacheURL: URL,
        to stagingURL: URL,
        copyMap: [(upstream: String, sourcesPath: String)]
    ) throws {
        let fileManager = FileManager.default
        for (upstream, _) in copyMap {
            let src = cacheURL.appendingPathComponent(upstream)
            let dst = stagingURL.appendingPathComponent(upstream)
            try fileManager.createDirectory(
                at: dst.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            if fileManager.fileExists(atPath: dst.path) {
                try fileManager.removeItem(at: dst)
            }
            try fileManager.copyItem(at: src, to: dst)
        }
    }

    private static func copyGeneratedArtifacts(
        from sourceRoot: URL,
        to destinationRoot: URL,
        copyMap: [(upstream: String, sourcesPath: String)],
        pinYear: Int
    ) throws {
        for (upstream, sourcesPath) in copyMap {
            let src = sourceRoot.appendingPathComponent(upstream)
            let dst = destinationRoot.appendingPathComponent(sourcesPath)
            try CopyrightClamp.writeClampedCopyOfFile(at: src, to: dst, pinYear: pinYear)
        }
    }

    /// Build all configure-generated artifacts inside the upstream cache,
    /// stage the small generated set outside it, and restore the cache before
    /// vendir consumes it. This function deliberately performs no write under
    /// `Sources/`; callers complete it before starting the vendir mutation
    /// phase. The staging step is what keeps Makefile products vendir does not
    /// own from leaking through its broad upstream-source include patterns.
    static func buildGeneratedArtifacts(
        cacheURL: URL,
        stagingURL: URL,
        copyMap: [(upstream: String, sourcesPath: String)],
        sourceDateEpoch: Int
    ) throws {
        consoleWrite("[regen build 1/4] restoring cache (git reset + clean)")
        try cleanCache(cacheURL: cacheURL)

        let pinYear = Configure.utcYear(ofEpoch: sourceDateEpoch)
        let hostPath = ProcessInfo.processInfo.environment["PATH"]
            ?? "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"
        let generationEnvironment = Configure.generationEnvironment(
            sourceDateEpoch: sourceDateEpoch,
            pinYear: pinYear,
            path: hostPath
        )

        consoleWrite("[regen build 2/4] running ./Configure \(target) + \(flags.count) flags with pinned generation environment")
        // Invoke ./Configure directly via its `#!/usr/bin/env perl` shebang —
        // matches OpenSSL's documented invocation. ProcessCapture drains the
        // pipe while Configure runs so verbose output cannot deadlock it.
        let configureResult = try ProcessCapture.run(
            executableURL: cacheURL.appendingPathComponent("Configure"),
            arguments: [target] + flags,
            currentDirectoryURL: cacheURL,
            environment: generationEnvironment
        )
        guard configureResult.status == 0 else {
            throw RegenerateFailure.configureFailed(status: configureResult.status, output: configureResult.output)
        }

        consoleWrite("[regen build 3/4] make-ing \(copyMap.count) generated files (SOURCE_DATE_EPOCH=\(sourceDateEpoch), OSSL_COPYRIGHT_YEAR=\(pinYear), TZ=UTC)")
        let makeResult = try ProcessCapture.run(
            tool: "make",
            arguments: copyMap.map { $0.upstream },
            currentDirectoryURL: cacheURL,
            environment: generationEnvironment
        )
        guard makeResult.status == 0 else {
            throw RegenerateFailure.makeFailed(status: makeResult.status, output: makeResult.output)
        }

        consoleWrite("[regen build 4/4] staging \(copyMap.count) artifacts and restoring cache")
        try stageGeneratedArtifacts(from: cacheURL, to: stagingURL, copyMap: copyMap)
        try cleanCache(cacheURL: cacheURL)
    }

    /// Copy artifacts staged by `buildGeneratedArtifacts` into `Sources/`.
    /// The caller is responsible for rollback if this install step fails
    /// part-way through.
    static func installGeneratedArtifacts(
        repoRoot: URL,
        artifactsURL: URL,
        copyMap: [(upstream: String, sourcesPath: String)],
        pinYear: Int
    ) throws {
        consoleWrite("[regen install] copying \(copyMap.count) artifacts into Sources/ (copyright clamp year \(pinYear))")
        try copyGeneratedArtifacts(from: artifactsURL, to: repoRoot, copyMap: copyMap, pinYear: pinYear)
    }
}

#endif
