// PreSync — maintains `.vendir-cache/openssl/` as a single pristine shallow
// clone at the upstream ref pinned in `scripts/vendir-upstream.json`, then
// verifies that the fetched commit sha and both commit timestamp
// representations match that file exactly.
// Reuse is accepted only when the cache's sha matches the recorded pin for an
// otherwise unchanged ref; the filesystem is reset before vendir consumes it
// because vendir copies working-tree bytes rather than git objects. A fetched
// commit or timestamp that differs from the recorded pin is a hard failure:
// the pin is reviewable input, never something the fetch layer rewrites.
//
// Why this exists: vendir's native `git:` source clones once per `contents`
// entry. With five contents pointing at the same upstream, that's five clones
// of OpenSSL — empirically >10 minutes per clone for swift-openssl. By
// pre-populating a single cache and using `directory:` source in vendir.yml,
// we pay the network cost once per ref bump.
//
// Trade-off: vendir.lock.yml records local paths (not upstream shas) when the
// source type is `directory:`. The `UpstreamConfig` schema in VendirSyncLib
// is the sidecar that recovers that provenance.

import Foundation

#if os(macOS) || os(Linux)

import VendirSyncLib

enum PreSync {
    static func run(repoRoot: URL) throws {
        let configURL = repoRoot.appendingPathComponent("scripts/vendir-upstream.json")
        let cacheURL = repoRoot.appendingPathComponent(".vendir-cache/openssl")

        let configData = try Data(contentsOf: configURL)
        let config = try JSONDecoder().decode(UpstreamConfig.self, from: configData)

        let fileManager = FileManager.default
        let cacheGitDir = cacheURL.appendingPathComponent(".git")

        let needsClone: Bool
        if !fileManager.fileExists(atPath: cacheGitDir.path) {
            needsClone = true
        } else {
            let (status, output) = try runProcess(
                "git",
                ["-C", cacheURL.path, "describe", "--tags", "--exact-match", "HEAD"],
                capture: true
            )
            let currentTag = output.trimmingCharacters(in: .whitespacesAndNewlines)
            if status != 0 || currentTag != config.ref {
                needsClone = true
            } else {
                let (headStatus, headOutput) = try runProcess(
                    "git",
                    ["-C", cacheURL.path, "rev-parse", "HEAD"],
                    capture: true
                )
                let cacheSHA = headOutput.trimmingCharacters(in: .whitespacesAndNewlines)
                if headStatus != 0 {
                    needsClone = true
                } else if let recordedSHA = config.sha, recordedSHA != cacheSHA {
                    consoleWrite("[1/3] PreSync: cache sha differs from the recorded pin; re-cloning")
                    needsClone = true
                } else {
                    needsClone = false
                }
            }
        }

        if needsClone {
            consoleWrite("[1/3] PreSync: cloning \(config.url) @ \(config.ref) → \(cacheURL.path)")
            try? fileManager.removeItem(at: cacheURL)
            try fileManager.createDirectory(
                at: cacheURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try mustRun("git", [
                "clone",
                "--depth", "1",
                "--branch", config.ref,
                config.url,
                cacheURL.path
            ])
        } else {
            consoleWrite("[1/3] PreSync: cache already at \(config.ref), skipping fetch")
        }

        // The cache is tool-owned and must be a pristine checkout before
        // vendir copies it: vendir consumes the filesystem, not git objects,
        // so tracked modifications or generated files left behind by a failed
        // regeneration would otherwise leak into Sources/.
        try mustRun("git", ["-C", cacheURL.path, "reset", "--hard", "--quiet", "HEAD"])
        try mustRun("git", ["-C", cacheURL.path, "clean", "-fdx"])

        let (revStatus, revOutput) = try runProcess(
            "git",
            ["-C", cacheURL.path, "rev-parse", "HEAD"],
            capture: true
        )
        guard revStatus == 0 else {
            FileHandle.standardError.write(Data("PreSync: rev-parse failed: \(revOutput)\n".utf8))
            exit(revStatus)
        }
        let newSha = revOutput.trimmingCharacters(in: .whitespacesAndNewlines)

        let (tsStatus, tsOutput) = try runProcess(
            "git",
            ["-C", cacheURL.path, "show", "-s", "--format=%ct", "HEAD"],
            capture: true
        )
        guard tsStatus == 0 else {
            FileHandle.standardError.write(Data("PreSync: failed to read commit timestamp: \(tsOutput)\n".utf8))
            exit(tsStatus)
        }
        let trimmedTs = tsOutput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let newEpoch = Int(trimmedTs) else {
            FileHandle.standardError.write(Data("PreSync: could not parse commit epoch: \(trimmedTs)\n".utf8))
            exit(1)
        }
        let validationFailures = config.pinValidationFailures(
            fetchedSHA: newSha,
            fetchedCommitEpoch: newEpoch
        )
        if !validationFailures.isEmpty {
            let details = validationFailures
                .map { "  \($0.description)" }
                .joined(separator: "\n")
            FileHandle.standardError.write(Data("""
                PreSync: fetched upstream commit does not match scripts/vendir-upstream.json.
                \(details)
                Refusing to rewrite the pin; update scripts/vendir-upstream.json in a reviewed change.
                Cross-check the immutable tag before cloning with:
                  git ls-remote \(config.url) 'refs/tags/\(config.ref)^{}'
                Resolve reviewed evidence in the upstream clone with:
                  git rev-parse HEAD
                  TZ=UTC git show -s --format=%cd --date=format-local:'%Y-%m-%dT%H:%M:%SZ' HEAD
                  git show -s --format=%ct HEAD
                The pin ref must be an immutable tag, not a moving branch.

                """.utf8))
            exit(1)
        }
    }
}

#endif
