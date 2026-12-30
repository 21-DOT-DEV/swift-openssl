// VendirSync — orchestrates upstream prefetch + `vendir sync` + preserved-file
// restoration. Replaces the swift-plugin-subtree workflow.
//
// Default mode (`swift run VendirSync`):
//   1. PreSync clones (or refreshes) `.vendir-cache/openssl/` to the ref pinned
//      in `scripts/vendir-upstream.json`, rejects reuse when the cached sha
//      no longer matches the recorded pin, restores the tool-owned cache to a
//      pristine checkout, then verifies that the fetched upstream sha and both
//      commit timestamp representations match that file exactly. The cache is
//      the single shallow clone reused by every `vendir.yml` `directory:` source.
//   2. `vendir sync` reads `vendir.yml` and copies filtered subsets of the
//      cache into Sources/. Before this mutation begins, the vendored source
//      roots are copied to a temporary backup so a failed mutation can be
//      reversed exactly.
//   3. Restore re-applies project-local paths in `scripts/vendir-preserve.txt`
//      from git HEAD into the working tree only. In default mode it also
//      restores configure-generated artifacts; in regenerate mode those are
//      omitted because they are rebuilt below and newly added ones do not
//      exist in HEAD yet.
//   4. Drift check: compare current upstream sha against the
//      `lastRegenSha` recorded in `scripts/vendir-upstream.json`. If they
//      differ, error with "run --regenerate". Leverages git's tree hashing
//      — any commit-level change is sha-detectable; no parallel snapshot
//      needed.
//
// Regenerate mode (`swift run VendirSync --regenerate`):
//   1. PreSync as in default mode.
//   2. Build the configure-generated artifacts inside the cache, stage that
//      small artifact set outside it, and restore the cache before any
//      operation mutates Sources/. Configure or make failure therefore leaves
//      the working tree as it was, and vendir later consumes only pristine
//      upstream files rather than Makefile byproducts.
//   3. Snapshot the vendored source roots outside the repository, then run
//      `vendir sync`, restore project-local entries, and copy the staged
//      artifacts into Sources/. Failure during that mutation phase restores
//      the exact pre-mutation source roots from the snapshot. If rollback
//      itself fails, the snapshot is retained and its path is reported.
//   4. Update `scripts/vendir-upstream.json`'s `lastRegenSha` to current
//      upstream sha.
//
// Dev-only target — gated out of tagged releases so consumers don't pay for
// it. See Package.swift's `Target.developmentTargets`.
//
// `Process` (used throughout this target) is unavailable on iOS / tvOS /
// watchOS / visionOS. The `#if os(macOS) || os(Linux)` gate below makes
// non-supported platforms see a stub-only `main.swift` so xcodebuild's
// multi-platform builds (apple-builds.yml) don't fail compilation. The
// supported-platform code is unchanged.

import Foundation

#if os(macOS) || os(Linux)

import VendirSyncLib

struct CommandFailure: Error, CustomStringConvertible {
    let tool: String
    let arguments: [String]
    let status: Int32

    var description: String {
        "`\(tool) \(arguments.joined(separator: " "))` exited \(status)"
    }
}

enum ConfigurationFailure: Error, CustomStringConvertible {
    case missingCommittedAtEpoch
    case missingSHA

    var description: String {
        switch self {
        case .missingCommittedAtEpoch:
            "scripts/vendir-upstream.json missing committedAtEpoch "
                + "(add the reviewed epoch from `git show -s --format=%ct HEAD`; the pin ref must be immutable)"
        case .missingSHA:
            "scripts/vendir-upstream.json missing sha "
                + "(add the reviewed sha from `git rev-parse HEAD`; the pin ref must be immutable)"
        }
    }
}

enum RollbackFailure: Error, CustomStringConvertible {
    case missingBackup

    var description: String {
        switch self {
        case .missingBackup:
            "mutation rollback requested before its backup was prepared"
        }
    }
}

struct RegenerationContext {
    var upstream: UpstreamConfig
    var currentSHA: String
    var sourceDateEpoch: Int
    var pinYear: Int
    var copyMap: [(upstream: String, sourcesPath: String)]
}

let repoRoot: URL = {
    var dir = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
    while !FileManager.default.fileExists(atPath: dir.appendingPathComponent("vendir.yml").path) {
        let parent = dir.deletingLastPathComponent()
        if parent.path == dir.path {
            FileHandle.standardError.write(Data("VendirSync: vendir.yml not found in current working tree\n".utf8))
            exit(1)
        }
        dir = parent
    }
    return dir
}()

func consoleWrite(_ text: String, terminator: String = "\n") {
    FileHandle.standardOutput.write(Data((text + terminator).utf8))
}

func runProcess(_ tool: String, _ args: [String], capture: Bool = false, cwd: URL? = nil) throws -> (status: Int32, output: String) {
    if capture {
        let result = try ProcessCapture.run(tool: tool, arguments: args, currentDirectoryURL: cwd)
        return (result.status, result.output)
    }

    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = [tool] + args
    if let cwd { process.currentDirectoryURL = cwd }
    try process.run()
    process.waitUntilExit()
    return (process.terminationStatus, "")
}

@discardableResult
func mustRun(_ tool: String, _ args: [String], cwd: URL? = nil) throws -> Int32 {
    let (status, _) = try runProcess(tool, args, capture: false, cwd: cwd)
    guard status == 0 else {
        throw CommandFailure(tool: tool, arguments: args, status: status)
    }
    return status
}

func runVendirSync() throws {
    consoleWrite("[2/3] vendir sync")
    try mustRun("vendir", ["sync"], cwd: repoRoot)
}

func discardMutationBackup(_ backup: ManagedSourcesBackup?) {
    guard let backup else { return }
    do {
        try backup.discard()
    } catch {
        FileHandle.standardError.write(Data(
            "VendirSync warning: unable to remove temporary backup \(backup.backupRoot.path): \(error)\n".utf8
        ))
    }
}

func discardGeneratedArtifactsStaging(_ stagingURL: URL) {
    guard FileManager.default.fileExists(atPath: stagingURL.path) else { return }
    do {
        try FileManager.default.removeItem(at: stagingURL)
    } catch {
        FileHandle.standardError.write(Data(
            "VendirSync warning: unable to remove generated-artifact staging \(stagingURL.path): \(error)\n".utf8
        ))
    }
}

func errorRetainsMutationBackup(_ error: any Error) -> Bool {
    guard case let RegenerationWorkflowError.rollbackFailed(_, rollbackError) = error else { return false }
    return rollbackError is ManagedSourcesRestoreError
}

func restorePreservedFiles(forRegeneration: Bool) throws {
    let manifestURL = repoRoot.appendingPathComponent("scripts/vendir-preserve.txt")
    let manifestText = try String(contentsOf: manifestURL, encoding: .utf8)
    let paths = Configure.restorePaths(manifestText: manifestText, forRegeneration: forRegeneration)

    guard !paths.isEmpty else {
        consoleWrite("[3/3] restore: manifest empty, skipping")
        return
    }
    consoleWrite("[3/3] restore: \(paths.count) preserved path(s) from scripts/vendir-preserve.txt")
    try mustRun("git", ["restore", "--source=HEAD", "--worktree", "--"] + paths, cwd: repoRoot)
}

/// Compare the current upstream sha against the sha at last `--regenerate`.
/// Errors if they differ, prompting the maintainer to run `--regenerate`.
/// Leverages git's tree hashing — no parallel hash snapshot needed.
func checkRegenerationDrift() throws {
    let configURL = repoRoot.appendingPathComponent("scripts/vendir-upstream.json")
    let configData = try Data(contentsOf: configURL)
    let upstream = try JSONDecoder().decode(UpstreamConfig.self, from: configData)

    switch upstream.driftState {
    case .noBaseline:
        consoleWrite("[4/4] drift check: no lastRegenSha recorded, skipping (run --regenerate to set)")
    case .match:
        consoleWrite("[4/4] drift check: upstream sha matches last regenerate")
    case .drifted(let currentSha, let lastRegenSha):
        FileHandle.standardError.write(Data("""
            VendirSync: upstream sha differs from the last regenerate.
              current sha:        \(currentSha)
              last regenerate at: \(lastRegenSha)
            Run `swift run VendirSync --regenerate` to refresh configure-generated artifacts.

            """.utf8))
        exit(1)
    }
}

func loadRegenerationContext() throws -> RegenerationContext {
    let configURL = repoRoot.appendingPathComponent("scripts/vendir-upstream.json")
    let manifestURL = repoRoot.appendingPathComponent("scripts/vendir-preserve.txt")

    let configData = try Data(contentsOf: configURL)
    let upstream = try JSONDecoder().decode(UpstreamConfig.self, from: configData)
    guard let epoch = upstream.committedAtEpoch else {
        throw ConfigurationFailure.missingCommittedAtEpoch
    }
    guard let currentSHA = upstream.sha else {
        throw ConfigurationFailure.missingSHA
    }
    let manifestText = try String(contentsOf: manifestURL, encoding: .utf8)

    return RegenerationContext(
        upstream: upstream,
        currentSHA: currentSHA,
        sourceDateEpoch: epoch,
        pinYear: Configure.utcYear(ofEpoch: epoch),
        copyMap: Configure.generatedFileMap(manifestText: manifestText)
    )
}

func recordLastRegeneration(upstream initialUpstream: UpstreamConfig, currentSHA: String) throws {
    var upstream = initialUpstream
    upstream.lastRegenSha = currentSHA
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    let json = try encoder.encode(upstream) + Data("\n".utf8)
    try json.write(to: repoRoot.appendingPathComponent("scripts/vendir-upstream.json"), options: [.atomic])
    consoleWrite("regenerate: recorded lastRegenSha=\(currentSHA) in scripts/vendir-upstream.json")
}

let regenerateRequested = CommandLine.arguments.contains("--regenerate")

do {
    try PreSync.run(repoRoot: repoRoot)
    if regenerateRequested {
        let cacheURL = repoRoot.appendingPathComponent(".vendir-cache/openssl")
        let artifactsStagingURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("swift-openssl-vendir-generated-\(UUID().uuidString)", isDirectory: true)
        let context = try loadRegenerationContext()
        var mutationBackup: ManagedSourcesBackup?
        let operations = RegenerationOperations(
            buildGeneratedArtifacts: {
                try Configure.buildGeneratedArtifacts(
                    cacheURL: cacheURL,
                    stagingURL: artifactsStagingURL,
                    copyMap: context.copyMap,
                    sourceDateEpoch: context.sourceDateEpoch
                )
            },
            prepareMutationRollback: {
                mutationBackup = try ManagedSourcesBackup(repoRoot: repoRoot)
            },
            syncSources: {
                try runVendirSync()
            },
            restoreProjectLocalFiles: {
                try restorePreservedFiles(forRegeneration: true)
            },
            installGeneratedArtifacts: {
                try Configure.installGeneratedArtifacts(
                    repoRoot: repoRoot,
                    artifactsURL: artifactsStagingURL,
                    copyMap: context.copyMap,
                    pinYear: context.pinYear
                )
            },
            rollbackMutatedSources: {
                guard let mutationBackup else { throw RollbackFailure.missingBackup }
                consoleWrite("rollback: restoring vendored source roots")
                do {
                    try mutationBackup.restore(repoRoot: repoRoot)
                    consoleWrite("rollback: restored vendored source roots")
                } catch {
                    throw ManagedSourcesRestoreError(backupRoot: mutationBackup.backupRoot, underlyingError: error)
                }
            }
        )
        do {
            try RegenerationWorkflow.run(operations: operations)
            try recordLastRegeneration(upstream: context.upstream, currentSHA: context.currentSHA)
            discardGeneratedArtifactsStaging(artifactsStagingURL)
            discardMutationBackup(mutationBackup)
        } catch {
            discardGeneratedArtifactsStaging(artifactsStagingURL)
            if !errorRetainsMutationBackup(error) { discardMutationBackup(mutationBackup) }
            throw error
        }
        consoleWrite("VendirSync: done (regenerated)")
    } else {
        let mutationBackup = try ManagedSourcesBackup(repoRoot: repoRoot)
        do {
            try runVendirSync()
            try restorePreservedFiles(forRegeneration: false)
        } catch {
            do {
                consoleWrite("rollback: restoring vendored source roots")
                try mutationBackup.restore(repoRoot: repoRoot)
                consoleWrite("rollback: restored vendored source roots")
            } catch let rollbackError {
                let wrappedRollbackError = ManagedSourcesRestoreError(
                    backupRoot: mutationBackup.backupRoot,
                    underlyingError: rollbackError
                )
                throw RegenerationWorkflowError.rollbackFailed(original: error, rollback: wrappedRollbackError)
            }
            discardMutationBackup(mutationBackup)
            throw error
        }
        discardMutationBackup(mutationBackup)
        try checkRegenerationDrift()
        consoleWrite("VendirSync: done")
    }
} catch {
    FileHandle.standardError.write(Data("VendirSync failed: \(error)\n".utf8))
    exit(1)
}

#else

// Stub for unsupported platforms (iOS / tvOS / watchOS / visionOS).
// Process is unavailable; this binary cannot run here. The stub ensures
// xcodebuild can compile the target as part of multi-platform package
// builds without breaking.
FileHandle.standardError.write(Data("VendirSync requires macOS or Linux\n".utf8))
exit(1)

#endif
