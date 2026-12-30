import Foundation
import Testing

@testable import VendirSyncLib

@Suite("Configure.upstreamPath")
struct UpstreamPathTests {
    @Test("rewrites public-headers prefix")
    func publicHeadersPrefix() {
        let result = Configure.upstreamPath(
            forPreserveEntry: "Sources/libcrypto/include/openssl/asn1.h"
        )
        #expect(result == "include/openssl/asn1.h")
    }

    @Test("rewrites internal-config prefix")
    func internalIncludePrefix() {
        let result = Configure.upstreamPath(
            forPreserveEntry: "Sources/libcrypto/internal_include/include/crypto/bn_conf.h"
        )
        #expect(result == "include/crypto/bn_conf.h")
    }

    @Test("rewrites crypto-source prefix")
    func cryptoSrcPrefix() {
        let result = Configure.upstreamPath(
            forPreserveEntry: "Sources/libcrypto/src/crypto/buildinf.h"
        )
        #expect(result == "crypto/buildinf.h")
    }

    @Test("rewrites doubled-providers prefix")
    func providersPrefix() {
        let result = Configure.upstreamPath(
            forPreserveEntry: "Sources/libcrypto/providers/providers/common/der/der_digests_gen.c"
        )
        #expect(result == "providers/common/der/der_digests_gen.c")
    }

    @Test(
        "returns nil for entries without an upstream mapping",
        arguments: [
            "Sources/libcrypto/include/Placeholder.h",
            "Sources/libcrypto/src/Placeholder.c",
            "Sources/libssl/include/Placeholder.h",
            "Sources/libssl/src/Placeholder.c",
            "Sources/OpenSSL/RSA.swift",
            "vendir.yml",
            ""
        ]
    )
    func nilForUnmappable(entry: String) {
        #expect(Configure.upstreamPath(forPreserveEntry: entry) == nil)
    }
}

@Suite("Configure.parsePreserveManifest")
struct ParsePreserveManifestTests {
    @Test("filters out comments and blanks, trims whitespace")
    func filtersCommentsAndBlanks() {
        let manifest = """
            # comment line
              # indented comment
            Sources/foo.h
              Sources/bar.c

            # another comment
            Sources/baz.inc
            """
        let parsed = Configure.parsePreserveManifest(manifest)
        #expect(parsed == [
            "Sources/foo.h",
            "Sources/bar.c",
            "Sources/baz.inc"
        ])
    }

    @Test("returns empty array for empty input")
    func emptyInput() {
        #expect(Configure.parsePreserveManifest("") == [])
    }

    @Test("returns empty array when only comments")
    func onlyComments() {
        let manifest = """
            # one
            # two
              # three
            """
        #expect(Configure.parsePreserveManifest(manifest) == [])
    }

    @Test("preserves the actual production manifest with all 245 entries")
    func parsesProductionManifest() throws {
        let manifestURL = repoRoot
            .appendingPathComponent("scripts/vendir-preserve.txt")
        let text = try String(contentsOf: manifestURL, encoding: .utf8)
        let parsed = Configure.parsePreserveManifest(text)
        #expect(parsed.count == 245)
        // First and last entries are stable anchors that detect ordering regressions.
        #expect(parsed.first == "Sources/libcrypto/include/openssl/asn1.h")
        #expect(parsed.last == "Sources/libssl/src/Placeholder.c")
    }
}

@Suite("Configure.generatedFileMap")
struct GeneratedFileMapTests {
    @Test("drops Placeholder paths and rewrites the rest")
    func dropsPlaceholders() {
        let manifest = """
            # configure-generated
            Sources/libcrypto/include/openssl/asn1.h
            Sources/libcrypto/src/crypto/buildinf.h
            # placeholders (no upstream mapping)
            Sources/libcrypto/include/Placeholder.h
            Sources/libssl/src/Placeholder.c
            """
        let map = Configure.generatedFileMap(manifestText: manifest)
        let upstreamPaths = map.map { $0.upstream }
        #expect(upstreamPaths == [
            "include/openssl/asn1.h",
            "crypto/buildinf.h"
        ])
    }

    @Test("production manifest does not bypass the vendir mlx exclusion")
    func productionManifestOmitsExcludedMlxArtifacts() throws {
        let manifestURL = repoRoot
            .appendingPathComponent("scripts/vendir-preserve.txt")
        let text = try String(contentsOf: manifestURL, encoding: .utf8)
        let map = Configure.generatedFileMap(manifestText: text)

        #expect(!map.contains { $0.upstream.hasPrefix("providers/implementations/kem/mlx_") })
    }

    @Test("production manifest yields 241 mappable entries (Placeholders excluded)")
    func productionManifestYields241() throws {
        let manifestURL = repoRoot
            .appendingPathComponent("scripts/vendir-preserve.txt")
        let text = try String(contentsOf: manifestURL, encoding: .utf8)
        let map = Configure.generatedFileMap(manifestText: text)
        #expect(map.count == 241)
        // Every output upstream path is non-empty and rooted at one of the
        // known upstream subtrees Configure produces into.
        for entry in map {
            #expect(!entry.upstream.isEmpty)
            let validRoot = entry.upstream.hasPrefix("include/")
                || entry.upstream.hasPrefix("crypto/")
                || entry.upstream.hasPrefix("providers/")
            #expect(validRoot, "\(entry.upstream) doesn't start with a known upstream subtree")
        }
    }
}

@Suite("Configure.restorePaths")
struct RestorePathsTests {
    static let manifest = """
        Sources/libcrypto/include/openssl/generated.h
        Sources/libcrypto/include/Placeholder.h
        Sources/libcrypto/src/crypto/buildinf.h
        Sources/libssl/src/Placeholder.c
        """

    @Test("default mode restores every manifest entry in order")
    func defaultModeRestoresEverything() {
        #expect(Configure.restorePaths(manifestText: Self.manifest, forRegeneration: false) == [
            "Sources/libcrypto/include/openssl/generated.h",
            "Sources/libcrypto/include/Placeholder.h",
            "Sources/libcrypto/src/crypto/buildinf.h",
            "Sources/libssl/src/Placeholder.c"
        ])
    }

    @Test("regenerate mode restores only entries without an upstream mapping")
    func regenerateModeRestoresOnlyProjectLocalEntries() {
        #expect(Configure.restorePaths(manifestText: Self.manifest, forRegeneration: true) == [
            "Sources/libcrypto/include/Placeholder.h",
            "Sources/libssl/src/Placeholder.c"
        ])
    }

    @Test("regenerate mode treats entries under mapped roots as generated artifacts")
    func regenerateModeUsesTheMappingPrefix() {
        let manifest = """
            Sources/libcrypto/include/openssl/ProjectLocal.h
            Sources/libcrypto/include/Placeholder.h
            """
        #expect(Configure.restorePaths(manifestText: manifest, forRegeneration: true) == [
            "Sources/libcrypto/include/Placeholder.h"
        ])
    }

    @Test("production manifest regenerates exactly the four Placeholder stubs")
    func productionManifestRegenerationSelection() throws {
        let manifestURL = repoRoot
            .appendingPathComponent("scripts/vendir-preserve.txt")
        let text = try String(contentsOf: manifestURL, encoding: .utf8)
        #expect(Configure.restorePaths(manifestText: text, forRegeneration: true) == [
            "Sources/libcrypto/include/Placeholder.h",
            "Sources/libcrypto/src/Placeholder.c",
            "Sources/libssl/include/Placeholder.h",
            "Sources/libssl/src/Placeholder.c"
        ])
        #expect(Configure.restorePaths(manifestText: text, forRegeneration: false).count == 245)
    }
}

@Suite("Configure.utcYear")
struct ConfigureUTCYearTests {
    @Test("UTC year changes exactly at the January 1 boundary")
    func utcYearBoundary() {
        #expect(Configure.utcYear(ofEpoch: 1_767_225_599) == 2025)
        #expect(Configure.utcYear(ofEpoch: 1_767_225_600) == 2026)
    }

    @Test("negative epochs use their UTC year rather than a host calendar year")
    func negativeEpoch() {
        #expect(Configure.utcYear(ofEpoch: -1) == 1969)
    }
}

@Suite("Configure.generationEnvironment")
struct GenerationEnvironmentTests {
    @Test("contains only deterministic generation inputs plus the host tool lookup path")
    func exactEnvironment() {
        let environment = Configure.generationEnvironment(
            sourceDateEpoch: 1_796_134_114,
            pinYear: 2026,
            path: "/test/bin:/usr/bin"
        )

        #expect(environment == [
            "LC_ALL": "C",
            "OSSL_COPYRIGHT_YEAR": "2026",
            "PATH": "/test/bin:/usr/bin",
            "SOURCE_DATE_EPOCH": "1796134114",
            "TZ": "UTC"
        ])
        #expect(environment["PERL5OPT"] == nil)
        #expect(environment["PERL5LIB"] == nil)
    }
}

@Suite("ManagedSourcesBackup")
struct ManagedSourcesBackupTests {
    @Test("restore reproduces the exact pre-mutation tree")
    func restoreExactTree() throws {
        let scratch = try makeTemporaryDirectory()
        defer { try? FileManager.default.removeItem(at: scratch) }
        let repo = scratch.appendingPathComponent("repo")
        let backupParent = scratch.appendingPathComponent("backups")

        try writeTestFile("old generated\n", at: repo, "Sources/libcrypto/include/openssl/generated.h")
        try writeTestFile("untracked\n", at: repo, "Sources/libcrypto/local.c")
        try writeTestFile("ssl\n", at: repo, "Sources/libssl/src/ssl/ssl_lib.c")

        let backup = try ManagedSourcesBackup(repoRoot: repo, backupParent: backupParent)
        try writeTestFile("mutated generated\n", at: repo, "Sources/libcrypto/include/openssl/generated.h")
        try FileManager.default.removeItem(at: repo.appendingPathComponent("Sources/libcrypto/local.c"))
        try writeTestFile("introduced\n", at: repo, "Sources/libcrypto/introduced.c")
        try writeTestFile("mutated ssl\n", at: repo, "Sources/libssl/src/ssl/ssl_lib.c")

        try backup.restore(repoRoot: repo)

        #expect(try String(contentsOf: repo.appendingPathComponent("Sources/libcrypto/include/openssl/generated.h")) == "old generated\n")
        #expect(try String(contentsOf: repo.appendingPathComponent("Sources/libcrypto/local.c")) == "untracked\n")
        #expect(try String(contentsOf: repo.appendingPathComponent("Sources/libssl/src/ssl/ssl_lib.c")) == "ssl\n")
        #expect(!FileManager.default.fileExists(atPath: repo.appendingPathComponent("Sources/libcrypto/introduced.c").path))
    }

    @Test("restore removes a managed root that was absent when the backup was taken")
    func restoreRemovesNewRoot() throws {
        let scratch = try makeTemporaryDirectory()
        defer { try? FileManager.default.removeItem(at: scratch) }
        let repo = scratch.appendingPathComponent("repo")
        let backupParent = scratch.appendingPathComponent("backups")

        try writeTestFile("crypto\n", at: repo, "Sources/libcrypto/src/crypto/cryptlib.c")
        let backup = try ManagedSourcesBackup(repoRoot: repo, backupParent: backupParent)
        try writeTestFile("ssl\n", at: repo, "Sources/libssl/src/ssl/ssl_lib.c")

        try backup.restore(repoRoot: repo)

        #expect(FileManager.default.fileExists(atPath: repo.appendingPathComponent("Sources/libcrypto/src/crypto/cryptlib.c").path))
        #expect(!FileManager.default.fileExists(atPath: repo.appendingPathComponent("Sources/libssl").path))
    }

    @Test("incomplete backup refuses restore before touching the live tree")
    func incompleteBackupDoesNotTouchLiveTree() throws {
        let scratch = try makeTemporaryDirectory()
        defer { try? FileManager.default.removeItem(at: scratch) }
        let repo = scratch.appendingPathComponent("repo")
        let backupParent = scratch.appendingPathComponent("backups")

        try writeTestFile("original\n", at: repo, "Sources/libcrypto/include/openssl/generated.h")
        let backup = try ManagedSourcesBackup(repoRoot: repo, backupParent: backupParent)
        try writeTestFile("mutated\n", at: repo, "Sources/libcrypto/include/openssl/generated.h")
        try FileManager.default.removeItem(at: backup.backupRoot.appendingPathComponent("Sources/libcrypto"))

        let error = try #require(throws: ManagedSourcesBackupError.self) {
            try backup.restore(repoRoot: repo)
        }

        #expect(error == .missingBackedUpRoot("Sources/libcrypto"))
        #expect(try String(contentsOf: repo.appendingPathComponent("Sources/libcrypto/include/openssl/generated.h")) == "mutated\n")
    }

    @Test("discard removes the backup tree")
    func discardRemovesBackup() throws {
        let scratch = try makeTemporaryDirectory()
        defer { try? FileManager.default.removeItem(at: scratch) }
        let repo = scratch.appendingPathComponent("repo")
        let backupParent = scratch.appendingPathComponent("backups")

        try writeTestFile("crypto\n", at: repo, "Sources/libcrypto/src/crypto/cryptlib.c")
        let backup = try ManagedSourcesBackup(repoRoot: repo, backupParent: backupParent)
        #expect(FileManager.default.fileExists(atPath: backup.backupRoot.path))

        try backup.discard()

        #expect(!FileManager.default.fileExists(atPath: backup.backupRoot.path))
    }

    @Test("restore error reports the retained backup location")
    func restoreErrorReportsBackupLocation() {
        let backupRoot = URL(fileURLWithPath: "/tmp/swift-openssl-backup-example")
        let error = ManagedSourcesRestoreError(
            backupRoot: backupRoot,
            underlyingError: WorkflowTestError.mutationFailed
        )

        #expect(error.description.contains("backup retained at /tmp/swift-openssl-backup-example"))
        #expect(error.description.contains("mutationFailed"))
    }
}

private enum WorkflowTestError: Error, Equatable {
    case buildFailed
    case prepareFailed
    case mutationFailed
    case rollbackFailed
}

@Suite("RegenerationWorkflow")
struct RegenerationWorkflowTests {
    @Test("successful run builds, prepares rollback, then mutates without rolling back")
    func successOrder() throws {
        var events: [String] = []
        let operations = RegenerationOperations(
            buildGeneratedArtifacts: { events.append("build") },
            prepareMutationRollback: { events.append("prepare") },
            syncSources: { events.append("sync") },
            restoreProjectLocalFiles: { events.append("restore") },
            installGeneratedArtifacts: { events.append("install") },
            rollbackMutatedSources: { events.append("rollback") }
        )

        try RegenerationWorkflow.run(operations: operations)

        #expect(events == ["build", "prepare", "sync", "restore", "install"])
    }

    @Test("build failure prevents rollback preparation and every source mutation")
    func buildFailurePreventsMutation() throws {
        var events: [String] = []
        let operations = RegenerationOperations(
            buildGeneratedArtifacts: {
                events.append("build")
                throw WorkflowTestError.buildFailed
            },
            prepareMutationRollback: { events.append("prepare") },
            syncSources: { events.append("sync") },
            restoreProjectLocalFiles: { events.append("restore") },
            installGeneratedArtifacts: { events.append("install") },
            rollbackMutatedSources: { events.append("rollback") }
        )

        let error = try #require(throws: WorkflowTestError.self) {
            try RegenerationWorkflow.run(operations: operations)
        }

        #expect(error == .buildFailed)
        #expect(events == ["build"])
    }

    @Test("rollback-preparation failure prevents every source mutation")
    func prepareFailurePreventsMutation() throws {
        var events: [String] = []
        let operations = RegenerationOperations(
            buildGeneratedArtifacts: { events.append("build") },
            prepareMutationRollback: {
                events.append("prepare")
                throw WorkflowTestError.prepareFailed
            },
            syncSources: { events.append("sync") },
            restoreProjectLocalFiles: { events.append("restore") },
            installGeneratedArtifacts: { events.append("install") },
            rollbackMutatedSources: { events.append("rollback") }
        )

        let error = try #require(throws: WorkflowTestError.self) {
            try RegenerationWorkflow.run(operations: operations)
        }

        #expect(error == .prepareFailed)
        #expect(events == ["build", "prepare"])
    }

    @Test("mutation failure runs rollback after the attempted mutation")
    func mutationFailureRollsBack() throws {
        var events: [String] = []
        let operations = RegenerationOperations(
            buildGeneratedArtifacts: { events.append("build") },
            prepareMutationRollback: { events.append("prepare") },
            syncSources: { events.append("sync") },
            restoreProjectLocalFiles: { events.append("restore") },
            installGeneratedArtifacts: {
                events.append("install")
                throw WorkflowTestError.mutationFailed
            },
            rollbackMutatedSources: { events.append("rollback") }
        )

        let error = try #require(throws: WorkflowTestError.self) {
            try RegenerationWorkflow.run(operations: operations)
        }

        #expect(error == .mutationFailed)
        #expect(events == ["build", "prepare", "sync", "restore", "install", "rollback"])
    }

    @Test("rollback failure reports both the mutation and rollback errors")
    func rollbackFailureThrowsCombinedError() throws {
        var events: [String] = []
        let operations = RegenerationOperations(
            buildGeneratedArtifacts: { events.append("build") },
            prepareMutationRollback: { events.append("prepare") },
            syncSources: { events.append("sync") },
            restoreProjectLocalFiles: { events.append("restore") },
            installGeneratedArtifacts: {
                events.append("install")
                throw WorkflowTestError.mutationFailed
            },
            rollbackMutatedSources: {
                events.append("rollback")
                throw WorkflowTestError.rollbackFailed
            }
        )

        let error = try #require(throws: RegenerationWorkflowError.self) {
            try RegenerationWorkflow.run(operations: operations)
        }

        guard case let .rollbackFailed(original, rollback) = error else {
            Issue.record("expected rollbackFailed, got \(String(describing: error))")
            return
        }
        #expect((original as? WorkflowTestError) == .mutationFailed)
        #expect((rollback as? WorkflowTestError) == .rollbackFailed)
        #expect(events == ["build", "prepare", "sync", "restore", "install", "rollback"])
    }
}

#if os(macOS) || os(Linux)

@Suite("ProcessCapture")
struct ProcessCaptureTests {
    @Test("large child output is drained before waiting for exit")
    func largeOutputDoesNotDeadlock() throws {
        let result = try ProcessCapture.run(
            tool: "awk",
            arguments: ["BEGIN { for (i = 0; i < 200000; i++) printf \"x\"; exit 3 }"]
        )

        #expect(result.status == 3)
        #expect(result.output.count == 200_000)
    }
}

#endif

@Suite("Configure.flags")
struct ConfigureFlagsTests {
    @Test("flag list is non-empty and uses no-* convention")
    func wellFormed() {
        #expect(!Configure.flags.isEmpty)
        for flag in Configure.flags {
            #expect(flag.hasPrefix("no-"), "flag '\(flag)' should follow no-* convention")
        }
    }

    @Test("flag list has no duplicates")
    func noDuplicates() {
        #expect(Configure.flags.count == Set(Configure.flags).count)
    }
}

// MARK: - Helpers

/// Locate the repo root by walking up from the current source file's directory
/// looking for the `vendir.yml` marker. Lets tests reference real fixtures
/// (like `scripts/vendir-preserve.txt`) by repo-relative path regardless of
/// where `swift test` is invoked from.
private let repoRoot: URL = {
    var dir = URL(fileURLWithPath: #filePath)
    while !FileManager.default.fileExists(atPath: dir.appendingPathComponent("vendir.yml").path) {
        let parent = dir.deletingLastPathComponent()
        if parent.path == dir.path {
            fatalError("vendir.yml not found walking up from \(#filePath)")
        }
        dir = parent
    }
    return dir
}()

private func makeTemporaryDirectory() throws -> URL {
    let url = FileManager.default.temporaryDirectory
        .appendingPathComponent("VendirSyncLibTests-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

private func writeTestFile(_ text: String, at repo: URL, _ relativePath: String) throws {
    let url = repo.appendingPathComponent(relativePath)
    try FileManager.default.createDirectory(
        at: url.deletingLastPathComponent(),
        withIntermediateDirectories: true
    )
    try Data(text.utf8).write(to: url)
}
