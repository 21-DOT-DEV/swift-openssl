// ClosureScanInventoryTests — the inventory and exclusion halves of the
// scan against fixture trees: the compiled-target enumeration the
// copying-roots redesign depends on, the collision and fail-closed
// refusals, and the compile-exclusion subtraction read from real
// package manifests.

import Foundation
import Testing

@testable import VendirSyncLib

@Suite("ClosureScan.vendoredInventory — fixture trees")
struct VendoredInventoryTests {
    static func makeRepoRoot() throws -> URL {
        try GitTestFixtures.makeScratch()
    }

    static func plant(_ repoRoot: URL, _ relativePath: String) throws {
        let url = repoRoot.appendingPathComponent(relativePath)
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data("/* fixture */\n".utf8).write(to: url)
    }

    @Test("every .c beneath the compiled target trees is enumerated by its vendored path")
    func wholeTreeEnumeration() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")
        try Self.plant(repoRoot, "Sources/libcrypto/providers/providers/common/foo.c")
        try Self.plant(repoRoot, "Sources/libcrypto/include/openssl/inc.c")
        try Self.plant(repoRoot, "Sources/libcrypto/internal_include/include/crypto/int.c")
        try Self.plant(repoRoot, "Sources/libssl/src/ssl/ssl_lib.c")

        let inventory = try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        #expect(inventory == [
            "Sources/libcrypto/src/crypto/aes.c",
            "Sources/libcrypto/providers/providers/common/foo.c",
            "Sources/libcrypto/include/openssl/inc.c",
            "Sources/libcrypto/internal_include/include/crypto/int.c",
            "Sources/libssl/src/ssl/ssl_lib.c",
        ])
    }

    @Test("the handwritten stubs are exempted by exact name")
    func stubExemption() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/Placeholder.c")
        try Self.plant(repoRoot, "Sources/libssl/src/Placeholder.c")
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")

        let inventory = try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        #expect(inventory == ["Sources/libcrypto/src/crypto/aes.c"])
    }

    @Test("content beneath no copying root is enumerated plainly — keying decides visibility, never enumeration")
    func anomalousContentEnumerated() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        // Both compiled target trees must exist — a missing root is now a
        // refusal by design, so the anomaly fixture plants an ordinary
        // libcrypto file alongside the anomalous one.
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")
        try Self.plant(repoRoot, "Sources/libssl/include/evil.c")

        let inventory = try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        #expect(inventory == [
            "Sources/libcrypto/src/crypto/aes.c",
            "Sources/libssl/include/evil.c",
        ])
    }

    @Test("two distinct files mapping to one upstream key refuse rather than merge")
    func collisionRefuses() throws {
        // The collision shape the tightened table still admits: both
        // include-tree rewrites target the upstream `include/` namespace,
        // so a copying-filter widening that lands the same upstream file
        // in both roots keys them identically — the ambiguity the scan
        // must never silently resolve.
        #expect(throws: ClosureScan.Failure.self) {
            _ = try ClosureScan.upstreamKeys(forVendoredPaths: [
                "Sources/libcrypto/include/openssl/x.c",
                "Sources/libcrypto/internal_include/include/openssl/x.c",
            ])
        }
    }

    @Test("a wrong-root spelling never keys as the canonical closure member")
    func wrongRootNeverAliases() throws {
        // The relocation attack the tightened table exists to defeat:
        // `Sources/libssl/src/` canonically carries `ssl/**` only, so a
        // crypto source planted there is not upstream content however
        // much the spelling resembles it. Keying it `crypto/aes_core.c`
        // would alias it onto the canonical closure member — invisible
        // exactly when the canonical copy is deleted in the same change,
        // the collision refusal firing only while both exist. Every
        // wrong-namespace spelling beneath every root keys by its
        // vendored path instead: always positive, never hidden.
        let keys = try ClosureScan.upstreamKeys(forVendoredPaths: [
            "Sources/libssl/src/crypto/aes_core.c",
            "Sources/libcrypto/src/ssl/tls13.c",
            "Sources/libcrypto/providers/crypto/x.c",
            "Sources/libcrypto/internal_include/crypto/y.c",
        ])
        #expect(keys == [
            "Sources/libssl/src/crypto/aes_core.c",
            "Sources/libcrypto/src/ssl/tls13.c",
            "Sources/libcrypto/providers/crypto/x.c",
            "Sources/libcrypto/internal_include/crypto/y.c",
        ])
    }

    @Test("a relocation between target trees changes the keyed set even with no canonical twin")
    func relocationSurfaces() throws {
        // The delete-and-replant sequence end to end in key space: the
        // canonical copy removed from libcrypto and the same upstream
        // filename planted under libssl. No collision exists to fire —
        // the canonical twin is gone — so the replant's visibility rests
        // entirely on the wrong-root spelling keying vendored, which the
        // ledger comparison then surfaces as an unexpected positive.
        let keys = try ClosureScan.upstreamKeys(forVendoredPaths: [
            "Sources/libssl/src/crypto/aes/aes_core.c",
        ])
        #expect(keys == ["Sources/libssl/src/crypto/aes/aes_core.c"])
        // And the proof no aliasing occurred: the closure member the
        // canonical file would have keyed as is absent from the set.
        #expect(!keys.contains("crypto/aes/aes_core.c"))
    }

    @Test("keying maps copying-root content upstream-relative and anomalous content by its vendored spelling")
    func keyingBehavior() throws {
        let keys = try ClosureScan.upstreamKeys(forVendoredPaths: [
            "Sources/libcrypto/src/crypto/aes.c",
            "Sources/libcrypto/include/openssl/inc.c",
            "Sources/libssl/include/evil.c",
        ])
        #expect(keys == [
            "crypto/aes.c",
            "include/openssl/inc.c",
            "Sources/libssl/include/evil.c",
        ])
    }

    @Test("a non-canonical spelling never keys like the canonical file — the aliasing the generic strip allowed")
    func nonCanonicalNeverAliases() throws {
        // `Sources/libcrypto/crypto/dead.c` lacks the `src/` component of
        // the real copying root. Under the retired generic strip it keyed
        // exactly like the canonical `crypto/dead.c`, letting a moved or
        // widened copy hide inside the closure's key space. Now it keys
        // by its vendored spelling — never in the closure, always
        // positive.
        let keys = try ClosureScan.upstreamKeys(forVendoredPaths: [
            "Sources/libcrypto/crypto/dead.c",
        ])
        #expect(keys == ["Sources/libcrypto/crypto/dead.c"])
    }

    @Test("a missing target tree refuses rather than silently halving the inventory")
    func missingRootRefuses() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        // Only libcrypto exists — the libssl half cannot enumerate.
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        }
        guard case .rootNotEnumerable(let root) = failure else {
            Issue.record("expected rootNotEnumerable, got \(failure)")
            return
        }
        #expect(root == "Sources/libssl")
    }

    @Test(
        "an unreadable inventory root refuses rather than scanning as empty",
        .enabled(if: geteuid() != 0, "root bypasses permission bits — the refusal shape is unmeasurable")
    )
    func unreadableRootRefuses() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")
        try Self.plant(repoRoot, "Sources/libssl/src/ssl/ssl_lib.c")
        // The measured shape the plain enumerator hid: an unreadable
        // directory answers a non-nil enumeration yielding nothing, so
        // without the error-reporting walk the scan silently loses half
        // the inventory. Permission bits do not constrain root, so the
        // case only exists for unprivileged test users.
        let libssl = repoRoot.appendingPathComponent("Sources/libssl")
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: libssl.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: libssl.path) }

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        }
        guard case .rootNotEnumerable = failure else {
            Issue.record("expected rootNotEnumerable, got \(failure)")
            return
        }
    }

    @Test(
        "an unreadable subdirectory mid-walk refuses rather than silently narrowing the inventory",
        .enabled(if: geteuid() != 0, "root bypasses permission bits — the refusal shape is unmeasurable")
    )
    func unreadableSubdirectoryRefuses() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/nested/inner.c")
        try Self.plant(repoRoot, "Sources/libssl/src/ssl/ssl_lib.c")
        // The root itself is readable but a subdirectory is not: the
        // silent-halving shape one level down, which the error-reporting
        // walk exists to catch.
        let nested = repoRoot.appendingPathComponent("Sources/libcrypto/src/crypto/nested")
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: nested.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: nested.path) }

        #expect(throws: ClosureScan.Failure.self) {
            try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        }
    }

    @Test("a compilable non-.c source beneath the trees is inventory content — assembly cannot hide")
    func compilableNonCEnumerated() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/hidden.S")
        try Self.plant(repoRoot, "Sources/libssl/src/ssl/ssl_lib.c")
        // The .S file is compilable by SwiftPM exactly like the .c files,
        // so the inventory must carry it; keyed upstream-relative it can
        // never match the .c-only closure — always positive, never
        // invisible.
        let inventory = try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        #expect(inventory.contains("Sources/libcrypto/src/crypto/hidden.S"))
        let keys = try ClosureScan.upstreamKeys(forVendoredPaths: inventory)
        #expect(keys.contains("crypto/hidden.S"))
    }

    @Test("a symlink beneath the trees refuses — the walk cannot account for what it cannot see")
    func symlinkRefuses() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")
        try Self.plant(repoRoot, "Sources/libssl/src/ssl/ssl_lib.c")
        // A symlinked directory whose contents the enumeration never
        // descends — the escape shape the scan must refuse rather than
        // half-answer.
        let outside = repoRoot.appendingPathComponent("outside")
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
        try Data("x".utf8).write(to: outside.appendingPathComponent("smuggled.c"))
        try FileManager.default.createSymbolicLink(
            at: repoRoot.appendingPathComponent("Sources/libcrypto/src/crypto/linked"),
            withDestinationURL: outside
        )

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        }
        guard case .symlinkedTreeEntry = failure else {
            Issue.record("expected symlinkedTreeEntry, got \(failure)")
            return
        }
    }

    @Test("a fifo beneath the trees refuses — neither directory nor regular file is content the inventory can account for")
    func fifoRefuses() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")
        try Self.plant(repoRoot, "Sources/libssl/src/ssl/ssl_lib.c")
        let fifoPath = repoRoot.appendingPathComponent("Sources/libcrypto/src/crypto/pipe.c").path
        #expect(mkfifo(fifoPath, 0o644) == 0)

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        }
        guard case .nonRegularTreeEntry = failure else {
            Issue.record("expected nonRegularTreeEntry, got \(failure)")
            return
        }
    }

    @Test("a symlinked inventory root refuses — existence checks and realpath would launder it")
    func symlinkedRootRefuses() throws {
        let repoRoot = try Self.makeRepoRoot()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/aes.c")
        // The root-level escape: `Sources/libssl` itself a symlink.
        // `fileExists(atPath:isDirectory:)` follows the link and answers
        // true, and `realpath` resolves the whole spelling — so without
        // the lstat the walk would inventory wherever the link points
        // while the per-entry refusal beneath stays blind, every entry
        // inside a regular file in a regular directory.
        let impostor = repoRoot.appendingPathComponent("impostor-tree")
        try FileManager.default.createDirectory(at: impostor, withIntermediateDirectories: true)
        try Data("/* fixture */\n".utf8).write(to: impostor.appendingPathComponent("smuggled.c"))
        try FileManager.default.createSymbolicLink(
            at: repoRoot.appendingPathComponent("Sources/libssl"),
            withDestinationURL: impostor
        )

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        }
        guard case .symlinkedTreeEntry(let entry) = failure else {
            Issue.record("expected symlinkedTreeEntry, got \(failure)")
            return
        }
        #expect(entry == "Sources/libssl")
    }

    @Test("the real repository's inventory enumerates every vendored .c file")
    func realInventoryEnumerates() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let inventory = try ClosureScan.vendoredInventory(repoRoot: repoRoot)
        // The measured 3.6.2 shape: 978 vendored .c files beneath the
        // compiled target trees, every one keyed beneath a copying root —
        // keying the whole set upstream-relative raises no collision and
        // leaves no vendored-spelling key.
        #expect(inventory.count == 978)
        #expect(inventory.allSatisfy { $0.hasPrefix("Sources/") })
        let keys = try ClosureScan.upstreamKeys(forVendoredPaths: inventory)
        #expect(keys.allSatisfy { !$0.hasPrefix("Sources/") })
    }
}

@Suite("ClosureScan.compileExclusions — fixture manifests")
struct CompileExclusionTests {
    static func makePackage(_ excludeEntries: [String]) throws -> URL {
        let repoRoot = try GitTestFixtures.makeScratch()
        let entries = excludeEntries.map { "\"\($0)\"" }.joined(separator: ", ")
        let manifest = """
        // swift-tools-version: 6.1
        import PackageDescription
        let package = Package(
            name: "fixture",
            targets: [
                .target(name: "libcrypto", exclude: [\(entries)]),
                .target(name: "libssl"),
            ]
        )
        """
        try Data(manifest.utf8).write(to: repoRoot.appendingPathComponent("Package.swift"))
        return repoRoot
    }

    static func plant(_ repoRoot: URL, _ relativePath: String) throws {
        try VendoredInventoryTests.plant(repoRoot, relativePath)
    }

    @Test("pinned file entries subtract in vendored-path space")
    func pinnedFileEntriesSubtract() throws {
        let repoRoot = try Self.makePackage(["src/crypto/LPdir_unix.c", "src/crypto/des/ncbc_enc.c"])
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/LPdir_unix.c")
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/des/ncbc_enc.c")

        let exclusions = try ClosureScan.compileExclusions(
            repoRoot: repoRoot,
            pipelineEnvironment: ProcessInfo.processInfo.environment
        )
        #expect(exclusions == [
            "Sources/libcrypto/src/crypto/LPdir_unix.c",
            "Sources/libcrypto/src/crypto/des/ncbc_enc.c",
        ])
    }

    @Test("an unpinned compilable file entry refuses — the subtraction is the one suppression-capable input")
    func unpinnedCompilableFileRefuses() throws {
        let repoRoot = try Self.makePackage(["src/crypto/secretly_dead.c"])
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/secretly_dead.c")

        // The chair-ruled shape: a pull request widening the copying
        // filters and excluding the same file in one change. The oracle
        // exists to catch vendored dead weight, not just compiled dead
        // weight — so the subtraction refuses rather than passing green.
        let failure = try #require(throws: ClosureScan.Failure.self) {
            try ClosureScan.compileExclusions(
                repoRoot: repoRoot,
                pipelineEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unpinnedCompilableExclusion(let entries) = failure else {
            Issue.record("expected unpinnedCompilableExclusion, got \(failure)")
            return
        }
        #expect(entries == ["Sources/libcrypto/src/crypto/secretly_dead.c"])
    }

    @Test("a directory entry expanding over unpinned compilable content refuses")
    func directoryExpansionRefuses() throws {
        let repoRoot = try Self.makePackage(["src/excluded-dir"])
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/excluded-dir/a.c")
        try Self.plant(repoRoot, "Sources/libcrypto/src/excluded-dir/nested/b.c")

        // The expansion is file-by-file, so the pin applies file-by-file:
        // a directory exclusion wide enough to cover a newly admitted
        // vendored file is the same suppression in directory clothing.
        let failure = try #require(throws: ClosureScan.Failure.self) {
            try ClosureScan.compileExclusions(
                repoRoot: repoRoot,
                pipelineEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unpinnedCompilableExclusion(let entries) = failure else {
            Issue.record("expected unpinnedCompilableExclusion, got \(failure)")
            return
        }
        #expect(entries == [
            "Sources/libcrypto/src/excluded-dir/a.c",
            "Sources/libcrypto/src/excluded-dir/nested/b.c",
        ])
    }

    @Test("non-compilable entries pass unpinned — the inventory they could subtract from carries none")
    func nonCompilableEntriesPass() throws {
        let repoRoot = try Self.makePackage(["src/crypto/headers-dir", "include/openssl/some.h"])
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        try Self.plant(repoRoot, "Sources/libcrypto/src/crypto/headers-dir/inner.h")
        try Self.plant(repoRoot, "Sources/libcrypto/include/openssl/some.h")

        // Header exclusions can never subtract a compilable inventory
        // entry, so the pin does not constrain them; the directory walk
        // simply contributes nothing compilable.
        let exclusions = try ClosureScan.compileExclusions(
            repoRoot: repoRoot,
            pipelineEnvironment: ProcessInfo.processInfo.environment
        )
        #expect(exclusions == ["Sources/libcrypto/include/openssl/some.h"])
    }

    @Test("an exclusion naming nothing on disk refuses — SwiftPM only warns, the scan must not")
    func nonexistentExclusionRefuses() throws {
        let repoRoot = try Self.makePackage(["src/crypto/ghost.c"])
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        // No file planted: the entry names nothing. This shape is the
        // suppression probe — restate the spelling until it aliases — so
        // it refuses rather than subtracting silently.
        let failure = try #require(throws: ClosureScan.Failure.self) {
            try ClosureScan.compileExclusions(
                repoRoot: repoRoot,
                pipelineEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .exclusionNamesNothing(let vendored) = failure else {
            Issue.record("expected exclusionNamesNothing, got \(failure)")
            return
        }
        #expect(vendored == "Sources/libcrypto/src/crypto/ghost.c")
    }

    @Test("exclusions outside the two compiled targets never subtract")
    func otherTargetExclusionsIgnored() throws {
        let repoRoot = try GitTestFixtures.makeScratch()
        defer { try? FileManager.default.removeItem(at: repoRoot) }
        let manifest = """
        // swift-tools-version: 6.1
        import PackageDescription
        let package = Package(
            name: "fixture",
            targets: [
                .target(name: "libcrypto"),
                .target(name: "libssl"),
                .target(name: "OpenSSL", exclude: ["whatever.c"]),
            ]
        )
        """
        try Data(manifest.utf8).write(to: repoRoot.appendingPathComponent("Package.swift"))
        let exclusions = try ClosureScan.compileExclusions(
            repoRoot: repoRoot,
            pipelineEnvironment: ProcessInfo.processInfo.environment
        )
        #expect(exclusions.isEmpty)
    }

    @Test("a libssl exclusion cannot suppress a libcrypto positive — subtraction is vendored-exact")
    func crossTargetAliasingImpossible() throws {
        // The aliasing attack the key-space subtraction allowed: an
        // exclusion planted in one tree keyed exactly like a positive in
        // the other. In vendored-path space the subtraction removes only
        // the file it names; the libcrypto file's key survives to the
        // comparison.
        let inventory: Set<String> = [
            "Sources/libcrypto/src/crypto/dead.c",
            "Sources/libssl/src/crypto/dead.c",
        ]
        let exclusions: Set<String> = ["Sources/libssl/src/crypto/dead.c"]
        let keys = try ClosureScan.upstreamKeys(forVendoredPaths: inventory.subtracting(exclusions))
        // Only the libssl file was subtracted. What remains keys
        // upstream-relative — and outside any fixture closure, positive.
        #expect(keys == ["crypto/dead.c"])
    }

    @Test("a parent-traversal entry refuses rather than reaching outside its target")
    func parentTraversalRefuses() throws {
        let repoRoot = try Self.makePackage(["../escape.c"])
        defer { try? FileManager.default.removeItem(at: repoRoot) }

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try ClosureScan.compileExclusions(
                repoRoot: repoRoot,
                pipelineEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .malformedExclusionEntry = failure else {
            Issue.record("expected malformedExclusionEntry, got \(failure)")
            return
        }
    }

    @Test("the real manifest's exclusions subtract the two textual-inclusion files")
    func realManifestExclusions() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let exclusions = try ClosureScan.compileExclusions(
            repoRoot: repoRoot,
            pipelineEnvironment: ProcessInfo.processInfo.environment
        )
        #expect(exclusions.contains("Sources/libcrypto/src/crypto/LPdir_unix.c"))
        #expect(exclusions.contains("Sources/libcrypto/src/crypto/des/ncbc_enc.c"))
    }
}
