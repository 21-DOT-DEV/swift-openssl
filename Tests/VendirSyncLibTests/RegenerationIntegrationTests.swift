// RegenerationIntegrationTests — the generation pipeline exercised end
// to end against instrumented fixture trees: a miniature Configure, a
// fixture configdata.pm, a real makefile, and a vendored layout whose
// positive set is controlled file by file. The ordering contract is the
// subject: the closure scan must refuse after Configure and before make,
// the consumption contract must refuse before Configure, and a failure
// anywhere before the copy must leave the destination tree untouched.

import Foundation
import Testing

@testable import VendirSyncLib

@Suite("Regeneration integration — instrumented fixture trees")
struct RegenerationIntegrationTests {
    /// The fixture layout: repo is the miniature vendored tree, cache
    /// the miniature upstream checkout. `makefileFails` shapes the
    /// fixture whose make step must fail.
    struct Layout {
        var scratch: URL
        var repo: URL
        var cache: URL

        func cleanUp() {
            try? FileManager.default.removeItem(at: scratch)
        }
    }

    /// The fixture configdata: libcrypto and libssl each source one .c
    /// file the vendored tree carries, plus exactly the pinned
    /// intentional omissions as further leaves — so the miniature
    /// closure mirrors the production one in both scan directions:
    /// the vendored tree carries every closure member except the eleven
    /// pinned omissions, and nothing outside the closure but the ten
    /// ledger positives.
    static let configdataText = """
    package configdata;
    our %unified_info = (
        sources => {
            'libcrypto' => ['crypto/aes.c', 'crypto/evp/e_aria.c', 'crypto/evp/e_bf.c',
                            'crypto/evp/e_cast.c', 'crypto/evp/e_idea.c', 'crypto/evp/e_rc2.c',
                            'crypto/evp/e_rc5.c', 'crypto/evp/e_sm4.c', 'engines/e_capi.c',
                            'providers/implementations/rands/seed_src_jitter.c',
                            'providers/implementations/rands/seeding/rand_win.c'],
            'libssl' => ['ssl/ssl_lib.c', 'ssl/ssl_rsa_legacy.c'],
        },
        depends => {},
    );
    1;
    """

    static let configureScript = """
    #!/bin/sh
    printf '%s\\n' "$@" > configure-args.txt
    cat > configdata.pm <<'PERLEOF'
    \(configdataText)
    PERLEOF
    """

    /// The makefile generates both manifest artifacts, each carrying a
    /// copyright end-year beyond the pin year so the clamp is observable.
    /// Recipes require literal tabs.
    static let makefileText = "crypto/buildinf.h:\n" +
        "\tmkdir -p crypto\n" +
        "\tprintf '/* generated */\\nCopyright 1995-2099 The OpenSSL Project Authors.\\n' > crypto/buildinf.h\n" +
        "\n" +
        "include/openssl/configuration.h:\n" +
        "\tmkdir -p include/openssl\n" +
        "\tprintf '/* generated */\\nCopyright 2001-2099 The OpenSSL Project Authors.\\n' > include/openssl/configuration.h\n"

    static let preserveManifest = """
    # fixture manifest
    Sources/libcrypto/src/crypto/buildinf.h
    Sources/libcrypto/include/openssl/configuration.h
    """

    static let packageManifest = """
    // swift-tools-version: 6.1
    import PackageDescription
    let package = Package(
        name: "fixture",
        targets: [
            .target(name: "libcrypto"),
            .target(name: "libssl"),
        ]
    )
    """

    static func plant(_ root: URL, _ relativePath: String, _ contents: String = "/* fixture */\n") throws {
        let url = root.appendingPathComponent(relativePath)
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data(contents.utf8).write(to: url)
    }

    /// Build the instrumented trees. The vendored inventory is exactly
    /// the closure plus the ten ledger entries, so the happy-path scan
    /// passes the exact-equality comparison.
    static func makeLayout(makefileFails: Bool = false) throws -> Layout {
        let scratch = try GitTestFixtures.makeScratch()
        // Same leak-proofing as the git fixtures: a throwing plant
        // partway must not strand the scratch directory.
        do {
            return try buildLayout(scratch: scratch, makefileFails: makefileFails)
        } catch {
            try? FileManager.default.removeItem(at: scratch)
            throw error
        }
    }

    private static func buildLayout(scratch: URL, makefileFails: Bool) throws -> Layout {
        let repo = scratch.appendingPathComponent("repo")
        let cache = scratch.appendingPathComponent("cache")
        try FileManager.default.createDirectory(at: repo, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)

        // The repository half: manifest, package, the two closure members,
        // and the ten ledger positives at their real vendored locations.
        try plant(repo, "Package.swift", packageManifest)
        try plant(repo, "scripts/vendir-preserve.txt", preserveManifest)
        try plant(repo, "Sources/libcrypto/src/crypto/aes.c")
        try plant(repo, "Sources/libssl/src/ssl/ssl_lib.c")
        for key in ClosureScan.debtLedger {
            try plant(repo, "Sources/libcrypto/providers/\(key)")
        }

        // The checkout half: the Configure script and the makefile.
        let configure = cache.appendingPathComponent("Configure")
        try Data(configureScript.utf8).write(to: configure)
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o755],
            ofItemAtPath: configure.path
        )
        let makefile = makefileFails
            ? "crypto/buildinf.h:\n\tfalse\n\ninclude/openssl/configuration.h:\n\tfalse\n"
            : makefileText
        try plant(cache, "Makefile", makefile)

        return Layout(scratch: scratch, repo: repo, cache: cache)
    }

    static func makeSidecar() -> Sidecar {
        Sidecar(
            url: "file:///unused",
            ref: "openssl-3.6.2",
            sha: "fe686e15d84334b284f883118ed92f64b409b3aa",
            committedAtEpoch: 1_775_564_277  // pin year 2026
        )
    }

    /// Mint the verified-checkout proof directly — the tests live inside
    /// the module boundary, where minting is possible by design; the
    /// fixture cache stands in for the authenticated checkout the pin
    /// match would have proven in production.
    static func makeCheckout(cache: URL) -> VerifiedCheckout {
        VerifiedCheckout(cacheURL: cache, sidecar: makeSidecar())
    }

    @Test("happy path — scan passes the ledger, make generates, the copy clamps")
    func happyPath() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        var reports: [String] = []
        try Regeneration.regenerate(
            repoRoot: layout.repo,
            checkout: Self.makeCheckout(cache: layout.cache),
            inheritedEnvironment: ProcessInfo.processInfo.environment,
            report: { reports.append($0) }
        )

        // Both artifacts copied into their vendored destinations, with the
        // copyright end-year clamped from 2099 down to the 2026 pin year.
        let buildinf = try String(
            contentsOf: layout.repo.appendingPathComponent("Sources/libcrypto/src/crypto/buildinf.h"),
            encoding: .utf8
        )
        #expect(buildinf.contains("Copyright 1995-2026 The OpenSSL Project Authors."))
        #expect(!buildinf.contains("2099"))
        let configuration = try String(
            contentsOf: layout.repo.appendingPathComponent("Sources/libcrypto/include/openssl/configuration.h"),
            encoding: .utf8
        )
        #expect(configuration.contains("Copyright 2001-2026 The OpenSSL Project Authors."))

        // The fixture Configure recorded its argv exactly: a regression
        // dropping or reordering the production flags — the triple-encoded
        // algorithm selection's first third — fails here rather than
        // passing every regeneration test silently.
        let argv = try String(
            contentsOf: layout.cache.appendingPathComponent("configure-args.txt"),
            encoding: .utf8
        ).split(separator: "\n").map(String.init)
        #expect(argv == [Configure.target] + Configure.flags)

        // The ordering is visible in the report: Configure, then the scan,
        // then make, then the copy.
        let configureIndex = reports.firstIndex { $0.contains("running ./Configure") }
        let scanIndex = reports.firstIndex { $0.contains("closure-scan:") }
        let makeIndex = reports.firstIndex { $0.contains("make-ing") }
        #expect(configureIndex != nil)
        #expect(scanIndex != nil)
        #expect(makeIndex != nil)
        if let configureIndex, let scanIndex, let makeIndex {
            #expect(configureIndex < scanIndex)
            #expect(scanIndex < makeIndex)
        }
    }

    @Test("a positive outside the ledger refuses after Configure and before make — nothing generated, nothing copied")
    func scanViolationRefusesBeforeMake() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        // One extra vendored .c the closure does not name and the ledger
        // does not expect — the desync the oracle exists to catch.
        try Self.plant(layout.repo, "Sources/libcrypto/src/crypto/deadweight.c")

        var violation: ClosureScan.Violation?
        do {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
            Issue.record("expected the ledger violation to throw")
        } catch let error as ClosureScan.Violation {
            violation = error
        }

        #expect(violation?.positives?.unexpected == ["crypto/deadweight.c"])
        #expect(violation?.omissions == nil)
        // Configure ran — configdata exists — but make never started, so
        // nothing was generated in the checkout and nothing was copied.
        #expect(FileManager.default.fileExists(
            atPath: layout.cache.appendingPathComponent("configdata.pm").path
        ))
        #expect(!FileManager.default.fileExists(
            atPath: layout.cache.appendingPathComponent("crypto/buildinf.h").path
        ))
        #expect(!FileManager.default.fileExists(
            atPath: layout.repo.appendingPathComponent("Sources/libcrypto/src/crypto/buildinf.h").path
        ))
    }

    @Test("a malformed manifest entry refuses before Configure ever starts")
    func malformedManifestEntryRefusesFirst() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        // An `=` in the upstream path is a make variable override — the
        // consumption contract refuses it before any upstream execution.
        try Self.plant(
            layout.repo,
            "scripts/vendir-preserve.txt",
            "Sources/libcrypto/src/crypto/PERL=evil.h\n"
        )

        let failure = try #require(throws: Regeneration.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .malformedManifestEntry(let entry) = failure else {
            Issue.record("expected malformedManifestEntry, got \(failure)")
            return
        }
        // The payload is the contract: a refusal keyed to a wrong or
        // garbled entry would pass a case-only match while reporting
        // nonsense to the maintainer.
        #expect(entry == "crypto/PERL=evil.h")
        #expect(!FileManager.default.fileExists(
            atPath: layout.cache.appendingPathComponent("configdata.pm").path
        ), "Configure ran despite the malformed manifest")
    }

    @Test("an unmappable manifest entry refuses before Configure — never silently dropped")
    func unaccountedManifestEntryRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        // A typo-shaped entry: beneath no rewriting prefix, not an exact
        // handwritten placeholder. The compactMap-shaped parsing this
        // replaces would have dropped it silently — the committed
        // artifact going stale with every stage green — so the refusal
        // and its payload are the contract.
        try Self.plant(
            layout.repo,
            "scripts/vendir-preserve.txt",
            "Sources/libcrypto/scr/crypto/buildinf.h\n"  // `scr` — the typo
        )

        let failure = try #require(throws: Regeneration.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .unaccountedManifestEntry(let entry) = failure else {
            Issue.record("expected unaccountedManifestEntry, got \(failure)")
            return
        }
        #expect(entry == "Sources/libcrypto/scr/crypto/buildinf.h")
        #expect(!FileManager.default.fileExists(
            atPath: layout.cache.appendingPathComponent("configdata.pm").path
        ), "Configure ran despite the unaccounted manifest entry")
    }

    @Test("the exact handwritten placeholders are the one legitimate unmappable shape")
    func handwrittenPlaceholdersPass() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        // Manifest carrying the four exact placeholder entries plus the
        // two generated files: validation must skip precisely the
        // placeholders and regenerate normally — shape-matching anything
        // wider would admit the typo class the refusal exists to catch.
        try Self.plant(
            layout.repo,
            "scripts/vendir-preserve.txt",
            """
            Sources/libcrypto/include/Placeholder.h
            Sources/libcrypto/src/Placeholder.c
            Sources/libssl/include/Placeholder.h
            Sources/libssl/src/Placeholder.c
            Sources/libcrypto/src/crypto/buildinf.h
            Sources/libcrypto/include/openssl/configuration.h
            """ + "\n"
        )

        try Regeneration.regenerate(
            repoRoot: layout.repo,
            checkout: Self.makeCheckout(cache: layout.cache),
            inheritedEnvironment: ProcessInfo.processInfo.environment,
            report: { _ in }
        )
        #expect(FileManager.default.fileExists(
            atPath: layout.repo.appendingPathComponent("Sources/libcrypto/src/crypto/buildinf.h").path
        ))
    }

    @Test("an empty generated-file map refuses rather than invoking a bare make")
    func emptyManifestRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        try Self.plant(layout.repo, "scripts/vendir-preserve.txt", "# only comments\n")

        let failure = try #require(throws: Regeneration.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .emptyGeneratedFileMap = failure else {
            Issue.record("expected emptyGeneratedFileMap, got \(failure)")
            return
        }
        #expect(!FileManager.default.fileExists(
            atPath: layout.cache.appendingPathComponent("configdata.pm").path
        ))
    }

    @Test("a failing Configure refuses with configureFailed and nothing proceeds")
    func configureFailureRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        try Data("#!/bin/sh\nexit 1\n".utf8).write(to: layout.cache.appendingPathComponent("Configure"))
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o755],
            ofItemAtPath: layout.cache.appendingPathComponent("Configure").path
        )

        let failure = try #require(throws: Regeneration.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .configureFailed = failure else {
            Issue.record("expected configureFailed, got \(failure)")
            return
        }
        #expect(!FileManager.default.fileExists(
            atPath: layout.cache.appendingPathComponent("crypto/buildinf.h").path
        ))
    }

    @Test("a failing make refuses with makeFailed before any copy")
    func makeFailureRefuses() throws {
        let layout = try Self.makeLayout(makefileFails: true)
        defer { layout.cleanUp() }

        let failure = try #require(throws: Regeneration.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .makeFailed = failure else {
            Issue.record("expected makeFailed, got \(failure)")
            return
        }
        #expect(!FileManager.default.fileExists(
            atPath: layout.repo.appendingPathComponent("Sources/libcrypto/src/crypto/buildinf.h").path
        ))
    }

    @Test("a re-admitted omission refuses — the loosened-exclusion drift the forward scan cannot see")
    func reAdmittedOmissionRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        // The reverse direction's raison d'être: `vendir.yml` loosens an
        // exclusion and a disabled cipher's wrapper is vendored again.
        // The file is in the closure — upstream compiles it — so it is
        // never positive, and the forward comparison passes green. What
        // changes is the omissions set: `crypto/evp/e_aria.c` leaves it,
        // the pin now names an omission that no longer exists, and the
        // exact-equality comparison refuses as stale.
        try Self.plant(layout.repo, "Sources/libcrypto/src/crypto/evp/e_aria.c")

        var violation: ClosureScan.Violation?
        do {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
            Issue.record("expected the omissions violation to throw")
        } catch let error as ClosureScan.Violation {
            violation = error
        }
        #expect(violation?.omissions?.stale == ["crypto/evp/e_aria.c"])
        #expect(violation?.omissions?.unexpected == [])
        #expect(violation?.positives == nil)
        #expect(!FileManager.default.fileExists(
            atPath: layout.cache.appendingPathComponent("crypto/buildinf.h").path
        ), "make ran despite the omissions violation")
    }

    @Test("a missing vendored closure member refuses — narrowed filters surface as unexpected omissions")
    func missingClosureMemberRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        // The other reverse-direction drift: the copying filters narrow
        // and a file upstream compiles is no longer vendored — the tree
        // would fail to *build*, but the scan must refuse before that,
        // and with the right evidence: the omission is not one the pin
        // names.
        try FileManager.default.removeItem(
            at: layout.repo.appendingPathComponent("Sources/libcrypto/src/crypto/aes.c")
        )

        var violation: ClosureScan.Violation?
        do {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
            Issue.record("expected the omissions violation to throw")
        } catch let error as ClosureScan.Violation {
            violation = error
        }
        #expect(violation?.omissions?.unexpected == ["crypto/aes.c"])
        #expect(violation?.positives == nil)
    }

    @Test("a directory named like a closure member cannot impersonate it")
    func directoryNamedLikeSourceRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        // The reverse direction's impersonation case: delete the closure
        // member and plant a *directory* of the same name. The file is
        // gone — the omission must surface — but a walk counting
        // directories as content would key the directory identically and
        // answer "present", suppressing exactly the refusal the omissions
        // comparison exists to produce.
        try FileManager.default.removeItem(
            at: layout.repo.appendingPathComponent("Sources/libcrypto/src/crypto/aes.c")
        )
        try FileManager.default.createDirectory(
            at: layout.repo.appendingPathComponent("Sources/libcrypto/src/crypto/aes.c"),
            withIntermediateDirectories: true
        )

        var violation: ClosureScan.Violation?
        do {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
            Issue.record("expected the omissions violation to throw")
        } catch let error as ClosureScan.Violation {
            violation = error
        }
        #expect(violation?.omissions?.unexpected == ["crypto/aes.c"])
    }

    @Test("an explicit sources declaration refuses — a second compilation model the scan cannot see")
    func explicitSourcesRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        try Self.plant(
            layout.repo,
            "Package.swift",
            """
            // swift-tools-version: 6.1
            import PackageDescription
            let package = Package(
                name: "fixture",
                targets: [
                    .target(name: "libcrypto", sources: ["src"]),
                    .target(name: "libssl"),
                ]
            )
            """ + "\n"
        )

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .explicitSourcesDeclared(let name) = failure else {
            Issue.record("expected explicitSourcesDeclared, got \(failure)")
            return
        }
        #expect(name == "libcrypto")
    }

    @Test("a binary target type refuses — the scan validates source, not prebuilt artifacts")
    func nonRegularTargetTypeRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        try Self.plant(
            layout.repo,
            "Package.swift",
            """
            // swift-tools-version: 6.1
            import PackageDescription
            let package = Package(
                name: "fixture",
                targets: [
                    .binaryTarget(name: "libcrypto", path: "artifact.xcframework"),
                    .target(name: "libssl"),
                ]
            )
            """ + "\n"
        )

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .nonRegularTargetType(let name) = failure else {
            Issue.record("expected nonRegularTargetType, got \(failure)")
            return
        }
        #expect(name == "libcrypto")
    }

    @Test("declared resources refuse — compilation narrows through a door the exclusions never subtract")
    func targetResourcesRefuse() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        try Self.plant(
            layout.repo,
            "Package.swift",
            """
            // swift-tools-version: 6.1
            import PackageDescription
            let package = Package(
                name: "fixture",
                targets: [
                    .target(name: "libcrypto", resources: [.copy("src/crypto/aes.c")]),
                    .target(name: "libssl"),
                ]
            )
            """ + "\n"
        )

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .targetResourcesDeclared(let name) = failure else {
            Issue.record("expected targetResourcesDeclared, got \(failure)")
            return
        }
        #expect(name == "libcrypto")
    }

    @Test("a build-tool plugin on a compiled target refuses — injected compilation lives outside the scan's model")
    func targetPluginUsageRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        try Self.plant(
            layout.repo,
            "Package.swift",
            """
            // swift-tools-version: 6.1
            import PackageDescription
            let package = Package(
                name: "fixture",
                targets: [
                    .target(name: "libcrypto", plugins: [.plugin(name: "P")]),
                    .target(name: "libssl"),
                    .plugin(name: "P", capability: .buildTool()),
                ]
            )
            """ + "\n"
        )
        try Self.plant(
            layout.repo,
            "Plugins/P/p.swift",
            """
            import PackagePlugin
            @main struct P: BuildToolPlugin {
                func createBuildCommands(context: PluginContext, target: Target) throws -> [Command] { [] }
            }
            """ + "\n"
        )

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .targetPluginUsageDeclared(let name) = failure else {
            Issue.record("expected targetPluginUsageDeclared, got \(failure)")
            return
        }
        #expect(name == "libcrypto")
    }

    @Test("a custom target path refuses — the scan's layout arithmetic is the default layout")
    func nonDefaultTargetPathRefuses() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        // The scan keys inventory and exclusions against `Sources/<name>`
        // throughout. A manifest moving a target elsewhere desynchronizes
        // that arithmetic from the build it judges — the refusal rather
        // than a silent scan of the wrong trees.
        try Self.plant(
            layout.repo,
            "Package.swift",
            """
            // swift-tools-version: 6.1
            import PackageDescription
            let package = Package(
                name: "fixture",
                targets: [
                    .target(name: "libcrypto", path: "Elsewhere/libcrypto"),
                    .target(name: "libssl"),
                ]
            )
            """ + "\n"
        )

        let failure = try #require(throws: ClosureScan.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .nonDefaultTargetPath(let name) = failure else {
            Issue.record("expected nonDefaultTargetPath, got \(failure)")
            return
        }
        #expect(name == "libcrypto")
        #expect(!FileManager.default.fileExists(
            atPath: layout.cache.appendingPathComponent("crypto/buildinf.h").path
        ), "make ran despite the target-path refusal")
    }

    @Test("a missing generation output refuses typed, mid-copy, with the failure ordering visible in the tree")
    func missingSourceLeavesDestination() throws {
        let layout = try Self.makeLayout()
        defer { layout.cleanUp() }
        // Make succeeds at both targets but silently produces only the
        // first: the buildinf recipe generates, the configuration recipe
        // is a no-op, so the copy loop's second entry's source never
        // materializes. The read-and-clamp pass must fail before any
        // write — a half-applied regeneration would leave a regenerated
        // buildinf.h beside the stale committed configuration.h, and
        // configuration.h carries the OPENSSL_NO_* third of the
        // algorithm selection.
        try Self.plant(
            layout.cache,
            "Makefile",
            "crypto/buildinf.h:\n" +
                "\tmkdir -p crypto\n" +
                "\tprintf '/* generated */\\nCopyright 1995-2099 The OpenSSL Project Authors.\\n' > crypto/buildinf.h\n" +
                "\n" +
                "include/openssl/configuration.h:\n" +
                "\t@true\n"
        )
        let configurationPath = "Sources/libcrypto/include/openssl/configuration.h"
        try Self.plant(layout.repo, configurationPath, "committed artifact\n")

        let failure = try #require(throws: Regeneration.Failure.self) {
            try Regeneration.regenerate(
                repoRoot: layout.repo,
                checkout: Self.makeCheckout(cache: layout.cache),
                inheritedEnvironment: ProcessInfo.processInfo.environment,
                report: { _ in }
            )
        }
        guard case .generatedArtifactUnreadable(let upstream) = failure else {
            Issue.record("expected generatedArtifactUnreadable, got \(failure)")
            return
        }
        #expect(upstream == "include/openssl/configuration.h")

        // The make half demonstrably ran — its artifact exists in the
        // cache — so the read pass reached real content before failing;
        // yet no destination anywhere changed: not the missing entry's,
        // and not the entry whose source read fine.
        #expect(FileManager.default.fileExists(
            atPath: layout.cache.appendingPathComponent("crypto/buildinf.h").path
        ))
        #expect(!FileManager.default.fileExists(
            atPath: layout.repo.appendingPathComponent("Sources/libcrypto/src/crypto/buildinf.h").path
        ))
        let surviving = try String(
            contentsOf: layout.repo.appendingPathComponent(configurationPath),
            encoding: .utf8
        )
        #expect(surviving == "committed artifact\n")
    }
}
