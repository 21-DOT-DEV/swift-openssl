import Foundation
import Testing

@testable import VendirSyncLib

@Suite("ClosureScan.ledgerViolation")
struct LedgerViolationTests {
    private let ledger: Set<String> = ["providers/implementations/kdfs/pbkdf1.c"]

    @Test("exact equality passes")
    func exactEquality() {
        #expect(ClosureScan.ledgerViolation(positives: ledger, ledger: ledger) == nil)
    }

    @Test("an added positive is unexpected")
    func addedPositive() {
        let positives: Set<String> = ["providers/implementations/kdfs/pbkdf1.c", "crypto/newdead.c"]
        let violation = ClosureScan.ledgerViolation(positives: positives, ledger: ledger)
        #expect(violation?.unexpected == ["crypto/newdead.c"])
        #expect(violation?.stale.isEmpty == true)
    }

    @Test("a missing positive is a stale ledger entry")
    func staleEntry() {
        let violation = ClosureScan.ledgerViolation(positives: [], ledger: ledger)
        #expect(violation?.stale == ["providers/implementations/kdfs/pbkdf1.c"])
        #expect(violation?.unexpected.isEmpty == true)
    }

    @Test("both directions surface together")
    func bothDirections() {
        let violation = ClosureScan.ledgerViolation(
            positives: ["crypto/other.c"],
            ledger: ledger
        )
        #expect(violation?.unexpected == ["crypto/other.c"])
        #expect(violation?.stale == ["providers/implementations/kdfs/pbkdf1.c"])
    }
}

@Suite("ClosureScan.upstreamPath")
struct ClosureScanPathTests {
    @Test("libssl paths strip to upstream-relative")
    func sslPaths() {
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libssl/src/ssl/ssl_lib.c") == "ssl/ssl_lib.c")
    }

    @Test("libcrypto src paths strip to upstream-relative")
    func cryptoPaths() {
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/src/crypto/aes/aes_core.c") == "crypto/aes/aes_core.c")
    }

    @Test("doubled providers paths strip once")
    func providersPaths() {
        #expect(
            ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/providers/providers/implementations/kdfs/hkdf.c")
                == "providers/implementations/kdfs/hkdf.c"
        )
    }

    @Test("paths outside the vendored roots do not map")
    func unmappable() {
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/OpenSSL/SHA256.swift") == nil)
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libssl/include/evil.c") == nil)
    }

    @Test("wrong-namespace spellings beneath a copying root do not map")
    func wrongNamespaceUnmappable() {
        // Each rewrite is confined to the upstream namespace its root
        // canonically carries — vendir's includePaths admit nothing else —
        // so a relocated compilation unit can never key as the closure
        // member it resembles.
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libssl/src/crypto/aes.c") == nil)
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/src/ssl/tls13.c") == nil)
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/providers/crypto/x.c") == nil)
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/internal_include/crypto/y.c") == nil)
        // The canonical spellings beneath the same roots still map.
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libssl/src/ssl/tls13.c") == "ssl/tls13.c")
        #expect(
            ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/providers/providers/x.c")
                == "providers/x.c"
        )
    }

    @Test("public-header tree paths invert the newRootPath re-rooting")
    func includePaths() {
        #expect(
            ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/include/openssl/evil.c")
                == "include/openssl/evil.c"
        )
    }

    @Test("internal-include tree paths strip the doubled root")
    func internalIncludePaths() {
        #expect(
            ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/internal_include/include/crypto/evil.c")
                == "include/crypto/evil.c"
        )
    }

    @Test("there is no generic libcrypto strip — non-canonical spellings never map")
    func noGenericStrip() {
        // A file beneath Sources/libcrypto but outside every copying root
        // — missing the `src/` or `providers/` component of the real
        // layout — must key by its vendored spelling so it is always
        // positive. The retired generic strip keyed it exactly like the
        // canonical file, letting a moved or widened copy hide in the
        // closure's key space.
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/crypto/dead.c") == nil)
        #expect(ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/widened/x.c") == nil)
        // The legitimate copying roots still map — including the
        // re-rooted public-header tree.
        #expect(
            ClosureScan.upstreamPath(forVendoredPath: "Sources/libcrypto/include/openssl/x.c")
                == "include/openssl/x.c"
        )
    }
}

@Suite("ClosureScan.debtLedger")
struct DebtLedgerTests {
    @Test("the ledger carries exactly the ten measured 3.6.2 positives")
    func tenEntries() {
        #expect(ClosureScan.debtLedger.count == 10)
        #expect(ClosureScan.debtLedger.contains("providers/implementations/kdfs/pbkdf1.c"))
        #expect(ClosureScan.debtLedger.contains("providers/implementations/ciphers/cipher_des.c"))
        #expect(ClosureScan.debtLedger.contains("providers/implementations/rands/seeding/rand_cpu_arm64.c"))
    }
}

@Suite("ClosureScan.intentionalOmissions")
struct IntentionalOmissionsTests {
    @Test("the pin carries exactly the eleven measured 3.6.2 omissions")
    func elevenEntries() {
        // Measured against the real 3.6.2 production-flags configdata.pm
        // through the module's own scan path: the seven disabled-cipher
        // wrappers, the capi engine, the jitter seed file carrying the
        // reviewer verdict, the Windows entropy source, and the legacy
        // RSA glue upstream compiles but the filters never admit.
        #expect(ClosureScan.intentionalOmissions.count == 11)
        #expect(ClosureScan.intentionalOmissions.contains("crypto/evp/e_aria.c"))
        #expect(ClosureScan.intentionalOmissions.contains("engines/e_capi.c"))
        #expect(ClosureScan.intentionalOmissions.contains("ssl/ssl_rsa_legacy.c"))
        #expect(ClosureScan.intentionalOmissions.contains("providers/implementations/rands/seed_src_jitter.c"))
        #expect(ClosureScan.intentionalOmissions.contains("providers/implementations/rands/seeding/rand_win.c"))
    }

    @Test("the two pins never overlap — a file cannot be both vendored dead weight and omitted")
    func pinsAreDisjoint() {
        #expect(ClosureScan.debtLedger.isDisjoint(with: ClosureScan.intentionalOmissions))
    }

    @Test("simultaneous drift in both directions reports both — never a first refusal hiding the second")
    func simultaneousDriftReportsBothDirections() throws {
        // A filter reshaping can drift both directions at once, and the
        // restructure exists so the refusal carries the whole picture:
        // dead weight newly admitted in the positives direction *and* a
        // stale omissions pin entry whose file the tree carries again.
        var driftedPositives = ClosureScan.debtLedger
        driftedPositives.insert("providers/implementations/ciphers/cipher_newly_admitted.c")
        var driftedOmissions = ClosureScan.intentionalOmissions
        driftedOmissions.remove("crypto/evp/e_aria.c")

        var violation: ClosureScan.Violation?
        do {
            try ClosureScan.refuseIfViolation(positives: driftedPositives, omissions: driftedOmissions)
            Issue.record("expected the violation to throw")
        } catch let error as ClosureScan.Violation {
            violation = error
        }
        #expect(violation?.positives?.unexpected == ["providers/implementations/ciphers/cipher_newly_admitted.c"])
        #expect(violation?.omissions?.stale == ["crypto/evp/e_aria.c"])
    }
}

@Suite("ClosureScan.resolveOnPath")
struct ResolveOnPathTests {
    @Test("a directory named like the tool is skipped the way exec skips it")
    func directorySkipped() throws {
        // `isExecutableFile` is access(X_OK), which answers true for a
        // searchable directory — but the exec lookup skips directories
        // and keeps searching. A directory earlier on PATH than the real
        // tool must not be what the provenance line names.
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        let early = scratch.appendingPathComponent("early")
        let late = scratch.appendingPathComponent("late")
        try FileManager.default.createDirectory(at: early, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: late, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        try FileManager.default.createDirectory(
            at: early.appendingPathComponent("probe-tool"),
            withIntermediateDirectories: false
        )
        let realTool = late.appendingPathComponent("probe-tool")
        try Data("#!/bin/sh\n".utf8).write(to: realTool)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: realTool.path)

        let resolved = ClosureScan.resolveOnPath(
            "probe-tool",
            environment: ["PATH": "\(early.path):\(late.path)"],
            cwd: scratch
        )
        #expect(resolved == realTool.path)
    }

    @Test("an empty PATH component resolves against the passed cwd — mirroring the exec lookup exactly")
    func emptyComponentResolvesAgainstCwd() throws {
        // The provenance mirror exists to name what the child will
        // execute. Exec treats an empty PATH component as the process
        // working directory, and the child's working directory here is
        // the passed cwd — not the test process's own — so the mirror
        // must resolve the empty component against the cwd parameter
        // and no other root.
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        let bin = scratch.appendingPathComponent("bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let tool = scratch.appendingPathComponent("probe-tool")
        try Data("#!/bin/sh\n".utf8).write(to: tool)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)

        let resolved = ClosureScan.resolveOnPath(
            "probe-tool",
            environment: ["PATH": ":\(bin.path)"],
            cwd: scratch
        )
        #expect(resolved == tool.path)
        #expect(resolved != nil && !resolved!.hasPrefix(bin.path),
                "the empty component must resolve against cwd, not the later absolute component")
    }

    @Test("a non-empty relative PATH component anchors to cwd, not the process working directory")
    func relativeComponentAnchorsToCwd() throws {
        // `.` is the shape exec users write, but any non-absolute
        // component resolves the same way in the real lookup — against
        // the child's working directory. Anchoring only the empty
        // component would mirror the lookup for the shape nobody writes
        // and miss it for the shapes they do.
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        let bin = scratch.appendingPathComponent("bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let tool = bin.appendingPathComponent("probe-tool")
        try Data("#!/bin/sh\n".utf8).write(to: tool)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)

        let resolved = ClosureScan.resolveOnPath(
            "probe-tool",
            environment: ["PATH": "bin"],
            cwd: scratch
        )
        #expect(resolved == tool.path)
    }

    @Test("an absent PATH falls back to the exec default /usr/bin:/bin")
    func absentPathFallsBack() {
        // With no PATH in the environment execvp searches a default —
        // the mirror must fall back the same way rather than answering
        // nothing, or the provenance line would report a lookup failure
        // for a spawn that succeeds.
        let resolved = ClosureScan.resolveOnPath(
            "sh",
            environment: [:],
            cwd: URL(fileURLWithPath: "/nonexistent-cwd")
        )
        #expect(resolved == "/bin/sh" || resolved == "/usr/bin/sh")
    }

    @Test("a relative-result cwd distinct from the process cwd is the one consulted")
    func cwdParameterIsTheConsultedRoot() throws {
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        let other = scratch.appendingPathComponent("other")
        try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: scratch) }
        let tool = other.appendingPathComponent("probe-tool")
        try Data("#!/bin/sh\n".utf8).write(to: tool)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)

        let resolved = ClosureScan.resolveOnPath(
            "probe-tool",
            environment: ["PATH": ""],
            cwd: other
        )
        #expect(resolved == tool.path)
    }
}
