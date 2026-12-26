// ProductionClosureTests — end-to-end coverage of the closure dump path:
// the embedded Perl constant as compiled, the argument passing, the JSON
// decode, and the walk wiring, exercised against hand-written fixture
// configdata.pm files in temporary directories. Before these tests the
// entire path ran unexercised — the walker's decision tables covered the
// graph rules, but nothing proved the constant itself, embedded in the
// Swift source, survives transcription and produces a decodable document.
//
// The negative cases are the fail-closed contract: a load that cannot be
// evaluated, output missing a key, and an empty closure all throw rather
// than producing an answer. These tests need a perl on PATH, which the
// vendoring pipeline itself already requires for generation.

import Foundation
import Testing

@testable import VendirSyncLib

@Suite("productionClosure end-to-end fixtures", .serialized)
struct ProductionClosureTests {
    static let environment = ["PATH": "/usr/bin:/bin"]

    /// The scan's entry points take the pin match's token rather than a
    /// bare URL, so the fixture hands one over: minted directly, inside
    /// the module boundary where that is possible by design, standing in
    /// for the authenticated checkout the pin match proves in production.
    private static func makeCheckout(cacheURL: URL) -> VerifiedCheckout {
        VerifiedCheckout(
            cacheURL: cacheURL,
            sidecar: Sidecar(
                url: "file:///unused",
                ref: "openssl-3.6.2",
                sha: "fe686e15d84334b284f883118ed92f64b409b3aa",
                committedAtEpoch: 1_775_564_277
            )
        )
    }

    /// A fixture checkout: a temporary directory holding only the given
    /// configdata.pm content, cleaned up when the closure returns.
    private func withFixture<T>(
        configdata: String?,
        _ body: (VerifiedCheckout) throws -> T
    ) throws -> T {
        let fileManager = FileManager.default
        let fixture = fileManager.temporaryDirectory
            .appendingPathComponent("closure-fixture-\(UUID().uuidString)")
        try fileManager.createDirectory(at: fixture, withIntermediateDirectories: true)
        defer { try? fileManager.removeItem(at: fixture) }
        if let configdata {
            try configdata.write(
                to: fixture.appendingPathComponent("configdata.pm"),
                atomically: true,
                encoding: .utf8
            )
        }
        return try body(Self.makeCheckout(cacheURL: fixture))
    }

    static let wellFormed = #"""
    package configdata;
    use strict;
    use warnings;
    our %unified_info = (
        sources => {
            "libcrypto" => ["crypto/libcrypto-lib-aes.o"],
            "crypto/libcrypto-lib-aes.o" => ["crypto/aes.c"],
            "libssl" => ["ssl/libssl-lib-tls.o"],
            "ssl/libssl-lib-tls.o" => ["ssl/tls.c"],
            "providers/libdefault.a" => ["providers/libdefault-lib-foo.o"],
            "providers/libdefault-lib-foo.o" => ["providers/foo.c"],
        },
        depends => {
            "libcrypto" => ["providers/libdefault.a"],
        },
    );
    1;
    """#

    @Test("a well-formed fixture yields the walked closure end to end")
    func happyPath() throws {
        try withFixture(configdata: Self.wellFormed) { checkout in
            let closure = try ClosureScan.productionClosure(
                checkout: checkout,
                environment: Self.environment
            )
            // libcrypto reaches aes.c directly and foo.c through the
            // .a DEPEND edge; libssl reaches tls.c. Anything more or
            // less is a wiring defect in the dump, decode, or walk.
            #expect(closure == ["crypto/aes.c", "ssl/tls.c", "providers/foo.c"])
        }
    }

    @Test("a graph resolving to no .c leaves throws the empty-closure refusal")
    func emptyClosureThrows() throws {
        let noCLeaves = #"""
        package configdata;
        our %unified_info = (
            sources => {
                "libcrypto" => ["crypto/libcrypto-lib-aes.o"],
                "crypto/libcrypto-lib-aes.o" => ["crypto/aes_local.h"],
            },
            depends => {},
        );
        1;
        """#
        _ = try withFixture(configdata: noCLeaves) { checkout in
            #expect(throws: ClosureScan.Failure.self) {
                try ClosureScan.productionClosure(checkout: checkout, environment: Self.environment)
            }
        }
    }

    @Test("a configdata.pm that does not compile throws rather than decoding nothing")
    func brokenPerlThrows() throws {
        _ = try withFixture(configdata: "package configdata;\nthis is not perl at all {{{\n") { checkout in
            #expect(throws: ClosureScan.Failure.self) {
                try ClosureScan.productionClosure(checkout: checkout, environment: Self.environment)
            }
        }
    }

    @Test("a missing configdata.pm throws")
    func missingFileThrows() throws {
        _ = try withFixture(configdata: nil) { checkout in
            #expect(throws: ClosureScan.Failure.self) {
                try ClosureScan.productionClosure(checkout: checkout, environment: Self.environment)
            }
        }
    }

    @Test("a dump missing the sources key fails decoding closed")
    func missingSourcesKeyThrows() throws {
        let noSources = #"""
        package configdata;
        our %unified_info = (
            depends => {},
        );
        1;
        """#
        try withFixture(configdata: noSources) { checkout in
            #expect(throws: ClosureScan.Failure.self) {
                try ClosureScan.productionClosure(checkout: checkout, environment: Self.environment)
            }
        }
    }

    @Test("a relative cache path refuses before any perl invocation")
    func relativePathThrows() throws {
        // URL(fileURLWithPath:) silently absolutizes even relative input,
        // so the genuinely relative shape needs URL(string:) — verified:
        // its appendingPathComponent path carries no leading slash.
        let relative = try #require(URL(string: "relative-cache"))
        #expect(!relative.appendingPathComponent("configdata.pm").path.hasPrefix("/"))
        #expect(throws: ClosureScan.Failure.self) {
            try ClosureScan.productionClosure(checkout: Self.makeCheckout(cacheURL: relative), environment: Self.environment)
        }
    }
}
