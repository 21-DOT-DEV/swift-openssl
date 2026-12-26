// UnifiedInfoWalkTests — the closure walk's decision table over small
// hand-written graphs, one fixture per ported rule. The rules under test
// are the exact port of the retired Perl extractor's recursion: roots at
// libcrypto and libssl only, DEPEND entries followed when they end in
// .a, a node with no sources entries a leaf at its own path, and only
// .c leaves kept.

import Foundation
import Testing

@testable import VendirSyncLib

@Suite("UnifiedInfoWalk decision tables")
struct UnifiedInfoWalkTests {
    @Test("an object resolves to its source")
    func objectResolvesToSource() {
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["crypto/aes/libcrypto-lib-aes.o"],
                "crypto/aes/libcrypto-lib-aes.o": ["crypto/aes/aes_core.c"],
            ],
            depends: [:]
        )
        #expect(closure == ["crypto/aes/aes_core.c"])
    }

    @Test("an intermediate archive resolves through to its objects")
    func intermediateArchive() {
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["providers/libdefault.a"],
                "providers/libdefault.a": ["providers/libdefault-lib-foo.o"],
                "providers/libdefault-lib-foo.o": ["providers/foo.c"],
            ],
            depends: [:]
        )
        #expect(closure == ["providers/foo.c"])
    }

    @Test("a static library reached only through DEPEND joins the closure")
    func staticLibraryThroughDepends() {
        // libcommon.a appears in no sources entry anywhere — upstream
        // attaches it to libdefault.a through DEPEND alone. Its objects
        // must still enter the closure.
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["providers/libdefault.a"],
                "providers/libdefault.a": ["providers/libdefault-lib-foo.o"],
                "providers/libdefault-lib-foo.o": ["providers/foo.c"],
                "libcommon.a": ["crypto/libcommon-lib-bar.o"],
                "crypto/libcommon-lib-bar.o": ["crypto/bar.c"],
            ],
            depends: [
                "providers/libdefault.a": ["libcommon.a"]
            ]
        )
        #expect(closure == ["providers/foo.c", "crypto/bar.c"])
    }

    @Test("DEPEND entries not ending in .a are not followed")
    func nonArchiveDependsIgnored() {
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["crypto/libcrypto-lib-aes.o"],
                "crypto/libcrypto-lib-aes.o": ["crypto/aes.c"],
                "crypto/libssl-only-lib-quic.o": ["crypto/quic.c"],
            ],
            depends: [
                // A dependency edge to an object file is part of link
                // ordering, not the closure relationship — only .a
                // endings are followed.
                "libcrypto": ["crypto/libssl-only-lib-quic.o"]
            ]
        )
        #expect(closure == ["crypto/aes.c"])
    }

    @Test("a module-only source stays outside the closure")
    func legacyProviderStaysOutside() {
        // The legacy provider builds as a loadable module: nothing in
        // libcrypto's or libssl's closure reaches liblegacy.a, so its
        // sources must not enter the closure even though they exist in
        // the graph.
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["crypto/libcrypto-lib-aes.o"],
                "crypto/libcrypto-lib-aes.o": ["crypto/aes.c"],
                "liblegacy.a": ["providers/liblegacy-lib-legacy_prov.o"],
                "providers/liblegacy-lib-legacy_prov.o": ["providers/legacy_prov.c"],
            ],
            depends: [:]
        )
        #expect(closure == ["crypto/aes.c"])
    }

    @Test("a generated .c leaf keeps its generated path")
    func generatedFileKeepsGeneratedPath() {
        // The object resolves straight to the generated file at its
        // generated path — the template that produces it never enters
        // the walk even when the graph names it elsewhere.
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["crypto/kdf/libcrypto-lib-pbkdf1.o"],
                "crypto/kdf/libcrypto-lib-pbkdf1.o": ["crypto/kdf/pbkdf1.c"],
            ],
            depends: [:]
        )
        #expect(closure == ["crypto/kdf/pbkdf1.c"])
        #expect(!closure.contains("crypto/kdf/pbkdf1.c.in"))
    }

    @Test("a cycle terminates with the exact fixpoint")
    func cycleTerminates() {
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["crypto/libcrypto-lib-loop.o"],
                "crypto/libcrypto-lib-loop.o": ["crypto/loop.c", "crypto/libcrypto-lib-loop2.o"],
                "crypto/libcrypto-lib-loop2.o": ["crypto/libcrypto-lib-loop.o"],
            ],
            depends: [:]
        )
        #expect(closure == ["crypto/loop.c"])
    }

    @Test("a cycle through DEPEND terminates")
    func dependCycleTerminates() {
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["libalpha.a"],
                "libalpha.a": ["crypto/libalpha-lib-one.o"],
                "crypto/libalpha-lib-one.o": ["crypto/one.c"],
                "libbeta.a": ["crypto/libbeta-lib-two.o"],
                "crypto/libbeta-lib-two.o": ["crypto/two.c"],
            ],
            depends: [
                "libalpha.a": ["libbeta.a"],
                "libbeta.a": ["libalpha.a"],
            ]
        )
        #expect(closure == ["crypto/one.c", "crypto/two.c"])
    }

    @Test("non-.c leaves are dropped")
    func nonCLeavesDropped() {
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["crypto/libcrypto-lib-aes.o", "crypto/mixed.c"],
                "crypto/libcrypto-lib-aes.o": ["crypto/aes.c"],
            ],
            depends: [:]
        )
        // crypto/mixed.c is itself a leaf (no sources entry) and a .c —
        // it stays. What must drop is any non-.c leaf; construct one
        // below by giving aes.c a sources entry of a header.
        #expect(closure.contains("crypto/aes.c"))
        #expect(closure.contains("crypto/mixed.c"))

        let withHeaderLeaf = UnifiedInfoWalk.productionClosure(
            sources: [
                "libcrypto": ["crypto/libcrypto-lib-aes.o"],
                "crypto/libcrypto-lib-aes.o": ["crypto/aes.c"],
                "crypto/aes.c": ["crypto/aes_local.h"],
            ],
            depends: [:]
        )
        #expect(withHeaderLeaf.isEmpty)
    }

    @Test("libssl is a root — ssl sources enter the closure")
    func libsslIsARoot() {
        // Every other fixture reaches its content through libcrypto
        // alone, so a regression dropping the libssl root would pass
        // them all while every SSL-protocol source fell outside the
        // closure. This fixture's only content hangs off libssl.
        let closure = UnifiedInfoWalk.productionClosure(
            sources: [
                "libssl": ["ssl/libssl-lib-tls.o"],
                "ssl/libssl-lib-tls.o": ["ssl/tls13.c"],
            ],
            depends: [:]
        )
        #expect(closure == ["ssl/tls13.c"])
    }

    @Test("nothing reachable means an empty closure — the decode layer's fail-closed case")
    func emptyClosure() {
        let closure = UnifiedInfoWalk.productionClosure(sources: [:], depends: [:])
        #expect(closure.isEmpty)
    }
}
