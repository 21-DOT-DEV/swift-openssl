// swift-tools-version: 6.1

import PackageDescription

let package = Package(
    name: "swift-openssl",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9),
        .visionOS(.v1)
    ],
    products: [
        // WARNING: These APIs should not be considered stable and may change at any time.
        .library(name: "libcrypto", targets: ["libcrypto"]),
        .library(name: "libssl", targets: ["libssl"]),
        .library(name: "OpenSSL", targets: ["OpenSSL"])
    ],
    dependencies: Package.Dependency.developmentDependencies,
    targets: [
        // MARK: - Main Targets

        .target(
            name: "OpenSSL",
            dependencies: ["libcrypto", "libssl"]
        ),
        .target(
            name: "libcrypto",
            exclude: [
                "src/crypto/LPdir_unix.c",      // #included by o_dir.c (line 28), not compiled separately
                "src/crypto/des/ncbc_enc.c",    // #included by cbc_enc.c
                "internal_include",
                "src/crypto/bio/bio_local.h",
                "src/crypto/sha/sha_local.h",
                "providers/providers/implementations/ciphers/cipher_cast.h",
             ],
             cSettings: [
                .headerSearchPath("include"),                  // For <openssl/xxx.h> (public headers)
                .headerSearchPath("internal_include/include"), // For "crypto/xxx.h" and "internal/xxx.h"
                .headerSearchPath("internal_include"),          // For "include/crypto/xxx.h" (provider includes)
                .headerSearchPath("src"),                      // For "crypto/xxx/xxx_local.h" local headers
                .headerSearchPath("providers/providers/common/include"), // For "prov/xxx.h" provider headers
                .headerSearchPath("providers/providers/implementations/include"), // For provider implementation headers
                .headerSearchPath("providers/providers/fips/include"), // For "fips/fipsindicator.h"
                .headerSearchPath("providers"),                         // For "providers/implementations/..." upstream includes
                // Required: Runtime fallback paths (used by x509_def.c and provider_core.c)
                // These paths are returned by ossl_get_*dir() functions as defaults
                .define("OPENSSLDIR", to: "\"/usr/local/ssl\""),      // X509 cert paths
                .define("ENGINESDIR", to: "\"/usr/local/lib/engines\""),  // Inert legacy define; engines removed in OpenSSL 4.x
                .define("MODULESDIR", to: "\"/usr/local/lib/ossl-modules\""),  // Provider loading
                // Linux: Enable GNU extensions for pthread_rwlock_t and full POSIX support
                .define("_GNU_SOURCE", .when(platforms: [.linux])),
                // Note: Algorithm disables (OPENSSL_NO_*) are in configuration.h via ./Configure options
                // See README.md "Regenerating Configure-Generated Files" for the full list
             ]
        ),
        .target(
            name: "libssl",
            dependencies: ["libcrypto"],
            cSettings: [
                .headerSearchPath("../libcrypto/include"),
                .headerSearchPath("../libcrypto/internal_include/include"),
                .headerSearchPath("ssl"),  // For local ssl includes
                // Build configuration (matches: ./Configure darwin64-arm64-cc no-asm no-shared)
                .define("OPENSSL_NO_ASM"),
                .define("OPENSSL_PIC"),
                // Linux: Enable GNU extensions for pthread_rwlock_t and full POSIX support
                .define("_GNU_SOURCE", .when(platforms: [.linux])),
             ]
         ),

        // MARK: - Test Targets

        .target(
            name: "OpenSSLVendoredPoCSupport",
            dependencies: ["libcrypto", "libssl"],
            path: "Tests/OpenSSLVendoredPoCSupport",
            cSettings: [
                .headerSearchPath("../../Sources/libcrypto/include"),
                .headerSearchPath("../../Sources/libcrypto/internal_include/include"),
                .headerSearchPath("../../Sources/libcrypto/internal_include"),
                .headerSearchPath("../../Sources/libcrypto/src"),
                .headerSearchPath("../../Sources/libssl/src/ssl"),
                .headerSearchPath("../../Sources/libcrypto/providers/providers/common/include"),
                .headerSearchPath("../../Sources/libcrypto/providers/providers/implementations/include"),
                .headerSearchPath("../../Sources/libcrypto/providers/providers/fips/include"),
                .define("OPENSSL_NO_ASM"),
                .define("OPENSSL_PIC"),
                .define("_GNU_SOURCE", .when(platforms: [.linux])),
            ]
        ),
        .testTarget(
            name: "OpenSSLTests",
            dependencies: ["OpenSSL", "OpenSSLVendoredPoCSupport"]
        )
    ] + Target.developmentTargets,
    swiftLanguageModes: [.v6],
    cLanguageStandard: .c99
)

extension Package.Dependency {
    /// Development-only dependencies, excluded at tagged releases.
    ///
    /// When resolved at a tagged release, development tools (documentation plugins, etc.)
    /// are excluded so consumers aren't forced to download them.
    static var developmentDependencies: [Package.Dependency] {
        guard Context.gitInformation?.currentTag == nil else { return [] }
        return [
            .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.4.6")
        ]
    }
}

extension Target {
    /// Development-only targets, excluded at tagged releases.
    ///
    /// `VendirSync` orchestrates the upstream prefetch + `vendir sync` + preserved-file
    /// restore that replaces the legacy subtree workflow. `VendirSyncLib` holds the
    /// testable logic (Codable schema, path rewrites, manifest parsing, mutation
    /// ordering, source-root backup, process capture) so it's exercisable without
    /// invoking the real pipeline. Excluded at tagged releases so consumers
    /// aren't forced to compile any of it.
    static var developmentTargets: [Target] {
        guard Context.gitInformation?.currentTag == nil else { return [] }
        return [
            .target(name: "VendirSyncLib"),
            .executableTarget(
                name: "VendirSync",
                dependencies: ["VendirSyncLib"]
            ),
            .testTarget(
                name: "VendirSyncLibTests",
                dependencies: ["VendirSyncLib"]
            )
        ]
    }
}