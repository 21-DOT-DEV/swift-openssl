// ClosureScan — the FR-008 correspondence oracle: a production
// dependency-closure comparison the flag/filter relationship is checked
// against, because reproduction cannot detect copying-filter drift —
// both sides of the comparison read the same vendir.yml, so a pull
// request loosening an exclusion and committing the regenerated trees
// would otherwise pass green.
//
// The oracle: the same configdata.pm the real generation is about to
// use is evaluated in Perl — it is executable Perl and only a Perl
// interpreter may evaluate it — and its `%unified_info` build graph
// serialized to JSON; a project-owned Swift walker then computes the
// recursive .c source closure rooted at libcrypto and libssl, and the
// vendored .c inventory is compared against it — in both directions,
// because each direction catches a drift the other cannot see. A
// vendored file outside the closure is dead weight the copying filters
// never should have admitted. A closure member the vendored tree does
// not carry is an omission — most are deliberate, but a pull request
// loosening a `vendir.yml` exclusion for a file upstream already
// compiles is invisible to the forward direction: the re-admitted file
// is in the closure, so it is never positive. What changes is the
// omissions set, and exact equality there is what fails such a pull
// request's gate. Two pins and one subtraction keep the comparison
// honest:
//
//   - the package's own compile exclusions, read mechanically from
//     `swift package dump-package` rather than restated by hand, because
//     files like LPdir_unix.c are vendored and live but textually
//     #included rather than compiled — the closure tracks compilation
//     units and cannot name them;
//   - the exact debt ledger, keyed by upstream-relative path, carrying
//     the ten positives measured at the 3.6.2 pin whose repair defers
//     to the swap — the positive set must equal the ledger exactly, an
//     added positive or a stale entry each failing, and the ledger
//     mechanism itself is removed in the swap so the exception list
//     cannot accrete silently or outlive the debt it names;
//   - the exact intentional-omissions pin, keyed the same way,
//     carrying the eleven closure members measured at the 3.6.2 pin —
//     the disabled-cipher wrappers, the capi engine, the jitter seed
//     file, the Windows entropy source, and the legacy RSA glue — the
//     omissions set must equal the pin exactly, a re-admitted file
//     surfacing as a stale pin entry and a newly missing one as an
//     unexpected omission.
//
// The scan runs after Configure and before make — the ordering
// contract's second refusal stage — because the oracle cannot exist
// before the configuration it queries does.

import Foundation

#if os(macOS) || os(Linux)

public enum ClosureScan {
    public enum Failure: Error, Equatable, Sendable {
        case extractorFailed(String)
        case dumpPackageFailed(String)
        /// A scan root could not be enumerated at all — a missing or
        /// unreadable root is a refusal, never a silent empty half of
        /// the inventory, because the ledger comparison would still
        /// pass on the surviving half.
        case rootNotEnumerable(String)
        /// Two distinct vendored files map to the same upstream-relative
        /// key — the key space is then ambiguous about which file the
        /// closure is being compared against, so the scan refuses
        /// rather than merging them.
        case inventoryCollision(String)
        /// A manifest exclusion entry is absolute or carries a parent
        /// traversal — outside the shape a target-relative exclusion
        /// ever legitimately takes, and the one input that can suppress
        /// positives is not given room to reach outside its target.
        case malformedExclusionEntry(String)
        /// An exclusion entry names nothing on disk — neither a file nor
        /// a directory. SwiftPM itself only warns about such entries, so
        /// a stale or mistyped one would pass silently everywhere else;
        /// here it refuses, because an exclusion that names nothing can
        /// be restated until it suppresses something, and the subtraction
        /// is only honest when every entry is accounted for exactly.
        case exclusionNamesNothing(String)
        /// The manifest dump carries either compiled vendored target
        /// missing — the scan's whole subject is what libcrypto and
        /// libssl compile, so one target absent means the subtraction
        /// covers only half the inventory, the same silent halving the
        /// enumeration refusals exist to prevent.
        case compiledTargetsMissing
        /// A compilable exclusion outside the exact pinned set — the
        /// subtraction is the scan's one suppression-capable input, so a
        /// manifest that excludes a vendored compilable file the pin does
        /// not name is refused rather than trusted: the oracle exists to
        /// catch vendored dead weight, and an exclusion widened in the
        /// same pull request that admits the file would otherwise subtract
        /// it before the comparison ever runs.
        case unpinnedCompilableExclusion([String])
        /// A compiled vendored target declares a custom `path` in the
        /// manifest. The scan's inventory roots and exclusion arithmetic
        /// are spelled against the default layout throughout, so a custom
        /// path desynchronizes the scan from the build it judges — the
        /// inventory would walk trees the build does not compile while
        /// the tree it does compile goes unscanned. Refusing rather than
        /// parameterizing because no legitimate layout here ever customizes
        /// it: the day one does, the scan's layout assumptions all deserve
        /// re-derivation, not a quiet variable substitution.
        case nonDefaultTargetPath(String)
        /// A symlink beneath the inventory trees. The sync writes
        /// regular files only — the real tree carries zero — so a
        /// symlink is anomalous content in itself, and a symlinked
        /// directory is worse: the walk does not descend into it, so
        /// whatever it hides never reaches the inventory at all.
        case symlinkedTreeEntry(String)
        /// An entry beneath the inventory trees that is neither a
        /// directory nor a regular file — a fifo, socket, or device.
        /// The inventory's comparison is about regular files, and an
        /// entry it cannot classify is one it cannot account for.
        case nonRegularTreeEntry(String)
        /// A compiled vendored target whose manifest type is not
        /// `regular` — a binary target links a prebuilt artifact while
        /// the scan validates the on-disk tree, so the comparison would
        /// be about source the build never compiles.
        case nonRegularTargetType(String)
        /// A compiled vendored target declaring explicit `sources`.
        /// Declaration is not additive information, it is a second
        /// compilation model the scan cannot see: a declared file with
        /// a suffix outside the scan's vocabulary compiles invisibly to
        /// both scan directions, and an undeclared `.c` file drops out
        /// of compilation while still counting as present for the
        /// omissions comparison — exactly the drift the oracle exists
        /// to catch. The scan's model is auto-discovery over the
        /// default layout, and anything else refuses.
        case explicitSourcesDeclared(String)
        /// A compiled vendored target declaring resources. A file
        /// assigned to resources leaves compilation without leaving the
        /// tree — the same invisible narrowing an explicit sources
        /// list performs, through a door the exclusions arithmetic
        /// never subtracts.
        case targetResourcesDeclared(String)
        /// A compiled vendored target carrying build-tool plugins.
        /// A plugin injects generated compilation units and arbitrary
        /// commands into the build — compilation the auto-discovery
        /// model never sees and cannot inventory — so the comparison
        /// would answer about a tree the build does not reflect.
        case targetPluginUsageDeclared(String)
    }

    /// One direction's disagreement with its pin: entries in one
    /// direction or both. `unexpected` holds members of the measured
    /// set the pin does not name — dead weight newly admitted in the
    /// positives comparison, or a closure member newly missing in the
    /// omissions comparison. `stale` holds pin entries no longer in
    /// the measured set — debt that shrank without the ledger
    /// shrinking, or an intentional omission the tree carries again.
    public struct Mismatch: Equatable, Sendable {
        public var unexpected: [String]
        public var stale: [String]

        public init(unexpected: [String], stale: [String]) {
            self.unexpected = unexpected
            self.stale = stale
        }
    }

    /// The scan's refusal, keyed by direction so a diagnosis never has
    /// to guess which comparison fired: `positives` is the dead-weight
    /// direction — vendored files outside the closure disagreeing with
    /// the debt ledger — and `omissions` is the reverse direction,
    /// closure members the vendored tree does not carry disagreeing
    /// with the intentional-omissions pin. Both are reported together
    /// when both drift: a pull request touching the filters in both
    /// directions gets one refusal carrying the whole picture rather
    /// than a first failure hiding the second.
    public struct Violation: Error, Equatable, Sendable {
        public var positives: Mismatch?
        public var omissions: Mismatch?

        public init(positives: Mismatch? = nil, omissions: Mismatch? = nil) {
            self.positives = positives
            self.omissions = omissions
        }
    }

    /// The exact debt ledger at the 3.6.2 pin, keyed by upstream-relative
    /// path, populated with exactly the measured positives and removed
    /// entirely in the swap.
    public static let debtLedger: Set<String> = [
        "providers/implementations/ciphers/cipher_des.c",
        "providers/implementations/ciphers/cipher_desx.c",
        "providers/implementations/ciphers/cipher_des_hw.c",
        "providers/implementations/ciphers/cipher_desx_hw.c",
        "providers/implementations/encode_decode/ml_common_codecs.c",
        "providers/implementations/kdfs/pbkdf1.c",
        "providers/implementations/kdfs/pvkkdf.c",
        "providers/implementations/kem/template_kem.c",
        "providers/implementations/keymgmt/template_kmgmt.c",
        "providers/implementations/rands/seeding/rand_cpu_arm64.c",
    ]

    /// The handwritten project-local stubs, by exact repository-relative
    /// path — the only .c files beneath the compiled target trees that
    /// are neither upstream content nor upstream-derived, present so
    /// SwiftPM never sees an empty target. Derived from the preserve
    /// manifest's handwritten exemptions rather than pinned separately:
    /// every handwritten compilable file in the target trees is a
    /// preserve entry by necessity — vendir would delete it otherwise —
    /// and the scan's interest is exactly the compilable subset, so the
    /// two lists cannot drift apart. The exactness is inherited either
    /// way: any future handwritten file fails the scan until a
    /// maintainer deliberately extends the manifest exemptions.
    static let handwrittenStubs: Set<String> = Set(
        Configure.handwrittenPreserveEntries.filter { isCompilableSource($0) }
    )

    /// The exact compilable files a target exclusion may ever subtract —
    /// the two upstream sources vendored and live but textually `#include`d
    /// rather than compiled as units, which the closure cannot name because
    /// it tracks compilation units. Named exactly rather than by shape, in
    /// the same design as the ledger and the stubs: the subtraction is the
    /// scan's one suppression-capable input, and the oracle exists to catch
    /// vendored dead weight — not merely compiled dead weight — so a pull
    /// request widening the copying filters and excluding the same file in
    /// one change must refuse here rather than pass green. Non-compilable
    /// entries need no pin: the inventory carries compilable files only,
    /// so they can never subtract anything. A future legitimate
    /// textual-inclusion file must be added here deliberately, in the same
    /// commit that adds its manifest exclusion, where review can see the
    /// pairing.
    static let pinnedCompilableExclusions: Set<String> = [
        "Sources/libcrypto/src/crypto/LPdir_unix.c",
        "Sources/libcrypto/src/crypto/des/ncbc_enc.c",
    ]

    /// The exact intentional omissions at the 3.6.2 pin, keyed by
    /// upstream-relative path: members of the production closure the
    /// copying filters deliberately never admit — the disabled-cipher
    /// wrappers the `OPENSSL_NO_*` selection excludes, the platform
    /// engines and entropy sources outside the supported set, and the
    /// jitter seed file carrying the reviewer verdict. Pinned exact
    /// rather than derived because the reverse direction is the scan's
    /// other half: `debtLedger` pins vendored files that must not be in
    /// the closure, this pins closure members that must not be vendored,
    /// and exact equality in both directions is what makes a loosened
    /// `vendir.yml` exclusion a refusal — re-admitting one of these
    /// files removes it from the omissions set, and the comparison
    /// fails. Measured against the real 3.6.2 production-flags
    /// configdata.pm through this module's own scan path.
    public static let intentionalOmissions: Set<String> = [
        "crypto/evp/e_aria.c",
        "crypto/evp/e_bf.c",
        "crypto/evp/e_cast.c",
        "crypto/evp/e_idea.c",
        "crypto/evp/e_rc2.c",
        "crypto/evp/e_rc5.c",
        "crypto/evp/e_sm4.c",
        "engines/e_capi.c",
        "providers/implementations/rands/seed_src_jitter.c",
        "providers/implementations/rands/seeding/rand_win.c",
        "ssl/ssl_rsa_legacy.c",
    ]

    /// Compare a positive set against the ledger exactly. Pure decision
    /// table — the unit-testable heart of the scan.
    public static func ledgerViolation(
        positives: Set<String>,
        ledger: Set<String>
    ) -> Mismatch? {
        let unexpected = positives.subtracting(ledger).sorted()
        let stale = ledger.subtracting(positives).sorted()
        guard unexpected.isEmpty, stale.isEmpty else {
            return Mismatch(unexpected: unexpected, stale: stale)
        }
        return nil
    }

    /// Map a vendored path (repository-relative) to its upstream-relative
    /// counterpart. The rewrites mirror vendir.yml's copying roots exactly,
    /// and each is confined to the upstream namespace that root canonically
    /// carries: vendir's includePaths admit only `ssl/**` beneath
    /// `Sources/libssl/src/`, only `crypto/**` beneath
    /// `Sources/libcrypto/src/`, and only `providers/**` beneath the
    /// doubled providers root — so only those spellings may key. The two
    /// include trees are deliberately *unconfined* bare strips into the
    /// shared `include/` namespace, in contrast: upstream's `include/`
    /// content is split across both vendored roots — the public headers
    /// beneath `Sources/libcrypto/include/`, the internal ones beneath
    /// the doubled internal-include root — vendir's includePaths are the
    /// real confinement (`include/openssl/**` content only beneath the
    /// public tree, `include/{internal,crypto}/**` only beneath the
    /// internal one), no closure member keys beneath `include/` at any
    /// pin in scope, and the overlap is itself a detection surface — a
    /// file planted in the wrong include tree keys into the other
    /// tree's namespace and either collides with the canonical copy or
    /// stands alone as a positive, because nothing legitimate keys there
    /// to begin with. Returns nil for any other
    /// spelling: `Sources/libssl/src/crypto/aes.c` is not upstream content
    /// however much it resembles it, and keying it `crypto/aes.c` would
    /// alias a relocated compilation unit onto the canonical closure
    /// member — invisible exactly when the canonical copy is removed in
    /// the same change, because the collision refusal fires only while
    /// both claim the key. Confining each root to its canonical namespace
    /// is what keeps a moved or widened copy vendored-keyed, hence always
    /// positive, rather than hidden inside the key space. Verified against
    /// the real tree: only the exact-name handwritten stubs fall outside
    /// these prefixes, so no canonical key is lost.
    public static func upstreamPath(forVendoredPath path: String) -> String? {
        let rewrites: [(vendored: String, upstream: String)] = [
            ("Sources/libssl/src/ssl/", "ssl/"),
            ("Sources/libcrypto/src/crypto/", "crypto/"),
            ("Sources/libcrypto/providers/providers/", "providers/"),
            ("Sources/libcrypto/internal_include/include/", "include/"),
            ("Sources/libcrypto/include/", "include/"),
        ]
        for (vendored, upstream) in rewrites where path.hasPrefix(vendored) {
            return upstream + path.dropFirst(vendored.count)
        }
        return nil
    }

    /// Enumerate the root-relative paths beneath a directory with the
    /// failure visibility the plain enumerator lacks: `enumerator(atPath:)`
    /// answers an unreadable directory with a non-nil enumeration yielding
    /// nothing — measured on macOS as well as Linux — so a permission
    /// failure anywhere in the walk would silently halve the inventory.
    /// The URL enumerator's error handler fires exactly where the walk
    /// cannot see, root included; any such error refuses. The root is
    /// fully resolved with `realpath` first because the enumerator
    /// resolves symlinks itself: enumerating at the resolved spelling is
    /// what makes the prefix arithmetic compare like with like (the
    /// shallow `resolvingSymlinksInPath` leaves `/var` unresolved
    /// against the enumerator's `/private/var` entries — measured).
    static func relativePathsBeneath(rootURL: URL, displayRoot: String) throws -> [String] {
        let fileManager = FileManager.default
        // The root itself must not be a symlink: every downstream check
        // resolves it — `fileExists` follows the link, `realpath` erases
        // it — so a symlinked root would inventory wherever it points
        // while the per-entry symlink refusal beneath stays blind to the
        // substitution. `lstat` inspects the final component without
        // following it, which is exactly the shape the resolution order
        // would otherwise launder.
        var rootStat = stat()
        guard lstat(rootURL.path, &rootStat) == 0 else {
            throw Failure.rootNotEnumerable(displayRoot)
        }
        guard (rootStat.st_mode & S_IFMT) != S_IFLNK else {
            throw Failure.symlinkedTreeEntry(displayRoot)
        }
        guard let resolvedCPath = realpath(rootURL.path, nil) else {
            throw Failure.rootNotEnumerable(displayRoot)
        }
        let rootPath = String(cString: resolvedCPath)
        free(resolvedCPath)
        var enumerationError: String?
        guard let enumerator = fileManager.enumerator(
            at: URL(fileURLWithPath: rootPath),
            includingPropertiesForKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey],
            options: [],
            errorHandler: { _, error in
                enumerationError = error.localizedDescription
                return false
            }
        ) else {
            throw Failure.rootNotEnumerable(displayRoot)
        }
        var paths: [String] = []
        for case let entryURL as URL in enumerator {
            let entryPath = entryURL.path
            // A walk entry outside the root is impossible by construction
            // — so if one appears, construction no longer holds, and the
            // inventory must not be trusted. Fail closed, never skip.
            guard entryPath.hasPrefix(rootPath + "/") else {
                throw Failure.rootNotEnumerable(displayRoot)
            }
            // No symlink is legitimate beneath the vendored trees — the
            // sync writes regular files only, and the real tree carries
            // zero — so any symlink is anomalous content in itself, and
            // a symlinked directory is worse: the walk does not descend
            // it, while whether the build does is a platform question.
            // Either way the inventory cannot account for what it cannot
            // see, so the scan refuses rather than answers halfway.
            // The metadata read itself must not fail open in either
            // shape: a throwing lookup is a refusal, and a successful
            // lookup whose value never materialized is not evidence of
            // "not a symlink" — only the populated `false` is.
            guard let entryValues = try? entryURL.resourceValues(
                forKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey]
            ) else {
                throw Failure.rootNotEnumerable(displayRoot)
            }
            guard let entryIsSymlink = entryValues.isSymbolicLink else {
                throw Failure.rootNotEnumerable(displayRoot)
            }
            guard entryIsSymlink == false else {
                throw Failure.symlinkedTreeEntry(String(entryPath.dropFirst(rootPath.count + 1)))
            }
            // The inventory is regular files only. Directories are the
            // structure the walk recurses, never content: a directory
            // *named* `foo.c` must not impersonate the source file of
            // the same name, because it would key identically in the
            // upstream comparison and suppress the omission the reverse
            // direction exists to catch — the file is gone, yet its key
            // still answers present. Anything neither directory nor
            // regular file — a fifo, a socket, a device node — is an
            // entry the inventory cannot classify, and an entry it
            // cannot classify is one it cannot account for.
            if entryValues.isDirectory == true {
                continue
            }
            guard entryValues.isRegularFile == true else {
                throw Failure.nonRegularTreeEntry(String(entryPath.dropFirst(rootPath.count + 1)))
            }
            paths.append(String(entryPath.dropFirst(rootPath.count + 1)))
        }
        guard enumerationError == nil else {
            throw Failure.rootNotEnumerable(displayRoot)
        }
        return paths
    }

    /// Resolve a tool name against an environment's PATH exactly the way
    /// the exec lookup does — first executable match in PATH order — so
    /// the scan can report which binary produces its one suppression-
    /// capable input rather than letting the resolution stay implicit.
    /// The lookup being mirrored is `/usr/bin/env`'s inside the spawned
    /// child, so `cwd` is the *child's* working directory, not this
    /// process's: an empty PATH component means the directory the lookup
    /// runs in, which is the child's.
    static func resolveOnPath(_ tool: String, environment: [String: String], cwd: URL) -> String? {
        let fileManager = FileManager.default
        // Empty components are significant: the exec lookup treats one as
        // the child's current working directory, so dropping them (the
        // `split` default) would report a resolution the lookup never
        // performs — a `swift` shim in the working directory would run
        // while the report names an innocent path. And a PATH key absent
        // entirely is not an empty PATH: the lookup falls back to the
        // implementation default (`/usr/bin:/bin`), which never consults
        // the working directory at all.
        // The implementation default differs by platform: Darwin's
        // execvp falls back to `/usr/bin:/bin` while glibc's falls to
        // its CS_PATH order `/bin:/usr/bin` — and the mirror exists to
        // report what the child will actually run, so the fallback
        // follows the platform the child runs on.
        #if os(Linux)
        let fallbackPath = "/bin:/usr/bin"
        #else
        let fallbackPath = "/usr/bin:/bin"
        #endif
        let pathValue = environment["PATH"] ?? fallbackPath
        for component in pathValue.split(separator: ":", omittingEmptySubsequences: false) {
            // Every relative component — the empty one, but `.` and
            // `bin` equally — resolves against the child's working
            // directory, because that is what the kernel's exec lookup
            // resolves it against. Using this process's own cwd would
            // report a resolution the child never performs.
            let raw = String(component)
            let directory: String
            if component.isEmpty {
                directory = cwd.path
            } else if raw.hasPrefix("/") {
                directory = raw
            } else {
                directory = cwd.appendingPathComponent(raw).path
            }
            let candidate = "\(directory)/\(tool)"
            // `isExecutableFile` is an access(X_OK) check, which answers
            // true for a *searchable directory* — while the exec lookup
            // skips directories with EACCES and keeps searching. A
            // directory named like the tool earlier on PATH would make
            // the provenance line name a binary the lookup never runs,
            // so directories are skipped exactly the way exec skips them.
            var isDirectory: ObjCBool = false
            if fileManager.fileExists(atPath: candidate, isDirectory: &isDirectory),
               !isDirectory.boolValue,
               fileManager.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return nil
    }

    /// True for the extensions SwiftPM compiles in a C-family target:
    /// `.c` first, but also the assembly and C++/Objective-C spellings.
    /// The inventory must cover all of them because the build does — a
    /// copying-filter widening that lands a compilable file of any of
    /// these shapes is exactly the positive the scan exists to surface,
    /// and the closure (`.c`-only by design) can never contain one, so
    /// every such file is positive rather than invisible.
    static func isCompilableSource(_ path: String) -> Bool {
        [".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".s", ".S"].contains(where: { path.hasSuffix($0) })
    }

    /// The vendored inventory: every compilable source file — `.c` and
    /// the assembly/C++/Objective-C spellings alike — beneath the
    /// compiled target trees, whole — `Sources/libcrypto` and
    /// `Sources/libssl` recursively, because the build compiles them
    /// recursively, so a copying-filter widening that lands a compilable
    /// file anywhere in either tree is enumerable here. The result is
    /// the vendored repository-relative paths themselves, not upstream
    /// keys: keying happens only after the exclusion subtraction,
    /// because the subtraction is legitimate exactly when it names the
    /// same vendored file — subtracting in key space instead would let
    /// one tree's
    /// exclusion suppress another tree's file wherever the key mapping
    /// aliases. The handwritten stubs are exempted by exact name, and a
    /// root that cannot be enumerated refuses rather than silently
    /// halving the inventory.
    public static func vendoredInventory(repoRoot: URL) throws -> Set<String> {
        let fileManager = FileManager.default
        var inventory = Set<String>()
        let roots = [
            "Sources/libcrypto",
            "Sources/libssl",
        ]
        for root in roots {
            let rootURL = repoRoot.appendingPathComponent(root)
            // Existence is checked explicitly rather than inferred from
            // enumeration behavior: the Linux Foundation answers a
            // missing directory with a non-nil enumerator yielding
            // nothing (measured in the swift:6.1 container), and even on
            // macOS an unreadable directory yields nothing — either way
            // a missing or unreadable tree would scan as an empty half
            // of the inventory, the exact silent halving the refusal
            // exists to prevent. The walk itself reports errors through
            // the shared helper, so an unreadable subdirectory anywhere
            // beneath the root refuses too.
            var rootIsDirectory: ObjCBool = false
            guard fileManager.fileExists(atPath: rootURL.path, isDirectory: &rootIsDirectory),
                  rootIsDirectory.boolValue else {
                throw Failure.rootNotEnumerable(root)
            }
            for entry in try relativePathsBeneath(rootURL: rootURL, displayRoot: root)
            where isCompilableSource(entry) {
                let vendored = "\(root)/\(entry)"
                if handwrittenStubs.contains(vendored) { continue }
                inventory.insert(vendored)
            }
        }
        return inventory
    }

    /// Key vendored paths upstream-relative, refusing collisions. Paths
    /// beneath no copying root key by their vendored spelling, which no
    /// closure entry can ever equal — anomalous content is always
    /// positive rather than invisible. Runs only after the exclusion
    /// subtraction, so two files alias-colliding in the key space are a
    /// refusal exactly when the build would actually compile both.
    public static func upstreamKeys(forVendoredPaths paths: Set<String>) throws -> Set<String> {
        var keys = Set<String>()
        for vendored in paths {
            let key = upstreamPath(forVendoredPath: vendored) ?? vendored
            guard keys.insert(key).inserted else {
                throw Failure.inventoryCollision(key)
            }
        }
        return keys
    }

    /// The compiled vendored targets' own compile exclusions as vendored
    /// repository-relative paths, read mechanically from the package
    /// manifest rather than restated — the subtraction is only honest if
    /// it tracks the real build. A directory-valued entry contributes
    /// every .c beneath it, file by file, because exclusions apply to the
    /// tree, not the spelling.
    ///
    /// The subtraction is the scan's one suppression-capable input, so it
    /// is bounded by construction rather than trusted:
    ///
    ///   - only the two compiled vendored targets contribute — an
    ///     exclusion anywhere else cannot affect what libcrypto or
    ///     libssl compiles, so it has no business subtracting here;
    ///   - entries that are absolute or carry parent traversals refuse;
    ///   - every entry must name something on disk — SwiftPM itself only
    ///     warns about a missing exclude path, so the scan refuses
    ///     instead, because a nonexistent entry is either a stale one
    ///     hiding manifest rot or a probe for spelling that suppresses;
    ///   - the result is vendored paths, not upstream keys, and the
    ///     subtraction happens in that space — an exclusion suppresses
    ///     exactly the files it names, never a different tree's file
    ///     whose upstream key merely aliases;
    ///   - every compilable file the entries name must belong to the exact
    ///     pinned set of textual-inclusion sources — the oracle exists to
    ///     catch vendored dead weight, not just compiled dead weight, so
    ///     an exclusion widened in the same change that admits a file is
    ///     a refusal, not a subtraction.
    ///
    /// The dump itself runs under the pipeline environment rather than
    /// the constructed one because the swift toolchain is a host input
    /// the fixed generation PATH does not carry; the manifest it
    /// evaluates is the same pull-request-controlled manifest the build
    /// itself compiles, so the evaluation adds no trust the build does
    /// not already require.
    public static func compileExclusions(
        repoRoot: URL,
        pipelineEnvironment: [String: String]
    ) throws -> Set<String> {
        // The dump must never touch the package's own `.build` workspace:
        // SwiftPM takes an exclusive lock there, and the pipeline itself
        // is documented to run as `swift run VendirSync` — a SwiftPM
        // process holding exactly that lock for the whole lifetime of the
        // scan. A bare dump-package would then wait forever on the very
        // process waiting on it. A per-invocation scratch workspace is the
        // whole fix: isolated, private to the run, and cheap because the
        // shared manifest cache still serves the compilation.
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("vendirsync-dump-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: scratch) }
        let result = try ProcessRunner.runOnPath(
            "swift",
            args: ["package", "dump-package", "--scratch-path", scratch.path],
            cwd: repoRoot,
            environment: pipelineEnvironment
        )
        guard result.status == 0 else {
            throw Failure.dumpPackageFailed(result.stderr)
        }
        // Standard output is guaranteed valid UTF-8 by the runner —
        // invalid bytes throw CaptureFailure before this point.
        let data = Data(result.stdout.utf8)
        guard let manifest = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let targets = manifest["targets"] as? [[String: Any]]
        else {
            throw Failure.dumpPackageFailed("unparseable manifest JSON")
        }
        let fileManager = FileManager.default
        var exclusions = Set<String>()
        var compiledTargetsSeen: Set<String> = []
        for target in targets {
            guard let name = target["name"] as? String,
                  name == "libcrypto" || name == "libssl"
            else { continue }
            compiledTargetsSeen.insert(name)
            // The scan's whole arithmetic is a model of one exact build
            // shape: regular auto-discovered targets in the default
            // layout. Every manifest feature that changes *what compiles*
            // outside that model is a desynchronization the comparison
            // cannot see — so each is a refusal rather than a parameter.
            // A non-regular target links prebuilt artifacts while the
            // scan validates source; an explicit `sources` list both
            // compiles declared files the suffix vocabulary cannot see
            // and drops undeclared `.c` files out of compilation while
            // they still count as present; a resources assignment pulls
            // files out of compilation through a door the exclusions
            // arithmetic never subtracts; a build-tool plugin injects
            // generated compilation units the inventory cannot see.
            guard target["type"] as? String == "regular" else {
                throw Failure.nonRegularTargetType(name)
            }
            guard target["sources"] == nil else {
                throw Failure.explicitSourcesDeclared(name)
            }
            if let resources = target["resources"] as? [Any], !resources.isEmpty {
                throw Failure.targetResourcesDeclared(name)
            }
            if let plugins = target["pluginUsages"] as? [Any], !plugins.isEmpty {
                throw Failure.targetPluginUsageDeclared(name)
            }
            // The scan's inventory roots and exclusion arithmetic are
            // spelled `Sources/<name>` throughout — sound only while the
            // targets actually live there. `dump-package` omits `path`
            // for default-layout targets and carries it for custom ones,
            // so a custom path is detectable exactly: anything but the
            // default desynchronizes the scan from the build — the
            // inventory would walk trees the build does not compile
            // while the tree it does compile goes unscanned — and
            // refuses rather than answering about the wrong layout.
            let targetPath = target["path"] as? String ?? "Sources/\(name)"
            guard targetPath == "Sources/\(name)" else {
                throw Failure.nonDefaultTargetPath(name)
            }
            let excluded = target["exclude"] as? [String] ?? []
            for entry in excluded {
                guard !entry.hasPrefix("/"),
                      !entry.split(separator: "/").contains("..")
                else {
                    throw Failure.malformedExclusionEntry(entry)
                }
                let vendored = "Sources/\(name)/\(entry)"
                var isDirectory: ObjCBool = false
                guard fileManager.fileExists(
                    atPath: repoRoot.appendingPathComponent(vendored).path,
                    isDirectory: &isDirectory
                ) else {
                    throw Failure.exclusionNamesNothing(vendored)
                }
                if isDirectory.boolValue {
                    // The walk reports errors: an unreadable exclusion
                    // directory silently subtracting nothing would leave
                    // the suppression input unaccounted for.
                    for sub in try relativePathsBeneath(
                        rootURL: repoRoot.appendingPathComponent(vendored),
                        displayRoot: vendored
                    ) where isCompilableSource(sub) {
                        exclusions.insert("\(vendored)/\(sub)")
                    }
                } else {
                    exclusions.insert(vendored)
                }
            }
        }
        guard compiledTargetsSeen == ["libcrypto", "libssl"] else {
            throw Failure.compiledTargetsMissing
        }
        // The suppression input's final bound: every compilable file the
        // exclusions name must be one of the two pinned textual-inclusion
        // sources. Anything else — a file entry added directly, or a
        // directory entry expanding over compilable content — is a
        // subtraction the design never legitimizes, and it refuses here
        // rather than running the comparison with evidence missing.
        let unpinned = exclusions
            .filter { isCompilableSource($0) && !pinnedCompilableExclusions.contains($0) }
            .sorted()
        guard unpinned.isEmpty else {
            throw Failure.unpinnedCompilableExclusion(unpinned)
        }
        return exclusions
    }

    /// The Perl program that serializes `%unified_info` to JSON. It is
    /// deliberately serialization and nothing else: `configdata.pm` is
    /// executable Perl, so only a Perl interpreter may evaluate it — but
    /// every decision about the graph lives in the Swift walker. Two
    /// trust facts shape how it is invoked:
    ///
    ///   - loading the file is not inert. Perl processes `use`
    ///     statements at compile time wherever they sit, so the load
    ///     pulls upstream modules (OpenSSL::Config::Query, Text::Template
    ///     and others) from the checkout — acceptable only because this
    ///     runs after the pin match has authenticated the tree;
    ///   - the file's own `use lib '.'` puts the process working
    ///     directory on the module search path while it loads, so the
    ///     working directory is a trust input: always the verified
    ///     checkout, never the repository root or a shared temp
    ///     directory.
    ///
    /// The configdata path arrives as an argument — never interpolated
    /// into the program text — and must be absolute: `do` with a
    /// relative path fails because `.` is no longer in @INC for that
    /// purpose. `do` failure modes die loudly rather than emitting an
    /// empty document.
    static let unifiedInfoDumpProgram = """
    use strict; use warnings;
    my $path = $ARGV[0];
    defined $path or die "closure-dump: configdata path argument required\\n";
    my $result = do $path;
    $@ and die "closure-dump: evaluation failed: $@\\n";
    defined $result or die "closure-dump: unreadable: $!\\n";
    print encode_json({
        sources => $configdata::unified_info{sources},
        depends => $configdata::unified_info{depends},
    });
    """

    /// The dump's decode shape. Both keys are non-optional — a document
    /// missing either fails decoding, because absent data is a refusal,
    /// never an empty answer.
    struct UnifiedInfoDump: Decodable {
        var sources: [String: [String]]
        var depends: [String: [String]]
    }

    /// Dump the `%unified_info` build graph from the checkout's
    /// configdata.pm and walk it to the production .c closure. Every
    /// failure here is closed: a failed or unevaluable load, undecodable
    /// output, a missing key, or an empty closure all throw — an empty
    /// closure would otherwise mark every vendored file positive, loud
    /// but useless as a diagnosis. The checkout arrives as a
    /// `VerifiedCheckout` rather than a bare URL because the load is not
    /// inert — Perl evaluates the tree's own modules while reading
    /// configdata.pm — so the type system, not caller discipline, is what
    /// stands between upstream code execution and the pin match.
    static func productionClosure(
        checkout: VerifiedCheckout,
        environment: [String: String]
    ) throws -> Set<String> {
        let cacheURL = checkout.cacheURL
        let configdata = cacheURL.appendingPathComponent("configdata.pm")
        guard configdata.path.hasPrefix("/") else {
            throw Failure.extractorFailed("configdata path is not absolute: \(configdata.path)")
        }
        let result = try ProcessRunner.runOnPath(
            "perl",
            args: [
                "-MJSON::PP=encode_json",
                "-e", unifiedInfoDumpProgram,
                "--", configdata.path,
            ],
            cwd: cacheURL,
            environment: environment
        )
        guard result.status == 0 else {
            throw Failure.extractorFailed(result.stderr)
        }
        // The runner guarantees valid UTF-8 on standard output — invalid
        // bytes throw CaptureFailure before this point — so the re-encode
        // here cannot fail and needs no guard of its own.
        let data = Data(result.stdout.utf8)
        let dump: UnifiedInfoDump
        do {
            dump = try JSONDecoder().decode(UnifiedInfoDump.self, from: data)
        } catch {
            throw Failure.extractorFailed("undecodable dump: \(error.localizedDescription)")
        }
        let closure = UnifiedInfoWalk.productionClosure(
            sources: dump.sources,
            depends: dump.depends
        )
        guard !closure.isEmpty else {
            throw Failure.extractorFailed("empty closure — the dump carried no reachable sources")
        }
        return closure
    }

    /// The scan itself, in both directions: positives are vendored files
    /// outside the closure once compile exclusions are subtracted, and
    /// omissions are closure members the vendored tree does not carry.
    /// Runs in the ordering contract's second refusal stage — after
    /// Configure, before make. The checkout is the pin match's token for
    /// the same reason the dump takes it: the scan is the moment upstream
    /// Perl first executes, and the compiler should enforce what a
    /// comment could only ask.
    static func scanPositives(
        repoRoot: URL,
        checkout: VerifiedCheckout,
        environment: [String: String],
        pipelineEnvironment: [String: String] = ProcessInfo.processInfo.environment,
        report: (String) -> Void = { _ in }
    ) throws -> (positives: Set<String>, omissions: Set<String>) {
        let closure = try productionClosure(
            checkout: checkout,
            environment: environment
        )
        report("closure-scan: production closure carries \(closure.count) .c files")
        let inventory = try vendoredInventory(repoRoot: repoRoot)
        // The one suppression-capable input is produced by whichever
        // `swift` the pipeline environment's PATH finds — deliberately
        // the inherited environment rather than the constructed one,
        // because the toolchain is not always /usr/bin/swift. That makes
        // the binary's provenance part of the scan's evidence: resolve
        // it exactly the way the exec lookup will and report it, so a
        // shimmed path is visible in the output rather than silent.
        let swiftPath = resolveOnPath("swift", environment: pipelineEnvironment, cwd: repoRoot) ?? "(unresolved)"
        report("closure-scan: dump-package through swift at \(swiftPath)")
        let exclusions = try compileExclusions(
            repoRoot: repoRoot,
            pipelineEnvironment: pipelineEnvironment
        )
        // The subtraction is vendored-path exact: an exclusion suppresses
        // only the files it names on disk, never a different file whose
        // upstream key would merely alias. Keying happens afterward, so
        // collisions refuse exactly on the set the build compiles.
        let keys = try upstreamKeys(forVendoredPaths: inventory.subtracting(exclusions))
        let positives = keys.subtracting(closure)
        report("closure-scan: \(inventory.count) vendored compilable files, \(positives.count) positive(s) outside the closure")
        // The positive set is the scan's evidence, and the ledger refusal
        // that follows consumes it — so the contents belong in the report,
        // not just the count: a count alone would leave a maintainer
        // diagnosing a violation with the names nowhere in the output.
        for positive in positives.sorted() {
            report("closure-scan: positive: \(positive)")
        }
        // The reverse direction is the scan's other half: the closure
        // members the vendored tree does *not* carry. Exact-equality
        // against the omissions pin is what makes a loosened `vendir.yml`
        // exclusion a refusal — the forward comparison cannot see that
        // drift, because a re-admitted closure member is never positive.
        let omissions = closure.subtracting(keys)
        report("closure-scan: \(omissions.count) omission(s) — closure members deliberately not vendored")
        for omission in omissions.sorted() {
            report("closure-scan: omission: \(omission)")
        }
        return (positives: positives, omissions: omissions)
    }

    /// Refuse when either direction of the closure correspondence
    /// disagrees with its pin: positives against the debt ledger —
    /// vendored files outside the closure, dead weight the copying
    /// filters admitted — and omissions against the intentional-omissions
    /// pin, closure members the filters deliberately never admit. Exact
    /// equality in both directions: a widened filter admitting dead
    /// weight shows in the first, a loosened exclusion re-admitting a
    /// disabled algorithm's source shows in the second, and a narrowed
    /// filter dropping live content shows in both.
    public static func refuseIfViolation(positives: Set<String>, omissions: Set<String>) throws {
        // Both directions are computed before any throw: a change that
        // drifts both — a filter reshaping can do exactly that — refuses
        // once with the whole picture, never twice with the first
        // refusal hiding the second.
        let positivesMismatch = ledgerViolation(positives: positives, ledger: debtLedger)
        let omissionsMismatch = ledgerViolation(positives: omissions, ledger: intentionalOmissions)
        if positivesMismatch != nil || omissionsMismatch != nil {
            throw Violation(positives: positivesMismatch, omissions: omissionsMismatch)
        }
    }
}

#endif
