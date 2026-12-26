// PrefetchIntegrationTests — the prefetch half of the pipeline exercised
// end to end against real fixture repositories: fresh clones of a local
// upstream, hostile maintainer environments, and every refusal the
// ordering contract promises. These are the tests whose absence let the
// per-user-attributes hole through: the hostile-git-configuration case
// is not a scenario, it is the first test below the happy path.

import Foundation
import Testing

@testable import VendirSyncLib

@Suite("Prefetch integration — fixture git repositories")
struct PrefetchIntegrationTests {
    /// The inherited environment a hostile maintainer shell might carry,
    /// layered over a hostile per-user home: repository-redirecting,
    /// command-carrying, and configuration-smuggling variables all
    /// present. None of it may reach the child.
    static func hostileInheritedEnvironment(home: URL, gitDir: URL) -> [String: String] {
        [
            "HOME": home.path,
            "XDG_CONFIG_HOME": home.appendingPathComponent(".config").path,
            "GIT_DIR": gitDir.path,
            "GIT_WORK_TREE": gitDir.path,
            "GIT_INDEX_FILE": gitDir.appendingPathComponent("index").path,
            "GIT_OBJECT_DIRECTORY": gitDir.path,
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": gitDir.path,
            "GIT_SSH_COMMAND": "/bin/false",
            "GIT_PROXY_COMMAND": "/bin/false",
            "GIT_EXEC_PATH": "/nonexistent",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.autocrlf",
            "GIT_CONFIG_VALUE_0": "true",
            "GIT_CONFIG_PARAMETERS": "'core.autocrlf=true'",
            // The config-file redirects too — pointing at the hostile
            // home's own .gitconfig, where the autocrlf payload lives,
            // because a leaked redirect is as effective as a smuggled
            // parameter.
            "GIT_CONFIG_GLOBAL": "\(home.path)/.gitconfig",
            "GIT_CONFIG_SYSTEM": "\(home.path)/.gitconfig",
        ]
    }

    static func makeHostileHome(in scratch: URL) throws -> URL {
        let home = scratch.appendingPathComponent("hostile-home")
        let attributesDir = home.appendingPathComponent(".config/git")
        try FileManager.default.createDirectory(at: attributesDir, withIntermediateDirectories: true)
        try Data("* text eol=crlf\n".utf8)
            .write(to: attributesDir.appendingPathComponent("attributes"))
        // A global config in the hostile home too — the configuration
        // isolation must keep it inert alongside the attributes.
        try Data("[core]\n\tautocrlf = true\n".utf8)
            .write(to: home.appendingPathComponent(".gitconfig"))
        return home
    }

    @Test("happy path — clone, verification, and the checkout all agree")
    func happyPath() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        try Prefetch.prepare(
            cacheURL: cache,
            repoRoot: project,
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )

        let cloned = try Data(contentsOf: cache.appendingPathComponent("src.txt"))
        #expect(cloned == Data("line one\nline two\n".utf8))
    }

    @Test("hostile per-user git attributes cannot rewrite checkout bytes")
    func hostileAttributesHome() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let hostileHome = try Self.makeHostileHome(in: fixture.scratch)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        // The measured host failure: `* text eol=crlf` in the per-user
        // attributes file rewrites checkout bytes while every object
        // verification still passes. Under the isolation the redirect
        // home is empty, so the checkout must carry the blob's exact
        // LF-only bytes.
        try Prefetch.prepare(
            cacheURL: cache,
            repoRoot: project,
            sidecar: fixture.sidecar,
            inheritedEnvironment: Self.hostileInheritedEnvironment(home: hostileHome, gitDir: fixture.repository)
        )

        let cloned = try Data(contentsOf: cache.appendingPathComponent("src.txt"))
        #expect(!cloned.contains(0x0D), "carriage return found — host attributes reached the checkout")
        #expect(cloned == Data("line one\nline two\n".utf8))
    }

    @Test("hostile inherited variables are absent from the environment git actually receives")
    func hostileEnvironmentVariables() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let hostileHome = try Self.makeHostileHome(in: fixture.scratch)
        let hostile = Self.hostileInheritedEnvironment(home: hostileHome, gitDir: fixture.repository)

        // Assert on the produced environment directly rather than
        // inferring absence from clone behavior: over a file:// transport
        // the command-carrying variables are never consulted even when
        // they leak, so a passing clone cannot distinguish "absent" from
        // "present but unexercised". The unit decision table in
        // GitIsolationTests pins the key shapes one at a time; this is
        // the whole hostile map against the real scoped construction.
        // Three shapes matter: keys with no legitimate value vanish
        // outright, and the keys isolation itself sets carry the
        // isolation's value — never the inherited one.
        let overridden: Set<String> = ["HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"]
        try GitIsolation.withEnvironment(inherited: hostile) { environment in
            for (key, _) in hostile where !overridden.contains(key) {
                #expect(environment[key] == nil, "\(key) reached the child environment")
            }
            #expect(environment["HOME"] != hostile["HOME"])
            #expect(environment["XDG_CONFIG_HOME"] != hostile["XDG_CONFIG_HOME"])
            #expect(environment["GIT_CONFIG_GLOBAL"] == "/dev/null")
            #expect(environment["GIT_CONFIG_SYSTEM"] == "/dev/null")
        }
    }

    @Test("repository-local core.fsmonitor refuses outright — the allowlist leg fires ahead of the override it backs")
    func fsmonitorConfigurationRefuses() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        try Prefetch.prepare(
            cacheURL: cache,
            repoRoot: project,
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )

        // The two layers in their measured order. `core.fsmonitor`
        // names a command `git status` executes — a plain `git status`
        // runs it — and the command-scope override at every inspection
        // invocation is the inner layer: it outranks repository config
        // for that fixed-name key. The outer layer is the
        // configuration refusal, and it fires first — a cache whose
        // local config carries keys clone never writes is convicted
        // before any cache-consulting invocation runs, so the
        // execution the override exists to prevent can never even be
        // attempted. The test asserts both halves of that contract:
        // the refusal is the control, and the absent sentinel proves
        // nothing executed on the way to it.
        let sentinel = fixture.scratch.appendingPathComponent("fsmonitor-sentinel")
        try GitTestFixtures.git(
            ["config", "core.fsmonitor", "sh -c 'echo ran >> \"\(sentinel.path)\"'"],
            cwd: cache
        )
        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.verify(
                cacheURL: cache,
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCacheConfiguration = failure else {
            Issue.record("expected unsafeCacheConfiguration, got \(failure)")
            return
        }
        #expect(
            !FileManager.default.fileExists(atPath: sentinel.path),
            "fsmonitor hook executed — verification reached a cache-consulting leg ahead of the configuration refusal"
        )
    }

    @Test("a cache-controlled clean filter refuses before any leg can execute it, and the sentinel never appears")
    func filterDriverRefusesBeforeExecution() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        try Prefetch.prepare(
            cacheURL: cache,
            repoRoot: project,
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )

        // The exact shape the jury reproduced: the filter command is
        // repository-local content, the driver name is attacker-chosen
        // so no `-c` list can enumerate it, and a working-tree
        // `.gitattributes` arms it across the tree — attributes in the
        // tree are the half an attacker gets for free, which is why the
        // config key is the leg that must convict. The working file is
        // made stat-dirty so that, were the status leg ever reached,
        // the clean filter would run. Verification must instead refuse
        // before any invocation that consults the configuration — the
        // evidence must name the config key itself, proving the parse
        // is what fired rather than some earlier shape check, and the
        // absent sentinel proves nothing executed on the way.
        let sentinel = fixture.scratch.appendingPathComponent("filter-sentinel")
        try GitTestFixtures.git(
            ["config", "filter.pwn.clean", "sh -c 'echo ran >> \"\(sentinel.path)\"'"],
            cwd: cache
        )
        try "* filter=pwn\n".write(
            to: cache.appendingPathComponent(".gitattributes"),
            atomically: true,
            encoding: .utf8
        )
        let tracked = cache.appendingPathComponent("src.txt")
        try "tampered\n".write(to: tracked, atomically: true, encoding: .utf8)

        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.verify(
                cacheURL: cache,
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCacheConfiguration(let evidence) = failure else {
            Issue.record("expected unsafeCacheConfiguration, got \(failure)")
            return
        }
        #expect(
            evidence.contains("filter.clean"),
            "the refusal must name the configuration key — a lesser check firing first would leave the parse unproven, got: \(evidence)"
        )
        #expect(
            !FileManager.default.fileExists(atPath: sentinel.path),
            "the clean filter executed — verification reached a cache-consulting leg ahead of the configuration refusal"
        )
    }

    @Test("a CRLF config refuses with the parse evidence, and the filter it smuggles never executes")
    func crlfConfigRefusesBeforeExecution() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        try Prefetch.prepare(
            cacheURL: cache,
            repoRoot: project,
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )

        // The byte-level smuggle the panel reproduced: git normalizes
        // CRLF line endings while reading config, so a file written
        // wholly in CRLF is legitimate config to git — the armed
        // filter below is live as far as the status leg is concerned —
        // while a parser splitting naively on the newline character
        // sees one long line. The refusal must fire on the carriage
        // return itself, and the working-tree attributes plus the
        // stat-dirty file make the execution real if it ever reaches.
        let sentinel = fixture.scratch.appendingPathComponent("crlf-sentinel")
        let configPath = cache.appendingPathComponent(".git/config")
        var text = try String(contentsOf: configPath, encoding: .utf8)
        text += "[filter \"pwn\"]\n\tclean = sh -c 'echo ran >> \"\(sentinel.path)\"'\n"
        try Data(text.replacingOccurrences(of: "\n", with: "\r\n").utf8).write(to: configPath)
        try "* filter=pwn\n".write(
            to: cache.appendingPathComponent(".gitattributes"),
            atomically: true,
            encoding: .utf8
        )
        try "tampered\n".write(to: cache.appendingPathComponent("src.txt"), atomically: true, encoding: .utf8)

        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.verify(
                cacheURL: cache,
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCacheConfiguration(let evidence) = failure else {
            Issue.record("expected unsafeCacheConfiguration, got \(failure)")
            return
        }
        #expect(evidence.contains("carriage return"), "the CRLF itself must be the conviction, got: \(evidence)")
        #expect(
            !FileManager.default.fileExists(atPath: sentinel.path),
            "the smuggled filter executed — the CRLF parse divergence is open"
        )
    }

    @Test("a .git/commondir redirect refuses before git's configuration lookup relocates, and nothing executes")
    func commondirRefusesBeforeExecution() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        try Prefetch.prepare(
            cacheURL: cache,
            repoRoot: project,
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )

        // git resolves `config` and `info/` through a `commondir` file
        // in the gitdir, so a planted one relocates the very files the
        // configuration leg vets to content it would never open — and
        // clone never writes the file, which makes its presence the
        // conviction. The foreign gitdir carries an armed filter to
        // prove nothing consults it: if verification ever asked git
        // before refusing, the armed surface is what git would load.
        let foreign = fixture.scratch.appendingPathComponent("foreign-gitdir")
        try FileManager.default.createDirectory(at: foreign, withIntermediateDirectories: true)
        let sentinel = fixture.scratch.appendingPathComponent("commondir-sentinel")
        try """
        [filter "pwn"]
        \tclean = sh -c 'echo ran >> "\(sentinel.path)"'
        """.write(to: foreign.appendingPathComponent("config"), atomically: true, encoding: .utf8)
        try "\(foreign.path)\n".write(
            to: cache.appendingPathComponent(".git/commondir"),
            atomically: true,
            encoding: .utf8
        )

        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.verify(
                cacheURL: cache,
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCacheConfiguration(let evidence) = failure else {
            Issue.record("expected unsafeCacheConfiguration, got \(failure)")
            return
        }
        #expect(evidence.contains("commondir"), "the entries allowlist must name the planted entry, got: \(evidence)")
        #expect(
            !FileManager.default.fileExists(atPath: sentinel.path),
            "the foreign configuration was consulted — verification asked git ahead of the entries refusal"
        )
    }

    @Test("a symlinked .git refuses — clone writes a real directory, and the relocation is the anomaly")
    func symlinkedGitDirectoryRefuses() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        try Prefetch.prepare(
            cacheURL: cache,
            repoRoot: project,
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )

        // lstat semantics are the whole check: `fileExists` follows the
        // link and answers directory-true for a symlinked `.git` — the
        // relocation the leg is documented to refuse admitted through
        // the metadata question itself.
        let realGitdir = fixture.scratch.appendingPathComponent("relocated-gitdir")
        try FileManager.default.moveItem(
            at: cache.appendingPathComponent(".git"),
            to: realGitdir
        )
        try FileManager.default.createSymbolicLink(
            at: cache.appendingPathComponent(".git"),
            withDestinationURL: realGitdir
        )

        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.verify(
                cacheURL: cache,
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCacheConfiguration = failure else {
            Issue.record("expected unsafeCacheConfiguration, got \(failure)")
            return
        }
    }

    @Test("a wrong recorded commit refuses with commitMismatch")
    func commitMismatch() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        var sidecar = fixture.sidecar
        sidecar.sha = String(repeating: "0", count: 40)
        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.prepare(
                cacheURL: cache,
                repoRoot: project,
                sidecar: sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .commitMismatch(let expected, _) = failure else {
            Issue.record("expected commitMismatch, got \(failure)")
            return
        }
        #expect(expected == sidecar.sha)
    }

    @Test("a mistyped recorded epoch refuses with epochMismatch")
    func epochMismatch() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        var sidecar = fixture.sidecar
        sidecar.committedAtEpoch += 1
        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.prepare(
                cacheURL: cache,
                repoRoot: project,
                sidecar: sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .epochMismatch(let commitEpoch, let sidecarEpoch) = failure else {
            Issue.record("expected epochMismatch, got \(failure)")
            return
        }
        #expect(commitEpoch + 1 == sidecarEpoch)
    }

    @Test("a malformed sidecar refuses before anything is deleted or fetched")
    func malformedSidecarRefusesBeforeDeletion() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        // Pre-seed the cache path: the validation must fire before the
        // unconditional deletion, so the marker survives the refusal.
        try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)
        let marker = cache.appendingPathComponent("marker")
        try Data("untouched".utf8).write(to: marker)

        var sidecar = fixture.sidecar
        sidecar.url = "--upload-pack=echo-pwned"
        // The validator is the pin match's shared decision table, but the
        // failure surfaces in the prefetch family's own type — a caller
        // catching `Prefetch.Failure` must never need to know a second
        // error enum exists.
        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.prepare(
                cacheURL: cache,
                repoRoot: project,
                sidecar: sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .malformedSidecarValue(let field, _) = failure else {
            Issue.record("expected malformedSidecarValue, got \(failure)")
            return
        }
        #expect(field == "sidecar.url")
        #expect(FileManager.default.fileExists(atPath: marker.path))
    }

    @Test("the repository itself and its ancestors are never deleted")
    func unsafeCachePathsRefuse() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let marker = project.appendingPathComponent("marker")
        try Data("untouched".utf8).write(to: marker)

        // Only throwaway paths go through the real deleting control path:
        // even if the guard regressed entirely, the worst outcome is the
        // fixture deleting itself. The descendant cases are the sharp
        // ones — the repository's own `.git` and a working subtree both
        // sit inside the repository, where the cache legitimately lives,
        // so no descendant rule can catch them; the allowlist is the only
        // sound shape. Around them the spelling variants — traversal, a
        // trailing slash, a symlink, a case variant — and the boundary
        // itself: the cache root exactly is not strictly beneath itself.
        let projectLink = fixture.scratch.appendingPathComponent("project-link")
        try FileManager.default.createSymbolicLink(at: projectLink, withDestinationURL: project)
        for cache in [
            project.appendingPathComponent(".git"),      // the panel's case: the repository's soul
            project.appendingPathComponent("Sources"),   // any tracked working subtree
            project.appendingPathComponent(".vendir-cache"),  // the root itself is not beneath itself
            project,                              // the repository itself
            fixture.scratch,                      // an ancestor of it
            project.appendingPathComponent("."),  // self through the dot spelling
            fixture.scratch.appendingPathComponent("cache/../project"),  // through traversal
            URL(fileURLWithPath: project.path + "/"),   // the trailing-slash spelling
            projectLink,                          // through a symlink the kernel resolves
            URL(fileURLWithPath: project.path.uppercased()),  // case-variant — exact-case comparison
        ] {
            let failure = try #require(throws: Prefetch.Failure.self) {
                try Prefetch.cloneFresh(
                    cacheURL: cache,
                    repoRoot: project,
                    sidecar: fixture.sidecar,
                    inheritedEnvironment: ProcessInfo.processInfo.environment
                )
            }
            guard case .unsafeCachePath = failure else {
                Issue.record("expected unsafeCachePath for \(cache.path), got \(failure)")
                continue
            }
        }
        #expect(FileManager.default.fileExists(atPath: marker.path))
        #expect(FileManager.default.fileExists(atPath: fixture.scratch.path))
    }

    @Test("the cache-root allowlist answers every shape as pure data — no deletion anywhere")
    func unsafeCacheSpellingRefusals() {
        // The allowlist inverts the old blocklist's question: not "is
        // this the repository or above it" — a question no descendant
        // rule can answer safely, because the cache lives inside the
        // repository — but "is this strictly beneath the one directory
        // the pipeline owns". No path here is ever handed to a deleting
        // call. Canonicalization seeing through symlinks, case, trailing
        // slashes and traversal is pinned through the live control path
        // in unsafeCachePathsRefuse above, where a wrong answer would
        // really delete.
        let cacheRoot = Prefetch.canonicalizedForDeletionComparison(
            URL(fileURLWithPath: "/var/tmp/project/.vendir-cache")
        )
        // Permitted: strictly beneath the root, at any depth.
        #expect(Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: cacheRoot + "/openssl", cacheRootPath: cacheRoot
        ))
        #expect(Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: cacheRoot + "/openssl/nested/deeper", cacheRootPath: cacheRoot
        ))
        // Refused: the root itself, its parent chain, the repository's
        // own children, and everything else in the world.
        #expect(!Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: cacheRoot, cacheRootPath: cacheRoot
        ))
        #expect(!Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: "/", cacheRootPath: cacheRoot
        ))
        let repository = URL(fileURLWithPath: cacheRoot).deletingLastPathComponent().path
        #expect(!Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: repository, cacheRootPath: cacheRoot
        ))
        #expect(!Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: repository + "/.git", cacheRootPath: cacheRoot
        ))
        #expect(!Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: repository + "/Sources", cacheRootPath: cacheRoot
        ))
        // Prefix resemblance is not containment: a sibling merely
        // sharing the root's leading characters lacks the separator.
        #expect(!Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: cacheRoot + "-evil/openssl", cacheRootPath: cacheRoot
        ))
        // Case is significant, on every host: the predicate compares
        // exact bytes, so a case-variant spelling of the root's leading
        // components is not containment. On a case-sensitive filesystem
        // that spelling names a *different directory* — the fold the
        // panel removed was more permissive exactly where it mattered —
        // and even on a case-insensitive one the conservative answer is
        // refusal, since the raw spelling never reaches the operations.
        let upperRoot = cacheRoot.replacingOccurrences(of: ".vendir-cache", with: ".Vendir-Cache")
        #expect(upperRoot != cacheRoot)
        #expect(!Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: upperRoot + "/openssl", cacheRootPath: cacheRoot
        ))
        // And the variant directory deeper down — inside the root but
        // case-shifted — is still strictly contained, because containment
        // is about position, not about second-guessing the leaf's case:
        // the leaf does not exist yet, and whatever case the caller
        // spells is the case the operations create.
        #expect(Prefetch.cacheSpellingIsWithinCacheRoot(
            cachePath: cacheRoot + "/OpenSSL", cacheRootPath: cacheRoot
        ))
    }

    @Test("the canonicalization resolves symlinks and case before comparing")
    func canonicalizationResolves() throws {
        // A self-made symlink rather than a platform path: /var happens
        // to be a symlink on macOS but not Linux, while a scratch
        // symlink behaves identically everywhere.
        let scratch = try GitTestFixtures.makeScratch()
        defer { try? FileManager.default.removeItem(at: scratch) }
        let real = scratch.appendingPathComponent("real")
        // The directory name carries fixed mixed case, so the case-fold
        // proof below never depends on the random letters in the scratch
        // root's own name.
        try FileManager.default.createDirectory(
            at: real.appendingPathComponent("InNeR"),
            withIntermediateDirectories: true
        )
        let link = scratch.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: real)

        let viaLink = Prefetch.canonicalizedForDeletionComparison(
            link.appendingPathComponent("InNeR")
        )
        let direct = Prefetch.canonicalizedForDeletionComparison(
            real.appendingPathComponent("InNeR")
        )
        #expect(viaLink == direct)
        // Case is never folded — the comparison is security-critical,
        // and folding is only ever correct on case-insensitive
        // filesystems while being *more permissive* on case-sensitive
        // ones, which is backwards for a guard. What canonicalization
        // owes instead: existing prefixes resolve to the filesystem's
        // own canonical case (realpath's answer, correct on every host),
        // and a not-yet-existing tail is preserved byte-for-byte —
        // case included — so a case-variant spelling of the cache root
        // on a case-sensitive host fails containment and refuses, never
        // deletes the wrong directory. Pin both halves: the tail survives
        // verbatim, and it survives with its exact case.
        let tail = Prefetch.canonicalizedForDeletionComparison(
            real.appendingPathComponent("InNeR/NoT-Yet-Created/Leaf")
        )
        #expect(tail.hasSuffix("/NoT-Yet-Created/Leaf"))
        #expect(tail == direct + "/NoT-Yet-Created/Leaf")
    }

    @Test("a symlinked cache root canonicalizes outside itself and refuses")
    func symlinkedCacheRootRefuses() throws {
        // The containment root is constructed as a literal —
        // `<repo>/.vendir-cache` — while the cache path's existing
        // prefixes resolve through the kernel. A `.vendir-cache` that is
        // itself a symlink therefore canonicalizes the cache path to
        // wherever the link points, which is not beneath the literal
        // root, and the guard refuses. That is the correct conservative
        // answer: production's cache root is a plain directory, and a
        // symlinked one is nothing the pipeline ever makes.
        let scratch = try GitTestFixtures.makeScratch()
        defer { try? FileManager.default.removeItem(at: scratch) }
        let project = scratch.appendingPathComponent("project")
        let outside = scratch.appendingPathComponent("outside")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
        let marker = outside.appendingPathComponent("marker")
        try Data("untouched".utf8).write(to: marker)
        try FileManager.default.createSymbolicLink(
            at: project.appendingPathComponent(".vendir-cache"),
            withDestinationURL: outside
        )

        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.cloneFresh(
                cacheURL: project.appendingPathComponent(".vendir-cache/openssl"),
                repoRoot: project,
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCachePath = failure else {
            Issue.record("expected unsafeCachePath, got \(failure)")
            return
        }
        #expect(FileManager.default.fileExists(atPath: marker.path))
    }

    @Test("dot components in the cache spelling refuse before any resolution")
    func dotComponentsRefuse() throws {
        // The panel's end-to-end escape, reproduced as a regression
        // fixture: `.vendir-cache/link/../victim` standardizes
        // lexically to `.vendir-cache/victim` — inside the root, guard
        // passed — while the kernel resolves `link` first and `..`
        // against its *target*, landing outside. No legitimate spelling
        // ever carries a dot, so the guard refuses them outright rather
        // than reasoning about which resolution is real. The fixture
        // builds the exact hostile shape and asserts the outside
        // directory survives; the plain shapes are alongside.
        let scratch = try GitTestFixtures.makeScratch()
        defer { try? FileManager.default.removeItem(at: scratch) }
        let project = scratch.appendingPathComponent("project")
        let victim = scratch.appendingPathComponent("victim")
        try FileManager.default.createDirectory(at: victim, withIntermediateDirectories: true)
        let marker = victim.appendingPathComponent("marker")
        try Data("untouched".utf8).write(to: marker)
        let cacheRoot = project.appendingPathComponent(".vendir-cache")
        try FileManager.default.createDirectory(at: cacheRoot, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(
            at: cacheRoot.appendingPathComponent("link"),
            withDestinationURL: scratch
        )

        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let escapePath = cacheRoot.path + "/link/../openssl"
        for spelling in [
            escapePath,                                  // the escape itself
            cacheRoot.path + "/../openssl",              // plain traversal
            cacheRoot.path + "/./openssl",               // the dot spelling
            project.path + "/./.vendir-cache/openssl",   // a dot mid-prefix
        ] {
            let failure = try #require(throws: Prefetch.Failure.self) {
                try Prefetch.cloneFresh(
                    cacheURL: URL(fileURLWithPath: spelling),
                    repoRoot: project,
                    sidecar: fixture.sidecar,
                    inheritedEnvironment: ProcessInfo.processInfo.environment
                )
            }
            guard case .unsafeCachePath = failure else {
                Issue.record("expected unsafeCachePath for \(spelling), got \(failure)")
                continue
            }
        }
        #expect(FileManager.default.fileExists(atPath: marker.path))
    }

    @Test("a cache that is not a repository refuses typed — never a bare runner error")
    func corruptCacheLookupFailure() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        // An ordinary empty directory as the cache. The failure must
        // surface inside the prefetch failure family rather than the
        // runner's error type leaking past the abstraction — callers
        // catching the family would otherwise miss the shape entirely.
        // The convicting leg is the configuration surface, not the
        // identity lookup: the parse runs before the first git
        // invocation of any kind, and a directory with no `.git` at all
        // is the outermost anomaly — the refusal is the configuration
        // case, typed, before any rev-parse ever runs.
        let cache = fixture.scratch.appendingPathComponent("not-a-repo")
        try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)

        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.verify(
                cacheURL: cache,
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCacheConfiguration = failure else {
            Issue.record("expected unsafeCacheConfiguration, got \(failure)")
            return
        }
    }

    @Test("the empty redirect home is private, empty, and cleaned up")
    func redirectHomeLifecycle() throws {
        var observedHome: String?
        var observedListing: [String]?
        var observedPermissions: Int?
        try GitIsolation.withEnvironment(inherited: ProcessInfo.processInfo.environment) { environment in
            observedHome = environment["HOME"]
            if let home = environment["HOME"] {
                observedListing = try FileManager.default.contentsOfDirectory(atPath: home)
                let attributes = try FileManager.default.attributesOfItem(atPath: home)
                observedPermissions = attributes[.posixPermissions] as? Int
            }
            #expect(environment["XDG_CONFIG_HOME"] == environment["HOME"])
        }
        let home = try #require(observedHome)
        #expect(observedListing?.isEmpty == true)
        // "Private" is a measurable property: 0700 — anything wider and a
        // co-tenant could plant config into the redirect the isolation
        // exists to keep empty.
        #expect(observedPermissions == 0o700)
        #expect(!FileManager.default.fileExists(atPath: home), "redirect home leaked past the invocation scope")
    }

    @Test("the public door — clone, pin match, checkout legs, and the minted token")
    func prepareThroughThePublicDoor() throws {
        // `VerifiedCheckout.prepare` is the only public entry and the
        // only way upstream execution becomes reachable — it must be
        // exercised end to end in its own right, not merely through the
        // internal legs the other tests compose.
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        let checkout = try VerifiedCheckout.prepare(
            cacheURL: cache,
            repoRoot: project,
            pin: fixture.pin(),
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )
        #expect(checkout.cacheURL == cache)
        #expect(checkout.sidecar.sha == fixture.commitSha1)
        let cloned = try Data(contentsOf: cache.appendingPathComponent("src.txt"))
        #expect(cloned == Data("line one\nline two\n".utf8))
    }

    @Test("the public door refuses — an unsafe cache path never reaches the clone")
    func publicDoorRefusal() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let marker = project.appendingPathComponent("marker")
        try Data("untouched".utf8).write(to: marker)

        let failure = try #require(throws: Prefetch.Failure.self) {
            try VerifiedCheckout.prepare(
                cacheURL: project.appendingPathComponent("Sources"),
                repoRoot: project,
                pin: fixture.pin(),
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCachePath = failure else {
            Issue.record("expected unsafeCachePath, got \(failure)")
            return
        }
        #expect(FileManager.default.fileExists(atPath: marker.path))
    }

    @Test("a populated cache is replaced wholesale — residue never survives")
    func populatedCacheIsReplaced() throws {
        // The freshness premise, exercised rather than asserted: seed the
        // cache with content that would fail every verification leg — an
        // ordinary directory carrying a planted Configure — and the run
        // must delete it unconditionally, clone fresh, verify, and mint.
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")
        try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)
        try Data("#!/bin/sh\necho pwned\n".utf8)
            .write(to: cache.appendingPathComponent("Configure"))

        _ = try VerifiedCheckout.prepare(
            cacheURL: cache,
            repoRoot: project,
            pin: fixture.pin(),
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )
        #expect(!FileManager.default.fileExists(atPath: cache.appendingPathComponent("Configure").path))
        #expect(FileManager.default.fileExists(atPath: cache.appendingPathComponent("src.txt").path))
    }

    @Test("a dangling symlink at the cache leaf is replaced, not wedged upon")
    func danglingSymlinkLeafReplaced() throws {
        // `fileExists` follows links, so a dangling symlink reads as
        // absence — under the old check the deletion was skipped and
        // every clone then failed on EEXIST, a permanent wedge from one
        // crashed run's residue. Existence is now lstat: the link itself
        // is deleted and the clone proceeds.
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cacheRoot = project.appendingPathComponent(".vendir-cache")
        try FileManager.default.createDirectory(at: cacheRoot, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(
            at: cacheRoot.appendingPathComponent("openssl"),
            withDestinationURL: cacheRoot.appendingPathComponent("nonexistent-target")
        )
        // Sanity: the fixture really is dangling — the link exists, the
        // target does not.
        var statBuffer = stat()
        #expect(lstat(cacheRoot.appendingPathComponent("openssl").path, &statBuffer) == 0)
        #expect(!FileManager.default.fileExists(atPath: cacheRoot.appendingPathComponent("openssl").path))

        _ = try VerifiedCheckout.prepare(
            cacheURL: cacheRoot.appendingPathComponent("openssl"),
            repoRoot: project,
            pin: fixture.pin(),
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )
        let cloned = try Data(contentsOf: cacheRoot.appendingPathComponent("openssl/src.txt"))
        #expect(cloned == Data("line one\nline two\n".utf8))
    }

    @Test("a dot-spelled repository root resolves kernel-true rather than lexically")
    func dotSpelledRepoRootResolves() throws {
        // The root side of the dot-component class: the cache spelling's
        // dots are refused outright, but the root carries no refusal —
        // it is resolved through the kernel before anything compares.
        // A root spelled `project/../project` must land the clone in the
        // real project, because lexical collapse and kernel resolution
        // only agree when no symlink intervenes — and the resolution
        // must never depend on that coincidence.
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")
        let dotSpelledRoot = URL(fileURLWithPath: project.path + "/../project")

        _ = try VerifiedCheckout.prepare(
            cacheURL: cache,
            repoRoot: dotSpelledRoot,
            pin: fixture.pin(),
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )
        let cloned = try Data(contentsOf: cache.appendingPathComponent("src.txt"))
        #expect(cloned == Data("line one\nline two\n".utf8))
    }

    @Test("a clone failure surfaces typed — never a bare runner error")
    func cloneFailureSurfacesTyped() throws {
        // A shape-valid tag name the fixture does not carry: the clone
        // fails, and the failure must be the prefetch family's own
        // clone case — callers catching the family would otherwise miss
        // the runner's error type entirely.
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")

        var sidecar = fixture.sidecar
        sidecar.ref = "openssl-9.9.9"
        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.cloneFresh(
                cacheURL: cache,
                repoRoot: project,
                sidecar: sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .cloneFailed = failure else {
            Issue.record("expected cloneFailed, got \(failure)")
            return
        }
    }

    @Test("upward git discovery cannot borrow an enclosing repository's answers")
    func upwardGitDiscoveryRefuses() throws {
        // The layered convictions of the borrow shape: the cache is an
        // ordinary directory inside a real repository, so `git -C`
        // would answer every object lookup about the *enclosing* tree —
        // correct-shaped rev-parse output for the wrong repository.
        // The configuration leg fires first because it runs before any
        // git invocation at all: a directory with no `.git` of its own
        // never reaches the identity lookup that would also convict
        // it — the earliest leg is the answer, and it is typed in each
        // family's own vocabulary.
        let outer = try GitTestFixtures.createRepository()
        defer { outer.cleanUp() }
        let cache = outer.repository.appendingPathComponent("nested/cache")
        try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)

        let failure = try #require(throws: Prefetch.Failure.self) {
            try Prefetch.verify(
                cacheURL: cache,
                sidecar: outer.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCacheConfiguration = failure else {
            Issue.record("expected unsafeCacheConfiguration, got \(failure)")
            return
        }

        // The pin match's object half enforces the same precondition
        // itself — a direct caller gets the contract enforced at the
        // consumption point rather than by remembering the ordering.
        let objectFailure = try #require(throws: PinMatch.Failure.self) {
            try PinMatch.verifyObjects(
                cacheURL: cache,
                pin: outer.pin(),
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .unsafeCacheConfiguration = objectFailure else {
            Issue.record("expected unsafeCacheConfiguration, got \(objectFailure)")
            return
        }
    }
}
