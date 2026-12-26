// PinMatchObjectTests — the object-identity half of the pin match,
// exercised against real fixture clones: the annotated tag object the
// shallow clone carries must equal the recorded SHA and peel to the
// recorded commit, and every disagreement refuses in its own shape.

import Foundation
import Testing

@testable import VendirSyncLib

@Suite("PinMatch object verification — fixture clones")
struct PinMatchObjectTests {
    /// Clone the fixture into a scratch cache through the real prefetch,
    /// so the object verification runs against the same clone shape the
    /// pipeline produces.
    static func cloneFixture(_ fixture: FixtureRepo) throws -> (project: URL, cache: URL) {
        let project = fixture.scratch.appendingPathComponent("project")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        let cache = project.appendingPathComponent(".vendir-cache/openssl")
        try Prefetch.prepare(
            cacheURL: cache,
            repoRoot: project,
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )
        return (project, cache)
    }

    @Test("the complete pin match passes on agreeing objects and inputs")
    func fullVerifyPasses() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        try PinMatch.verify(
            cacheURL: cache,
            pin: fixture.pin(),
            sidecar: fixture.sidecar,
            inheritedEnvironment: ProcessInfo.processInfo.environment
        )
    }

    @Test("a checkout whose HEAD has moved past the pinned commit never mints — tag objects are not enough")
    func movedHeadNeverMints() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        // Advance HEAD inside the clone: the tag objects still resolve
        // exactly as the pin records — the object half passes — but the
        // checkout generation would execute is no longer the verified
        // commit. Minting must refuse, because the token certifies the
        // tree, not just the objects. This is the exact gap the review
        // panel demonstrated: object agreement without checkout
        // agreement.
        try Data("drifted\n".utf8).write(to: cache.appendingPathComponent("drift.txt"))
        try GitTestFixtures.git(["-C", cache.path, "add", "drift.txt"])
        try GitTestFixtures.git(
            ["-C", cache.path, "-c", "user.email=fixture@example.invalid", "-c", "user.name=Fixture",
             "commit", "-q", "-m", "drift"]
        )
        // The commit writes `COMMIT_EDITMSG` — an entry a fresh clone
        // never carries, which the entries sweep would convict first,
        // ahead of the HEAD comparison this test isolates. Removing it
        // keeps the outer layers silent so the failure under test is
        // the minting refusal itself; the sweep's own sensitivity to
        // exactly this residue is proven in the prefetch integration
        // tests.
        try FileManager.default.removeItem(at: cache.appendingPathComponent(".git/COMMIT_EDITMSG"))

        let failure = try #require(throws: Prefetch.Failure.self) {
            try PinMatch.verify(
                cacheURL: cache,
                pin: fixture.pin(),
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .commitMismatch = failure else {
            Issue.record("expected commitMismatch, got \(failure)")
            return
        }
    }

    @Test("a dirty working tree never mints — HEAD and epoch say nothing about the bytes generation executes")
    func dirtyTreeNeverMints() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        // Edit a tracked file in place: HEAD still resolves to the pinned
        // commit, the epoch still matches, the tag objects still pass —
        // and the tree generation would execute differs from every one of
        // them. This is the panel's demonstrated gap: verification that
        // authenticates the commit but not the checkout.
        let tracked = cache.appendingPathComponent("src.txt")
        try Data("tampered\n".utf8).write(to: tracked)

        let failure = try #require(throws: Prefetch.Failure.self) {
            try PinMatch.verify(
                cacheURL: cache,
                pin: fixture.pin(),
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .dirtyWorkingTree = failure else {
            Issue.record("expected dirtyWorkingTree, got \(failure)")
            return
        }
    }

    @Test("an untracked plant never mints — the tree must be exactly the commit's tree")
    func untrackedPlantNeverMints() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        // Nothing modified, nothing staged — just one extra file the
        // commit does not carry.
        try Data("planted\n".utf8).write(to: cache.appendingPathComponent("configdata.pm"))

        let failure = try #require(throws: Prefetch.Failure.self) {
            try PinMatch.verify(
                cacheURL: cache,
                pin: fixture.pin(),
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .dirtyWorkingTree = failure else {
            Issue.record("expected dirtyWorkingTree, got \(failure)")
            return
        }
    }

    @Test("a plant hidden behind the repository's own ignore rules never mints — ignored entries are evidence too")
    func ignoredPlantNeverMints() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        // The fixture repository tracks a `.gitignore` covering
        // `*.generated` — the same shape upstream's ignore rules give the
        // generated files a plant would imitate. Without `--ignored` in
        // the status invocation this file is invisible; with it, the
        // mint refuses.
        try Data("planted\n".utf8).write(to: cache.appendingPathComponent("evil.generated"))

        let failure = try #require(throws: Prefetch.Failure.self) {
            try PinMatch.verify(
                cacheURL: cache,
                pin: fixture.pin(),
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .dirtyWorkingTree = failure else {
            Issue.record("expected dirtyWorkingTree, got \(failure)")
            return
        }
    }

    @Test("a tracked edit hidden behind skip-worktree never mints — porcelain's blind spot is closed")
    func skipWorktreeNeverMints() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        // The crafted-cache deception: skip-worktree tells git to pretend
        // the working-tree file is unchanged no matter what its bytes
        // become, so porcelain reports nothing, HEAD and the epoch are
        // untouched, and the tag objects still resolve. Only the index
        // flags carry the truth.
        try GitTestFixtures.git(["-C", cache.path, "update-index", "--skip-worktree", "src.txt"])
        try Data("tampered\n".utf8).write(to: cache.appendingPathComponent("src.txt"))

        let failure = try #require(throws: Prefetch.Failure.self) {
            try PinMatch.verify(
                cacheURL: cache,
                pin: fixture.pin(),
                sidecar: fixture.sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .dirtyWorkingTree = failure else {
            Issue.record("expected dirtyWorkingTree, got \(failure)")
            return
        }
    }

    @Test("a checkout whose committer epoch disagrees never mints")
    func wrongEpochNeverMints() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        // Objects and HEAD agree, but the sidecar's recorded epoch does
        // not match the commit's own timestamp — the value generation
        // would consume. The mint refuses through the checkout legs.
        var sidecar = fixture.sidecar
        sidecar.committedAtEpoch += 1
        let failure = try #require(throws: Prefetch.Failure.self) {
            try PinMatch.verify(
                cacheURL: cache,
                pin: fixture.pin(),
                sidecar: sidecar,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .epochMismatch(let commitEpoch, let sidecarEpoch) = failure else {
            Issue.record("expected epochMismatch, got \(failure)")
            return
        }
        #expect(sidecarEpoch == sidecar.committedAtEpoch)
        #expect(commitEpoch == fixture.sidecar.committedAtEpoch)
    }

    @Test("a wrong recorded tag-object SHA refuses with tagObjectMismatch")
    func tagObjectMismatch() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        var pin = fixture.pin()
        pin.openssl.tag.objectSha1 = String(repeating: "0", count: 40)
        let failure = try #require(throws: PinMatch.Failure.self) {
            try PinMatch.verifyObjects(
                cacheURL: cache,
                pin: pin,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .tagObjectMismatch(let expected, let actual) = failure else {
            Issue.record("expected tagObjectMismatch, got \(failure)")
            return
        }
        #expect(expected == pin.openssl.tag.objectSha1)
        #expect(actual == fixture.tagObjectSha1)
    }

    @Test("a wrong recorded commit SHA refuses at the peel with peelMismatch")
    func peelMismatch() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        var pin = fixture.pin()
        pin.openssl.tag.commitSha1 = String(repeating: "0", count: 40)
        let failure = try #require(throws: PinMatch.Failure.self) {
            try PinMatch.verifyObjects(
                cacheURL: cache,
                pin: pin,
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .peelMismatch = failure else {
            Issue.record("expected peelMismatch, got \(failure)")
            return
        }
    }

    @Test("a lookup that cannot run at all refuses as revisionLookupFailed, not a mismatch")
    func revisionLookupFailureIsTyped() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)
        // The lookup-failure shape with the outer surface intact: a
        // clone-shaped cache whose HEAD is gone passes the entries
        // sweep (absence is never a finding — the allowlist is
        // may-exist) and the benign config, so the failure the test
        // isolates is the lookup's own — distinguishing it from a
        // mismatch, which is what the type exists for. A
        // never-existent path would convict earlier now, at the
        // configuration leg, and prove nothing about this one.
        try FileManager.default.removeItem(at: cache.appendingPathComponent(".git/HEAD"))
        let failure = try #require(throws: PinMatch.Failure.self) {
            try PinMatch.verifyObjects(
                cacheURL: cache,
                pin: fixture.pin(),
                inheritedEnvironment: ProcessInfo.processInfo.environment
            )
        }
        guard case .revisionLookupFailed = failure else {
            Issue.record("expected revisionLookupFailed, got \(failure)")
            return
        }
    }

    @Test("verification answers about the clone even under a redirecting GIT_DIR")
    func gitDirRedirectIsInert() throws {
        let fixture = try GitTestFixtures.createRepository()
        defer { fixture.cleanUp() }
        let (_, cache) = try Self.cloneFixture(fixture)

        // A second fixture repository at a different commit: with GIT_DIR
        // pointing at it, an unprotected rev-parse would answer about the
        // wrong objects. The isolation must make the variable inert, so
        // the correct pin still passes. The fixtures are deliberately
        // distinct — same-second construction would otherwise give both
        // repositories identical object identities, and a redirected
        // lookup returning the same SHAs would pass the test vacuously.
        let other = try GitTestFixtures.createRepository(discriminator: "distinct content\n")
        defer { other.cleanUp() }
        #expect(other.commitSha1 != fixture.commitSha1)
        #expect(other.tagObjectSha1 != fixture.tagObjectSha1)
        var environment = ProcessInfo.processInfo.environment
        environment["GIT_DIR"] = other.repository.appendingPathComponent(".git").path

        try PinMatch.verifyObjects(
            cacheURL: cache,
            pin: fixture.pin(),
            inheritedEnvironment: environment
        )
    }
}
