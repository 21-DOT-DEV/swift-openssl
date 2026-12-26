// GitTestFixtures — shared scratch-git-repository machinery for the
// fixture-backed integration layer. Every fixture is a real repository
// built fresh in a private temporary directory: the control path the
// pipeline runs in production — clone, verify, object lookup — is the
// path the tests exercise, with no skip-verification switch anywhere.
//
// Fixture construction itself runs under the same git isolation the
// pipeline constructs, because host git settings must not shape the
// fixtures either — a host `core.autocrlf` would otherwise write CR
// bytes into the very blobs the tests assert about.

import Foundation

@testable import VendirSyncLib

/// A scratch layout: the temporary root owns everything the test made;
/// deleting it cleans up the whole fixture.
struct FixtureRepo {
    /// The private temporary root — remove this to clean up everything.
    var scratch: URL
    /// The source repository the clone fixtures fetch from.
    var repository: URL
    var tagName: String
    var tagObjectSha1: String
    var commitSha1: String
    var commitEpoch: Int

    /// The `file://` clone URL of the source repository.
    var cloneURL: String { "file://\(repository.path)" }

    var sidecar: Sidecar {
        Sidecar(url: cloneURL, ref: tagName, sha: commitSha1, committedAtEpoch: commitEpoch)
    }

    func pin(flags: [String] = Configure.flags) -> UpstreamPin {
        UpstreamPin(
            openssl: UpstreamPin.OpenSSL(
                version: "3.6.2",
                tag: UpstreamPin.Tag(name: tagName, objectSha1: tagObjectSha1, commitSha1: commitSha1),
                signing: UpstreamPin.Signing(pinnedPrimaryFingerprint: "BA5473A2B0587B07FB27CF2D216094DFD0CB81EF"),
                configure: UpstreamPin.ConfigurePin(flags: flags)
            ),
            vendir: UpstreamPin.Vendir(version: "0.47.0", releaseTag: "v0.47.0", platforms: [:])
        )
    }

    func cleanUp() {
        try? FileManager.default.removeItem(at: scratch)
    }
}

enum GitTestFixtures {
    /// Run a fixture-construction git invocation under the constructed
    /// isolation, refusing loudly on failure — a fixture that cannot be
    /// built is a broken test, never a passing one.
    @discardableResult
    static func git(_ args: [String], cwd: URL? = nil) throws -> ProcessResult {
        try GitIsolation.withEnvironment(inherited: ProcessInfo.processInfo.environment) { environment in
            try ProcessRunner.requireOnPath("git", args: args, cwd: cwd, environment: environment)
        }
    }

    /// Make a private scratch directory for one test's fixture.
    static func makeScratch() throws -> URL {
        let fileManager = FileManager.default
        let scratch = fileManager.temporaryDirectory
            .appendingPathComponent("vendirsync-fixture-\(UUID().uuidString)")
        try fileManager.createDirectory(
            at: scratch,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return scratch
    }

    /// Build the source repository: an initial commit carrying an
    /// LF-only text file, an annotated tag in the pinned `openssl-x.y.z`
    /// shape, and the object identities resolved out of the repository
    /// itself — never assumed, because the test compares against what
    /// git actually created. `discriminator` varies the committed
    /// content: two fixtures built within the same second share every
    /// timestamp and would otherwise hash identically, which would let a
    /// cross-repository test pass while both repositories answer every
    /// object lookup the same way.
    static func createRepository(discriminator: String = "line one\nline two\n") throws -> FixtureRepo {
        let scratch = try makeScratch()
        // Construction is a chain of throwing steps; a failure partway
        // must not leak the scratch directory, because the caller's
        // cleanup defer only exists once a FixtureRepo is returned.
        do {
            return try buildRepository(scratch: scratch, discriminator: discriminator)
        } catch {
            try? FileManager.default.removeItem(at: scratch)
            throw error
        }
    }

    private static func buildRepository(scratch: URL, discriminator: String) throws -> FixtureRepo {
        let repository = scratch.appendingPathComponent("upstream")
        try FileManager.default.createDirectory(at: repository, withIntermediateDirectories: true)

        // `--template=` matches the production clone's suppression:
        // init installs template hooks exactly the way clone does, and
        // the fixtures exist to exercise the pipeline — a host template
        // directory varying fixture behavior by machine is the
        // heredity defect the isolation exists to exclude. The
        // isolation environment already strips the configuration and
        // environment-variable doors; the flag is the belt-and-braces
        // half, mirrored because the production shape mirrors it.
        try git(["init", "-q", "--template=", "."], cwd: repository)
        try git(["config", "user.email", "fixture@example.invalid"], cwd: repository)
        try git(["config", "user.name", "Fixture"], cwd: repository)
        try git(["config", "commit.gpgsign", "false"], cwd: repository)

        let sourceFile = repository.appendingPathComponent("src.txt")
        try Data(discriminator.utf8).write(to: sourceFile)
        // The ignore rules are tracked content — the same shape upstream
        // carries for its generated files — so clones exercise the
        // verification's behavior toward plants the rules would hide.
        try Data("*.generated\n".utf8).write(to: repository.appendingPathComponent(".gitignore"))
        try git(["add", "src.txt", ".gitignore"], cwd: repository)
        try git(["commit", "-q", "-m", "initial"], cwd: repository)

        let tagName = "openssl-3.6.2"
        try git(["tag", "-a", "-m", "fixture release", tagName], cwd: repository)

        let tagObject = try git(["rev-parse", "\(tagName)^{tag}"], cwd: repository)
            .stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let commit = try git(["rev-parse", "\(tagName)^{commit}"], cwd: repository)
            .stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let epochText = try git(["show", "-s", "--format=%ct", "HEAD"], cwd: repository)
            .stdout.trimmingCharacters(in: .whitespacesAndNewlines)

        guard let epoch = Int(epochText) else {
            throw TestFixtureError.unparseableFixture("commit epoch '\(epochText)'")
        }
        return FixtureRepo(
            scratch: scratch,
            repository: repository,
            tagName: tagName,
            tagObjectSha1: tagObject,
            commitSha1: commit,
            commitEpoch: epoch
        )
    }
}

enum TestFixtureError: Error {
    case unparseableFixture(String)
}
