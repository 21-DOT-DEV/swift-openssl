// PinMatch — asserts the fetched objects and the pipeline's operational
// inputs agree with the handwritten adoption record, on the fresh clone,
// before any sync or generation step.
//
// Four independent agreements, each refusing distinctly:
//
//   1. the tag object the clone fetched equals the recorded tag-object
//      SHA — object identity, not name equality, because names bind
//      nothing;
//   2. that object peels to the recorded commit — `rev-parse` with the
//      `^{commit}` peeling operator, which also proves the object is an
//      annotated tag, a lightweight one failing the `^{tag}` form;
//   3. the legacy sidecar agrees with the pin — its ref names the pinned
//      tag and its recorded commit SHA equals the pin's, so the two
//      handwritten records cannot drift apart silently;
//   4. the tool's Configure flag set equals the pin's machine-readable
//      flag set, exactly and in order.
//
// Every interpolated value is shape-validated before use — the
// consumption contract — and git arguments are array elements, never a
// shell string. Because the clone cannot exist before the prefetch
// consumes the sidecar's `url` and `ref`, the sidecar shapes are a
// separable validation the prefetch performs at that first consumption
// point; the pin-dependent checks run here before any object lookup.
// The git invocations run under the same constructed `GitIsolation`
// environment as the clone, applied inside this module — a host PATH
// cannot substitute a different git for the verification half, and an
// inherited GIT_DIR cannot redirect the lookups onto another repository.

import Foundation

#if os(macOS) || os(Linux)

/// A verified upstream checkout — the ordering contract made a type.
///
/// Instances are minted only inside the library, by the pin match, after
/// every leg of the authentication has passed on this very cache: the
/// shapes, the input agreements, the fetched tag objects against the
/// adoption record, HEAD equal to the sidecar's recorded commit, the
/// committer timestamp equal to the sidecar's recorded epoch, and the
/// working tree exactly the commit's tree — no modified content, no
/// deletions, nothing untracked, nothing ignored. The regeneration
/// pipeline consumes this type rather than a bare cache URL and sidecar,
/// so no caller can reach upstream execution — Configure, make, the
/// closure scan's Perl — without authentication having run first: what
/// was a convention callers could get wrong is now a fact the compiler
/// enforces. The sidecar it carries is validated and cross-checked, so
/// the values generation consumes downstream (the committer epoch above
/// all) are proven once here rather than hopefully at each use.
///
/// The honest boundary of the enforcement: `internal` is the tightest
/// access level that keeps the mint inside the library, and module code
/// — including tests, whose instrumented fixture trees could not exist
/// otherwise — can construct the type directly. The boundary the type
/// truly guards is the pipeline's public face: no caller outside the
/// module can mint, and inside it the construct-directly path exists
/// exactly so tests can stand the ordering contract up around trees that
/// are deliberately not git clones. Guarding against the module's own
/// future code is review's job, not the access level's.
public struct VerifiedCheckout: Sendable {
    public let cacheURL: URL
    public let sidecar: Sidecar

    /// Internal by design: minting is the proof of the one public entry
    /// point below, not a convenience callers may invoke. Tests construct
    /// it through `@testable`, inside the module boundary by definition.
    init(cacheURL: URL, sidecar: Sidecar) {
        self.cacheURL = cacheURL
        self.sidecar = sidecar
    }

    /// The one public door to a verified upstream checkout — and the
    /// only way the pipeline reaches upstream execution. The sequence is
    /// the design's whole thesis made un-forgettable: the pure
    /// decision-table refusals run first (they need no clone to judge),
    /// the cache path is deleted unconditionally (guarded to the
    /// designated cache root), the pinned tag cloned shallow and fresh
    /// under the constructed git isolation, and only then are the
    /// object-bound verification legs run against the clone — shapes,
    /// inputs, tag objects, HEAD, committer epoch, and the working tree —
    /// before the token is minted. The component
    /// legs are module-internal precisely so no caller can compose them
    /// differently: verification bound to a clone it did not make is
    /// verification of whoever controlled the cache before you, which is
    /// the hole the type exists to close. There is no public verify
    /// without clone because there is no meaningful verify without
    /// freshness.
    public static func prepare(
        cacheURL: URL,
        repoRoot: URL,
        pin: UpstreamPin,
        sidecar: Sidecar,
        inheritedEnvironment: [String: String]
    ) throws -> VerifiedCheckout {
        // The pure decision-table checks first: shapes and pin/sidecar
        // agreement need no clone to judge, so a drifted or malformed
        // record refuses before costing a deletion and a network fetch —
        // the consumption contract's validate-before-acting ordering,
        // applied to the one door rather than left for the legs to
        // rediscover after the expensive work is done. The legs re-run
        // them after the clone regardless: each verifier enforces its
        // own preconditions, and pure data costs nothing.
        if let failure = PinMatch.validateShapes(pin: pin, sidecar: sidecar) { throw failure }
        if let failure = PinMatch.verifyInputs(pin: pin, sidecar: sidecar) { throw failure }
        try Prefetch.cloneFresh(
            cacheURL: cacheURL,
            repoRoot: repoRoot,
            sidecar: sidecar,
            inheritedEnvironment: inheritedEnvironment
        )
        return try PinMatch.verify(
            cacheURL: cacheURL,
            pin: pin,
            sidecar: sidecar,
            inheritedEnvironment: inheritedEnvironment
        )
    }
}

public enum PinMatch {
    public enum Failure: Error, Equatable, Sendable {
        case malformedPinValue(field: String, value: String)
        case tagObjectMismatch(expected: String, actual: String)
        case peelMismatch(expected: String, actual: String)
        case sidecarRefMismatch(pinTag: String, sidecarRef: String)
        case sidecarCommitMismatch(pinCommit: String, sidecarSHA: String)
        case flagMismatch(pinFlags: [String], toolFlags: [String])
        /// The object lookup itself failed — transport, missing objects,
        /// a corrupt clone — distinguished from a successful lookup whose
        /// answer disagrees, because the ordering contract's refusals
        /// must not conflate the two.
        case revisionLookupFailed(String)

        /// The cache's repository-local configuration surface is not
        /// what a fresh clone writes. Checked before the very first
        /// git invocation this verifier makes — including the identity
        /// lookup — because rev-parse consults the configuration it
        /// loads (include directives resolve at load time), and a
        /// missing object can send git to the network for it in a
        /// clone carrying promisor configuration, where transport
        /// helpers execute.
        case unsafeCacheConfiguration(String)
    }

    /// Shape-validate every pin and sidecar value the pipeline
    /// interpolates into process arguments. Pure decision table.
    static func validateShapes(pin: UpstreamPin, sidecar: Sidecar) -> Failure? {
        if !ShapeValidation.isSHA1(pin.openssl.tag.objectSha1) {
            return .malformedPinValue(field: "tag.objectSha1", value: pin.openssl.tag.objectSha1)
        }
        if !ShapeValidation.isSHA1(pin.openssl.tag.commitSha1) {
            return .malformedPinValue(field: "tag.commitSha1", value: pin.openssl.tag.commitSha1)
        }
        if !ShapeValidation.isTagName(pin.openssl.tag.name) {
            return .malformedPinValue(field: "tag.name", value: pin.openssl.tag.name)
        }
        if !ShapeValidation.isFingerprint(pin.openssl.signing.pinnedPrimaryFingerprint) {
            return .malformedPinValue(
                field: "signing.pinnedPrimaryFingerprint",
                value: pin.openssl.signing.pinnedPrimaryFingerprint
            )
        }
        if pin.openssl.configure.flags.contains(where: { !ShapeValidation.isConfigureFlag($0) }) {
            return .malformedPinValue(
                field: "configure.flags",
                value: pin.openssl.configure.flags.joined(separator: " ")
            )
        }
        for platform in pin.vendir.platforms.keys.sorted() {
            guard let entry = pin.vendir.platforms[platform] else { continue }
            if !ShapeValidation.isHTTPSURL(entry.url) {
                return .malformedPinValue(field: "vendir.platforms.\(platform).url", value: entry.url)
            }
            if !ShapeValidation.isSHA256(entry.sha256) {
                return .malformedPinValue(field: "vendir.platforms.\(platform).sha256", value: entry.sha256)
            }
        }
        return validateSidecarShapes(sidecar: sidecar)
    }

    /// Shape-validate the sidecar values the pipeline interpolates into
    /// process arguments — separable from the pin-dependent checks
    /// because the prefetch consumes `url` and `ref` before any pin
    /// match can run: the validation has to exist at that first
    /// consumption point, not only after the clone. Pure decision table.
    static func validateSidecarShapes(sidecar: Sidecar) -> Failure? {
        if !ShapeValidation.isSHA1(sidecar.sha) {
            return .malformedPinValue(field: "sidecar.sha", value: sidecar.sha)
        }
        if !ShapeValidation.isTagName(sidecar.ref) {
            return .malformedPinValue(field: "sidecar.ref", value: sidecar.ref)
        }
        if !ShapeValidation.isCloneURL(sidecar.url) {
            return .malformedPinValue(field: "sidecar.url", value: sidecar.url)
        }
        if !ShapeValidation.isPlausibleCommitEpoch(sidecar.committedAtEpoch) {
            return .malformedPinValue(
                field: "sidecar.committedAtEpoch",
                value: String(sidecar.committedAtEpoch)
            )
        }
        return nil
    }

    /// The input-agreement half: sidecar and tool flags against the pin.
    /// Pure decision table — separable from the git lookups for testing.
    static func verifyInputs(pin: UpstreamPin, sidecar: Sidecar) -> Failure? {
        guard sidecar.ref == pin.openssl.tag.name else {
            return .sidecarRefMismatch(pinTag: pin.openssl.tag.name, sidecarRef: sidecar.ref)
        }
        guard sidecar.sha == pin.openssl.tag.commitSha1 else {
            return .sidecarCommitMismatch(pinCommit: pin.openssl.tag.commitSha1, sidecarSHA: sidecar.sha)
        }
        guard Configure.flags == pin.openssl.configure.flags else {
            return .flagMismatch(pinFlags: pin.openssl.configure.flags, toolFlags: Configure.flags)
        }
        return nil
    }

    /// The object-identity half, on the fresh clone: the fetched tag
    /// object equals the recorded tag-object SHA and peels to the
    /// recorded commit. Runs under the constructed git isolation applied
    /// inside this module; a failed lookup refuses distinctly from a
    /// disagreeing one.
    static func verifyObjects(
        cacheURL: URL,
        pin: UpstreamPin,
        inheritedEnvironment: [String: String]
    ) throws {
        // `verify` validates every shape before this point, but the
        // validation is this lookup's own precondition — the tag name is
        // interpolated into a rev-parse argument, where a dash-leading
        // value would reparse as an option — so a direct caller gets the
        // contract enforced here rather than by remembering the ordering.
        guard ShapeValidation.isTagName(pin.openssl.tag.name) else {
            throw Failure.malformedPinValue(field: "tag.name", value: pin.openssl.tag.name)
        }
        // Before the first git invocation of any kind — even the
        // identity lookup: every git invocation loads the repository
        // configuration it then answers from, include directives
        // resolve at load time, and a lookup that misses can send git
        // to the network in a promisor-configured clone, where
        // transport helpers execute. The parse never asks git, so
        // running it first costs nothing and orders the whole surface.
        if let evidence = GitIsolation.localConfigurationViolation(cachePath: cacheURL.path) {
            throw Failure.unsafeCacheConfiguration(evidence)
        }
        try GitIsolation.withEnvironment(inherited: inheritedEnvironment) { environment in
            // Repository identity before any object question: discovery
            // is unbounded upward, so without this a cache that is not a
            // repository answers every object lookup about the enclosing
            // tree — correct-looking rev-parse output for the wrong
            // repository, which is precisely what a substituted cache
            // would need.
            if let evidence = try Prefetch.repositoryIdentityFailure(
                cachePath: cacheURL.path,
                environment: environment
            ) {
                throw Failure.revisionLookupFailed(evidence)
            }
            let tagLookup: ProcessResult
            do {
                tagLookup = try ProcessRunner.requireOnPath(
                    "git",
                    args: GitIsolation.inspectionConfigOverrides + ["-C", cacheURL.path, "rev-parse", "\(pin.openssl.tag.name)^{tag}"],
                    environment: environment
                )
            } catch let failure as ProcessFailure {
                throw Failure.revisionLookupFailed(failure.result.stderr)
            }
            let actualTagObject = tagLookup.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            guard actualTagObject == pin.openssl.tag.objectSha1 else {
                throw Failure.tagObjectMismatch(expected: pin.openssl.tag.objectSha1, actual: actualTagObject)
            }

            let peelLookup: ProcessResult
            do {
                peelLookup = try ProcessRunner.requireOnPath(
                    "git",
                    args: GitIsolation.inspectionConfigOverrides + ["-C", cacheURL.path, "rev-parse", "\(pin.openssl.tag.name)^{commit}"],
                    environment: environment
                )
            } catch let failure as ProcessFailure {
                throw Failure.revisionLookupFailed(failure.result.stderr)
            }
            let actualCommit = peelLookup.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            guard actualCommit == pin.openssl.tag.commitSha1 else {
                throw Failure.peelMismatch(expected: pin.openssl.tag.commitSha1, actual: actualCommit)
            }
        }
    }

    /// The complete pin match: shapes, then inputs, then objects, then
    /// the checkout-agreement legs — HEAD is the sidecar's recorded
    /// commit, the committer timestamp is the sidecar's recorded epoch,
    /// and the working tree is exactly the commit's tree. Returns the verified-checkout proof the regeneration
    /// pipeline requires. Every leg matters to the proof: without the
    /// checkout legs the token would certify the pin's objects while
    /// saying nothing about the tree generation is about to execute —
    /// a stale or hand-prepared cache whose tag objects resolve could
    /// otherwise mint. The legs live in `Prefetch.verify` because they
    /// are the clone-side verification; the mint calls them rather than
    /// trusting that some earlier caller did, because the type exists
    /// exactly to make that ordering un-forgettable. Failure types are
    /// the prefetch family's own, precise about which stage refused.
    @discardableResult
    static func verify(
        cacheURL: URL,
        pin: UpstreamPin,
        sidecar: Sidecar,
        inheritedEnvironment: [String: String]
    ) throws -> VerifiedCheckout {
        if let failure = validateShapes(pin: pin, sidecar: sidecar) { throw failure }
        if let failure = verifyInputs(pin: pin, sidecar: sidecar) { throw failure }
        try verifyObjects(cacheURL: cacheURL, pin: pin, inheritedEnvironment: inheritedEnvironment)
        try Prefetch.verify(cacheURL: cacheURL, sidecar: sidecar, inheritedEnvironment: inheritedEnvironment)
        return VerifiedCheckout(cacheURL: cacheURL, sidecar: sidecar)
    }
}

#endif
