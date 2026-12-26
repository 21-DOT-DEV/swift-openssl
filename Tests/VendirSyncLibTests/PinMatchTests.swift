// PinMatchTests — decision tables for the pin match's pure halves:
// shape validation and input agreement. The object-identity half is git
// lookup and belongs to the fixture-backed integration layer.

import Foundation
import Testing

@testable import VendirSyncLib

@Suite("PinMatch decision tables")
struct PinMatchTests {
    static let validSHA1 = "fe686e15d84334b284f883118ed92f64b409b3aa"
    static let validTagObject = "f800a53185a76d633d469607937c3c55383f0fff"
    static let validFingerprint = "BA5473A2B0587B07FB27CF2D216094DFD0CB81EF"

    static func makePin(
        tagName: String = "openssl-3.6.2",
        objectSha1: String = validTagObject,
        commitSha1: String = validSHA1,
        fingerprint: String = validFingerprint,
        flags: [String] = Configure.flags,
        platforms: [String: UpstreamPin.Vendir.Platform] = [:]
    ) -> UpstreamPin {
        UpstreamPin(
            openssl: UpstreamPin.OpenSSL(
                version: "3.6.2",
                tag: UpstreamPin.Tag(name: tagName, objectSha1: objectSha1, commitSha1: commitSha1),
                signing: UpstreamPin.Signing(pinnedPrimaryFingerprint: fingerprint),
                configure: UpstreamPin.ConfigurePin(flags: flags)
            ),
            vendir: UpstreamPin.Vendir(version: "0.47.0", releaseTag: "v0.47.0", platforms: platforms)
        )
    }

    static func makeSidecar(
        ref: String = "openssl-3.6.2",
        sha: String = validSHA1,
        url: String = "https://github.com/openssl/openssl.git",
        epoch: Int = 1_763_000_000
    ) -> Sidecar {
        Sidecar(url: url, ref: ref, sha: sha, committedAtEpoch: epoch)
    }

    // MARK: Shape primitives

    @Test("SHA1 shape", arguments: [
        ("fe686e15d84334b284f883118ed92f64b409b3aa", true),
        ("FE686E15D84334B284F883118ED92F64B409B3AA", false),   // uppercase
        ("fe686e15d84334b284f883118ed92f64b409b3a", false),    // 39 chars
        ("fe686e15d84334b284f883118ed92f64b409b3aa0", false),  // 41 chars
        ("ge686e15d84334b284f883118ed92f64b409b3aa", false),   // non-hex
        ("", false),
    ])
    func sha1Shape(value: String, expected: Bool) {
        #expect(ShapeValidation.isSHA1(value) == expected)
    }

    @Test("SHA256 shape", arguments: [
        (String(repeating: "a", count: 64), true),
        (String(repeating: "A", count: 64), false),
        (String(repeating: "a", count: 63), false),
    ])
    func sha256Shape(value: String, expected: Bool) {
        #expect(ShapeValidation.isSHA256(value) == expected)
    }

    @Test("tag-name shape", arguments: [
        ("openssl-3.6.2", true),
        ("openssl-4.1.1", true),
        ("openssl-3.0.17", true),
        ("openssl-", false),
        ("openssl-3.6.2-rc1", false),  // non-release suffixes are not pinned shapes
        ("OpenSSL-3.6.2", false),      // case-sensitive
        ("3.6.2", false),              // missing prefix
        ("openssl-3.6.2;rm", false),   // shell metacharacters
        ("openssl-3 6 2", false),
        ("openssl-3..6.2", false),     // empty version components are degenerate
        ("openssl-3.", false),         // trailing separator
        ("openssl-.3.6", false),       // leading separator
        ("openssl-3.6.2.", false),
        ("openssl-3.x.2", false),      // non-numeric component
    ])
    func tagNameShape(value: String, expected: Bool) {
        #expect(ShapeValidation.isTagName(value) == expected)
    }

    @Test("fingerprint shape", arguments: [
        ("BA5473A2B0587B07FB27CF2D216094DFD0CB81EF", true),
        ("ba5473a2b0587b07fb27cf2d216094dfd0cb81ef", false),  // lowercase
        ("BA5473A2B0587B07FB27CF2D216094DFD0CB81E", false),   // 39 chars
        ("BA54 73A2 B058 7B07 FB27 CF2D 2160 94DF D0CB 81EF", false),  // spaced form
    ])
    func fingerprintShape(value: String, expected: Bool) {
        #expect(ShapeValidation.isFingerprint(value) == expected)
    }

    @Test("configure-flag shape", arguments: [
        ("no-asm", true),
        ("no-ec_nistp_64_gcc_128", true),
        ("no-apps", true),
        ("-DFOO", true),   // a single leading dash stays admitted — the compiler-passthrough shape
        ("", false),
        ("--dry-run", false),  // `--`-leading reparse as Configure's own long options
        ("--", false),
        ("no asm", false),
        ("no-asm;evil", false),
        ("no-asm$(x)", false),
    ])
    func configureFlagShape(value: String, expected: Bool) {
        #expect(ShapeValidation.isConfigureFlag(value) == expected)
    }

    // MARK: validateShapes decision table

    @Test("valid pin and sidecar pass shape validation")
    func validShapesPass() {
        #expect(PinMatch.validateShapes(pin: Self.makePin(), sidecar: Self.makeSidecar()) == nil)
    }

    @Test("validateShapes refusal cases")
    func shapeRefusals() {
        let corruptedObject = Self.makePin(objectSha1: "F800A53185A76D633D469607937C3C55383F0FFF")
        if case .malformedPinValue(let field, _)? = PinMatch.validateShapes(pin: corruptedObject, sidecar: Self.makeSidecar()) {
            #expect(field == "tag.objectSha1")
        } else {
            Issue.record("expected malformedPinValue for uppercase objectSha1")
        }

        let badTag = Self.makePin(tagName: "openssl-3.6.2 evil")
        if case .malformedPinValue(let field, _)? = PinMatch.validateShapes(pin: badTag, sidecar: Self.makeSidecar()) {
            #expect(field == "tag.name")
        } else {
            Issue.record("expected malformedPinValue for tag name with space")
        }

        let badFingerprint = Self.makePin(fingerprint: "ba5473a2b0587b07fb27cf2d216094dfd0cb81ef")
        if case .malformedPinValue(let field, _)? = PinMatch.validateShapes(pin: badFingerprint, sidecar: Self.makeSidecar()) {
            #expect(field == "signing.pinnedPrimaryFingerprint")
        } else {
            Issue.record("expected malformedPinValue for lowercase fingerprint")
        }

        let badFlags = Self.makePin(flags: ["no-asm", "evil;rm"])
        if case .malformedPinValue(let field, _)? = PinMatch.validateShapes(pin: badFlags, sidecar: Self.makeSidecar()) {
            #expect(field == "configure.flags")
        } else {
            Issue.record("expected malformedPinValue for metacharacter flag")
        }

        let badSidecarSHA = Self.makeSidecar(sha: "xyz")
        if case .malformedPinValue(let field, _)? = PinMatch.validateShapes(pin: Self.makePin(), sidecar: badSidecarSHA) {
            #expect(field == "sidecar.sha")
        } else {
            Issue.record("expected malformedPinValue for sidecar sha")
        }
    }

    // MARK: verifyInputs decision table

    @Test("agreeing inputs pass")
    func inputsPass() {
        #expect(PinMatch.verifyInputs(pin: Self.makePin(), sidecar: Self.makeSidecar()) == nil)
    }

    @Test("sidecar ref mismatch refuses")
    func sidecarRefMismatch() {
        let sidecar = Self.makeSidecar(ref: "openssl-3.6.1")
        guard case .sidecarRefMismatch(let pinTag, let sidecarRef)? = PinMatch.verifyInputs(pin: Self.makePin(), sidecar: sidecar) else {
            Issue.record("expected sidecarRefMismatch")
            return
        }
        #expect(pinTag == "openssl-3.6.2")
        #expect(sidecarRef == "openssl-3.6.1")
    }

    @Test("sidecar commit mismatch refuses")
    func sidecarCommitMismatch() {
        let sidecar = Self.makeSidecar(sha: "0000000000000000000000000000000000000000")
        guard case .sidecarCommitMismatch? = PinMatch.verifyInputs(pin: Self.makePin(), sidecar: sidecar) else {
            Issue.record("expected sidecarCommitMismatch")
            return
        }
    }

    @Test("flag mismatch refuses — content and order")
    func flagMismatch() {
        let dropped = Self.makePin(flags: Array(Configure.flags.dropLast()))
        guard case .flagMismatch? = PinMatch.verifyInputs(pin: dropped, sidecar: Self.makeSidecar()) else {
            Issue.record("expected flagMismatch for dropped flag")
            return
        }

        var reordered = Configure.flags
        reordered.swapAt(0, 1)
        let reorderedPin = Self.makePin(flags: reordered)
        guard case .flagMismatch? = PinMatch.verifyInputs(pin: reorderedPin, sidecar: Self.makeSidecar()) else {
            Issue.record("expected flagMismatch for reordered flags — the equality is exact")
            return
        }
    }

    // MARK: Real pin record

    @Test("the repository's pin record decodes and matches the tool's flag set")
    func realPinRecordDecodes() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // VendirSyncLibTests
            .deletingLastPathComponent()  // Tests
            .deletingLastPathComponent()  // repo root
        let pin = try UpstreamPin.load(fromRepoRoot: repoRoot)
        #expect(pin.openssl.tag.name == "openssl-3.6.2")
        #expect(pin.openssl.configure.flags == Configure.flags)
        #expect(PinMatch.validateShapes(pin: pin, sidecar: Self.makeSidecar()) == nil)
    }

    @Test("the real pin and the real sidecar agree — a hand-edit of one without the other fails here")
    func realPinAndSidecarAgree() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // VendirSyncLibTests
            .deletingLastPathComponent()  // Tests
            .deletingLastPathComponent()  // repo root
        let pin = try UpstreamPin.load(fromRepoRoot: repoRoot)
        let sidecar = try Sidecar.load(fromRepoRoot: repoRoot)
        // The two records are handwritten in different places by design —
        // the pin is the adoption record, the sidecar the sync state —
        // and every disagreement between them is a refusal at pipeline
        // time. Drift between them is exactly the maintainer error a
        // bump can introduce, and nothing else in the suite compares the
        // real files against each other.
        #expect(sidecar.ref == pin.openssl.tag.name)
        #expect(sidecar.sha == pin.openssl.tag.commitSha1)
        #expect(PinMatch.verifyInputs(pin: pin, sidecar: sidecar) == nil)
    }
}

@Suite("PinMatch consumption-contract shapes — URLs, epochs, paths, ASCII-strictness")
struct ConsumptionShapeTests {
    @Test("clone-URL shape", arguments: [
        ("https://github.com/openssl/openssl.git", true),
        ("file:///tmp/fixture", true),
        ("--upload-pack=evil", false),   // dash-leading reparses as an option
        ("git@github.com:openssl/openssl.git", false),  // no whitelisted scheme
        ("ssh://git@github.com/openssl/openssl.git", false),
        ("https://", false),             // empty remainder
        ("https://exa mple", false),     // whitespace
        ("", false),
    ])
    func cloneURLShape(value: String, expected: Bool) {
        #expect(ShapeValidation.isCloneURL(value) == expected)
    }

    @Test("https-URL shape", arguments: [
        ("https://github.com/carvel-dev/vendir/releases/download/v0.47.0/vendir-darwin-arm64", true),
        ("file:///tmp/vendir", false),   // downloads are never local files
        ("http://insecure.example", false),
        ("https://", false),
    ])
    func httpsURLShape(value: String, expected: Bool) {
        #expect(ShapeValidation.isHTTPSURL(value) == expected)
    }

    @Test("commit-epoch plausibility", arguments: [
        (1_775_564_277, true),   // the 3.6.2 pin epoch
        (0, false),              // the epoch itself is not a commit time
        (-500, false),
        (4_102_444_800, true),   // the 2100 boundary itself
        (4_102_444_801, false),  // beyond it
    ])
    func epochPlausibility(value: Int, expected: Bool) {
        #expect(ShapeValidation.isPlausibleCommitEpoch(value) == expected)
    }

    @Test("generated-path shape", arguments: [
        ("crypto/buildinf.h", true),
        ("include/openssl/asn1.h", true),
        ("providers/implementations/kdfs/pbkdf1.c", true),
        ("Sources/libcrypto/src/crypto/buildinf.h", true),
        ("/absolute/path", false),
        ("-leading-dash", false),       // reparses as a make option
        ("PERL=evil", false),           // a make variable override
        ("crypto/../escape.c", false),  // parent traversal
        ("crypto/..", false),           // trailing traversal component
        ("..", false),
        ("./x", false),                 // dot components are never canonical
        ("a/./b", false),
        ("crypto/new\nline.h", false),  // control characters never pass
        ("crypto/back\\slash.h", false),
        ("crypto/dollar$ign.h", false),
        ("", false),
        ("crypto//buildinf.h", false),  // empty components are degenerate
        ("crypto/", false),            // trailing separator
        ("//", false),
    ])
    func generatedPathShape(value: String, expected: Bool) {
        #expect(ShapeValidation.isRelativeGeneratedPath(value) == expected)
    }

    @Test("shape validators are ASCII-strict — Unicode lookalikes never pass")
    func asciiStrictness() {
        // Fullwidth hex letters satisfy Swift's Unicode-aware isHexDigit
        // but must never satisfy a shape contract.
        #expect(!ShapeValidation.isSHA1(String(repeating: "ａ", count: 40)))
        // Arabic-Indic digits satisfy isNumber but are not version digits.
        #expect(!ShapeValidation.isTagName("openssl-٣.6.2"))
        // Unicode letters satisfy isLetter but are not Configure flags.
        #expect(!ShapeValidation.isConfigureFlag("no-asmü"))
        #expect(!ShapeValidation.isSHA256(String(repeating: "０", count: 64)))
        // Fullwidth hex letters and digits are not fingerprint characters.
        #expect(!ShapeValidation.isFingerprint(String(repeating: "Ａ", count: 40)))
        #expect(!ShapeValidation.isFingerprint(String(repeating: "４", count: 40)))
        // Fullwidth colon and slash do not make a URL scheme or host
        // separator — and an IDN homoglyph host is not the pinned host.
        #expect(!ShapeValidation.isHTTPSURL("https：／／github.com/x"))
        #expect(!ShapeValidation.isCloneURL("https://github.com／openssl/openssl.git"))
        // Fullwidth dot-dot slash is the case that matters most: a later
        // normalization folding it into a real `../` must never matter
        // because the shape contract refused it first.
        #expect(!ShapeValidation.isRelativeGeneratedPath("crypto／x.h"))
        #expect(!ShapeValidation.isRelativeGeneratedPath("．．／escape.h"))
    }

    @Test("validateShapes refuses a dash-leading sidecar URL before any clone")
    func sidecarURLRefusal() {
        let sidecar = PinMatchTests.makeSidecar(url: "--upload-pack=evil")
        guard case .malformedPinValue(let field, _)? = PinMatch.validateShapes(
            pin: PinMatchTests.makePin(),
            sidecar: sidecar
        ) else {
            Issue.record("expected malformedPinValue for dash-leading url")
            return
        }
        #expect(field == "sidecar.url")
    }

    @Test("validateShapes refuses implausible sidecar epochs")
    func sidecarEpochRefusal() {
        for epoch in [0, -1, 9_999_999_999] {
            let sidecar = PinMatchTests.makeSidecar(epoch: epoch)
            guard case .malformedPinValue(let field, _)? = PinMatch.validateShapes(
                pin: PinMatchTests.makePin(),
                sidecar: sidecar
            ) else {
                Issue.record("expected malformedPinValue for epoch \(epoch)")
                continue
            }
            #expect(field == "sidecar.committedAtEpoch")
        }
    }

    @Test("validateShapes covers the vendir platform download contract")
    func vendirPlatformRefusals() {
        let badURL = PinMatchTests.makePin(platforms: [
            "darwin-arm64": UpstreamPin.Vendir.Platform(
                url: "file:///tmp/evil",
                sha256: String(repeating: "a", count: 64)
            ),
        ])
        guard case .malformedPinValue(let urlField, _)? = PinMatch.validateShapes(
            pin: badURL,
            sidecar: PinMatchTests.makeSidecar()
        ) else {
            Issue.record("expected malformedPinValue for file-scheme vendir url")
            return
        }
        #expect(urlField == "vendir.platforms.darwin-arm64.url")

        let badHash = PinMatchTests.makePin(platforms: [
            "darwin-arm64": UpstreamPin.Vendir.Platform(
                url: "https://example.com/vendir",
                sha256: String(repeating: "A", count: 64)
            ),
        ])
        guard case .malformedPinValue(let hashField, _)? = PinMatch.validateShapes(
            pin: badHash,
            sidecar: PinMatchTests.makeSidecar()
        ) else {
            Issue.record("expected malformedPinValue for uppercase sha256")
            return
        }
        #expect(hashField == "vendir.platforms.darwin-arm64.sha256")
    }

    @Test("validateSidecarShapes is separable and covers the clone-consumed values")
    func sidecarShapesSeparable() {
        #expect(PinMatch.validateSidecarShapes(sidecar: PinMatchTests.makeSidecar()) == nil)
        let bad = PinMatchTests.makeSidecar(url: "git@github.com:openssl/openssl.git")
        guard case .malformedPinValue(let field, _)? = PinMatch.validateSidecarShapes(sidecar: bad) else {
            Issue.record("expected malformedPinValue for ssh-shaped url")
            return
        }
        #expect(field == "sidecar.url")
    }
}
