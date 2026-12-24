//
//  KeyMaterialCanonicalizationTests.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

@testable import VerifierLib
import Testing

// MARK: - Canonical form

@Test func canonicalizesTheMeasuredPublishedDistributionShape() throws {
    let result = try KeyMaterialCanonicalization.canonicalize(KeyFixtures.publishedDistribution)
    #expect(result.primaryCount == 3)
    #expect(result.subkeyCount == 2)
    #expect(result.text == """
    pub fingerprint=B146647E45A7B33947AB226B2A2C87D161692D40 algorithm=1 length=4096 created=1779808122 expires=1937574522 capabilities=c revoked=false
    sub fingerprint=C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2 algorithm=1 length=4096 created=1779808127 expires=1811344127 capabilities=s revoked=false
    pub fingerprint=BA5473A2B0587B07FB27CF2D216094DFD0CB81EF algorithm=1 length=4096 created=1712579495 expires=1788873729 capabilities=sc revoked=false
    pub fingerprint=EFC0A467D613CB83C7ED6D30D894E2CE8B3D79F5 algorithm=1 length=4096 created=1412426143 expires=1739742116 capabilities=sc revoked=true
    sub fingerprint=047AA5CB358EAC8B792288BB6F0246142E4AFE20 algorithm=1 length=4096 created=1412426143 expires=1739742116 capabilities=e revoked=true
    """ + "\n")
}

@Test func clockDependentValidityAndUppercaseCapabilitiesDoNotMoveTheArtifact() throws {
    let afterExpiry = try KeyMaterialCanonicalization.canonicalize(
        KeyFixtures.predecessorListing(validity: "e", capabilities: "sc")
    )
    let beforeExpiry = try KeyMaterialCanonicalization.canonicalize(
        KeyFixtures.predecessorListing(validity: "-", capabilities: "scS")
    )
    #expect(afterExpiry.text == beforeExpiry.text)
    #expect(afterExpiry.text.contains("capabilities=sc revoked=false"))
}

@Test func expiryAndRevocationAreStoredFieldsRatherThanClockStates() throws {
    let noExpiry = try KeyMaterialCanonicalization.canonicalize(
        KeyFixtures.predecessorListing(validity: "-", capabilities: "sc", expiry: "")
    )
    #expect(noExpiry.text.contains("expires=-"))

    let revoked = try KeyMaterialCanonicalization.canonicalize(
        KeyFixtures.predecessorListing(validity: "r", capabilities: "sc")
    )
    #expect(revoked.text.contains("revoked=true"))
}

// MARK: - Structural strictness

@Test func refusesEmptyAndStructurallyIncompleteCaptures() {
    for input in [
        "",
        "\n",
        "pub:-:4096:1:216094DFD0CB81EF:1712579495:1788873729::-:::sc::::::23::0:\n",
        "fpr:::::::::BA5473A2B0587B07FB27CF2D216094DFD0CB81EF:\n",
        "sub:-:4096:1:64ED7B1DCCE71CB2:1779808127:1811344127:::::s::::::23:\nfpr:::::::::C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2:\n"
    ] {
        #expect(throws: KeyMaterialCanonicalizationError.self) {
            try KeyMaterialCanonicalization.canonicalize(input)
        }
    }
}

@Test func missingFingerprintAtEndOfInputNamesTheKeyRecordsOwnLine() {
    let input = "pub:-:4096:1:216094DFD0CB81EF:1712579495:1788873729::-:::sc::::::23::0:\n"
    #expect(throws: KeyMaterialCanonicalizationError.missingFingerprint(lineNumber: 1)) {
        try KeyMaterialCanonicalization.canonicalize(input)
    }
}

@Test func refusesAUserIdentityAfterASubkeyBecauseThatShapeWasNotMeasured() {
    let input = KeyFixtures.predecessorListing(validity: "-", capabilities: "sc")
        + "sub:-:4096:1:64ED7B1DCCE71CB2:1779808127:1811344127:::::s::::::23:\n"
        + "fpr:::::::::C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2:\n"
        + "uid:-:::::::::::::::::\n"
    #expect(throws: KeyMaterialCanonicalizationError.malformedLine(lineNumber: 5)) {
        try KeyMaterialCanonicalization.canonicalize(input)
    }
}

@Test func refusesUnsupportedRecordTypesRatherThanDroppingThem() {
    let input = KeyFixtures.predecessorListing(validity: "-", capabilities: "sc")
        .replacingOccurrences(of: "fpr:", with: "tru:t:::::1000::0:\nfpr:")
    #expect(throws: KeyMaterialCanonicalizationError.unsupportedRecordType(lineNumber: 2, recordType: "tru")) {
        try KeyMaterialCanonicalization.canonicalize(input)
    }
}

@Test func refusesMalformedKeyFields() {
    let base = KeyFixtures.predecessorListing(validity: "-", capabilities: "sc")
    let malformed: [(String, String)] = [
        ("4096", "04096"),
        (":1:216094DFD0CB81EF:", ":rsa:216094DFD0CB81EF:"),
        (":1712579495:", ":not-a-time:"),
        ("sc", "s c"),
        ("sc", "scD"),
        ("pub:-", "pub:x")
    ]
    for (target, replacement) in malformed {
        let input = base.replacingOccurrences(of: target, with: replacement)
        #expect(throws: KeyMaterialCanonicalizationError.self) {
            try KeyMaterialCanonicalization.canonicalize(input)
        }
    }
}

@Test func refusesMalformedForeignAndDuplicateFingerprints() {
    let base = KeyFixtures.predecessorListing(validity: "-", capabilities: "sc")
    for fingerprint in [
        "ba5473a2b0587b07fb27cf2d216094dfd0cb81ef",
        "BA5473A2B0587B07FB27CF2D216094DFD0CB81EF" + String(repeating: "0", count: 24)
    ] {
        let input = base.replacingOccurrences(
            of: "BA5473A2B0587B07FB27CF2D216094DFD0CB81EF",
            with: fingerprint
        )
        #expect(throws: KeyMaterialCanonicalizationError.self) {
            try KeyMaterialCanonicalization.canonicalize(input)
        }
    }

    let duplicated = base + base
    #expect(throws: KeyMaterialCanonicalizationError.duplicateFingerprint(
        lineNumber: 4,
        fingerprint: "BA5473A2B0587B07FB27CF2D216094DFD0CB81EF"
    )) {
        try KeyMaterialCanonicalization.canonicalize(duplicated)
    }
}

@Test func refusesInteriorBlankLinesAndControlCharacters() {
    let base = KeyFixtures.predecessorListing(validity: "-", capabilities: "sc")
    for input in [
        base.replacingOccurrences(of: "fpr:", with: "\nfpr:"),
        base.replacingOccurrences(of: "fpr:", with: "\u{7}fpr:")
    ] {
        #expect(throws: KeyMaterialCanonicalizationError.malformedLine(lineNumber: 2)) {
            try KeyMaterialCanonicalization.canonicalize(input)
        }
    }
}

// MARK: - Command surface

@Test func keyMaterialCommandWritesOnlyCanonicalRecordsToStandardOut() {
    let result = Command.runKeyMaterialCanonicalization(arguments: [
        "canonicalize-key-material",
        "--listing-file", "published.colons"
    ]) { path in
        #expect(path == "published.colons")
        return KeyFixtures.publishedDistribution
    }
    #expect(result.exitCode == Command.exitAccepted)
    #expect(result.standardOut.hasPrefix("pub fingerprint=B146647E45A7B33947AB226B2A2C87D161692D40 "))
    #expect(!result.standardOut.contains("accept:"))
    #expect(result.standardError == "canonicalized: 3 primaries, 2 subkeys\n")
}

@Test func keyMaterialCommandRefusesUnreadableOrMalformedEvidenceWithoutOutput() {
    struct ReadFailure: Error {}
    let unreadable = Command.runKeyMaterialCanonicalization(arguments: [
        "canonicalize-key-material",
        "--listing-file", "missing.colons"
    ]) { _ in throw ReadFailure() }
    #expect(unreadable.exitCode == Command.exitRefused)
    #expect(unreadable.standardOut.isEmpty)
    #expect(unreadable.standardError.contains("could not be read"))

    let malformed = Command.runKeyMaterialCanonicalization(arguments: [
        "canonicalize-key-material",
        "--listing-file", "bad.colons"
    ]) { _ in "not a colon listing\n" }
    #expect(malformed.exitCode == Command.exitRefused)
    #expect(malformed.standardOut.isEmpty)
    #expect(malformed.standardError.contains("refuse:"))
}

@Test func everyMalformedKeyMaterialInvocationIsAUsageError() {
    let good = [
        "canonicalize-key-material",
        "--listing-file", "published.colons"
    ]
    let malformed: [[String]] = [
        [],
        ["canonicalize-key-material"],
        ["canonicalize-key-material", "--listing-file"],
        ["canonicalize-key-material", "--listing-file", ""],
        ["canonicalize-key-material", "--listingfile", "published.colons"],
        good + ["extra"],
        ["canonicalize-key-material", "--listing-file", "a", "--listing-file", "b"]
    ]
    for arguments in malformed {
        let result = Command.runKeyMaterialCanonicalization(arguments: arguments) { _ in
            Issue.record("a malformed invocation must never read input")
            return ""
        }
        #expect(result.exitCode == Command.exitUsageError)
        #expect(result.standardError.contains("usage"))
    }
}

enum KeyFixtures {
    /// The three-primary published distribution measured from upstream's
    /// `pubkeys.asc` on gpg 2.5.24, with user identity values shortened only
    /// in ways irrelevant to the positional machine format.
    static let publishedDistribution = """
    pub:-:4096:1:2A2C87D161692D40:1779808122:1937574522::-:::cSC::::::23::0:
    fpr:::::::::B146647E45A7B33947AB226B2A2C87D161692D40:
    uid:-::::1779808188::4CF654FBE5DAF214D59782ADD13807323EA35AAE::OpenSSL <openssl@openssl.org>::::::::::0:
    sub:-:4096:1:64ED7B1DCCE71CB2:1779808127:1811344127:::::s::::::23:
    fpr:::::::::C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2:
    pub:e:4096:1:216094DFD0CB81EF:1712579495:1788873729::-:::sc::::::23::0:
    fpr:::::::::BA5473A2B0587B07FB27CF2D216094DFD0CB81EF:
    uid:e::::1781097729::4CF654FBE5DAF214D59782ADD13807323EA35AAE::OpenSSL <openssl@openssl.org>::::::::::0:
    pub:r:4096:1:D894E2CE8B3D79F5:1412426143:1739742116::-:::sc::::::23::0:
    fpr:::::::::EFC0A467D613CB83C7ED6D30D894E2CE8B3D79F5:
    uid:r::::1707774131::ED122B6E4CB9BF0E70FA30012803B3890C9979FB::OpenSSL OMC <openssl-omc@openssl.org>::::::::::0:
    sub:r:4096:1:6F0246142E4AFE20:1412426143:1739742116:::::e::::::23:
    fpr:::::::::047AA5CB358EAC8B792288BB6F0246142E4AFE20:
    """

    /// The committed predecessor primary in the exact field shape gpg writes,
    /// parameterized over the two clock-dependent pieces the canonical form
    /// must erase and over the expiry field for the no-expiry shape.
    static func predecessorListing(
        validity: String,
        capabilities: String,
        expiry: String = "1788873729"
    ) -> String {
        "pub:\(validity):4096:1:216094DFD0CB81EF:1712579495:\(expiry)::-:::\(capabilities)::::::23::0:\n" +
        "fpr:::::::::BA5473A2B0587B07FB27CF2D216094DFD0CB81EF:\n"
    }
}
