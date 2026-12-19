//
//  CommandTests.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

@testable import VerifierLib
import Testing

// MARK: - Happy paths

@Test func acceptsAWellFormedInvocation() {
    let result = Command.run(arguments: [
        "evaluate-signature",
        "--status-file", "status.txt",
        "--gpg-exit", "0",
        "--pinned-primary", Fixtures.primary,
        "--mode", "candidate"
    ]) { path in
        #expect(path == "status.txt")
        return Fixtures.subkeySignedGood
    }
    #expect(result.exitCode == Command.exitAccepted)
    #expect(result.standardError.isEmpty)
    #expect(result.standardOut.contains("accept"))
    #expect(result.standardOut.contains(Fixtures.primary))
}

@Test func refusesWithExitOneAndAReasonOnStandardError() {
    let result = Command.run(arguments: [
        "evaluate-signature",
        "--status-file", "status.txt",
        "--gpg-exit", "0",
        "--pinned-primary", Fixtures.directPrimary,
        "--mode", "candidate"
    ]) { _ in Fixtures.subkeySignedGood }
    #expect(result.exitCode == Command.exitRefused)
    #expect(result.standardOut.isEmpty)
    #expect(result.standardError.contains("refuse"))
}

@Test func aNonzeroVerifierExitRefusesBeforeContentIsRead() {
    // The completion evidence dominates the transcript: even a perfect-looking
    // good transcript refuses when gpg itself reported failure, because
    // anything gpg judges a failure exits nonzero.
    let result = Command.run(arguments: [
        "evaluate-signature",
        "--status-file", "status.txt",
        "--gpg-exit", "1",
        "--pinned-primary", Fixtures.primary,
        "--mode", "candidate"
    ]) { _ in Fixtures.subkeySignedGood }
    #expect(result.exitCode == Command.exitRefused)
    #expect(result.standardError.contains("refuse"))
}

@Test func pinAndCandidateModeSpellingsParse() {
    for (spelling, expected) in [
        ("pin", Command.exitAccepted),
        ("candidate", Command.exitRefused)
    ] as [(String, Int32)] {
        let result = Command.run(arguments: [
            "evaluate-signature",
            "--status-file", "status.txt",
            "--gpg-exit", "0",
            "--pinned-primary", Fixtures.revokedSubkeyPrimary,
            "--mode", spelling
        ]) { _ in Fixtures.revokedSubkeyVerdict }
        #expect(result.exitCode == expected)
    }
}

@Test func aReadFailureIsARefusalNeverACrash() {
    struct ReadFailure: Error {}
    let result = Command.run(arguments: [
        "evaluate-signature",
        "--status-file", "does-not-exist.txt",
        "--gpg-exit", "0",
        "--pinned-primary", Fixtures.primary,
        "--mode", "candidate"
    ]) { _ in throw ReadFailure() }
    #expect(result.exitCode == Command.exitRefused)
    #expect(result.standardError.contains("refuse"))
}

// MARK: - Usage strictness

@Test func everyMalformedInvocationIsAUsageError() {
    let good: [String] = [
        "evaluate-signature",
        "--status-file", "status.txt",
        "--gpg-exit", "0",
        "--pinned-primary", Fixtures.primary,
        "--mode", "candidate"
    ]
    let malformed: [[String]] = [
        [],                                          // no subcommand at all
        ["verify-signature"],                        // wrong subcommand name
        Array(good.dropFirst()),                     // missing the subcommand
        good + ["--unknown-flag"],                   // unrecognized extra flag
        good + ["positional"],                       // stray positional argument
        good.replacing("--gpg-exit", with: "--gpgexit"),  // near-miss flag spelling
        good.replacing("0", with: ""),               // empty exit value
        good.replacing("0", with: "zero"),           // non-integer exit value
        good.replacing("0", with: "0x0"),            // hex-looking exit value
        good.replacing("candidate", with: "PIN"),    // mode is case-exact
        good.replacing("candidate", with: ""),       // empty mode value
        Array(good.dropLast(2)),                     // missing --mode entirely
        Array(good.dropLast(1)),                     // mode flag without value
    ]
    for arguments in malformed {
        let result = Command.run(arguments: arguments) { _ in
            Issue.record("a malformed invocation must never read input")
            return ""
        }
        #expect(result.exitCode == Command.exitUsageError)
        #expect(result.standardError.contains("usage"))
    }
}

@Test func missingGpgExitIsAUsageError() {
    // The completion evidence is required, never defaulted: an invocation
    // without it must not silently treat the verification as completed.
    let result = Command.run(arguments: [
        "evaluate-signature",
        "--status-file", "status.txt",
        "--pinned-primary", Fixtures.primary,
        "--mode", "candidate"
    ]) { _ in
        Issue.record("a malformed invocation must never read input")
        return ""
    }
    #expect(result.exitCode == Command.exitUsageError)
}

@Test func duplicateFlagsAreAUsageError() {
    let result = Command.run(arguments: [
        "evaluate-signature",
        "--status-file", "a.txt",
        "--status-file", "b.txt",
        "--gpg-exit", "0",
        "--pinned-primary", Fixtures.primary,
        "--mode", "candidate"
    ]) { _ in
        Issue.record("a malformed invocation must never read input")
        return ""
    }
    #expect(result.exitCode == Command.exitUsageError)
}

@Test func malformedFingerprintsAreAUsageError() {
    for fingerprint in [
        "not-hex",
        Fixtures.primary.lowercased(),          // case is exact, as the pin file stores it
        String(Fixtures.primary.dropFirst(2)),  // wrong length
        Fixtures.primary + "00",                // wrong length the other way
        Fixtures.primary + String(repeating: "0", count: 24)  // 64 hex: v5/v6 is
            // deliberately unsupported — a rotation to a new key generation
            // halts the pipeline loudly for deliberate review rather than
            // being half-matched by rules written for version 4.
    ] {
        let result = Command.run(arguments: [
            "evaluate-signature",
            "--status-file", "status.txt",
            "--gpg-exit", "0",
            "--pinned-primary", fingerprint,
            "--mode", "candidate"
        ]) { _ in
            Issue.record("a malformed invocation must never read input")
            return ""
        }
        #expect(result.exitCode == Command.exitUsageError)
    }
}

@Test func theDocumentedExampleInvocationParses() {
    // The shape the runbook's extractable blocks will carry, verified against
    // bit-rot by living in the tests. The transcript lives in the isolated
    // verification workspace created for the run — never inside the cache
    // tree, which the pipeline wipes and then fills with untrusted archive
    // bytes.
    let result = Command.run(arguments: [
        "evaluate-signature",
        "--status-file", "verification-workspace/status.txt",
        "--gpg-exit", "0",
        "--pinned-primary", "BA5473A2B0587B07FB27CF2D216094DFD0CB81EF",
        "--mode", "pin"
    ]) { _ in Fixtures.primarySignedGood }
    #expect(result.exitCode != Command.exitUsageError)
}

extension Array where Element == String {
    fileprivate func replacing(_ target: String, with replacement: String) -> [String] {
        map { $0 == target ? replacement : $0 }
    }
}
