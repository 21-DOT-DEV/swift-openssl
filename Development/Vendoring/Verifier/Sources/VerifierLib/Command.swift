//
//  Command.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

import Foundation

/// The command line, in the library rather than the executable for the same
/// reason as in `Development/Tools`: behaviour that only exists in the binary
/// can only be tested by running a process. Because this package takes zero
/// dependencies there is no argument-parsing library to lean on, which is a
/// feature rather than a cost for a trust-path tool — the grammar accepted here
/// is small, exact, and closed: anything the parser does not recognise is a
/// usage error, never a silent ignore.
public enum Command {
    /// What one invocation produced, independent of how it was invoked — the
    /// executable prints these strings and exits with this code, nothing more.
    public struct Result: Equatable, Sendable {
        public var exitCode: Int32
        public var standardOut: String
        public var standardError: String

        public init(exitCode: Int32, standardOut: String, standardError: String) {
            self.exitCode = exitCode
            self.standardOut = standardOut
            self.standardError = standardError
        }
    }

    /// Exit codes. Zero is acceptance alone; refusal and usage failure are
    /// distinct nonzero values so automation can tell a security negative from
    /// a broken invocation without parsing the message.
    public static let exitAccepted: Int32 = 0
    public static let exitRefused: Int32 = 1
    public static let exitUsageError: Int32 = 2

    /// The usage text printed for a malformed invocation.
    public static let usage = """
    usage: verifier evaluate-signature --status-file <path> --gpg-exit <int> --pinned-primary <hex> --mode pin|candidate
           verifier inspect-archive --tar-file <path>
           verifier canonicalize-key-material --listing-file <path>

    evaluate-signature evaluates a captured gpg --status-fd transcript as
    evidence for one of two questions. 'pin' re-verifies an already-adopted
    pin; 'candidate' authorizes a release nobody has pinned yet and is strict
    about verification-time expiry and revocation. --gpg-exit is the exit
    status of the gpg process that produced the transcript — the only
    completion evidence that exists, since a successful verification writes
    no terminal token; a nonzero value refuses regardless of what the
    transcript says.

    inspect-archive strictly inspects one uncompressed tar archive before
    human-supervised extraction. On acceptance its standard output is the
    complete NUL-separated payload-member allow-list, suitable for
    tar --null --no-recursion -T; nothing else is written to standard output.
    A human-readable acceptance summary goes to standard error.

    canonicalize-key-material reads one captured gpg --show-keys --with-colons
    listing and writes the clock-stable canonical key records to standard
    output. It does not compare distributions and never renders a verdict;
    plain diffing and review remain outside the tool.

    Exit 0 completes the requested evidence operation — for evaluate-signature,
    acceptance — exit 1 refuses or reports unusable evidence, and exit 2 is a
    usage error. The tool evaluates or normalizes evidence only; it writes no
    files.
    """

    /// Runs one invocation. File contents arrive through `readFile` so tests
    /// never touch the filesystem; the executable passes the real reader.
    public static func run(
        arguments: [String],
        readFile: (String) throws -> String
    ) -> Result {
        func usageError() -> Result {
            Result(exitCode: exitUsageError, standardOut: "", standardError: usage + "\n")
        }
        guard let subcommand = arguments.first, subcommand == "evaluate-signature" else {
            return usageError()
        }
        // Four flags as exact flag-value pairs, in any order, each at most
        // once, nothing else. The grammar is closed: a typo is a usage error
        // rather than a silently ignored argument, because a mistyped flag in
        // automation must never produce a green run that verified nothing.
        var pairs: [String: String] = [:]
        let rest = Array(arguments.dropFirst())
        guard !rest.isEmpty, rest.count % 2 == 0 else {
            return usageError()
        }
        for index in stride(from: 0, to: rest.count, by: 2) {
            let flag = rest[index]
            let value = rest[index + 1]
            guard ["--status-file", "--gpg-exit", "--pinned-primary", "--mode"].contains(flag),
                  pairs[flag] == nil
            else {
                return usageError()
            }
            pairs[flag] = value
        }
        guard let statusFile = pairs["--status-file"],
              let gpgExitValue = pairs["--gpg-exit"],
              let pinnedPrimary = pairs["--pinned-primary"],
              let modeValue = pairs["--mode"],
              pairs.count == 4,
              let gpgExit = Int32(gpgExitValue), String(gpgExit) == gpgExitValue,
              let mode = EvaluationMode(rawValue: modeValue),
              StatusStream.isFingerprint(pinnedPrimary)
        else {
            return usageError()
        }
        let transcript: String
        do {
            transcript = try readFile(statusFile)
        } catch {
            // Evidence that cannot even be read is a security negative, not a
            // broken invocation: the correct response to missing evidence is
            // refusal, exactly as for evidence that fails any other check.
            return Result(
                exitCode: exitRefused,
                standardOut: "",
                standardError: "refuse: the status transcript could not be read\n"
            )
        }
        switch SignatureEvaluation.evaluate(
            transcript: transcript,
            gpgExit: gpgExit,
            pinnedPrimary: pinnedPrimary,
            mode: mode
        ) {
        case .accepted(let verdict, let signingKey, let primaryKey):
            return Result(
                exitCode: exitAccepted,
                standardOut: "accept: \(verdict) signer=\(signingKey) primary=\(primaryKey) mode=\(mode.rawValue)\n",
                standardError: ""
            )
        case .refused(let refusal):
            return Result(
                exitCode: exitRefused,
                standardOut: "",
                standardError: "refuse: \(describe(refusal))\n"
            )
        }
    }

    /// Runs one archive-inspection invocation. This entry point is separate
    /// from the signature evaluator because its input is binary and its
    /// accepted output is machine-consumed bytes: the NUL-separated member
    /// list on standard output, with the human-readable summary confined to
    /// standard error. The optional size preflight lets the process enforce
    /// the archive ceiling before allocating for the input it is about to read.
    public static func runArchiveInspection(
        arguments: [String],
        fileSize: (String) throws -> UInt64? = { _ in nil },
        readDataFile: (String) throws -> Data
    ) -> Result {
        func usageError() -> Result {
            Result(exitCode: exitUsageError, standardOut: "", standardError: usage + "\n")
        }
        guard let subcommand = arguments.first, subcommand == "inspect-archive" else {
            return usageError()
        }
        let rest = Array(arguments.dropFirst())
        guard rest.count == 2, rest[0] == "--tar-file", !rest[1].isEmpty else {
            return usageError()
        }
        let archive: Data
        do {
            if let size = try fileSize(rest[1]), size > UInt64(TarInspection.maximumArchiveBytes) {
                return Result(
                    exitCode: exitRefused,
                    standardOut: "",
                    standardError: "refuse: \(TarInspection.Refusal.archiveTooLarge.description)\n"
                )
            }
            archive = try readDataFile(rest[1])
        } catch {
            return Result(
                exitCode: exitRefused,
                standardOut: "",
                standardError: "refuse: the tar archive could not be read\n"
            )
        }
        do {
            let report = try TarInspection.inspect(data: archive)
            let files = countedNoun(report.regularFileCount, singular: "regular file", plural: "regular files")
            let directories = countedNoun(report.directoryCount, singular: "directory", plural: "directories")
            return Result(
                exitCode: exitAccepted,
                standardOut: TarInspection.nulSeparatedNames(report.memberNames),
                standardError: "accept: \(files), \(directories)\(report.hasGlobalComment ? ", one global comment header" : "")\n"
            )
        } catch {
            return Result(
                exitCode: exitRefused,
                standardOut: "",
                standardError: "refuse: \(error.description)\n"
            )
        }
    }

    /// Runs one key-material canonicalization invocation. Like archive
    /// inspection, standard output is machine-consumed evidence only: the
    /// canonical records are written there verbatim so they can be redirected
    /// and diffed, while the human-readable count stays on standard error.
    public static func runKeyMaterialCanonicalization(
        arguments: [String],
        readFile: (String) throws -> String
    ) -> Result {
        func usageError() -> Result {
            Result(exitCode: exitUsageError, standardOut: "", standardError: usage + "\n")
        }
        guard let subcommand = arguments.first, subcommand == "canonicalize-key-material" else {
            return usageError()
        }
        let rest = Array(arguments.dropFirst())
        guard rest.count == 2, rest[0] == "--listing-file", !rest[1].isEmpty else {
            return usageError()
        }
        let listing: String
        do {
            listing = try readFile(rest[1])
        } catch {
            return Result(
                exitCode: exitRefused,
                standardOut: "",
                standardError: "refuse: the key-material listing could not be read\n"
            )
        }
        do {
            let canonical = try KeyMaterialCanonicalization.canonicalize(listing)
            return Result(
                exitCode: exitAccepted,
                standardOut: canonical.text,
                standardError: "canonicalized: \(canonical.primaryCount) primaries, \(canonical.subkeyCount) subkeys\n"
            )
        } catch {
            // Typed throws make this statically a KeyMaterialCanonicalizationError.
            return Result(
                exitCode: exitRefused,
                standardOut: "",
                standardError: "refuse: \(error.description)\n"
            )
        }
    }

    /// Counted nouns in operator-facing evidence stay grammatical at one as
    /// well as at archive scale; the count itself remains the machine-significant
    /// part of the line.
    static func countedNoun(_ count: Int, singular: String, plural: String) -> String {
        "\(count) \(count == 1 ? singular : plural)"
    }

    /// The one-line description of a refusal, written for the operator reading
    /// a continuous-integration log rather than for machine parsing — the exit
    /// code is the machine-readable fact.
    static func describe(_ refusal: Refusal) -> String {
        switch refusal {
        case .verifierReportedFailure:
            return "the verifier process itself reported failure — a nonzero exit refuses whatever the transcript says"
        case .failureEvidencePresent:
            return "the verification session carries failure evidence"
        case .malformedTranscript:
            return "the transcript is structurally inconsistent with one verified signature"
        case .verdictNotGood:
            return "the verifier's own judgement is that the signature does not verify"
        case .primaryFingerprintMismatch:
            return "the certifying primary key is not the pinned primary"
        case .signingKeyInconsistency:
            return "the verdict and the validity evidence describe different signatures"
        case .signerNotCurrentAtVerificationTime:
            return "a candidate requires the signer unexpired and unrevoked at verification time"
        case .unparsableTranscript(let error):
            switch error {
            case .emptyStream:
                return "the transcript is not parseable verification evidence: it carries no usable lines"
            case .malformedLine(let lineNumber):
                return "the transcript is not parseable verification evidence: line \(lineNumber) is not a well-formed status line"
            case .unrecognizedToken(let lineNumber, let keyword):
                return "the transcript is not parseable verification evidence: line \(lineNumber) carries the unrecognized token \(keyword)"
            case .malformedValidSig(let lineNumber):
                return "the transcript is not parseable verification evidence: line \(lineNumber) is not a well-formed VALIDSIG report"
            }
        }
    }
}
