//
//  main.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

import Foundation
import VerifierLib

// Usage, from the repository root:
//   swift run --package-path Development/Vendoring/Verifier verifier \
//     evaluate-signature --status-file <path> --gpg-exit <int> --pinned-primary <hex> --mode pin|candidate
//   swift run --package-path Development/Vendoring/Verifier verifier \
//     inspect-archive --tar-file <path>
//   swift run --package-path Development/Vendoring/Verifier verifier \
//     canonicalize-key-material --listing-file <path>
//
// Everything testable lives in the library; this file only connects it to the
// process. File reading is the one piece of the real environment the command
// needs, and a read failure is evidence that does not exist — which is a
// refusal, not a usage error and never a crash.
private struct MissingFileSize: Error {}

let arguments = Array(CommandLine.arguments.dropFirst())
let result: Command.Result
if arguments.first == "inspect-archive" {
    result = Command.runArchiveInspection(
        arguments: arguments,
        fileSize: { path in
            let attributes = try FileManager.default.attributesOfItem(atPath: path)
            guard let size = attributes[.size] as? NSNumber else { throw MissingFileSize() }
            return size.uint64Value
        },
        readDataFile: { path in
            try Data(contentsOf: URL(fileURLWithPath: path))
        }
    )
} else if arguments.first == "canonicalize-key-material" {
    result = Command.runKeyMaterialCanonicalization(arguments: arguments) { path in
        try String(contentsOfFile: path, encoding: .utf8)
    }
} else {
    result = Command.run(arguments: arguments) { path in
        try String(contentsOfFile: path, encoding: .utf8)
    }
}
if !result.standardOut.isEmpty {
    FileHandle.standardOutput.write(Data(result.standardOut.utf8))
}
if !result.standardError.isEmpty {
    FileHandle.standardError.write(Data(result.standardError.utf8))
}
exit(result.exitCode)
