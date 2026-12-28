// ManagedSourcesBackup — exact pre-mutation copies of the vendored source
// roots. The backup is small (about 20 MB) and lives outside the repository,
// which lets a failed vendir/artifact-install mutation restore the precise
// prior tree instead of reconstructing an approximation from HEAD.

import Foundation

/// A managed-tree restore failure that preserves the backup location in the
/// error text. The backup is the only exact copy of the pre-mutation tree, so
/// callers must not discard it when this error escapes.
public struct ManagedSourcesRestoreError: Error, CustomStringConvertible {
    public var backupRoot: URL
    public var underlyingError: any Error

    public init(backupRoot: URL, underlyingError: any Error) {
        self.backupRoot = backupRoot
        self.underlyingError = underlyingError
    }

    public var description: String {
        "restore failed (\(underlyingError)); backup retained at \(backupRoot.path)"
    }
}

/// Integrity failures detected before a backup is allowed to mutate the
/// live managed trees.
public enum ManagedSourcesBackupError: Error, Equatable, CustomStringConvertible {
    case missingBackedUpRoot(String)

    public var description: String {
        switch self {
        case .missingBackedUpRoot(let relativePath):
            "backup is incomplete: missing directory \(relativePath)"
        }
    }
}

public struct ManagedSourcesBackup {
    public let backupRoot: URL
    private let relativePaths: [String]
    private let presentRelativePaths: [String]

    public init(repoRoot: URL, backupParent: URL? = nil) throws {
        try self.init(
            repoRoot: repoRoot,
            relativePaths: ["Sources/libcrypto", "Sources/libssl"],
            backupParent: backupParent
        )
    }

    init(repoRoot: URL, relativePaths: [String], backupParent: URL?) throws {
        let fileManager = FileManager.default
        let parent = backupParent ?? fileManager.temporaryDirectory
        let root = parent.appendingPathComponent(
            "swift-openssl-vendir-backup-\(UUID().uuidString)",
            isDirectory: true
        )
        backupRoot = root
        self.relativePaths = relativePaths
        let presentPaths = relativePaths.filter { relativePath in
            fileManager.fileExists(atPath: repoRoot.appendingPathComponent(relativePath).path)
        }
        presentRelativePaths = presentPaths

        do {
            try fileManager.createDirectory(at: root, withIntermediateDirectories: true)
            for relativePath in presentPaths {
                let source = repoRoot.appendingPathComponent(relativePath)
                let destination = root.appendingPathComponent(relativePath)
                try fileManager.createDirectory(
                    at: destination.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try fileManager.copyItem(at: source, to: destination)
            }
        } catch {
            try? fileManager.removeItem(at: root)
            throw error
        }
    }

    /// Restore every managed root to its backed-up state, including the
    /// absence of a root that did not exist when the backup was taken. All
    /// roots are attempted even if one fails; the first failure is reported
    /// after the best-effort pass.
    public func restore(repoRoot: URL) throws {
        let fileManager = FileManager.default
        for relativePath in presentRelativePaths {
            let backup = backupRoot.appendingPathComponent(relativePath)
            var isDirectory = ObjCBool(false)
            guard fileManager.fileExists(atPath: backup.path, isDirectory: &isDirectory), isDirectory.boolValue else {
                throw ManagedSourcesBackupError.missingBackedUpRoot(relativePath)
            }
        }

        var firstError: (any Error)?
        for relativePath in relativePaths {
            do {
                let backup = backupRoot.appendingPathComponent(relativePath)
                let destination = repoRoot.appendingPathComponent(relativePath)
                if fileManager.fileExists(atPath: destination.path) {
                    try fileManager.removeItem(at: destination)
                }
                if presentRelativePaths.contains(relativePath) {
                    try fileManager.createDirectory(
                        at: destination.deletingLastPathComponent(),
                        withIntermediateDirectories: true
                    )
                    try fileManager.copyItem(at: backup, to: destination)
                }
            } catch {
                if firstError == nil { firstError = error }
            }
        }
        if let firstError { throw firstError }
    }

    public func discard() throws {
        let fileManager = FileManager.default
        if fileManager.fileExists(atPath: backupRoot.path) {
            try fileManager.removeItem(at: backupRoot)
        }
    }
}
