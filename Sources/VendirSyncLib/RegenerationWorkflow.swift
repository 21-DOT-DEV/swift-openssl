// RegenerationWorkflow — ordering and rollback policy for `--regenerate`,
// expressed with injected side effects so the executable shell and unit tests
// share exactly one workflow definition.

import Foundation

/// The side effects of a regeneration, injected by the executable shell so
/// their ordering and rollback behavior are testable without running vendir,
/// OpenSSL Configure, or make. `buildGeneratedArtifacts` and
/// `prepareMutationRollback` deliberately run before any operation that
/// mutates `Sources/`: expensive upstream-template or flag failures then
/// leave the working tree untouched, and every mutation after them is
/// reversible.
public struct RegenerationOperations {
    public var buildGeneratedArtifacts: () throws -> Void
    public var prepareMutationRollback: () throws -> Void
    public var syncSources: () throws -> Void
    public var restoreProjectLocalFiles: () throws -> Void
    public var installGeneratedArtifacts: () throws -> Void
    public var rollbackMutatedSources: () throws -> Void

    public init(
        buildGeneratedArtifacts: @escaping () throws -> Void,
        prepareMutationRollback: @escaping () throws -> Void,
        syncSources: @escaping () throws -> Void,
        restoreProjectLocalFiles: @escaping () throws -> Void,
        installGeneratedArtifacts: @escaping () throws -> Void,
        rollbackMutatedSources: @escaping () throws -> Void
    ) {
        self.buildGeneratedArtifacts = buildGeneratedArtifacts
        self.prepareMutationRollback = prepareMutationRollback
        self.syncSources = syncSources
        self.restoreProjectLocalFiles = restoreProjectLocalFiles
        self.installGeneratedArtifacts = installGeneratedArtifacts
        self.rollbackMutatedSources = rollbackMutatedSources
    }
}

public enum RegenerationWorkflowError: Error, CustomStringConvertible {
    case rollbackFailed(original: any Error, rollback: any Error)

    public var description: String {
        switch self {
        case .rollbackFailed(let original, let rollback):
            "mutation failed (\(original)); rollback also failed (\(rollback))"
        }
    }
}

public enum RegenerationWorkflow {
    public static func run(operations: RegenerationOperations) throws {
        try operations.buildGeneratedArtifacts()
        try operations.prepareMutationRollback()
        do {
            try operations.syncSources()
            try operations.restoreProjectLocalFiles()
            try operations.installGeneratedArtifacts()
        } catch {
            do {
                try operations.rollbackMutatedSources()
            } catch let rollbackError {
                throw RegenerationWorkflowError.rollbackFailed(original: error, rollback: rollbackError)
            }
            throw error
        }
    }
}
