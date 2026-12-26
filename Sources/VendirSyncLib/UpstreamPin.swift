// UpstreamPin — Codable schema for `Development/Vendoring/openssl-upstream.json`,
// the reviewable adoption record the gate matches operational inputs against.
//
// Only the fields the pipeline consumes are modeled; the record carries
// more (the vendir pin, the signing metadata, the bootstrap witness) and
// the decoder deliberately tolerates keys it does not use rather than
// mirroring the whole document. What is modeled is exactly what the pin
// match and the generation environment consume:
//
//   tag.name        the pinned tag name — a name binds nothing by itself;
//                   the match requires the objects it resolves to.
//   tag.objectSha1  the annotated tag object's SHA — the fetched tag object
//                   must equal it byte-for-byte in identity.
//   tag.commitSha1  the commit the tag peels to.
//   configure.flags the machine-readable flag set the tool's own flags
//                   must equal exactly.
//   signing         the pinned primary fingerprint the verifier consumes.
//   version         the claimed version, bound elsewhere to the artifacts'
//                   own contents.
//   vendir          the vendir release pin — version plus per-platform
//                   SHA-256 — the one exact supply pin in the pipeline.
//
// Shape validation is the consumption contract the retired strict parsers
// once carried: every pin value the pipeline interpolates into a process
// argument is shape-checked before use, and arguments are always passed
// as array elements, never through a shell.

import Foundation

public struct UpstreamPin: Codable, Equatable, Sendable {
    public var openssl: OpenSSL

    public struct OpenSSL: Codable, Equatable, Sendable {
        public var version: String
        public var tag: Tag
        public var signing: Signing
        public var configure: ConfigurePin
    }

    public struct Tag: Codable, Equatable, Sendable {
        public var name: String
        public var objectSha1: String
        public var commitSha1: String
    }

    public struct Signing: Codable, Equatable, Sendable {
        public var pinnedPrimaryFingerprint: String
    }

    public struct ConfigurePin: Codable, Equatable, Sendable {
        public var flags: [String]
    }

    public var vendir: Vendir

    public struct Vendir: Codable, Equatable, Sendable {
        public var version: String
        public var releaseTag: String
        public var platforms: [String: Platform]

        public struct Platform: Codable, Equatable, Sendable {
            public var url: String
            public var sha256: String
        }
    }

    public init(openssl: OpenSSL, vendir: Vendir) {
        self.openssl = openssl
        self.vendir = vendir
    }
}

extension UpstreamPin {
    /// Load failures, typed for the same reason the sidecar's are: a
    /// caller acting on the pin is acting on the pipeline's most
    /// security-bearing input, and the difference between "the pin file
    /// is missing" and "the pin file does not parse" is exactly the
    /// difference between an incomplete checkout and a drifted edit.
    public enum LoadFailure: Error, Equatable, Sendable {
        case unreadable(String)
        case malformed(String)
    }

    public static func load(fromRepoRoot repoRoot: URL) throws -> UpstreamPin {
        let pinURL = repoRoot.appendingPathComponent("Development/Vendoring/openssl-upstream.json")
        let data: Data
        do {
            data = try Data(contentsOf: pinURL)
        } catch {
            throw LoadFailure.unreadable("\(pinURL.path): \(error.localizedDescription)")
        }
        do {
            return try JSONDecoder().decode(UpstreamPin.self, from: data)
        } catch {
            throw LoadFailure.malformed("\(pinURL.path): \(error.localizedDescription)")
        }
    }
}

// MARK: - Shape validation

public enum ShapeValidation {
    /// A full lowercase-hex SHA-1 — the form every object identity in the
    /// pin and sidecar takes. ASCII-strict: Swift's Unicode-aware character
    /// properties accept fullwidth digits and letters, which must never
    /// satisfy a shape contract.
    public static func isSHA1(_ value: String) -> Bool {
        value.count == 40 && value.allSatisfy { $0.isASCII && $0.isHexDigit && !$0.isUppercase }
    }

    /// A full lowercase-hex SHA-256 — vendir's archive hashes.
    public static func isSHA256(_ value: String) -> Bool {
        value.count == 64 && value.allSatisfy { $0.isASCII && $0.isHexDigit && !$0.isUppercase }
    }

    /// An OpenSSL release tag name: `openssl-` plus a version of
    /// dot-separated numeric components — every component non-empty,
    /// because `openssl-3..6.2` and `openssl-3.` are not versions, they
    /// are degenerate spellings no release ever carries. Nothing else is
    /// ever interpolated into a clone argument.
    public static func isTagName(_ value: String) -> Bool {
        guard value.hasPrefix("openssl-"), value.count > 8 else { return false }
        let components = value.dropFirst(8).split(separator: ".", omittingEmptySubsequences: false)
        return components.allSatisfy { component in
            !component.isEmpty && component.allSatisfy { $0.isASCII && $0.isNumber }
        }
    }

    /// A full uppercase-hex OpenPGP fingerprint — 40 hex characters.
    public static func isFingerprint(_ value: String) -> Bool {
        value.count == 40 && value.allSatisfy { $0.isASCII && $0.isHexDigit && !$0.isLowercase }
    }

    /// A Configure flag: ASCII letters, digits, dashes, and underscores,
    /// never `--`-leading. The shape's real guarantees are the character
    /// class and the pin match, not option-reparse immunity: the class
    /// excludes whitespace and shell metacharacters, so an interpolated
    /// value is always exactly one argv word and never a composite, and
    /// the pin match compares the list exactly, so a word Configure
    /// would reparse as its own option fails there regardless of
    /// spelling. The `--` exclusion narrows within that guarantee —
    /// Configure's long options are all `--`-prefixed, so the excluded
    /// shape is the one that reparses while looking like a legitimate
    /// word — while a single leading dash stays admitted because
    /// Configure legitimately takes `-D…`-style compiler passthroughs,
    /// single-dash options being as much vocabulary as data.
    public static func isConfigureFlag(_ value: String) -> Bool {
        !value.isEmpty && !value.hasPrefix("--")
            && value.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
    }

    /// An HTTPS URL — the shape every download the pipeline performs
    /// takes: scheme-controlled, ASCII, free of whitespace, and never
    /// dash-leading, so interpolation into an argument vector cannot
    /// become an option.
    public static func isHTTPSURL(_ value: String) -> Bool {
        hasURLShape(value, schemes: ["https://"])
    }

    /// A clone source URL. The shape accepts `file://` alongside HTTPS
    /// — deliberately, not as a hole: the transport binds no content in
    /// either case, because an `https://` host can serve anything just
    /// as a `file://` path can point anywhere. The binding comes from
    /// the object chain — the recorded tag object, the commit it peels
    /// to, and the tree that commit transitively pins — so the URL's
    /// only security content is its visibility in the pull request that
    /// authors the sidecar, and a `file://` edit is exactly as visible
    /// there as any other. Fixture tests use `file://` so the control
    /// path is exercised end to end without network; production pins
    /// carry HTTPS, and nothing enforces that because nothing needs to.
    public static func isCloneURL(_ value: String) -> Bool {
        hasURLShape(value, schemes: ["https://", "file://"])
    }

    /// A plausible committer epoch: positive and bounded through the
    /// year-2100 boundary. Generation consumes the value as
    /// SOURCE_DATE_EPOCH and derives the copyright year from it, so
    /// garbage magnitudes are refused at the shape boundary rather than
    /// propagated into the generated artifacts.
    public static func isPlausibleCommitEpoch(_ epoch: Int) -> Bool {
        epoch > 0 && epoch <= 4_102_444_800  // 2100-01-01T00:00:00Z
    }

    /// A relative path in the shape upstream's generated-file names and
    /// their Sources/ destinations take: alphanumerics, dot, dash,
    /// underscore, and slash separators — never absolute, never
    /// dash-leading (a leading dash reparses as a make option), never
    /// carrying `=` (which make would parse as a variable override,
    /// bypassing the constructed environment from inside it), never a
    /// parent traversal, never a `.` component, and never an empty
    /// component: canonical generated names need none, a make goal
    /// spelled `crypto/./buildinf.h` is a different target string than
    /// the recipe produces, and `crypto//buildinf.h` is a degenerate
    /// spelling — weird spellings have no legitimate presence in the
    /// manifest. The split must not omit empty subsequences: with the
    /// default behavior `//` would be invisible to the component check.
    public static func isRelativeGeneratedPath(_ value: String) -> Bool {
        let components = value.split(separator: "/", omittingEmptySubsequences: false)
        guard !value.isEmpty,
              !value.hasPrefix("/"),
              !value.hasPrefix("-"),
              !value.contains("="),
              !components.contains(".."),
              !components.contains("."),
              components.allSatisfy({ !$0.isEmpty })
        else { return false }
        return value.allSatisfy {
            $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "." || $0 == "/")
        }
    }

    private static func hasURLShape(_ value: String, schemes: [String]) -> Bool {
        guard let scheme = schemes.first(where: { value.hasPrefix($0) }) else { return false }
        let remainder = value.dropFirst(scheme.count)
        return !remainder.isEmpty && value.allSatisfy { $0.isASCII && !$0.isWhitespace }
    }
}
