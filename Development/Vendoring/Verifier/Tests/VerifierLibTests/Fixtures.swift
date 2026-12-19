//
//  Fixtures.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

/// Transcripts for the tests.
///
/// The key material is real in shape only: throwaway keys generated with gpg
/// 2.5.24 during this package's development, never trusted anywhere. Every
/// transcript marked *captured* is verbatim output of that gpg verifying real
/// signatures in the pipeline's own keyring shape: the key generated — and
/// where the state requires it, expired or revoked — in a scratch keyring, the
/// public-only certificate exported into a fresh import-only keyring, and
/// verification run there. Nothing anywhere is ever assigned ownertrust,
/// which is what makes the trust lines honest: `TRUST_UNDEFINED` is what the
/// specified keyring genuinely yields, where a development keyring prints
/// `TRUST_ULTIMATE` for keys it generated itself. Signing and mutation were
/// timestamped with gpg's faked-clock testing option so the temporal states
/// could be produced on demand; verification ran against the real clock. The
/// captures include details a hand-written fixture would get wrong, like ISO
/// dates sitting next to epoch timestamps in one `VALIDSIG` line, `KEYEXPIRED`
/// noise scattered both before and after the verdict, and `KEY_CONSIDERED`
/// lines repeating the same primary. (One detail no file literal carries
/// legibly: real gpg closes its `SIGINFO` line with a trailing space. The
/// literals omit it and the whitespace-tolerance test adds it back
/// explicitly.) The transcripts marked *constructed* are edited from a capture
/// for a state that cannot be produced on demand; each says exactly what was
/// edited.
///
/// Every capture's gpg exit code was recorded alongside it, because the exit
/// status is part of the evidence shape: the temporal key-level states all
/// exit zero — measured in the import-only keyring, not merely in the
/// generation keyring — while the verdicts gpg itself judges failures
/// (`EXPSIG`, `BADSIG`) exit nonzero with a trailing `FAILURE gpg-exit` line.
/// A fixture whose shape real gpg never produces is not evidence for anything,
/// which is why the expired-signature transcript here is the real capture,
/// trailing `FAILURE` and all.
enum Fixtures {
    /// The subkey of the primary-signed fixture key pair.
    static let subkey = "A9BC6E33A49C87C7CBA0FEEDD416201D846B45C8"
    /// The primary of the main fixture key pair.
    static let primary = "457B5FA7736D56E3A18A4A9303037058A04C58C8"
    /// A primary that signed directly — first and final `VALIDSIG` fields
    /// coincide, the shape the pinned 3.6.2 release carries.
    static let directPrimary = "134C509C716C71B1CCF48CE580B372D7834E7656"

    /// *Captured.* A good subkey-signed verification — the current release
    /// stream's shape, in which the first and final `VALIDSIG` fields differ.
    /// gpg exited zero.
    static let subkeySignedGood = """
    [GNUPG:] NEWSIG fix@example.invalid
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] SIG_ID XXgBvGM9Ti312JVclFK8/1EBh4k 2026-12-19 1797668346
    [GNUPG:] GOODSIG D416201D846B45C8 Fixture Primary <fix@example.invalid>
    [GNUPG:] VALIDSIG A9BC6E33A49C87C7CBA0FEEDD416201D846B45C8 2026-12-19 1797668346 0 4 0 22 10 00 457B5FA7736D56E3A18A4A9303037058A04C58C8
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] TRUST_UNDEFINED 0 pgp fix@example.invalid

    """

    /// *Captured.* A good primary-signed verification — the pinned 3.6.2
    /// release's shape, where the two `VALIDSIG` fingerprint fields coincide.
    /// gpg exited zero.
    static let primarySignedGood = """
    [GNUPG:] NEWSIG eph@example.invalid
    [GNUPG:] KEY_CONSIDERED 134C509C716C71B1CCF48CE580B372D7834E7656 0
    [GNUPG:] SIG_ID 2NCSgBDmeke9obYfgoDBA3J6P+Q 2026-12-19 1797668346
    [GNUPG:] GOODSIG 80B372D7834E7656 Ephemeral <eph@example.invalid>
    [GNUPG:] VALIDSIG 134C509C716C71B1CCF48CE580B372D7834E7656 2026-12-19 1797668346 0 4 0 22 10 00 134C509C716C71B1CCF48CE580B372D7834E7656
    [GNUPG:] TRUST_UNDEFINED 0 pgp eph@example.invalid

    """

    // MARK: Key-level temporal states, at subkey and primary level alike
    //
    // All four were produced the way the pipeline's states genuinely arise:
    // the signature made while the key was valid, the expiry or revocation
    // applied afterward, the mutated certificate re-exported into the
    // import-only keyring, then verification. gpg folds the primary's state
    // into the subkey relationship, so the verdict token is the same at
    // either level — which is exactly why the evaluation can rely on the
    // verdict and never needs to read the noise lines. Every one of these
    // exited zero in the import-only keyring: gpg judges the signature good,
    // with caveats — the measurement the pin-mode leniency stands on.

    /// *Captured.* Subkey-level expiry: signed while the subkey was valid,
    /// the subkey's own expiry then set and passed. `EXPKEYSIG` alongside
    /// `VALIDSIG`, `KEYEXPIRED` noise scattered positionally, exit zero.
    static let expiredSubkeyVerdict = """
    [GNUPG:] NEWSIG exp@x.invalid
    [GNUPG:] KEYEXPIRED 1797670146
    [GNUPG:] KEY_CONSIDERED 7D555F8E58372C083F482C0BD78C3D5C79D57C0D 0
    [GNUPG:] KEYEXPIRED 1797670146
    [GNUPG:] SIG_ID V2CXqVKV6ZjlFYEFupgxAQT7D9s 2026-12-19 1797668346
    [GNUPG:] EXPKEYSIG 1BF9C8714074B0B5 Fixture Expiring Subkey <exp@x.invalid>
    [GNUPG:] VALIDSIG 12C8CB47A1227E3E0912F3041BF9C8714074B0B5 2026-12-19 1797668346 0 4 0 22 10 00 7D555F8E58372C083F482C0BD78C3D5C79D57C0D
    [GNUPG:] KEYEXPIRED 1797670146
    [GNUPG:] KEY_CONSIDERED 7D555F8E58372C083F482C0BD78C3D5C79D57C0D 0

    """
    /// The certifying primary of `expiredSubkeyVerdict`.
    static let expiredSubkeyPrimary = "7D555F8E58372C083F482C0BD78C3D5C79D57C0D"
    /// The expired signing subkey of `expiredSubkeyVerdict`.
    static let expiredSubkeySigning = "12C8CB47A1227E3E0912F3041BF9C8714074B0B5"

    /// *Captured.* Primary-level expiry: signed while the primary was valid,
    /// the primary's expiry then set and passed. The verdict is `EXPKEYSIG`
    /// exactly as at subkey level — the folding the evaluation relies on —
    /// and the `KEYEXPIRED` noise scatters differently than in the subkey
    /// capture: noise position is not stable even between captures of the
    /// same state family, which is part of why the parser reads noise by
    /// keyword class and never by position. Exit zero.
    static let expiredPrimaryVerdict = """
    [GNUPG:] NEWSIG expp@x.invalid
    [GNUPG:] KEYEXPIRED 1797670146
    [GNUPG:] KEY_CONSIDERED E319E9C988303EE3918D39C50173B04CC372C4A3 0
    [GNUPG:] KEYEXPIRED 1797670146
    [GNUPG:] SIG_ID tSPs0w43lVnAIiA3KspDlAw/zao 2026-12-19 1797668346
    [GNUPG:] EXPKEYSIG 42326D8BFEEF9327 Fixture Expiring Primary <expp@x.invalid>
    [GNUPG:] VALIDSIG EDBB7587A6E40BB7AA079C3842326D8BFEEF9327 2026-12-19 1797668346 0 4 0 22 10 00 E319E9C988303EE3918D39C50173B04CC372C4A3
    [GNUPG:] KEYEXPIRED 1797670146
    [GNUPG:] KEY_CONSIDERED E319E9C988303EE3918D39C50173B04CC372C4A3 0

    """
    /// The certifying primary of `expiredPrimaryVerdict`, itself expired.
    static let expiredPrimaryPrimary = "E319E9C988303EE3918D39C50173B04CC372C4A3"
    /// The signing subkey of `expiredPrimaryVerdict` — never expired itself;
    /// the expiry arrives folded down from the primary.
    static let expiredPrimarySigning = "EDBB7587A6E40BB7AA079C3842326D8BFEEF9327"

    /// *Captured.* Subkey-level revocation: signed while the subkey was
    /// valid, the subkey then revoked alone through `revkey`. `REVKEYSIG`
    /// alongside `VALIDSIG`, `KEYREVOKED` noise after the verdict, exit zero.
    static let revokedSubkeyVerdict = """
    [GNUPG:] NEWSIG revs@x.invalid
    [GNUPG:] KEY_CONSIDERED 5D14219AB1F5CD5FBD1C4DABA2696D59F315CB0C 0
    [GNUPG:] SIG_ID g/g1tYcOVsRP4R28vU23olUsQAE 2026-12-19 1797668346
    [GNUPG:] REVKEYSIG F45BC298C5BDC88E Fixture Revoked Subkey <revs@x.invalid>
    [GNUPG:] VALIDSIG 9F550249DD51656760289F8DF45BC298C5BDC88E 2026-12-19 1797668346 0 4 0 22 10 00 5D14219AB1F5CD5FBD1C4DABA2696D59F315CB0C
    [GNUPG:] KEY_CONSIDERED 5D14219AB1F5CD5FBD1C4DABA2696D59F315CB0C 0
    [GNUPG:] KEYREVOKED
    [GNUPG:] KEY_CONSIDERED 5D14219AB1F5CD5FBD1C4DABA2696D59F315CB0C 0
    [GNUPG:] TRUST_UNDEFINED 0 pgp revs@x.invalid

    """
    /// The certifying primary of `revokedSubkeyVerdict`.
    static let revokedSubkeyPrimary = "5D14219AB1F5CD5FBD1C4DABA2696D59F315CB0C"
    /// The revoked signing subkey of `revokedSubkeyVerdict`.
    static let revokedSubkeySigning = "9F550249DD51656760289F8DF45BC298C5BDC88E"

    /// *Captured.* Primary-level revocation: signed while the primary was
    /// valid, the primary then revoked. The verdict is `REVKEYSIG` exactly as
    /// at subkey level — the same folding as for expiry. Exit zero.
    static let revokedPrimaryVerdict = """
    [GNUPG:] NEWSIG revp@x.invalid
    [GNUPG:] KEY_CONSIDERED 8919C87660C1092F199831D5496D4612AA13F946 0
    [GNUPG:] SIG_ID aYkNwDxl5/GhS+S9dZC/lSBODYg 2026-12-19 1797668346
    [GNUPG:] REVKEYSIG 548AEEA49F899404 Fixture Revoked Primary <revp@x.invalid>
    [GNUPG:] VALIDSIG E720F15927B262CA10EE7EFD548AEEA49F899404 2026-12-19 1797668346 0 4 0 22 10 00 8919C87660C1092F199831D5496D4612AA13F946
    [GNUPG:] KEY_CONSIDERED 8919C87660C1092F199831D5496D4612AA13F946 0
    [GNUPG:] KEYREVOKED
    [GNUPG:] KEY_CONSIDERED 8919C87660C1092F199831D5496D4612AA13F946 0
    [GNUPG:] KEY_CONSIDERED 8919C87660C1092F199831D5496D4612AA13F946 0
    [GNUPG:] TRUST_UNDEFINED 0 pgp revp@x.invalid

    """
    /// The certifying primary of `revokedPrimaryVerdict`, itself revoked.
    static let revokedPrimaryPrimary = "8919C87660C1092F199831D5496D4612AA13F946"
    /// The signing subkey of `revokedPrimaryVerdict` — never revoked itself;
    /// the revocation arrives folded down from the primary.
    static let revokedPrimarySigning = "E720F15927B262CA10EE7EFD548AEEA49F899404"

    /// *Captured.* The signature's own expiry passed — `EXPSIG`, the state
    /// FR-007 never names. This is what real gpg produces for it: the
    /// `VALIDSIG` line carries the signature's expiry in its fourth field,
    /// the trust line still prints — and then `FAILURE gpg-exit` closes the
    /// stream, because gpg itself judges an expired signature a failure and
    /// exits one. Any implementation of leniency for this verdict that tests
    /// against a transcript lacking that trailing line is testing a shape
    /// that does not exist.
    static let expiredSignatureReal = """
    [GNUPG:] NEWSIG se@x.invalid
    [GNUPG:] KEY_CONSIDERED CD6008F097B43F4A0944A9C293016245659431C0 0
    [GNUPG:] SIG_ID JUiEHMqzIJiGyTrDcPSbDHxet7c 2026-12-19 1797668346
    [GNUPG:] EXPSIG 93016245659431C0 Fixture Expiring Signature <se@x.invalid>
    [GNUPG:] VALIDSIG CD6008F097B43F4A0944A9C293016245659431C0 2026-12-19 1797668346 1797670146 4 0 22 10 00 CD6008F097B43F4A0944A9C293016245659431C0
    [GNUPG:] TRUST_UNDEFINED 0 pgp se@x.invalid
    [GNUPG:] FAILURE gpg-exit 33554433

    """
    /// The direct-signing primary of `expiredSignatureReal`.
    static let sigExpPrimary = "CD6008F097B43F4A0944A9C293016245659431C0"

    /// *Captured.* The signature does not verify — no `VALIDSIG` ever
    /// appears, the session carries `FAILURE`, and gpg exited one.
    static let badSignature = """
    [GNUPG:] NEWSIG bad@x.invalid
    [GNUPG:] KEY_CONSIDERED DD6CCB27625A5BFA38EEF1E1B21B80FA3FEE531F 0
    [GNUPG:] BADSIG B21B80FA3FEE531F Fixture Bad <bad@x.invalid>
    [GNUPG:] SIGINFO 20261219T081906
    [GNUPG:] FAILURE gpg-exit 33554433

    """

    /// *Captured.* The keyring cannot answer for the signer at all — gpg
    /// exited two here, a nonzero refusal either way.
    static let missingPublicKey = """
    [GNUPG:] NEWSIG np@x.invalid
    [GNUPG:] ERRSIG 1882E68F7DCF13EE 22 10 00 1797668346 9 B8CD32960156EC8DE334C96C1882E68F7DCF13EE
    [GNUPG:] NO_PUBKEY 1882E68F7DCF13EE
    [GNUPG:] FAILURE gpg-exit 33554433

    """

    /// *Constructed* from `subkeySignedGood`: the first `VALIDSIG` field
    /// edited to equal the pinned primary while the final field names a
    /// foreign primary. An implementation matching the first field — the trap
    /// this package exists partly to close — accepts this transcript; a
    /// correct one refuses it, because only the final field names the
    /// certifying primary.
    static let firstFieldTemptsFinalFieldForeign = """
    [GNUPG:] NEWSIG fix@example.invalid
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] SIG_ID XXgBvGM9Ti312JVclFK8/1EBh4k 2026-12-19 1797668346
    [GNUPG:] GOODSIG D416201D846B45C8 Fixture Primary <fix@example.invalid>
    [GNUPG:] VALIDSIG 457B5FA7736D56E3A18A4A9303037058A04C58C8 2026-12-19 1797668346 0 4 0 22 10 00 134C509C716C71B1CCF48CE580B372D7834E7656
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] TRUST_UNDEFINED 0 pgp fix@example.invalid

    """

    /// *Constructed* from `subkeySignedGood`: the verdict token edited to
    /// `EXPSIG` and nothing else changed. Real gpg never produces this shape
    /// — its `EXPSIG` sessions end in `FAILURE` and exit one — which is the
    /// point of the construction: a transcript pairing this verdict with a
    /// zero exit is inconsistent evidence, and the evaluation must refuse it
    /// even though every individual line parses.
    static let expiredSignatureInconsistent = """
    [GNUPG:] NEWSIG fix@example.invalid
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] SIG_ID XXgBvGM9Ti312JVclFK8/1EBh4k 2026-12-19 1797668346
    [GNUPG:] EXPSIG D416201D846B45C8 Fixture Primary <fix@example.invalid>
    [GNUPG:] VALIDSIG A9BC6E33A49C87C7CBA0FEEDD416201D846B45C8 2026-12-19 1797668346 0 4 0 22 10 00 457B5FA7736D56E3A18A4A9303037058A04C58C8
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] TRUST_UNDEFINED 0 pgp fix@example.invalid

    """

    /// *Constructed* from `subkeySignedGood`: the verdict's key identifier
    /// edited to the wrong key's — verdict and `VALIDSIG` no longer describe
    /// the same signature.
    static let splicedVerdictAndEvidence = """
    [GNUPG:] NEWSIG fix@example.invalid
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] SIG_ID XXgBvGM9Ti312JVclFK8/1EBh4k 2026-12-19 1797668346
    [GNUPG:] GOODSIG 80B372D7834E7656 Fixture Primary <fix@example.invalid>
    [GNUPG:] VALIDSIG A9BC6E33A49C87C7CBA0FEEDD416201D846B45C8 2026-12-19 1797668346 0 4 0 22 10 00 457B5FA7736D56E3A18A4A9303037058A04C58C8
    [GNUPG:] KEY_CONSIDERED 457B5FA7736D56E3A18A4A9303037058A04C58C8 0
    [GNUPG:] TRUST_UNDEFINED 0 pgp fix@example.invalid

    """
}
