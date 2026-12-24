// swift-tools-version: 6.1
//
//  Package.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026-present Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information

import PackageDescription

/// A package of its own, separate from the root one for the same reason as
/// `Development/Tools`: SwiftPM has no way to mark a target as development-only,
/// so nothing vendoring-related may live in the consumer-facing graph. Unlike
/// that package this one takes zero third-party dependencies and never will —
/// it is the trust-path evaluator and evidence canonicalizer the vendoring
/// runbook's verification steps delegate machine-format parsing to, so
/// everything it compiles is reviewed first-party source and nothing else.
/// It performs no pipeline step: it evaluates or normalizes evidence produced
/// by the documented plain commands and exits,
/// writing neither the pin file, nor the vendored trees, nor the verification
/// keyring.
let package = Package(
    name: "Verifier",
    targets: [
        .target(name: "VerifierLib"),
        .executableTarget(name: "verifier", dependencies: ["VerifierLib"]),
        .testTarget(name: "VerifierLibTests", dependencies: ["VerifierLib"])
    ]
)
