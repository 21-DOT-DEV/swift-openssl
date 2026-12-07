//
//  VendoredDefectPoCTests.swift
//  21-DOT-DEV/swift-openssl
//
//  Copyright (c) 2026 Timechain Software Initiative, Inc.
//  Distributed under the MIT software license
//
//  See the accompanying file LICENSE for information
//

import Foundation
import Testing
import OpenSSLVendoredPoCSupport

// These are characterization tests: the expectations encode upstream's
// *defective* behavior on purpose. A failure after an upstream pin bump is the
// tripwire working — it means OpenSSL fixed the defect, so re-evaluate the
// expectation rather than assuming a regression.
@Suite("Vendored OpenSSL defect reproductions")
struct VendoredDefectPoCTests {

    private func captureTrace(
        _ invoke: (UnsafeMutablePointer<CChar>?, Int) -> Int32
    ) -> String {
        var buffer = [CChar](repeating: 0, count: 16_384)
        var result: Int32 = -1
        let output = buffer.withUnsafeMutableBufferPointer { pointer in
            result = invoke(pointer.baseAddress, pointer.count)
            return String(cString: pointer.baseAddress!)
        }
        #expect(result == 0)
        return output
    }

    // MARK: - Issue #21

    @Test("HPKE ciphertext-size query wraps SIZE_MAX plus the AEAD tag length")
    func hpkeCiphertextSizeWrapsAtSizeMax() {
        // The documented error return is zero. AES-GCM's 16-byte tag makes the
        // wrapped result 15 for clearlen == SIZE_MAX on this 64-bit build.
        #expect(poc_hpke_ciphertext_size_size_max() == 15)
    }

    // MARK: - Issue #24

    @Test("DSA-SHA384/SHA512 provider lookup uses the transposed 1.2 OID aliases")
    func dsaProviderNumericOIDAliases() {
        // Textual names and the incorrect 1.2.840 aliases resolve; the NIST CSOR
        // 2.16.840 aliases do not.
        #expect(poc_dsa_signature_fetchable("DSA-SHA384") == 1)
        #expect(poc_dsa_signature_fetchable("DSA-SHA512") == 1)
        #expect(poc_dsa_signature_fetchable("1.2.840.1.101.3.4.3.3") == 1)
        #expect(poc_dsa_signature_fetchable("1.2.840.1.101.3.4.3.4") == 1)
        #expect(poc_dsa_signature_fetchable("2.16.840.1.101.3.4.3.3") == 0)
        #expect(poc_dsa_signature_fetchable("2.16.840.1.101.3.4.3.4") == 0)
    }

    // MARK: - Issue #20

    @Test("ServerKeyExchange tracing masks a signature missing before its length field")
    func serverKeyExchangeMissingSignatureIsReportedAsClean() {
        let output = captureTrace { pointer, count in
            poc_trace_server_keyex_truncated_signature(0, pointer, count)
        }

        #expect(output.contains("KeyExchangeAlgorithm=ECDHE"))
        #expect(!output.contains("Message length parse error!"))
    }

    @Test("ServerKeyExchange tracing masks a signature truncated after the TLS 1.2 algorithm")
    func serverKeyExchangeTruncatedAfterAlgorithmIsReportedAsClean() {
        let output = captureTrace { pointer, count in
            poc_trace_server_keyex_truncated_signature(1, pointer, count)
        }

        #expect(output.contains("KeyExchangeAlgorithm=ECDHE"))
        #expect(output.contains("Signature Algorithm"))
        #expect(!output.contains("Message length parse error!"))
    }

    // MARK: - Issue #18

    @Test("TLS 1.3 empty client RPK certificate list is rejected by the trace parser")
    func tls13EmptyClientRPKEncodingReportsParseError() {
        let output = captureTrace { pointer, count in
            poc_trace_rpk_empty_client_certificate_tls13(pointer, count)
        }

        #expect(output.contains("Certificate"))
        #expect(output.contains("Message length parse error!"))
    }

    // MARK: - Issue #22

    @Test("TLS 1.2 RPK tracing consumes a second length prefix that the wire format does not contain")
    func tls12NonemptyRPKEncodingReportsParseError() {
        let output = captureTrace { pointer, count in
            poc_trace_rpk_nonempty_certificate_tls12(pointer, count)
        }

        #expect(output.contains("Certificate"))
        #expect(output.contains("Message length parse error!"))
    }
}
