#include "OpenSSLVendoredPoCSupport/OpenSSLVendoredPoCSupport.h"

#include <limits.h>
#include <stdint.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/ssl.h>

#include "ssl_local.h"
#include "internal/ssl_unwrap.h"

size_t poc_hpke_ciphertext_size_size_max(void)
{
    OSSL_HPKE_SUITE suite = OSSL_HPKE_SUITE_DEFAULT;

    return OSSL_HPKE_get_ciphertext_size(suite, SIZE_MAX);
}

int poc_dsa_signature_fetchable(const char *name)
{
    EVP_SIGNATURE *signature = EVP_SIGNATURE_fetch(NULL, name, NULL);
    int fetchable = signature != NULL;

    EVP_SIGNATURE_free(signature);
    return fetchable;
}

static int trace_handshake(const unsigned char *handshake,
    size_t handshake_len,
    int version,
    int connection_is_server,
    int write_p,
    int use_rpk,
    unsigned short cipher_suite,
    char *out,
    size_t outlen)
{
    const SSL_METHOD *method;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    SSL_CONNECTION *sc;
    BIO *bio = NULL;
    int ret = -1;
    int nread;

    if (out == NULL || outlen == 0 || outlen > INT_MAX)
        return -1;
    out[0] = '\0';

    method = version == TLS1_3_VERSION ? tlsv1_3_method() : tlsv1_2_method();
    ctx = SSL_CTX_new(method);
    if (ctx == NULL)
        goto end;
    ssl = SSL_new(ctx);
    if (ssl == NULL)
        goto end;
    sc = SSL_CONNECTION_FROM_SSL(ssl);
    if (sc == NULL)
        goto end;

    sc->server = connection_is_server;
    sc->version = version;

    if (cipher_suite != 0) {
        unsigned char suite_bytes[2] = {
            (unsigned char)(cipher_suite >> 8),
            (unsigned char)(cipher_suite & 0xff)
        };

        sc->s3.tmp.new_cipher = SSL_CIPHER_find(ssl, suite_bytes);
        if (sc->s3.tmp.new_cipher == NULL)
            goto end;
    }

    if (use_rpk) {
        sc->ext.server_cert_type = TLSEXT_cert_type_rpk;
        sc->ext.client_cert_type = TLSEXT_cert_type_rpk;
    }

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL)
        goto end;

    SSL_trace(write_p, version, SSL3_RT_HANDSHAKE, handshake, handshake_len,
        ssl, bio);

    nread = BIO_read(bio, out, (int)outlen - 1);
    if (nread < 0)
        goto end;
    out[nread] = '\0';
    ret = 0;

end:
    BIO_free(bio);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return ret;
}

int poc_trace_server_keyex_truncated_signature(int after_algorithm,
    char *out,
    size_t outlen)
{
    static const unsigned char missing_signature[] = {
        SSL3_MT_SERVER_KEY_EXCHANGE, 0x00, 0x00, 0x05,
        0x03, 0x00, 0x17, 0x01, 0x41
    };
    static const unsigned char missing_signature_after_algorithm[] = {
        SSL3_MT_SERVER_KEY_EXCHANGE, 0x00, 0x00, 0x07,
        0x03, 0x00, 0x17, 0x01, 0x41,
        0x04, 0x03
    };
    const unsigned char *handshake = missing_signature;
    size_t handshake_len = sizeof(missing_signature);

    if (after_algorithm) {
        handshake = missing_signature_after_algorithm;
        handshake_len = sizeof(missing_signature_after_algorithm);
    }

    return trace_handshake(handshake, handshake_len,
        TLS1_2_VERSION, 0, 1, 0, 0xc02f,
        out, outlen);
}

int poc_trace_rpk_empty_client_certificate_tls13(char *out, size_t outlen)
{
    static const unsigned char empty_client_certificate[] = {
        SSL3_MT_CERTIFICATE, 0x00, 0x00, 0x04,
        0x00,
        0x00, 0x00, 0x00
    };

    return trace_handshake(empty_client_certificate,
        sizeof(empty_client_certificate),
        TLS1_3_VERSION, 1, 0, 1, 0,
        out, outlen);
}

int poc_trace_rpk_nonempty_certificate_tls12(char *out, size_t outlen)
{
    static const unsigned char ed25519_spki[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
        0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
        0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
    };
    unsigned char certificate[4 + 3 + 44];
    size_t pos = 0;

    certificate[pos++] = SSL3_MT_CERTIFICATE;
    certificate[pos++] = 0x00;
    certificate[pos++] = 0x00;
    certificate[pos++] = 47;
    certificate[pos++] = 0x00;
    certificate[pos++] = 0x00;
    certificate[pos++] = 44;

    static const unsigned char spki_prefix[12] = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03,
        0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };
    memcpy(certificate + pos, spki_prefix, sizeof(spki_prefix));
    pos += sizeof(spki_prefix);
    memcpy(certificate + pos, ed25519_spki, sizeof(ed25519_spki));
    pos += sizeof(ed25519_spki);

    return trace_handshake(certificate, pos,
        TLS1_2_VERSION, 0, 0, 1, 0,
        out, outlen);
}
