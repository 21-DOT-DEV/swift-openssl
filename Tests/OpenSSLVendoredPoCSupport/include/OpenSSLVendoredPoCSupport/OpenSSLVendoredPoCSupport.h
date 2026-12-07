#ifndef OPENSSL_VENDORED_POC_SUPPORT_H
#define OPENSSL_VENDORED_POC_SUPPORT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

size_t poc_hpke_ciphertext_size_size_max(void);
int poc_dsa_signature_fetchable(const char *name);

int poc_trace_server_keyex_truncated_signature(int after_algorithm,
    char *out,
    size_t outlen);
int poc_trace_rpk_empty_client_certificate_tls13(char *out, size_t outlen);
int poc_trace_rpk_nonempty_certificate_tls12(char *out, size_t outlen);

#ifdef __cplusplus
}
#endif

#endif
