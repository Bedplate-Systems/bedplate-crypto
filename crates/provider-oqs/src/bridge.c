#include <oqs/oqs.h>

void bp_oqs_init(void) { OQS_init(); }

int bp_oqs_has_kem(const char *algorithm) { return OQS_KEM_alg_is_enabled(algorithm); }

int bp_oqs_keypair(const char *algorithm, uint8_t *public_key, size_t public_len,
                  uint8_t *private_key, size_t private_len) {
    OQS_KEM *kem = OQS_KEM_new(algorithm);
    if (!kem) return 0;
    int success = public_len == kem->length_public_key && private_len == kem->length_secret_key
        && OQS_KEM_keypair(kem, public_key, private_key) == OQS_SUCCESS;
    OQS_KEM_free(kem);
    return success;
}

int bp_oqs_encapsulate(const char *algorithm, const uint8_t *public_key, size_t public_len,
                       uint8_t *ciphertext, size_t ciphertext_len, uint8_t *secret, size_t secret_len) {
    OQS_KEM *kem = OQS_KEM_new(algorithm);
    if (!kem) return 0;
    int success = public_len == kem->length_public_key && ciphertext_len == kem->length_ciphertext
        && secret_len == kem->length_shared_secret
        && OQS_KEM_encaps(kem, ciphertext, secret, public_key) == OQS_SUCCESS;
    OQS_KEM_free(kem);
    return success;
}

int bp_oqs_decapsulate(const char *algorithm, const uint8_t *private_key, size_t private_len,
                       const uint8_t *ciphertext, size_t ciphertext_len, uint8_t *secret, size_t secret_len) {
    OQS_KEM *kem = OQS_KEM_new(algorithm);
    if (!kem) return 0;
    int success = private_len == kem->length_secret_key && ciphertext_len == kem->length_ciphertext
        && secret_len == kem->length_shared_secret
        && OQS_KEM_decaps(kem, secret, ciphertext, private_key) == OQS_SUCCESS;
    OQS_KEM_free(kem);
    return success;
}
