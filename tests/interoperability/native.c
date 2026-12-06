#include <bedplate_crypto.h>
#include <string.h>

int main(void) {
    BpKemKeyPair *keys = NULL;
    uint8_t public_key[BP_MLKEM768_PUBLIC_LEN], ciphertext[BP_MLKEM768_CIPHERTEXT_LEN];
    uint8_t a[BP_SHARED_SECRET_LEN], b[BP_SHARED_SECRET_LEN];
    if (bp_abi_version() != 1 || bp_mlkem768_keypair_generate(NULL) != BP_INVALID_ARGUMENT) return 1;
    if (bp_mlkem768_keypair_generate(&keys) != BP_OK) return 2;
    int success = bp_mlkem768_public_key(keys, public_key, sizeof public_key) == BP_OK
        && bp_mlkem768_encapsulate(public_key, sizeof public_key, ciphertext, sizeof ciphertext, a, sizeof a) == BP_OK
        && bp_mlkem768_decapsulate(keys, ciphertext, sizeof ciphertext, b, sizeof b) == BP_OK
        && memcmp(a, b, sizeof a) == 0
        && bp_mlkem768_decapsulate(keys, ciphertext, sizeof ciphertext - 1, b, sizeof b) == BP_INVALID_ARGUMENT;
    bp_wipe(a, sizeof a);
    bp_wipe(b, sizeof b);
    bp_mlkem768_keypair_free(keys);
    return success ? 0 : 3;
}
