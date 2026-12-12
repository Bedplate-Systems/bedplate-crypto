#include "org_bedplate_crypto_Native.h"
#include <bedplate_crypto.h>

#define MAX_MESSAGE (64 * 1024 * 1024)

static int exact(JNIEnv *env, jbyteArray array, jsize length) {
    return array && (*env)->GetArrayLength(env, array) == length;
}

static int read_bytes(JNIEnv *env, jbyteArray from, uint8_t *into, jsize length) {
    if (!exact(env, from, length)) return 0;
    (*env)->GetByteArrayRegion(env, from, 0, length, (jbyte *)into);
    return !(*env)->ExceptionCheck(env);
}

static BpStatus write_bytes(JNIEnv *env, jbyteArray into, const uint8_t *from, jsize length) {
    (*env)->SetByteArrayRegion(env, into, 0, length, (const jbyte *)from);
    return (*env)->ExceptionCheck(env) ? BP_INVALID_ARGUMENT : BP_OK;
}

JNIEXPORT jint JNICALL Java_org_bedplate_crypto_Native_abiVersion(JNIEnv *env, jclass type) {
    (void)env;
    (void)type;
    return (jint)bp_abi_version();
}

#define KEY_FUNCTIONS(name, handle, generate, release, public_key, public_size) \
JNIEXPORT jint JNICALL Java_org_bedplate_crypto_Native_##name##Generate( \
        JNIEnv *env, jclass type, jlongArray output) { \
    (void)type; \
    if (!output || (*env)->GetArrayLength(env, output) != 1) return BP_INVALID_ARGUMENT; \
    handle *key = NULL; \
    BpStatus status = generate(&key); \
    if (status != BP_OK) return (jint)status; \
    jlong bits = (jlong)(uintptr_t)key; \
    (*env)->SetLongArrayRegion(env, output, 0, 1, &bits); \
    if ((*env)->ExceptionCheck(env)) { release(key); return BP_INVALID_ARGUMENT; } \
    return BP_OK; \
} \
JNIEXPORT void JNICALL Java_org_bedplate_crypto_Native_##name##Free( \
        JNIEnv *env, jclass type, jlong bits) { \
    (void)env; \
    (void)type; \
    release((handle *)(uintptr_t)bits); \
} \
JNIEXPORT jint JNICALL Java_org_bedplate_crypto_Native_##name##Public( \
        JNIEnv *env, jclass type, jlong bits, jbyteArray output) { \
    (void)type; \
    if (!exact(env, output, public_size)) return BP_INVALID_ARGUMENT; \
    uint8_t bytes[public_size]; \
    BpStatus status = public_key((handle *)(uintptr_t)bits, bytes, sizeof bytes); \
    if (status == BP_OK) status = write_bytes(env, output, bytes, sizeof bytes); \
    return (jint)status; \
}

KEY_FUNCTIONS(kem, BpKemKeyPair, bp_mlkem768_keypair_generate, bp_mlkem768_keypair_free,
    bp_mlkem768_public_key, BP_MLKEM768_PUBLIC_LEN)
KEY_FUNCTIONS(sign, BpSignKeyPair, bp_mldsa65_keypair_generate, bp_mldsa65_keypair_free,
    bp_mldsa65_public_key, BP_MLDSA65_PUBLIC_LEN)

JNIEXPORT jint JNICALL Java_org_bedplate_crypto_Native_kemEncapsulate(
        JNIEnv *env, jclass type, jbyteArray raw_key, jbyteArray ciphertext, jbyteArray secret) {
    (void)type;
    uint8_t pk[BP_MLKEM768_PUBLIC_LEN], ct[BP_MLKEM768_CIPHERTEXT_LEN], ss[BP_SHARED_SECRET_LEN];
    if (!exact(env, ciphertext, sizeof ct) || !exact(env, secret, sizeof ss)
        || !read_bytes(env, raw_key, pk, sizeof pk)) return BP_INVALID_ARGUMENT;
    BpStatus status = bp_mlkem768_encapsulate(pk, sizeof pk, ct, sizeof ct, ss, sizeof ss);
    if (status == BP_OK) status = write_bytes(env, ciphertext, ct, sizeof ct);
    if (status == BP_OK) status = write_bytes(env, secret, ss, sizeof ss);
    bp_wipe(ss, sizeof ss);
    return (jint)status;
}

JNIEXPORT jint JNICALL Java_org_bedplate_crypto_Native_kemDecapsulate(
        JNIEnv *env, jclass type, jlong bits, jbyteArray raw_ct, jbyteArray secret) {
    (void)type;
    uint8_t ct[BP_MLKEM768_CIPHERTEXT_LEN], ss[BP_SHARED_SECRET_LEN];
    if (!exact(env, secret, sizeof ss) || !read_bytes(env, raw_ct, ct, sizeof ct)) {
        return BP_INVALID_ARGUMENT;
    }
    BpStatus status = bp_mlkem768_decapsulate((BpKemKeyPair *)(uintptr_t)bits,
        ct, sizeof ct, ss, sizeof ss);
    if (status == BP_OK) status = write_bytes(env, secret, ss, sizeof ss);
    bp_wipe(ss, sizeof ss);
    return (jint)status;
}

JNIEXPORT jint JNICALL Java_org_bedplate_crypto_Native_sign(
        JNIEnv *env, jclass type, jlong bits, jbyteArray message, jbyteArray signature) {
    (void)type;
    uint8_t sig[BP_MLDSA65_SIGNATURE_LEN];
    if (!message || !exact(env, signature, sizeof sig)) return BP_INVALID_ARGUMENT;
    const jsize length = (*env)->GetArrayLength(env, message);
    if (length > MAX_MESSAGE) return BP_INVALID_ARGUMENT;
    jbyte *data = length ? (*env)->GetByteArrayElements(env, message, NULL) : NULL;
    if (length && !data) return BP_PROVIDER;
    BpStatus status = bp_mldsa65_sign((BpSignKeyPair *)(uintptr_t)bits,
        (const uint8_t *)data, (size_t)length, sig, sizeof sig);
    if (data) (*env)->ReleaseByteArrayElements(env, message, data, JNI_ABORT);
    if (status == BP_OK) status = write_bytes(env, signature, sig, sizeof sig);
    return (jint)status;
}

JNIEXPORT jint JNICALL Java_org_bedplate_crypto_Native_verify(
        JNIEnv *env, jclass type, jbyteArray public_key, jbyteArray message, jbyteArray signature) {
    (void)type;
    uint8_t pk[BP_MLDSA65_PUBLIC_LEN], sig[BP_MLDSA65_SIGNATURE_LEN];
    if (!message || !read_bytes(env, public_key, pk, sizeof pk)
        || !read_bytes(env, signature, sig, sizeof sig)) return BP_INVALID_ARGUMENT;
    const jsize length = (*env)->GetArrayLength(env, message);
    if (length > MAX_MESSAGE) return BP_INVALID_ARGUMENT;
    jbyte *data = length ? (*env)->GetByteArrayElements(env, message, NULL) : NULL;
    if (length && !data) return BP_PROVIDER;
    BpStatus status = bp_mldsa65_verify(pk, sizeof pk,
        (const uint8_t *)data, (size_t)length, sig, sizeof sig);
    if (data) (*env)->ReleaseByteArrayElements(env, message, data, JNI_ABORT);
    return (jint)status;
}
