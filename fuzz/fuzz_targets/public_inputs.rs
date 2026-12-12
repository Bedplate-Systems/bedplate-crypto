#![no_main]

use bedplate_crypto::{kem, sign};
use libfuzzer_sys::fuzz_target;
use std::ptr;

fuzz_target!(|bytes: &[u8]| {
    let _ = kem::PublicKey::<kem::MlKem768>::from_bytes(bytes);
    let _ = kem::Ciphertext::<kem::MlKem768>::from_bytes(bytes);
    let _ = sign::Signature::<sign::MlDsa65>::from_bytes(bytes);
    let mut ciphertext = [0; bedplate_crypto_ffi::BP_MLKEM768_CIPHERTEXT_LEN];
    let mut secret = [0; bedplate_crypto_ffi::BP_SHARED_SECRET_LEN];

    // The fuzzer owns this readable input and two disjoint writable buffers.
    // The deliberately absent message is the ABI's documented zero-length input.
    unsafe {
        let _ = bedplate_crypto_ffi::bp_mlkem768_encapsulate(
            bytes.as_ptr(),
            bytes.len(),
            ciphertext.as_mut_ptr(),
            ciphertext.len(),
            secret.as_mut_ptr(),
            secret.len(),
        );
        if let Some((key, signature)) =
            bytes.split_at_checked(bedplate_crypto_ffi::BP_MLDSA65_PUBLIC_LEN)
        {
            let _ = bedplate_crypto_ffi::bp_mldsa65_verify(
                key.as_ptr(),
                key.len(),
                ptr::null(),
                0,
                signature.as_ptr(),
                signature.len(),
            );
        }
        let _ = bedplate_crypto_ffi::bp_wipe(secret.as_mut_ptr(), secret.len());
    }
});
