//! C bridge calls. Each bridge call keeps its buffers only for the duration of the operation.
use crate::{Error, Result};
use std::ffi::{CStr, c_char, c_int};
use std::sync::Once;

unsafe extern "C" {
    fn bp_oqs_init();
    fn bp_oqs_has_kem(algorithm: *const c_char) -> c_int;
    fn bp_oqs_keypair(
        algorithm: *const c_char,
        pk: *mut u8,
        pk_len: usize,
        sk: *mut u8,
        sk_len: usize,
    ) -> c_int;
    fn bp_oqs_encapsulate(
        algorithm: *const c_char,
        pk: *const u8,
        pk_len: usize,
        ct: *mut u8,
        ct_len: usize,
        ss: *mut u8,
        ss_len: usize,
    ) -> c_int;
    fn bp_oqs_decapsulate(
        algorithm: *const c_char,
        sk: *const u8,
        sk_len: usize,
        ct: *const u8,
        ct_len: usize,
        ss: *mut u8,
        ss_len: usize,
    ) -> c_int;
}

pub(crate) fn has_kem(name: &CStr) -> bool {
    static INITIALIZE: Once = Once::new();
    // Initialization runs once and remains active for the library's lifetime.
    INITIALIZE.call_once(|| unsafe { bp_oqs_init() });
    // The string is static and NUL-terminated.
    unsafe { bp_oqs_has_kem(name.as_ptr()) != 0 }
}

pub(crate) fn keypair(name: &CStr, pk: &mut [u8], sk: &mut [u8]) -> Result<()> {
    // The outputs are writable and disjoint. The C bridge validates the lengths.
    check(unsafe {
        bp_oqs_keypair(
            name.as_ptr(),
            pk.as_mut_ptr(),
            pk.len(),
            sk.as_mut_ptr(),
            sk.len(),
        )
    })
}

pub(crate) fn encapsulate(name: &CStr, pk: &[u8], ct: &mut [u8], secret: &mut [u8]) -> Result<()> {
    // Views stay live and the writable arguments are disjoint from all other data.
    check(unsafe {
        bp_oqs_encapsulate(
            name.as_ptr(),
            pk.as_ptr(),
            pk.len(),
            ct.as_mut_ptr(),
            ct.len(),
            secret.as_mut_ptr(),
            secret.len(),
        )
    })
}

pub(crate) fn decapsulate(name: &CStr, sk: &[u8], ct: &[u8], secret: &mut [u8]) -> Result<()> {
    // The borrowed inputs stay readable and output points to a separate writable buffer.
    check(unsafe {
        bp_oqs_decapsulate(
            name.as_ptr(),
            sk.as_ptr(),
            sk.len(),
            ct.as_ptr(),
            ct.len(),
            secret.as_mut_ptr(),
            secret.len(),
        )
    })
}

fn check(status: c_int) -> Result<()> {
    if status == 1 {
        Ok(())
    } else {
        Err(Error::Provider)
    }
}
