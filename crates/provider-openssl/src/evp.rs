//! Reviewed OpenSSL EVP calls that are absent from the safe Rust wrapper.
use crate::{Error, Result};
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::{
    pkey::{HasPublic, PKey, PKeyRef, Params, Private},
    pkey_ctx::{PkeyCtx, PkeyCtxRef},
};
use openssl_sys as ffi;
use std::ffi::CStr;
use std::ptr;
use zeroize::Zeroizing;

fn context(name: &CStr) -> Result<PkeyCtx<Params>> {
    openssl::init();
    if openssl::version::number() < 0x3050_0000 {
        return Err(Error::Unsupported);
    }
    // The string has a trailing NUL. NULL selects the process's OpenSSL library
    // context and default property query.
    let raw =
        unsafe { ffi::EVP_PKEY_CTX_new_from_name(ptr::null_mut(), name.as_ptr(), ptr::null()) };
    if raw.is_null() {
        let _ = openssl::error::ErrorStack::get();
        return Err(Error::Unsupported);
    }
    // EVP_PKEY_CTX_new_from_name returned ownership of a live context.
    Ok(unsafe { PkeyCtx::from_ptr(raw) })
}

pub(crate) fn supported(name: &CStr) -> bool {
    context(name)
        .and_then(|mut ctx| ctx.keygen_init().map_err(|_| Error::Unsupported))
        .is_ok()
}

pub(crate) fn generate(name: &CStr) -> Result<PKey<Private>> {
    let mut ctx = context(name)?;
    ctx.keygen_init().map_err(|_| Error::Unsupported)?;
    ctx.keygen().map_err(|_| Error::Provider)
}

pub(crate) fn key_is<T>(key: &PKeyRef<T>, name: &CStr) -> bool {
    // The key stays live and both arguments are read-only for this call.
    (unsafe { ffi::EVP_PKEY_is_a(key.as_ptr(), name.as_ptr()) }) == 1
}

pub(crate) fn check_public<T: HasPublic>(key: &PKeyRef<T>) -> Result<()> {
    let ctx = PkeyCtx::new(key).map_err(|_| Error::Provider)?;
    // The EVP context owns any reference OpenSSL requires during its check.
    check(unsafe { ffi::EVP_PKEY_public_check(ctx.as_ptr()) }).map_err(|_| Error::InvalidKey)
}

fn check(code: i32) -> Result<()> {
    if code == 1 {
        return Ok(());
    }
    let _ = openssl::error::ErrorStack::get();
    Err(Error::Provider)
}

pub(crate) fn external_message_encoding<T>(context: &mut PkeyCtxRef<T>) -> Result<()> {
    let mut value = 0u32;
    // Both the terminated parameter array and its integer value live until EVP
    // finishes reading them. The context remains initialized for this operation.
    check(unsafe {
        let params = [
            ffi::OSSL_PARAM_construct_uint(c"message-encoding".as_ptr(), &mut value),
            ffi::OSSL_PARAM_construct_end(),
        ];
        ffi::EVP_PKEY_CTX_set_params(context.as_ptr(), params.as_ptr())
    })
}

pub(crate) fn encapsulate<T: HasPublic>(
    key: &PKeyRef<T>,
    ciphertext_len: usize,
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
    let ctx = PkeyCtx::new(key).map_err(|_| Error::Provider)?;
    // The EVP context remains live throughout the procedure. NULL uses defaults.
    check(unsafe { ffi::EVP_PKEY_encapsulate_init(ctx.as_ptr(), ptr::null()) })?;
    let (mut ciphertext_size, mut secret_size) = (0, 0);
    // NULL buffer pointers request maximum output sizes.
    check(unsafe {
        ffi::EVP_PKEY_encapsulate(
            ctx.as_ptr(),
            ptr::null_mut(),
            &mut ciphertext_size,
            ptr::null_mut(),
            &mut secret_size,
        )
    })?;
    if ciphertext_size != ciphertext_len || secret_size != 32 {
        return Err(Error::Provider);
    }
    let mut ciphertext = vec![0; ciphertext_size];
    let mut secret = Zeroizing::new([0; 32]);
    // The buffers are disjoint, initialized and writable for their advertised sizes.
    check(unsafe {
        ffi::EVP_PKEY_encapsulate(
            ctx.as_ptr(),
            ciphertext.as_mut_ptr(),
            &mut ciphertext_size,
            secret.as_mut_ptr(),
            &mut secret_size,
        )
    })?;
    if ciphertext_size != ciphertext_len || secret_size != 32 {
        return Err(Error::Provider);
    }
    Ok((ciphertext, secret))
}

pub(crate) fn decapsulate(
    key: &PKeyRef<Private>,
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let ctx = PkeyCtx::new(key).map_err(|_| Error::Provider)?;
    // The EVP context remains live throughout the procedure. NULL uses defaults.
    check(unsafe { ffi::EVP_PKEY_decapsulate_init(ctx.as_ptr(), ptr::null()) })?;
    let mut secret_size = 0;
    // Query the size without writing any output. The ciphertext remains readable.
    check(unsafe {
        ffi::EVP_PKEY_decapsulate(
            ctx.as_ptr(),
            ptr::null_mut(),
            &mut secret_size,
            ciphertext.as_ptr(),
            ciphertext.len(),
        )
    })?;
    if secret_size != 32 {
        return Err(Error::Provider);
    }
    let mut secret = Zeroizing::new([0; 32]);
    // The separate output buffer has exactly the size reported above.
    check(unsafe {
        ffi::EVP_PKEY_decapsulate(
            ctx.as_ptr(),
            secret.as_mut_ptr(),
            &mut secret_size,
            ciphertext.as_ptr(),
            ciphertext.len(),
        )
    })?;
    if secret_size != 32 {
        return Err(Error::Provider);
    }
    Ok(secret)
}
