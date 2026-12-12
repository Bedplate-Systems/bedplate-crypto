//! Native DPAPI calls and cleanup.
use std::io;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::{Zeroize, Zeroizing};

struct Output(CRYPT_INTEGER_BLOB, bool);

impl Output {
    fn new() -> Self {
        Self(
            CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: null_mut(),
            },
            false,
        )
    }

    fn as_bytes(&self) -> io::Result<&[u8]> {
        if self.0.pbData.is_null()
            || self.0.cbData == 0
            || self.0.cbData as usize > isize::MAX as usize
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DPAPI output",
            ));
        }
        // A successful DPAPI operation transfers its initialized allocation to us.
        Ok(unsafe { std::slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) })
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if self.1 && !self.0.pbData.is_null() {
            // DPAPI owns the original allocation and requires LocalFree. Wipe
            // the returned writable bytes, which may contain plaintext key data.
            unsafe {
                if self.0.cbData as usize <= isize::MAX as usize {
                    std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                }
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    // All callers pass lengths bounded by the key-store format. Windows
    // documents both the input blob and optional entropy as input-only.
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    }
}

pub(super) fn protect(key: &[u8], context: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Output::new();
    // Inputs remain readable for the call and out is writable. User binding
    // follows from omitting the machine-scope flag.
    let ok = unsafe {
        CryptProtectData(
            &blob(key),
            null(),
            &blob(context),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out.0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    out.1 = true;
    Ok(out.as_bytes()?.to_vec())
}

pub(super) fn unprotect(wrapped: &[u8], context: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = Output::new();
    // Inputs remain readable for the call and out is writable. The optional
    // description pointer is omitted, so DPAPI has no separate string to free.
    let ok = unsafe {
        CryptUnprotectData(
            &blob(wrapped),
            null_mut(),
            &blob(context),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out.0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    out.1 = true;
    Ok(Zeroizing::new(out.as_bytes()?.to_vec()))
}
