//! Provider-independent validation of standardized wire encodings.

use crate::{Error, Result};

/// Checks the length and coefficient encoding of a raw FIPS 203 public key.
///
/// The caller must enforce the specific parameter set expected by its protocol.
/// Returns an error for an unknown length or a non-canonical coefficient.
///
/// ```
/// use bedplate_crypto::{Error, encoding::validate_ml_kem_public_key};
/// assert_eq!(validate_ml_kem_public_key(&[255; 1184]), Err(Error::InvalidKey));
/// ```
pub fn validate_ml_kem_public_key(bytes: &[u8]) -> Result<()> {
    if !matches!(bytes.len(), 800 | 1184 | 1568) {
        return Err(Error::InvalidLength);
    }

    // FIPS 203 §7.2 checks the ByteEncode_12 values, excluding the public seed.
    for pair in bytes[..bytes.len() - 32].chunks_exact(3) {
        let lo = u16::from(pair[0]) | (u16::from(pair[1] & 15) << 8);
        let hi = u16::from(pair[1] >> 4) | (u16::from(pair[2]) << 4);
        if lo >= 3329 || hi >= 3329 {
            return Err(Error::InvalidKey);
        }
    }
    Ok(())
}
