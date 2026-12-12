#![cfg(feature = "aws-lc")]

use bedplate_crypto::{Error, aead, kem};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn aes_gcm_authenticates_the_record_and_its_context(
        plaintext in prop::collection::vec(any::<u8>(), 0..2048),
        aad in prop::collection::vec(any::<u8>(), 0..128),
        offset in any::<usize>(),
    ) {
        let mut sealer = aead::Aes256Gcm::generate().unwrap();
        let exported = sealer.export_opening_key();
        let opener = aead::Aes256Gcm::opener(exported.expose_secret()).unwrap();
        let mut record = sealer.seal(&plaintext, &aad).unwrap();
        let clear = opener.open(&record, &aad).unwrap();
        prop_assert_eq!(clear.expose_secret(), plaintext.as_slice());
        let index = offset % record.len();
        record[index] ^= 1;
        prop_assert!(matches!(opener.open(&record, &aad), Err(Error::Authentication)));
    }

    #[test]
    fn kem_ciphertext_length_is_exact(bytes in prop::collection::vec(any::<u8>(), 0..2200)) {
        let parsed = kem::Ciphertext::<kem::MlKem768>::from_bytes(&bytes);
        prop_assert_eq!(parsed.is_ok(), bytes.len() == 1088);
    }
}
