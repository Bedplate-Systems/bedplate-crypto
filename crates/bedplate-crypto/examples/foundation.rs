use bedplate_crypto::{kem::MlKem768, sign::MlDsa65};

fn main() -> bedplate_crypto::Result<()> {
    let keys = MlKem768::generate_keypair()?;
    let (ciphertext, shared_secret) = MlKem768::encapsulate(keys.public_key())?;
    let recovered = MlKem768::decapsulate(keys.secret_key(), &ciphertext)?;
    assert_eq!(shared_secret.expose_secret(), recovered.expose_secret());

    let signing_keys = MlDsa65::generate_keypair()?;
    let message = b"Bedplate Crypto";
    let signature = MlDsa65::sign(signing_keys.secret_key(), message)?;
    MlDsa65::verify(signing_keys.public_key(), message, &signature)?;
    Ok(())
}
