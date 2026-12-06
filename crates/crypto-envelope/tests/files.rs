use bedplate_crypto_envelope::{Identity, decrypt_file, encrypt, encrypt_file, rotate_file};
use std::fs;
use std::io::{self, Read as _};

#[test]
fn age_large_file_rotation_and_no_clobber() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let original = Identity::generate()?;
    let updated = Identity::generate()?;
    let first = original.recipient().parse()?;
    let next = updated.recipient().parse()?;
    let encrypted = root.path().join("first.age");
    let rotated = root.path().join("rotated.age");
    let decrypted = root.path().join("final");
    let plaintext = vec![42; 256 * 1024 + 17];
    encrypt_file(plaintext.as_slice(), &encrypted, &[first])?;
    rotate_file(fs::File::open(encrypted)?, &rotated, &original, &[next])?;

    assert!(decrypt_file(fs::File::open(&rotated)?, &decrypted, &original).is_err());
    assert!(!decrypted.exists());
    let restored = Identity::import(&updated.export())?;
    decrypt_file(fs::File::open(&rotated)?, &decrypted, &restored)?;
    assert_eq!(fs::read(&decrypted)?, plaintext);
    assert_eq!(
        decrypt_file(fs::File::open(rotated)?, &decrypted, &restored)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists,
    );
    assert_eq!(fs::read(decrypted)?, plaintext);
    Ok(())
}

#[test]
fn tampering_and_truncation_commit_no_plaintext() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let identity = Identity::generate()?;
    let recipient = identity.recipient().parse()?;
    let mut encrypted = Vec::new();
    encrypt(io::repeat(7).take(131_077), &mut encrypted, &[recipient])?;
    let file = root.path().join("output");
    assert!(decrypt_file(&encrypted[..encrypted.len() - 1], &file, &identity).is_err());
    assert!(!file.exists());
    let last = encrypted.len() - 1;
    encrypted[last] ^= 1;
    assert!(decrypt_file(encrypted.as_slice(), &file, &identity).is_err());
    assert_eq!(fs::read_dir(root.path())?.count(), 0);
    Ok(())
}

#[test]
fn excessive_headers_are_bounded() -> io::Result<()> {
    use std::io::Cursor;
    let identity = Identity::generate()?;
    let root = tempfile::tempdir()?;
    let invalid = Cursor::new(b"age-encryption.org/v1\n-> bogus\n")
        .chain(io::repeat(b'A').take(2 * 1024 * 1024));
    let file = root.path().join("output");
    assert_eq!(
        decrypt_file(invalid, &file, &identity).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(!file.exists());
    Ok(())
}
