use bedplate_crypto::{aead::Aes256Gcm, kem::MlKem768, sign::MlDsa65};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;

fn operations(c: &mut Criterion) {
    let kem = MlKem768::generate_keypair().expect("ML-KEM setup");
    let (ciphertext, _) = MlKem768::encapsulate(kem.public_key()).expect("ML-KEM setup");
    let mut group = c.benchmark_group("aws-lc/ml-kem-768");
    group.bench_function("keygen", |b| {
        b.iter(|| black_box(MlKem768::generate_keypair().unwrap()))
    });
    group.bench_function("encapsulate", |b| {
        b.iter(|| black_box(MlKem768::encapsulate(black_box(kem.public_key())).unwrap()))
    });
    group.bench_function("decapsulate", |b| {
        b.iter(|| {
            black_box(
                MlKem768::decapsulate(black_box(kem.secret_key()), black_box(&ciphertext)).unwrap(),
            )
        })
    });
    group.finish();

    let signing = MlDsa65::generate_keypair().expect("ML-DSA setup");
    let message = [0x42; 1024];
    let signature = MlDsa65::sign(signing.secret_key(), &message).expect("ML-DSA setup");
    let mut group = c.benchmark_group("aws-lc/ml-dsa-65");
    group.bench_function("keygen", |b| {
        b.iter(|| black_box(MlDsa65::generate_keypair().unwrap()))
    });
    group.bench_function("sign-1KiB", |b| {
        b.iter(|| {
            black_box(MlDsa65::sign(black_box(signing.secret_key()), black_box(&message)).unwrap())
        })
    });
    group.bench_function("verify-1KiB", |b| {
        b.iter(|| {
            black_box(MlDsa65::verify(
                black_box(signing.public_key()),
                black_box(&message),
                black_box(&signature),
            ))
            .unwrap()
        })
    });
    group.finish();

    let mut sealer = Aes256Gcm::generate().expect("AES-GCM setup");
    let plaintext = vec![0x42; 1024 * 1024];
    let mut group = c.benchmark_group("aws-lc/aes-256-gcm");
    group.throughput(Throughput::Bytes(plaintext.len() as u64));
    group.bench_function("seal-1MiB", |b| {
        b.iter(|| black_box(sealer.seal(black_box(&plaintext), b"").unwrap()))
    });
    group.finish();

    let abi: extern "C" fn() -> u32 = bedplate_crypto_ffi::bp_abi_version;
    c.bench_function("ffi/abi-version-call", |b| {
        b.iter(|| black_box(black_box(abi)()))
    });

    #[cfg(feature = "experimental-oqs")]
    oqs_operations(c);
}

#[cfg(feature = "experimental-oqs")]
fn oqs_operations(c: &mut Criterion) {
    let profile = bedplate_crypto_provider_oqs::Kem::MlKem768;
    let receiver = profile.generate().expect("liboqs ML-KEM-768 setup");
    let (ciphertext, _) = profile.encapsulate(receiver.public_key()).unwrap();

    let mut group = c.benchmark_group("experimental-liboqs/ml-kem-768");
    group.bench_function("keygen", |b| {
        b.iter(|| black_box(profile.generate().unwrap()))
    });
    group.bench_function("encapsulate", |b| {
        b.iter(|| {
            black_box(
                profile
                    .encapsulate(black_box(receiver.public_key()))
                    .unwrap(),
            )
        })
    });
    group.bench_function("decapsulate", |b| {
        b.iter(|| black_box(receiver.decapsulate(black_box(&ciphertext)).unwrap()))
    });
    group.finish();
}

criterion_group!(benchmarks, operations);
criterion_main!(benchmarks);
