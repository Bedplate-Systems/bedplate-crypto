use bedplate_crypto::{Error, aead, hash, kem, provider, sign};
use bedplate_crypto_envelope as envelope;
#[cfg(feature = "openssl")]
use bedplate_crypto_provider_openssl as openssl;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(about = "Classical and post-quantum cryptographic toolkit", version)]
struct Cli {
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, global = true, default_value = "auto")]
    color: Color,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Color {
    Auto,
    Always,
    Never,
}

#[derive(Subcommand)]
enum Command {
    Version,
    Algorithms {
        #[command(subcommand)]
        action: List,
    },
    Providers {
        #[command(subcommand)]
        action: List,
    },
    Capabilities {
        #[arg(long)]
        provider: Option<String>,
    },
    Hash {
        input: PathBuf,
        #[arg(long, value_enum, default_value = "blake3")]
        algorithm: Hash,
    },
    Key {
        #[command(subcommand)]
        action: KeyCommand,
    },
    Sign {
        input: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Verify {
        input: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        signature: PathBuf,
    },
    /// Signs a stream with standardized HashML-DSA-65 and SHA-512.
    #[cfg(feature = "openssl")]
    SignStream {
        input: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value = "")]
        context: String,
    },
    /// Verifies a standardized HashML-DSA-65 signature over a stream.
    #[cfg(feature = "openssl")]
    VerifyStream {
        input: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long, default_value = "")]
        context: String,
    },
    /// Encrypts a file with the hybrid age profile.
    Encrypt {
        input: PathBuf,
        #[arg(long, required = true)]
        recipient: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Commits a decrypted file after authenticating the complete envelope.
    Decrypt {
        input: PathBuf,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Re-encrypts an age file to a new recipient set.
    Rotate {
        input: PathBuf,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long, required = true)]
        recipient: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    Doctor,
    SelfTest,
    /// Measures native operations on this host.
    Benchmark {
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u32).range(1..=100_000))]
        iterations: u32,
    },
    Completions {
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum List {
    List,
}

#[derive(Subcommand)]
enum KeyCommand {
    /// Writes the public key and explicitly exports an unencrypted private key.
    Generate {
        #[arg(long, value_enum)]
        algorithm: KeyAlgorithm,
        #[arg(long)]
        public_out: PathBuf,
        #[arg(long)]
        secret_out: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyAlgorithm {
    #[value(name = "ml-kem-768")]
    MlKem768,
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "age-pq")]
    AgePq,
}

#[derive(Clone, Copy, ValueEnum)]
enum Hash {
    Blake3,
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_512,
}

impl Hash {
    fn algorithm(self) -> hash::Algorithm {
        match self {
            Self::Blake3 => hash::Algorithm::Blake3,
            Self::Sha256 => hash::Algorithm::Sha256,
            Self::Sha384 => hash::Algorithm::Sha384,
            Self::Sha512 => hash::Algorithm::Sha512,
            Self::Sha3_256 => hash::Algorithm::Sha3_256,
            Self::Sha3_512 => hash::Algorithm::Sha3_512,
        }
    }
}

fn input(path: &Path) -> io::Result<Box<dyn Read>> {
    if path == Path::new("-") {
        Ok(Box::new(io::stdin()))
    } else {
        Ok(Box::new(File::open(path)?))
    }
}

fn bounded(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    let mut bytes = Zeroizing::new(Vec::new());
    input(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(Error::InvalidLength.into());
    }
    Ok(bytes)
}

fn stage(path: &Path, bytes: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if path == Path::new("-") {
        return io::stdout().lock().write_all(bytes);
    }
    stage(path, bytes)?
        .persist_noclobber(path)
        .map_err(|e| e.error)?;
    Ok(())
}

fn keygen(
    alg: KeyAlgorithm,
    public: &Path,
    secret: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if public == secret || public == Path::new("-") || secret == Path::new("-") {
        return Err("key outputs must be distinct file paths".into());
    }
    let (public_file, secret_file) = match alg {
        KeyAlgorithm::MlKem768 => {
            let keys = kem::MlKem768::generate_keypair()?;
            (
                stage(public, &keys.public_key().to_bytes()?)?,
                stage(secret, keys.secret_key().export()?.expose_secret())?,
            )
        }
        KeyAlgorithm::MlDsa65 => {
            let keys = sign::MlDsa65::generate_keypair()?;
            (
                stage(public, keys.public_key().as_bytes())?,
                stage(secret, keys.secret_key().export_pkcs8()?.expose_secret())?,
            )
        }
        KeyAlgorithm::AgePq => {
            let identity = envelope::Identity::generate()?;
            (
                stage(public, identity.recipient().as_bytes())?,
                stage(secret, identity.export().as_bytes())?,
            )
        }
    };
    // Only public material can remain if the second destination races another writer.
    public_file.persist_noclobber(public).map_err(|e| e.error)?;
    secret_file.persist_noclobber(secret).map_err(|e| e.error)?;
    Ok(())
}

fn recipient_files(
    paths: &[PathBuf],
) -> Result<Vec<envelope::Recipient>, Box<dyn std::error::Error>> {
    if paths.len() > 128 {
        return Err("at most 128 recipient files are permitted".into());
    }
    paths
        .iter()
        .map(|path| {
            if path == Path::new("-") {
                return Err("recipient must be a file path".into());
            }
            let data = bounded(path, 4096)?;
            Ok(std::str::from_utf8(&data)?.trim().parse()?)
        })
        .collect()
}

fn identity_file(path: &Path) -> Result<envelope::Identity, Box<dyn std::error::Error>> {
    if path == Path::new("-") {
        return Err("identity must be a file path".into());
    }
    let data = bounded(path, 256)?;
    Ok(envelope::Identity::import(
        std::str::from_utf8(&data)?.trim(),
    )?)
}

fn self_test() -> bedplate_crypto::Result<()> {
    let kem = kem::MlKem768::generate_keypair()?;
    let (ct, expected) = kem::MlKem768::encapsulate(kem.public_key())?;
    let actual = kem::MlKem768::decapsulate(kem.secret_key(), &ct)?;
    if expected.expose_secret() != actual.expose_secret() {
        return Err(Error::Provider);
    }

    let keys = sign::MlDsa65::generate_keypair()?;
    let message = b"Bedplate Crypto self-test";
    let signature = sign::MlDsa65::sign(keys.secret_key(), message)?;
    sign::MlDsa65::verify(keys.public_key(), message, &signature)?;

    let mut key = aead::Aes256Gcm::generate()?;
    let ciphertext = key.seal(message, b"self-test")?;
    let opening_key = key.export_opening_key();
    let opener = aead::Aes256Gcm::opener(opening_key.expose_secret())?;
    if opener.open(&ciphertext, b"self-test")?.expose_secret() != message {
        return Err(Error::Provider);
    }
    Ok(())
}

fn benchmark(iterations: u32) -> bedplate_crypto::Result<(serde_json::Value, String)> {
    use std::{hint::black_box, time::Instant};

    fn measure<T>(
        count: u32,
        mut operation: impl FnMut() -> bedplate_crypto::Result<T>,
    ) -> bedplate_crypto::Result<f64> {
        let started = Instant::now();
        for _ in 0..count {
            black_box(operation()?);
        }
        Ok(started.elapsed().as_secs_f64() * 1e9 / f64::from(count))
    }

    let kem = kem::MlKem768::generate_keypair()?;
    let (ciphertext, _) = kem::MlKem768::encapsulate(kem.public_key())?;
    let signing = sign::MlDsa65::generate_keypair()?;
    let message = [0x42; 1024];
    let signature = sign::MlDsa65::sign(signing.secret_key(), &message)?;
    let timings = [
        (
            "ml-kem-768 keygen",
            measure(iterations, kem::MlKem768::generate_keypair)?,
        ),
        (
            "ml-kem-768 encapsulate",
            measure(iterations, || kem::MlKem768::encapsulate(kem.public_key()))?,
        ),
        (
            "ml-kem-768 decapsulate",
            measure(iterations, || {
                kem::MlKem768::decapsulate(kem.secret_key(), &ciphertext)
            })?,
        ),
        (
            "ml-dsa-65 keygen",
            measure(iterations, sign::MlDsa65::generate_keypair)?,
        ),
        (
            "ml-dsa-65 sign (1 KiB)",
            measure(iterations, || {
                sign::MlDsa65::sign(signing.secret_key(), &message)
            })?,
        ),
        (
            "ml-dsa-65 verify (1 KiB)",
            measure(iterations, || {
                sign::MlDsa65::verify(signing.public_key(), &message, &signature)
            })?,
        ),
    ];
    let metrics: Vec<_> = timings
        .iter()
        .map(|(op, ns)| json!({"operation": op, "mean_ns": ns}))
        .collect();
    let display = timings
        .iter()
        .map(|(op, ns)| format!("{op:<28}  {ns:12.0} ns/op"))
        .collect::<Vec<_>>()
        .join("\n");
    let value = json!({
        "provider": "aws-lc",
        "iterations": iterations,
        "timings": metrics,
        "sizes_bytes": {
            "ml_kem_768_public_key": kem.public_key().to_bytes()?.len(),
            "ml_kem_768_ciphertext": ciphertext.as_bytes().len(),
            "ml_dsa_65_public_key": signing.public_key().as_bytes().len(),
            "ml_dsa_65_signature": signature.as_bytes().len(),
        }
    });
    Ok((value, display))
}

fn providers() -> Vec<(&'static str, Vec<String>)> {
    let advertised = provider::available().iter().map(|provider| {
        (
            provider.name,
            provider
                .algorithms
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
    });
    #[cfg(feature = "openssl")]
    let advertised = advertised.chain(std::iter::once((
        "openssl",
        openssl::capabilities()
            .into_iter()
            .map(str::to_ascii_lowercase)
            .collect(),
    )));
    advertised.collect()
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let (value, display) = match cli.command {
        Command::Version => {
            let version = env!("CARGO_PKG_VERSION");
            (json!({"version": version}), format!("bpcrypto {version}"))
        }
        Command::Algorithms { .. } => {
            let providers = providers();
            let mut algorithms: Vec<_> = providers
                .iter()
                .flat_map(|(_, algorithms)| algorithms.iter().map(String::as_str))
                .collect();
            algorithms.sort_unstable();
            algorithms.dedup();
            (json!(&algorithms), algorithms.join("\n"))
        }
        Command::Providers { .. } => {
            let providers = providers();
            let names: Vec<_> = providers.iter().map(|(name, _)| *name).collect();
            (json!(&names), names.join("\n"))
        }
        Command::Capabilities { provider: name } => {
            let providers = providers();
            let selected = match name {
                Some(name) => std::slice::from_ref(
                    providers
                        .iter()
                        .find(|(provider, _)| *provider == name.as_str())
                        .ok_or(Error::Unsupported)?,
                ),
                None => providers.as_slice(),
            };
            let entries: Vec<_> = selected
                .iter()
                .map(|(name, algorithms)| json!({"provider": name, "algorithms": algorithms}))
                .collect();
            let lines: Vec<_> = selected
                .iter()
                .map(|(name, algorithms)| format!("{name}  {}", algorithms.join(", ")))
                .collect();
            (json!(entries), lines.join("\n"))
        }
        Command::Hash {
            input: path,
            algorithm,
        } => {
            let digest = hex::encode(hash::reader(algorithm.algorithm(), input(&path)?)?);
            (json!({"digest": &digest}), digest)
        }
        Command::Key {
            action:
                KeyCommand::Generate {
                    algorithm,
                    public_out,
                    secret_out,
                },
        } => {
            if secret_out.exists() {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
            }
            keygen(algorithm, &public_out, &secret_out)?;
            (json!({"status": "generated"}), "Key pair generated".into())
        }
        Command::Sign {
            input: path,
            key,
            output,
        } => {
            if path == Path::new("-") && key == Path::new("-") {
                return Err("only one input may use stdin".into());
            }
            if cli.json && output == Path::new("-") {
                return Err("JSON cannot share stdout with signature output".into());
            }
            let sk = sign::SecretKey::from_pkcs8(&bounded(&key, 8192)?)?;
            let signature = sign::MlDsa65::sign(&sk, &bounded(&path, sign::MAX_MESSAGE_LEN)?)?;
            save(&output, signature.as_bytes())?;
            if output == Path::new("-") {
                return Ok(());
            }
            (json!({"status": "signed"}), "Signature written".into())
        }
        Command::Verify {
            input: path,
            key,
            signature,
        } => {
            if [&path, &key, &signature]
                .into_iter()
                .filter(|p| p.as_path() == Path::new("-"))
                .count()
                > 1
            {
                return Err("only one input may use stdin".into());
            }
            let pk = sign::PublicKey::from_bytes(&bounded(&key, 1952)?)?;
            let sig = sign::Signature::from_bytes(&bounded(&signature, 3309)?)?;
            sign::MlDsa65::verify(&pk, &bounded(&path, sign::MAX_MESSAGE_LEN)?, &sig)?;
            (json!({"status": "verified"}), "Signature verified".into())
        }
        #[cfg(feature = "openssl")]
        Command::SignStream {
            input: path,
            key,
            output,
            context,
        } => {
            if path == Path::new("-") && key == Path::new("-") {
                return Err("only one input may use stdin".into());
            }
            if cli.json && output == Path::new("-") {
                return Err("JSON cannot share stdout with signature output".into());
            }
            let profile = openssl::SignatureAlgorithm::MlDsa65;
            let private = profile.import_private(&bounded(&key, 8192)?)?;
            let signature = private.sign_read_sha512(input(&path)?, context.as_bytes())?;
            save(&output, &signature)?;
            if output == Path::new("-") {
                return Ok(());
            }
            (
                json!({"status": "signed", "profile": "hash-ml-dsa-65-sha512"}),
                "Streaming signature written".into(),
            )
        }
        #[cfg(feature = "openssl")]
        Command::VerifyStream {
            input: path,
            key,
            signature,
            context,
        } => {
            if [&path, &key, &signature]
                .into_iter()
                .filter(|p| p.as_path() == Path::new("-"))
                .count()
                > 1
            {
                return Err("only one input may use stdin".into());
            }
            let profile = openssl::SignatureAlgorithm::MlDsa65;
            let public = profile.import_ml_dsa_raw(&bounded(&key, 1952)?)?;
            let signature = bounded(&signature, 3309)?;
            public.verify_read_sha512(input(&path)?, context.as_bytes(), &signature)?;
            (
                json!({"status": "verified", "profile": "hash-ml-dsa-65-sha512"}),
                "Streaming signature verified".into(),
            )
        }
        Command::Encrypt {
            input: path,
            recipient,
            output,
        } => {
            let recipients = recipient_files(&recipient)?;
            if output == Path::new("-") {
                if cli.json {
                    return Err("JSON cannot share stdout with ciphertext output".into());
                }
                envelope::encrypt(input(&path)?, io::stdout().lock(), &recipients)?;
                return Ok(());
            }
            envelope::encrypt_file(input(&path)?, &output, &recipients)?;
            (
                json!({"status": "encrypted"}),
                "Encrypted file written".into(),
            )
        }
        Command::Decrypt {
            input: path,
            identity,
            output,
        } => {
            if output == Path::new("-") {
                return Err("decryption requires a local output path".into());
            }
            let identity = identity_file(&identity)?;
            envelope::decrypt_file(input(&path)?, &output, &identity)?;
            (
                json!({"status": "decrypted"}),
                "Decrypted file written".into(),
            )
        }
        Command::Rotate {
            input: path,
            identity,
            recipient,
            output,
        } => {
            if output == Path::new("-") {
                return Err("rotation requires a local output path".into());
            }
            let identity = identity_file(&identity)?;
            let recipients = recipient_files(&recipient)?;
            envelope::rotate_file(input(&path)?, &output, &identity, &recipients)?;
            (
                json!({"status": "rotated"}),
                "Rotated ciphertext written".into(),
            )
        }
        Command::Doctor | Command::SelfTest => {
            self_test()?;
            (
                json!({"status": "ok", "provider": "aws-lc"}),
                "Cryptographic self-test passed".into(),
            )
        }
        Command::Benchmark { iterations } => benchmark(iterations)?,
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "bpcrypto", &mut io::stdout());
            return Ok(());
        }
    };
    let mut stdout = io::stdout().lock();
    if cli.json {
        writeln!(stdout, "{value}")?;
    } else {
        writeln!(stdout, "{display}")?;
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    use std::io::IsTerminal as _;
    let cli = Cli::parse();
    let json_output = cli.json;
    let color = match cli.color {
        Color::Always => true,
        Color::Auto => io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        Color::Never => false,
    };
    match run(cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            if json_output {
                eprintln!("{}", json!({"error": error.to_string()}));
            } else if color {
                eprintln!("\x1b[31merror\x1b[0m  {error}");
            } else {
                eprintln!("error  {error}");
            }
            let authentication = error.downcast_ref::<Error>() == Some(&Error::Authentication);
            #[cfg(feature = "openssl")]
            let authentication = authentication
                || error.downcast_ref::<openssl::Error>() == Some(&openssl::Error::Authentication);
            let code = if authentication { 3 } else { 1 };
            std::process::ExitCode::from(code)
        }
    }
}
