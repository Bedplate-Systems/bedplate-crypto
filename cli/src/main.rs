use bedplate_crypto::{Error, aead, hash, kem, provider, sign};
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
    Doctor,
    SelfTest,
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
    let (pk, sk) = match alg {
        KeyAlgorithm::MlKem768 => {
            let keys = kem::MlKem768::generate_keypair()?;
            (keys.public_key().to_bytes()?, keys.secret_key().export()?)
        }
        KeyAlgorithm::MlDsa65 => {
            let keys = sign::MlDsa65::generate_keypair()?;
            (
                keys.public_key().as_bytes().to_vec(),
                keys.secret_key().export_pkcs8()?,
            )
        }
    };
    let public_file = stage(public, &pk)?;
    let secret_file = stage(secret, sk.expose_secret())?;
    // Only public material can remain if the second destination races another writer.
    public_file.persist_noclobber(public).map_err(|e| e.error)?;
    secret_file.persist_noclobber(secret).map_err(|e| e.error)?;
    Ok(())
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

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let providers = provider::available();
    let (value, display) = match cli.command {
        Command::Version => {
            let version = env!("CARGO_PKG_VERSION");
            (json!({"version": version}), format!("bpcrypto {version}"))
        }
        Command::Algorithms { .. } => {
            let mut algorithms: Vec<_> = providers
                .iter()
                .flat_map(|p| p.algorithms.iter().copied())
                .collect();
            algorithms.sort_unstable();
            (json!(&algorithms), algorithms.join("\n"))
        }
        Command::Providers { .. } => {
            let names: Vec<_> = providers.iter().map(|p| p.name).collect();
            (json!(&names), names.join("\n"))
        }
        Command::Capabilities { provider: name } => {
            let selected = match name {
                Some(name) => std::slice::from_ref(provider::select(&name)?),
                None => providers,
            };
            let entries: Vec<_> = selected
                .iter()
                .map(|p| json!({"provider": p.name, "algorithms": p.algorithms}))
                .collect();
            let lines: Vec<_> = selected
                .iter()
                .map(|p| format!("{}  {}", p.name, p.algorithms.join(", ")))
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
        Command::Doctor | Command::SelfTest => {
            self_test()?;
            (
                json!({"status": "ok", "provider": "aws-lc"}),
                "Cryptographic self-test passed".into(),
            )
        }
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
            let code = if error.downcast_ref::<Error>() == Some(&Error::Authentication) {
                3
            } else {
                1
            };
            std::process::ExitCode::from(code)
        }
    }
}
