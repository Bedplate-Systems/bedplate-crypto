import hmac
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from bedplate_crypto import AuthenticationError, MlDsa65, MlKem768, SigningSecretKey


class SdkTests(unittest.TestCase):
    def test_kem(self):
        keys = MlKem768.generate_keypair()
        ciphertext, shared = MlKem768.encapsulate(keys.public_key)
        recovered = MlKem768.decapsulate(keys.secret_key, ciphertext)
        self.assertTrue(hmac.compare_digest(shared.export(), recovered.export()))
        with self.assertRaises(ValueError):
            MlKem768.decapsulate(keys.secret_key, ciphertext[:-1])

    def test_signing(self):
        keys = MlDsa65.generate_keypair()
        signature = MlDsa65.sign(keys.secret_key, b"message")
        MlDsa65.verify(keys.public_key, b"message", signature)
        with self.assertRaises(AuthenticationError):
            MlDsa65.verify(keys.public_key, b"changed", signature)

    @unittest.skipUnless(os.environ.get("BPCRYPTO_BIN"), "set BPCRYPTO_BIN for CLI interoperability")
    def test_cli_interoperability(self):
        cli = str(Path(os.environ["BPCRYPTO_BIN"]).resolve())
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            message = b"Rust/Python cross-verification"
            (folder / "message").write_bytes(message)

            def run(*args):
                subprocess.run([cli, *args], cwd=work, capture_output=True, check=True)

            run("key", "generate", "--algorithm", "ml-dsa-65",
                "--public-out", "public.raw", "--secret-out", "secret.der")
            run("sign", "message", "--key", "secret.der", "--output", "rust.sig")
            public = (folder / "public.raw").read_bytes()
            MlDsa65.verify(public, message, (folder / "rust.sig").read_bytes())

            private = SigningSecretKey.from_pkcs8((folder / "secret.der").read_bytes())
            (folder / "python.sig").write_bytes(MlDsa65.sign(private, message))
            run("verify", "message", "--key", "public.raw", "--signature", "python.sig")
