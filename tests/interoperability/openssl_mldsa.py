"""Check both directions between Bedplate CLI and OpenSSL 3.5+."""
import pathlib
import subprocess
import sys
import tempfile

cli = str(pathlib.Path(sys.argv[1]).resolve())
openssl = sys.argv[2] if len(sys.argv) > 2 else "openssl"

with tempfile.TemporaryDirectory() as work:
    def run(program, *args):
        subprocess.run([program, *args], cwd=work, check=True)

    pathlib.Path(work, "message").write_bytes(b"Bedplate Crypto interoperability")
    run(cli, "key", "generate", "--algorithm", "ml-dsa-65",
        "--public-out", "public.raw", "--secret-out", "secret.der")
    run(cli, "sign", "message", "--key", "secret.der", "--output", "bedplate.sig")
    run(openssl, "pkey", "-in", "secret.der", "-inform", "DER", "-pubout", "-out", "public.pem")
    run(openssl, "pkeyutl", "-verify", "-pubin", "-inkey", "public.pem",
        "-in", "message", "-sigfile", "bedplate.sig")
    run(openssl, "pkeyutl", "-sign", "-keyform", "DER", "-inkey", "secret.der",
        "-in", "message", "-out", "openssl.sig")
    run(cli, "verify", "message", "--key", "public.raw", "--signature", "openssl.sig")
