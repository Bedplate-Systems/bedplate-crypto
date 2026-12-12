"""Check the OpenSSL-enabled CLI's SHA-512 HashML-DSA streaming mode."""
from pathlib import Path
import subprocess
import sys
import tempfile

cli = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as work:
    folder = Path(work)

    def run(*args, expected=0):
        result = subprocess.run([cli, *args], cwd=work, capture_output=True, text=True)
        assert result.returncode == expected, result.stderr

    with (folder / "document").open("wb") as file:
        file.truncate(65 * 1024 * 1024)
    run("capabilities", "--provider", "openssl", "--json")
    run("key", "generate", "--algorithm", "ml-dsa-65", "--public-out", "public.raw", "--secret-out", "private.der")
    run("sign-stream", "document", "--key", "private.der", "--output", "signature.raw", "--context", "package-v1")
    run("verify-stream", "document", "--key", "public.raw", "--signature", "signature.raw", "--context", "package-v1")
    run("verify-stream", "document", "--key", "public.raw", "--signature", "signature.raw", "--context", "wrong", expected=3)
