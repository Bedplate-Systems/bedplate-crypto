"""Check the hybrid age profile against the reference Go implementation."""
from pathlib import Path
import subprocess
import sys
import tempfile

bpcrypto, age = (str(Path(arg).resolve()) for arg in sys.argv[1:3])

with tempfile.TemporaryDirectory() as work:
    folder = Path(work)
    plain = b"abcdefghijklmnopqrstuvwxyz" * 10000
    (folder / "test.bin").write_bytes(plain)

    def run(program, *args, succeeds=True):
        result = subprocess.run([program, *args], cwd=work, capture_output=True)
        assert (result.returncode == 0) == succeeds, result.stderr.decode(errors="replace")

    run(bpcrypto, "key", "generate", "--algorithm", "age-pq",
        "--public-out", "recipient.txt", "--secret-out", "identity.txt")
    run(bpcrypto, "encrypt", "test.bin", "--recipient", "recipient.txt", "--output", "bp.age")
    run(age, "--decrypt", "--identity", "identity.txt", "--output", "go.bin", "bp.age")
    assert (folder / "go.bin").read_bytes() == plain

    run(age, "--encrypt", "-R", "recipient.txt", "--output", "go.age", "test.bin")
    run(bpcrypto, "decrypt", "go.age", "--identity", "identity.txt", "--output", "bp.bin")
    assert (folder / "bp.bin").read_bytes() == plain

    (folder / "truncated.age").write_bytes((folder / "go.age").read_bytes()[:-1])
    run(bpcrypto, "decrypt", "truncated.age", "--identity", "identity.txt", "--output", "unsafe.bin",
        succeeds=False)
    assert not (folder / "unsafe.bin").exists()
