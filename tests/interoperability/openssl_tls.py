"""Check both rustls hybrid profiles against OpenSSL 3.5+ on loopback."""
from pathlib import Path
import os
import socket
import subprocess
import sys
import tempfile
import time

probe = str(Path(sys.argv[1]).resolve())
openssl = sys.argv[2] if len(sys.argv) > 2 else "openssl"

with tempfile.TemporaryDirectory() as work:
    config = Path(work, "test.cnf")
    config.write_text("[req]\ndistinguished_name = request_dn\n[request_dn]\n")
    env = {**os.environ, "OPENSSL_CONF": str(config)}

    def run(*args):
        result = subprocess.run([openssl, *args], cwd=work, env=env, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(f"OpenSSL {args[0]} failed: {result.stderr}")

    run("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-noenc", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Bedplate test CA",
        "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE")
    run("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
    run("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc",
        "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=bedplate.local")
    Path(work, "server.ext").write_text("subjectAltName=DNS:bedplate.local\nextendedKeyUsage=serverAuth\n")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-set_serial", "1", "-days", "1", "-extfile", "server.ext", "-out", "server.pem")

    for group, profile, expected in (
        ("X25519MLKEM768", "x25519", "X25519MLKEM768"),
        ("SecP256r1MLKEM768", "p256", "secp256r1MLKEM768"),
    ):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        address = f"127.0.0.1:{port}"
        with subprocess.Popen(
            [openssl, "s_server", "-accept", address, "-cert", "server.pem", "-key", "server.key",
             "-groups", group, "-tls1_3", "-quiet", "-www"],
            cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        ) as server:
            try:
                for _ in range(50):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            pass
                        break
                    except OSError:
                        if server.poll() is not None:
                            raise RuntimeError(server.stderr.read().decode(errors="replace"))
                        time.sleep(0.1)
                result = subprocess.run([probe, address, "bedplate.local", "ca.der", profile],
                                        cwd=work, check=True, capture_output=True, text=True)
                assert expected in result.stdout, result.stdout
            finally:
                server.terminate()
