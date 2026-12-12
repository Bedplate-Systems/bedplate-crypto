package bedplatecrypto

import (
	"crypto/subtle"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func require[T any](t *testing.T, value T, err error) T {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestKemRoundTrip(t *testing.T) {
	keys, err := GenerateKemKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Close()
	public, err := keys.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, expected, err := Encapsulate(public)
	if err != nil {
		t.Fatal(err)
	}
	defer expected.Close()
	recovered, err := keys.Decapsulate(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	a, err := expected.Export()
	if err != nil {
		t.Fatal(err)
	}
	b, err := recovered.Export()
	if err != nil {
		t.Fatal(err)
	}
	if subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
		t.Fatal("shared secrets differ")
	}
	clear(a[:])
	clear(b[:])
	alias := *keys
	if err := alias.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.PublicKey(); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed key: %v", err)
	}
}

func TestSigningAndRustInterop(t *testing.T) {
	keys, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Close()
	public, err := keys.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("Bedplate Go interoperability")
	signature, err := keys.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(public, message, signature); err != nil {
		t.Fatal(err)
	}
	if err := Verify(public, nil, signature); !errors.Is(err, AuthenticationFailure) {
		t.Fatalf("malformed message should fail verification: %v", err)
	}
	cli := os.Getenv("BPCRYPTO_BIN")
	if cli == "" {
		t.Log("set BPCRYPTO_BIN to include Rust CLI interoperability")
		return
	}
	cwd := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(cwd, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command(cli, args...)
		cmd.Dir = cwd
		if data, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v", err, string(data))
		}
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(cwd, name))
		return require(t, data, err)
	}
	write("message", message)
	write("go.raw", public[:])
	write("go.sig", signature[:])
	run("verify", "message", "--key", "go.raw", "--signature", "go.sig")
	run("key", "generate", "--algorithm", "ml-dsa-65", "--public-out", "rust.raw", "--secret-out", "rust.der")
	run("sign", "message", "--key", "rust.der", "--output", "rust.sig")
	if err := Verify(SigningPublicKey(read("rust.raw")), message, Signature(read("rust.sig"))); err != nil {
		t.Fatal(err)
	}
}
