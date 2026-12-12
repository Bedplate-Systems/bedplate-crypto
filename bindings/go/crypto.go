// Package bedplatecrypto provides native ML-KEM-768 and ML-DSA-65 via C ABI v1.
package bedplatecrypto

/*
#cgo LDFLAGS: -lbedplate_crypto_ffi
#include <bedplate_crypto.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"
)

const (
	KemPublicKeySize     = C.BP_MLKEM768_PUBLIC_LEN
	CiphertextSize       = C.BP_MLKEM768_CIPHERTEXT_LEN
	SharedSecretSize     = C.BP_SHARED_SECRET_LEN
	SigningPublicKeySize = C.BP_MLDSA65_PUBLIC_LEN
	SignatureSize        = C.BP_MLDSA65_SIGNATURE_LEN
)

type KemPublicKey [KemPublicKeySize]byte
type Ciphertext [CiphertextSize]byte
type SigningPublicKey [SigningPublicKeySize]byte
type Signature [SignatureSize]byte

// Status is a stable Bedplate C ABI status.
type Status uint32

const (
	InvalidArgument       Status = C.BP_INVALID_ARGUMENT
	InvalidKey            Status = C.BP_INVALID_KEY
	AuthenticationFailure Status = C.BP_AUTHENTICATION
	ProviderFailure       Status = C.BP_PROVIDER
	NativePanic           Status = C.BP_PANIC
)

func (s Status) Error() string {
	switch s {
	case InvalidArgument:
		return "bedplate: invalid argument"
	case InvalidKey:
		return "bedplate: invalid key"
	case AuthenticationFailure:
		return "bedplate: authentication failed"
	case ProviderFailure:
		return "bedplate: native provider failed"
	case NativePanic:
		return "bedplate: native operation panicked"
	default:
		return fmt.Sprintf("bedplate: native status %d", uint32(s))
	}
}

var ErrClosed = errors.New("bedplate: handle has been closed")
var ErrABI = errors.New("bedplate: incompatible C ABI version")

func status(code C.BpStatus) error {
	if code == C.BP_OK {
		return nil
	}
	return Status(code)
}

func address(bytes []byte) *C.uint8_t {
	return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(bytes)))
}

func checkABI() error {
	if C.bp_abi_version() != 1 {
		return ErrABI
	}
	return nil
}

type kemState struct {
	mu  sync.RWMutex
	key *C.BpKemKeyPair
}

func (s *kemState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != nil {
		C.bp_mlkem768_keypair_free(s.key)
		s.key = nil
	}
}

// KemKeyPair owns a private key. Copies of the wrapper share ownership of the same handle.
type KemKeyPair struct{ state *kemState }

// GenerateKemKeyPair generates an ML-KEM-768 key pair using the native CSPRNG.
func GenerateKemKeyPair() (*KemKeyPair, error) {
	if err := checkABI(); err != nil {
		return nil, err
	}
	var key *C.BpKemKeyPair
	if err := status(C.bp_mlkem768_keypair_generate(&key)); err != nil {
		return nil, err
	}
	state := &kemState{key: key}
	runtime.SetFinalizer(state, (*kemState).close)
	return &KemKeyPair{state: state}, nil
}

// Close releases the private key for all copies. It is safe to call repeatedly.
func (k *KemKeyPair) Close() error {
	if k != nil && k.state != nil {
		k.state.close()
	}
	return nil
}

// PublicKey exports the raw FIPS 203 public key.
func (k *KemKeyPair) PublicKey() (KemPublicKey, error) {
	var output KemPublicKey
	if k == nil || k.state == nil {
		return output, ErrClosed
	}
	s := k.state
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.key == nil {
		return output, ErrClosed
	}
	err := status(C.bp_mlkem768_public_key(s.key, address(output[:]), C.size_t(len(output))))
	return output, err
}

// Decapsulate recovers a shared secret. Use protocol-level key confirmation with
// FIPS 203 implicit rejection. Close the returned secret after its final use.
func (k *KemKeyPair) Decapsulate(ciphertext Ciphertext) (*SharedSecret, error) {
	if k == nil || k.state == nil {
		return nil, ErrClosed
	}
	s := k.state
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.key == nil {
		return nil, ErrClosed
	}

	secret := &secretState{}
	if err := status(C.bp_mlkem768_decapsulate(s.key, address(ciphertext[:]), C.size_t(len(ciphertext)),
		address(secret.bytes[:]), C.size_t(len(secret.bytes)))); err != nil {
		secret.close()
		return nil, err
	}
	return ownSecret(secret), nil
}

// Encapsulate creates a fresh ciphertext and shared secret for the supplied public key.
func Encapsulate(public KemPublicKey) (Ciphertext, *SharedSecret, error) {
	var ciphertext Ciphertext
	if err := checkABI(); err != nil {
		return ciphertext, nil, err
	}
	secret := &secretState{}
	if err := status(C.bp_mlkem768_encapsulate(address(public[:]), C.size_t(len(public)),
		address(ciphertext[:]), C.size_t(len(ciphertext)), address(secret.bytes[:]), C.size_t(len(secret.bytes)))); err != nil {
		secret.close()
		return ciphertext, nil, err
	}
	return ciphertext, ownSecret(secret), nil
}

type secretState struct {
	mu     sync.RWMutex
	bytes  [SharedSecretSize]byte
	closed bool
}

func (s *secretState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		C.bp_wipe(address(s.bytes[:]), C.size_t(len(s.bytes)))
		s.closed = true
	}
}

func ownSecret(s *secretState) *SharedSecret {
	runtime.SetFinalizer(s, (*secretState).close)
	return &SharedSecret{state: s}
}

// SharedSecret owns a wiping buffer shared by copies of the wrapper.
type SharedSecret struct{ state *secretState }

// Close wipes the buffer for all copies. It is safe to call repeatedly.
func (s *SharedSecret) Close() error {
	if s != nil && s.state != nil {
		s.state.close()
	}
	return nil
}

// Export explicitly copies these bytes. The SDK cannot wipe exported copies.
func (s *SharedSecret) Export() ([SharedSecretSize]byte, error) {
	var empty [SharedSecretSize]byte
	if s == nil || s.state == nil {
		return empty, ErrClosed
	}
	state := s.state
	state.mu.RLock()
	defer state.mu.RUnlock()
	if state.closed {
		return empty, ErrClosed
	}
	return state.bytes, nil
}

type signingState struct {
	mu  sync.RWMutex
	key *C.BpSignKeyPair
}

func (s *signingState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != nil {
		C.bp_mldsa65_keypair_free(s.key)
		s.key = nil
	}
}

// SigningKeyPair owns an opaque ML-DSA-65 private key.
type SigningKeyPair struct{ state *signingState }

// GenerateSigningKeyPair generates an ML-DSA-65 key pair using the native CSPRNG.
func GenerateSigningKeyPair() (*SigningKeyPair, error) {
	if err := checkABI(); err != nil {
		return nil, err
	}
	var key *C.BpSignKeyPair
	if err := status(C.bp_mldsa65_keypair_generate(&key)); err != nil {
		return nil, err
	}
	state := &signingState{key: key}
	runtime.SetFinalizer(state, (*signingState).close)
	return &SigningKeyPair{state: state}, nil
}

// Close releases the private key for all copies. It is safe to call repeatedly.
func (k *SigningKeyPair) Close() error {
	if k != nil && k.state != nil {
		k.state.close()
	}
	return nil
}

// PublicKey exports the raw FIPS 204 verification key.
func (k *SigningKeyPair) PublicKey() (SigningPublicKey, error) {
	var output SigningPublicKey
	if k == nil || k.state == nil {
		return output, ErrClosed
	}
	s := k.state
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.key == nil {
		return output, ErrClosed
	}
	err := status(C.bp_mldsa65_public_key(s.key, address(output[:]), C.size_t(len(output))))
	return output, err
}

// Sign signs at most 64 MiB with pure ML-DSA-65 and empty context.
// The caller keeps the message unchanged for the duration of the call.
func (k *SigningKeyPair) Sign(message []byte) (Signature, error) {
	var signature Signature
	if k == nil || k.state == nil {
		return signature, ErrClosed
	}
	s := k.state
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.key == nil {
		return signature, ErrClosed
	}
	err := status(C.bp_mldsa65_sign(s.key, address(message), C.size_t(len(message)),
		address(signature[:]), C.size_t(len(signature))))
	return signature, err
}

// Verify validates a pure ML-DSA-65 signature with empty context.
// The caller keeps the message unchanged for the duration of the call.
func Verify(public SigningPublicKey, message []byte, signature Signature) error {
	if err := checkABI(); err != nil {
		return err
	}
	return status(C.bp_mldsa65_verify(address(public[:]), C.size_t(len(public)),
		address(message), C.size_t(len(message)), address(signature[:]), C.size_t(len(signature))))
}
