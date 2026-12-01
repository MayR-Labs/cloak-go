// Package crypto holds cloak's cryptographic primitives.
//
// Key hierarchy (envelope encryption):
//
//	password ──Argon2id──▶ KEK ──XChaCha20-Poly1305──▶ user private key (X25519)
//	user public key ──sealed box──▶ project DEK (one wrapped copy per member)
//	project DEK ──XChaCha20-Poly1305(AD = project|env|key)──▶ each env value
//
// A user who holds no wrapped copy of a project's DEK cannot decrypt that
// project, whatever the database's access rows say.
package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/nacl/box"
)

// KeySize is the size of every symmetric key (256 bits)
const KeySize = chacha20poly1305.KeySize

// SaltSize is the Argon2id salt size
const SaltSize = 16

// KDFParams are Argon2id cost parameters. They are stored next to whatever
// they protect so they can be raised later without breaking old data.
type KDFParams struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

// DefaultKDF follows the OWASP Argon2id recommendation (64 MiB, t=3, p=4).
// Tests lower it for speed.
var DefaultKDF = KDFParams{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}

// Limits that stop a hostile file from forcing enormous work or memory
const (
	maxKDFTime   = 64
	maxKDFMemory = 4 * 1024 * 1024 // 4 GiB
)

// ErrDecrypt means a wrong key/password or modified data
var ErrDecrypt = errors.New("decryption failed: wrong password or the data was modified")

// Validate rejects parameters that are too weak or too costly
func (p KDFParams) Validate() error {
	if p.Time < 1 || p.Time > maxKDFTime || p.MemoryKiB < 8*1024 || p.MemoryKiB > maxKDFMemory || p.Threads < 1 {
		return fmt.Errorf("unsupported key-derivation parameters (t=%d, m=%dKiB, p=%d)", p.Time, p.MemoryKiB, p.Threads)
	}
	return nil
}

// DeriveKey turns a password into a 256-bit key with Argon2id
func DeriveKey(password string, salt []byte, p KDFParams) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, KeySize), nil
}

// RandomBytes returns n bytes from crypto/rand
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("failed to read random bytes: %w", err)
	}
	return b, nil
}

// NewKey returns a random 256-bit key
func NewKey() ([]byte, error) {
	return RandomBytes(KeySize)
}

// Seal encrypts plaintext with XChaCha20-Poly1305 and returns nonce||ciphertext.
// ad is authenticated but not encrypted: decryption fails if it differs.
func Seal(key, plaintext, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	nonce, err := RandomBytes(aead.NonceSize())
	if err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, ad), nil
}

// Open reverses Seal
func Open(key, sealed, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrDecrypt
	}
	nonce, ct := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	out, err := aead.Open(nil, nonce, ct, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return out, nil
}

// KeyPair is an X25519 key pair used to wrap project keys for a user
type KeyPair struct {
	Public  *[32]byte
	Private *[32]byte
}

// NewKeyPair generates an X25519 key pair
func NewKeyPair() (*KeyPair, error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate key pair: %w", err)
	}
	return &KeyPair{Public: pub, Private: priv}, nil
}

// SealTo encrypts msg so only the holder of pub's private key can read it
func SealTo(pub *[32]byte, msg []byte) ([]byte, error) {
	out, err := box.SealAnonymous(nil, msg, pub, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to seal key: %w", err)
	}
	return out, nil
}

// OpenSealed reverses SealTo
func OpenSealed(pub, priv *[32]byte, sealed []byte) ([]byte, error) {
	out, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok {
		return nil, ErrDecrypt
	}
	return out, nil
}

// To32 copies b into a fixed-size array
func To32(b []byte) (*[32]byte, error) {
	if len(b) != 32 {
		return nil, fmt.Errorf("invalid key length %d", len(b))
	}
	var k [32]byte
	copy(k[:], b)
	return &k, nil
}

// Zero overwrites b. Go may still hold copies, so this is best effort.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
