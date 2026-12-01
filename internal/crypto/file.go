package crypto

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Password-encrypted file format used by `cloak export-secure`:
//
//	offset  size  field
//	0       8     magic "CLOAKENC"
//	8       1     format version (1)
//	9       4     Argon2id time (uint32, big endian)
//	13      4     Argon2id memory in KiB (uint32, big endian)
//	17      1     Argon2id threads
//	18      16    salt
//	34      24    XChaCha20-Poly1305 nonce
//	58      ...   ciphertext || 16-byte tag
//
// The whole header is authenticated as associated data, so changing any
// field (including the KDF cost) makes decryption fail.
const (
	fileMagic      = "CLOAKENC"
	fileVersion    = 1
	fileHeaderSize = len(fileMagic) + 1 + 4 + 4 + 1 + SaltSize + chacha20poly1305.NonceSizeX
)

// IsEncryptedFile reports whether data starts with the cloak file magic
func IsEncryptedFile(data []byte) bool {
	return bytes.HasPrefix(data, []byte(fileMagic))
}

// EncryptFile encrypts plaintext with a password
func EncryptFile(plaintext []byte, password string) ([]byte, error) {
	p := DefaultKDF
	header := make([]byte, fileHeaderSize)
	off := copy(header, fileMagic)
	header[off] = fileVersion
	off++
	binary.BigEndian.PutUint32(header[off:], p.Time)
	off += 4
	binary.BigEndian.PutUint32(header[off:], p.MemoryKiB)
	off += 4
	header[off] = p.Threads
	off++
	random, err := RandomBytes(SaltSize + chacha20poly1305.NonceSizeX)
	if err != nil {
		return nil, err
	}
	copy(header[off:], random)
	salt := header[off : off+SaltSize]
	nonce := header[off+SaltSize:]

	key, err := DeriveKey(password, salt, p)
	if err != nil {
		return nil, err
	}
	defer Zero(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	return aead.Seal(header, nonce, plaintext, header), nil
}

// DecryptFile reverses EncryptFile
func DecryptFile(data []byte, password string) ([]byte, error) {
	if !IsEncryptedFile(data) {
		return nil, fmt.Errorf("not a cloak encrypted file")
	}
	if len(data) < fileHeaderSize+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("invalid encrypted file: truncated")
	}
	off := len(fileMagic)
	if v := data[off]; v != fileVersion {
		return nil, fmt.Errorf("unsupported encrypted file version %d (upgrade cloak)", v)
	}
	off++
	p := KDFParams{
		Time:      binary.BigEndian.Uint32(data[off:]),
		MemoryKiB: binary.BigEndian.Uint32(data[off+4:]),
		Threads:   data[off+8],
	}
	off += 9
	salt := data[off : off+SaltSize]
	nonce := data[off+SaltSize : fileHeaderSize]
	header := data[:fileHeaderSize]

	key, err := DeriveKey(password, salt, p)
	if err != nil {
		return nil, err
	}
	defer Zero(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	out, err := aead.Open(nil, nonce, data[fileHeaderSize:], header)
	if err != nil {
		return nil, ErrDecrypt
	}
	return out, nil
}
