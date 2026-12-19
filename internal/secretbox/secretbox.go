// Package secretbox encrypts small secrets (provider signing secrets and
// outbound signing keys) before they are written to Postgres.
//
// Format: 1 version byte || 12-byte random nonce || AES-256-GCM ciphertext+tag.
// The version byte leaves room for key rotation later.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

const version1 byte = 1

var ErrCiphertext = errors.New("secretbox: ciphertext is malformed or was not produced with this key")

type Box struct {
	aead cipher.AEAD
}

// New builds a Box from a 32-byte key.
func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secretbox: key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plaintext. additionalData binds the ciphertext to its context
// (for example "source:stripe-main") so a value copied into another row will
// fail to decrypt.
func (b *Box) Seal(plaintext, additionalData []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(nonce)+len(plaintext)+b.aead.Overhead())
	out = append(out, version1)
	out = append(out, nonce...)
	return b.aead.Seal(out, nonce, plaintext, additionalData), nil
}

// Open decrypts a value produced by Seal with the same additionalData.
func (b *Box) Open(ciphertext, additionalData []byte) ([]byte, error) {
	ns := b.aead.NonceSize()
	if len(ciphertext) < 1+ns+b.aead.Overhead() || ciphertext[0] != version1 {
		return nil, ErrCiphertext
	}
	nonce := ciphertext[1 : 1+ns]
	pt, err := b.aead.Open(nil, nonce, ciphertext[1+ns:], additionalData)
	if err != nil {
		return nil, ErrCiphertext
	}
	return pt, nil
}
