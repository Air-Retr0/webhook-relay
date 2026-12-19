package secretbox

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func newBox(t *testing.T) *Box {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	b, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRoundTrip(t *testing.T) {
	b := newBox(t)
	ct, err := b.Seal([]byte("whsec_abc"), []byte("source:1"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, []byte("whsec_abc")) {
		t.Fatal("plaintext leaked into ciphertext")
	}
	pt, err := b.Open(ct, []byte("source:1"))
	if err != nil || string(pt) != "whsec_abc" {
		t.Fatalf("got %q, %v", pt, err)
	}
}

func TestNonceIsRandom(t *testing.T) {
	b := newBox(t)
	a, _ := b.Seal([]byte("x"), nil)
	c, _ := b.Seal([]byte("x"), nil)
	if bytes.Equal(a, c) {
		t.Fatal("two seals of the same plaintext must differ")
	}
}

func TestRejectsWrongContextKeyAndTamper(t *testing.T) {
	b := newBox(t)
	ct, _ := b.Seal([]byte("secret"), []byte("source:1"))

	if _, err := b.Open(ct, []byte("source:2")); err == nil {
		t.Fatal("expected failure with different additional data")
	}
	if _, err := newBox(t).Open(ct, []byte("source:1")); err == nil {
		t.Fatal("expected failure with a different key")
	}
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 1
	if _, err := b.Open(tampered, []byte("source:1")); err == nil {
		t.Fatal("expected failure on tampered ciphertext")
	}
	if _, err := b.Open([]byte{1, 2, 3}, nil); err == nil {
		t.Fatal("expected failure on short input")
	}
}

func TestKeyLength(t *testing.T) {
	if _, err := New(make([]byte, 16)); err == nil {
		t.Fatal("expected error for 16-byte key")
	}
}
