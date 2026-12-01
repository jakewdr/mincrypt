package lib

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGeneratePrimes(t *testing.T) {
	p, q, err := GenerateUniquePrimes()

	if err != nil {
		t.Fatalf("GeneratePrimes() returned an error: %v", err)
	}

	if p == nil || q == nil {
		t.Fatal("Expected two big ints, got nil")
	}

	assert.Equal(t, p.BitLen(), 1024, "p should be 1024 bits")
	assert.Equal(t, q.BitLen(), 1024, "q should be 1024 bits")
	assert.True(t, p.ProbablyPrime(20), true, "p should be prime")
	assert.True(t, q.ProbablyPrime(20), true, "q should be prime")

}

func TestOAEP(t *testing.T) {
	pub, priv, err := GenerateKeys()
	if err != nil {
		t.Fatalf("GenerateKeys() returned an error: %v", err)
	}

	assert.Equal(t, 2048, pub.N.BitLen(), "modulus should be 2048 bits")

	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatalf("rand.Read() returned an error: %v", err)
	}
	aesKey[0] = 0x00 // Make sure leading bytes are preserved

	ciphertext, err := EncryptOAEP(aesKey, pub)
	if err != nil {
		t.Fatalf("EncryptOAEP() returned an error: %v", err)
	}
	assert.Equal(t, 256, len(ciphertext), "ciphertext should be 256 bytes")

	decrypted, err := DecryptOAEP(ciphertext, priv)
	if err != nil {
		t.Fatalf("DecryptOAEP() returned an error: %v", err)
	}
	assert.Equal(t, aesKey, decrypted, "decrypted key should match original AES-256 key")

	// Tampered ciphertext shouldn't decrypt
	ciphertext[0] ^= 0xff
	_, err = DecryptOAEP(ciphertext, priv)
	assert.Error(t, err, "tampered ciphertext should return an error")

	// Invalid AES key length should also fail encryption
	_, err = EncryptOAEP([]byte("too-short"), pub)
	assert.Error(t, err, "key not of the length 32 bits should return an error")
}
