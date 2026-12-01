package lib

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/big"

	"lukechampine.com/blake3"
)

type PublicKey struct {
	N *big.Int
	E *big.Int
}

type PrivateKey struct {
	N *big.Int
	D *big.Int
	P *big.Int
	Q *big.Int
}

func GeneratePrime() (*big.Int, error) {
	// Secure RSA requires a 2048 bit prime number combination
	// Thus each key must be 1024 bit
	prime, err := rand.Prime(rand.Reader, 1024)
	if err != nil {
		return nil, err
	}

	return prime, nil

}

func GenerateUniquePrimes() (*big.Int, *big.Int, error) {
	p, err := GeneratePrime()
	if err != nil {
		return nil, nil, err
	}

	q, err := GeneratePrime()
	if err != nil {
		return nil, nil, err
	}

	if p.Cmp(q) != 0 {
		return p, q, nil
	}

	return nil, nil, errors.New("generated primes are not unique")

}

func GCD(a, b *big.Int) *big.Int {
	return new(big.Int).GCD(nil, nil, a, b)
}

func LCM(a, b *big.Int) *big.Int {
	gcd := GCD(a, b)

	product := new(big.Int).Mul(a, b)

	return product.Div(product, gcd)
}

func Carmichael(p, q *big.Int) *big.Int {
	one := big.NewInt(1)

	pm1 := new(big.Int).Sub(p, one)
	qm1 := new(big.Int).Sub(q, one)

	return LCM(pm1, qm1)
}

func GenerateKeys() (*PublicKey, *PrivateKey, error) {
	p, q, err := GenerateUniquePrimes()
	if err != nil {
		return nil, nil, err
	}
	n := new(big.Int).Mul(p, q)

	for n.BitLen() != 2048 {
		p, q, err = GenerateUniquePrimes()
		if err != nil {
			return nil, nil, err
		}
		n = new(big.Int).Mul(p, q)
	}

	lambda := Carmichael(p, q) // Carmicheal's totient function to discern λ

	e := big.NewInt(65537)

	if GCD(e, lambda).Cmp(big.NewInt(1)) != 0 { // λ and e must be coprime
		return nil, nil, errors.New("invalid exponent")
	}

	d := new(big.Int).ModInverse(e, lambda)
	if d == nil {
		return nil, nil, errors.New("modular inverse of e does not exist")
	}

	publicKey := &PublicKey{
		N: n,
		E: new(big.Int).Set(e),
	}

	privateKey := &PrivateKey{
		N: new(big.Int).Set(n),
		D: d,
		P: p,
		Q: q,
	}

	return publicKey, privateKey, nil
}

func Mgf(seed []byte, length uint64) ([]byte, error) {
	// 137438953472 is 32 << 32, blake3 hashes have a length of 32
	if (length > uint64(137438953472)) || (length == 0) {
		return nil, errors.New("mask is of incorrect length")
	}

	T := make([]byte, 0, length)

	var iterations uint32 = 0
	var C [4]byte

	// Until the number of bytes needed have been appended
	for len(T) < int(length) {
		binary.BigEndian.PutUint32(C[:], iterations)
		h := blake3.New(32, nil)
		_, _ = h.Write(seed) // Discard unlikely return values (underscores)
		_, _ = h.Write(C[:])
		T = append(T, h.Sum(nil)...) // Outputs to open buffer
		iterations++
	}

	return T[:length], nil // Returns the first bytes of length or error
}

func EncryptRSA(message *big.Int, e, n *big.Int) (*big.Int, error) {
	if message.Sign() < 0 || message.Cmp(n) >= 0 {
		return nil, errors.New("message must be between 0 and n-1")
	}

	return new(big.Int).Exp(message, e, n), nil
}

func DecryptRSA(ciphertext, d, n *big.Int) (*big.Int, error) {
	if ciphertext.Sign() < 0 || ciphertext.Cmp(n) >= 0 {
		return nil, errors.New("ciphertext must be between 0 and n-1")
	}

	return new(big.Int).Exp(ciphertext, d, n), nil
}

func EncryptOAEP(aesKey []byte, pub *PublicKey) ([]byte, error) {
	if pub == nil || pub.N == nil || pub.E == nil {
		return nil, errors.New("invalid public key")
	}
	if len(aesKey) != 32 {
		return nil, errors.New("aes256 key must be 32 bytes")
	}

	k := (pub.N.BitLen() + 7) / 8
	const hLen = 32 // blake3 produces a 32 byte output

	if k < 2*hLen+2+len(aesKey) {
		return nil, errors.New("key modulus is too small")
	}

	lHash := blake3.Sum256(nil)
	psLen := k - len(aesKey) - 2*hLen - 2
	dbLen := k - hLen - 1

	// DB + lHash + PS + 0x01 + aesKey
	db := make([]byte, dbLen)
	copy(db[:hLen], lHash[:])
	db[hLen+psLen] = 0x01
	copy(db[hLen+psLen+1:], aesKey)

	seed := make([]byte, hLen)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}

	dbMask, err := Mgf(seed, uint64(dbLen))
	if err != nil {
		return nil, err
	}

	maskedDB := make([]byte, dbLen)
	for i := range db {
		maskedDB[i] = db[i] ^ dbMask[i]
	}

	seedMask, err := Mgf(maskedDB, uint64(hLen))
	if err != nil {
		return nil, err
	}

	maskedSeed := make([]byte, hLen)
	for i := range seed {
		maskedSeed[i] = seed[i] ^ seedMask[i]
	}

	// EM = 0x00 + maskedSeed + maskedDB
	em := make([]byte, k)
	em[0] = 0x00
	copy(em[1:1+hLen], maskedSeed)
	copy(em[1+hLen:], maskedDB)

	m := new(big.Int).SetBytes(em)
	c, err := EncryptRSA(m, pub.E, pub.N)
	if err != nil {
		return nil, err
	}

	return c.FillBytes(make([]byte, k)), nil
}

func DecryptOAEP(ciphertext []byte, priv *PrivateKey) ([]byte, error) {
	if priv == nil || priv.N == nil || priv.D == nil {
		return nil, errors.New("invalid private key")
	}

	k := (priv.N.BitLen() + 7) / 8
	const hLen = 32

	if len(ciphertext) != k || k < 2*hLen+2 {
		return nil, errors.New("decryption error")
	}

	c := new(big.Int).SetBytes(ciphertext)
	m, err := DecryptRSA(c, priv.D, priv.N)
	if err != nil {
		return nil, errors.New("decryption error")
	}

	em := m.FillBytes(make([]byte, k))
	y := em[0]
	maskedSeed := em[1 : 1+hLen]
	maskedDB := em[1+hLen:]

	seedMask, err := Mgf(maskedDB, uint64(hLen))
	if err != nil {
		return nil, errors.New("decryption error")
	}

	seed := make([]byte, hLen)
	for i := range maskedSeed {
		seed[i] = maskedSeed[i] ^ seedMask[i]
	}

	dbMask, err := Mgf(seed, uint64(len(maskedDB)))
	if err != nil {
		return nil, errors.New("decryption error")
	}

	db := make([]byte, len(maskedDB))
	for i := range maskedDB {
		db[i] = maskedDB[i] ^ dbMask[i]
	}

	// Constant time versions of functions are used below to avoid timing attacks

	lHash := blake3.Sum256(nil)
	yValid := subtle.ConstantTimeByteEq(y, 0)
	lHashValid := subtle.ConstantTimeCompare(db[:hLen], lHash[:])

	lookingForIndex := 1
	index := 0
	invalid := 0
	// Goes byte by byte to discern each byte's meaning
	for i := hLen; i < len(db); i++ {
		equalsZero := subtle.ConstantTimeByteEq(db[i], 0)
		equalsOne := subtle.ConstantTimeByteEq(db[i], 1)
		index = subtle.ConstantTimeSelect(lookingForIndex&equalsOne, i, index)
		lookingForIndex = subtle.ConstantTimeSelect(equalsOne, 0, lookingForIndex)
		invalid = subtle.ConstantTimeSelect(lookingForIndex&(1^equalsZero), 1, invalid)
	}

	if yValid != 1 || lHashValid != 1 || lookingForIndex != 0 || invalid != 0 {
		return nil, errors.New("decryption error")
	}

	aesKey := db[index+1:]
	if len(aesKey) != 32 {
		return nil, errors.New("decryption error")
	}

	return aesKey, nil
}
