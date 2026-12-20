package sqlcipher

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
)

const (
	keySize     = 32
	ivSize      = 16
	saltSize    = 16
	hmacMask    = 0x3a
	fastKDFIter = 2
)

type hashAlg uint8

const (
	algSHA1 hashAlg = iota + 1
	algSHA256
	algSHA512
)

func (a hashAlg) digestSize() int {
	switch a {
	case algSHA1:
		return sha1.Size
	case algSHA256:
		return sha256.Size
	case algSHA512:
		return sha512.Size
	default:
		return 0
	}
}

func (a hashAlg) kdfLabel() string {
	switch a {
	case algSHA1:
		return KDFAlgoSHA1
	case algSHA256:
		return KDFAlgoSHA256
	case algSHA512:
		return KDFAlgoSHA512
	default:
		return ""
	}
}

func (a hashAlg) hmacLabel() string {
	switch a {
	case algSHA1:
		return HMACAlgoSHA1
	case algSHA256:
		return HMACAlgoSHA256
	case algSHA512:
		return HMACAlgoSHA512
	default:
		return ""
	}
}

func parseHashAlgorithm(s string) (hashAlg, bool) {
	// SQLCipher's canonical PRAGMA labels use underscores, but its
	// documentation and users often spell them with hyphens.
	n := strings.ToUpper(strings.TrimSpace(s))
	n = strings.ReplaceAll(n, "-", "_")
	switch n {
	case "SHA1", "HMAC_SHA1", "PBKDF2_HMAC_SHA1":
		return algSHA1, true
	case "SHA256", "HMAC_SHA256", "PBKDF2_HMAC_SHA256":
		return algSHA256, true
	case "SHA512", "HMAC_SHA512", "PBKDF2_HMAC_SHA512":
		return algSHA512, true
	default:
		return 0, false
	}
}

func pbkdf2Key(alg hashAlg, password string, salt []byte, iter, keyLen int) ([]byte, error) {
	switch alg {
	case algSHA1:
		return pbkdf2.Key(sha1.New, password, salt, iter, keyLen)
	case algSHA256:
		return pbkdf2.Key(sha256.New, password, salt, iter, keyLen)
	case algSHA512:
		return pbkdf2.Key(sha512.New, password, salt, iter, keyLen)
	default:
		return nil, fmt.Errorf("sqlcipher: unsupported hash algorithm %d", alg)
	}
}

func newHMAC(alg hashAlg, key []byte) hash.Hash {
	switch alg {
	case algSHA1:
		return hmac.New(sha1.New, key)
	case algSHA256:
		return hmac.New(sha256.New, key)
	case algSHA512:
		return hmac.New(sha512.New, key)
	default:
		panic("sqlcipher: unsupported HMAC algorithm")
	}
}

// keySpec is parsed SQLCipher key material. It either holds a passphrase,
// or a raw encryption key optionally followed by an HMAC key and a salt
// (the x'...' key specification formats supported by SQLCipher).
type keySpec struct {
	pass       []byte
	rawKey     []byte
	rawHMACKey []byte
	rawSalt    []byte
}

func (k keySpec) isRaw() bool {
	return len(k.rawKey) == keySize
}

func cloneKeySpec(k keySpec) keySpec {
	return keySpec{
		pass:       append([]byte(nil), k.pass...),
		rawKey:     append([]byte(nil), k.rawKey...),
		rawHMACKey: append([]byte(nil), k.rawHMACKey...),
		rawSalt:    append([]byte(nil), k.rawSalt...),
	}
}

func (k *keySpec) clear() {
	clear(k.pass)
	k.pass = nil
	clear(k.rawKey)
	k.rawKey = nil
	clear(k.rawHMACKey)
	k.rawHMACKey = nil
	clear(k.rawSalt)
	k.rawSalt = nil
}

// parseKeySpec parses a SQLCipher key specification, as accepted by
// PRAGMA key and SQLCipher's x'...' raw key syntax.
func parseKeySpec(s string) (keySpec, error) {
	if s == "" {
		return keySpec{}, errors.New("sqlcipher: empty key")
	}

	if len(s) >= 5 && (s[0] == 'x' || s[0] == 'X') && s[1] == '\'' && s[len(s)-1] == '\'' {
		hexStr := s[2 : len(s)-1]
		if len(hexStr)%2 == 0 && isHexString(hexStr) {
			if b, err := hex.DecodeString(hexStr); err == nil {
				if spec, ok := rawKeySpec(b); ok {
					return spec, nil
				}
			}
		}
	}

	// SQLCipher treats any other value as a passphrase.
	return keySpec{pass: []byte(s)}, nil
}

func rawKeySpec(b []byte) (keySpec, bool) {
	switch len(b) {
	case keySize:
		return keySpec{rawKey: append([]byte(nil), b...)}, true
	case keySize + saltSize:
		return keySpec{
			rawKey:  append([]byte(nil), b[:keySize]...),
			rawSalt: append([]byte(nil), b[keySize:]...),
		}, true
	case keySize + keySize + saltSize:
		return keySpec{
			rawKey:     append([]byte(nil), b[:keySize]...),
			rawHMACKey: append([]byte(nil), b[keySize:2*keySize]...),
			rawSalt:    append([]byte(nil), b[2*keySize:]...),
		}, true
	default:
		return keySpec{}, false
	}
}

// parseHexKey parses a raw key in hex. A leading x'...' SQLCipher blob
// wrapper is accepted as well.
func parseHexKey(s string) (keySpec, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 3 && (s[0] == 'x' || s[0] == 'X') && s[1] == '\'' && s[len(s)-1] == '\'' {
		s = s[2 : len(s)-1]
	}
	if len(s)%2 != 0 || !isHexString(s) {
		return keySpec{}, errors.New("sqlcipher: invalid hex key")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return keySpec{}, fmt.Errorf("sqlcipher: invalid hex key: %w", err)
	}
	spec, ok := rawKeySpec(b)
	if !ok {
		return keySpec{}, fmt.Errorf("sqlcipher: raw key must be 32, 48, or 80 bytes, got %d", len(b))
	}
	return spec, nil
}

func parsePassphrase(s string) (keySpec, error) {
	if s == "" {
		return keySpec{}, errors.New("sqlcipher: empty key")
	}
	return keySpec{pass: []byte(s)}, nil
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// deriveKeyMaterial derives the AES-256 encryption key and, when HMAC is
// enabled, the HMAC key, following SQLCipher's KDF.
func deriveKeyMaterial(spec keySpec, salt []byte, p params) (key, macKey []byte, err error) {
	if spec.isRaw() {
		key = append([]byte(nil), spec.rawKey...)
	} else {
		key, err = pbkdf2Key(p.kdfAlgo, string(spec.pass), salt, p.kdfIter, keySize)
		if err != nil {
			return nil, nil, fmt.Errorf("sqlcipher: deriving encryption key: %w", err)
		}
	}

	if !p.useHMAC {
		return key, nil, nil
	}

	if len(spec.rawHMACKey) == keySize {
		macKey = append([]byte(nil), spec.rawHMACKey...)
		return key, macKey, nil
	}

	hmacSalt := make([]byte, saltSize)
	for i := 0; i < saltSize; i++ {
		hmacSalt[i] = salt[i] ^ hmacMask
	}
	macKey, err = pbkdf2Key(p.kdfAlgo, string(key), hmacSalt, fastKDFIter, keySize)
	if err != nil {
		return nil, nil, fmt.Errorf("sqlcipher: deriving HMAC key: %w", err)
	}
	return key, macKey, nil
}

func hmacPage(alg hashAlg, key, ciphertext, iv []byte, pgno uint32) []byte {
	mac := newHMAC(alg, key)
	mac.Write(ciphertext)
	mac.Write(iv)
	var pg [4]byte
	binary.LittleEndian.PutUint32(pg[:], pgno)
	mac.Write(pg[:])
	return mac.Sum(nil)
}
