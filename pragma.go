package sqlcipher

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/ncruces/go-sqlite3/util/vfsutil"
)

var errConfigFrozen = errors.New("sqlcipher: key and cipher parameters cannot be changed after reading the database")

func (f *cipherFile) Pragma(name, value string) (string, error) {
	name = strings.ToLower(name)
	f.mu.Lock()
	handled, out, err := f.pragmaLocked(name, value)
	f.mu.Unlock()
	if handled {
		return out, err
	}
	return vfsutil.WrapPragma(f.File, name, value)
}

func (f *cipherFile) updateCipherParamsLocked(apply func(*params) error) (string, error) {
	old := f.params
	if err := apply(&f.params); err != nil {
		f.params = old
		return "", err
	}
	if err := f.params.validate(); err != nil {
		f.params = old
		return "", err
	}
	f.resetDerivedLocked()
	return "", nil
}

func (f *cipherFile) pragmaLocked(name, value string) (bool, string, error) {
	switch name {
	case "key":
		// FilePragma cannot distinguish PRAGMA key with no argument from
		// PRAGMA key='' (both arrive as value == ""). Reject both instead of
		// silently keeping Config.Key or an earlier key.
		if f.keyUsed {
			return true, "", errConfigFrozen
		}
		if value == "" {
			return true, "", errors.New("sqlcipher: empty key")
		}
		spec, err := parseKeySpec(value)
		if err != nil {
			return true, "", err
		}
		f.setKeyLocked(spec)
		return true, "", nil

	case "hexkey":
		if f.keyUsed {
			return true, "", errConfigFrozen
		}
		if value == "" {
			return true, "", errors.New("sqlcipher: empty key")
		}
		spec, err := parseHexKey(value)
		if err != nil {
			return true, "", err
		}
		f.setKeyLocked(spec)
		return true, "", nil

	case "textkey":
		if f.keyUsed {
			return true, "", errConfigFrozen
		}
		spec, err := parsePassphrase(value)
		if err != nil {
			return true, "", err
		}
		f.setKeyLocked(spec)
		return true, "", nil

	case "cipher_salt":
		if value == "" {
			salt, err := f.currentSaltLocked()
			if err != nil {
				return true, "", err
			}
			return true, hex.EncodeToString(salt[:]), nil
		}
		if f.keyUsed {
			return true, "", errConfigFrozen
		}
		salt, err := parseSalt(value)
		if err != nil {
			return true, "", err
		}
		f.saltOverride = salt
		f.hasSaltOverride = true
		f.resetDerivedLocked()
		return true, "", nil

	case "cipher_compatibility":
		if value == "" {
			return true, "", nil
		}
		if f.keyUsed {
			return true, "", errConfigFrozen
		}
		out, err := f.updateCipherParamsLocked(func(p *params) error {
			_, err := applyCipherParam(p, name, value)
			return err
		})
		return true, out, err

	case "cipher_page_size",
		"cipher_kdf_iter",
		"kdf_iter",
		"cipher_use_hmac",
		"cipher_hmac_algorithm",
		"cipher_kdf_algorithm",
		"cipher_plaintext_header_size":
		if value == "" {
			return true, f.getCipherParamLocked(name), nil
		}
		if f.keyUsed {
			return true, "", errConfigFrozen
		}
		out, err := f.updateCipherParamsLocked(func(p *params) error {
			_, err := applyCipherParam(p, name, value)
			return err
		})
		return true, out, err
	}
	return false, "", nil
}

func (f *cipherFile) getCipherParamLocked(name string) string {
	switch name {
	case "cipher_page_size":
		return strconv.Itoa(f.params.pageSize)
	case "cipher_kdf_iter", "kdf_iter":
		return strconv.Itoa(f.params.kdfIter)
	case "cipher_use_hmac":
		if f.params.useHMAC {
			return "1"
		}
		return "0"
	case "cipher_hmac_algorithm":
		return f.params.hmacAlgo.hmacLabel()
	case "cipher_kdf_algorithm":
		return f.params.kdfAlgo.kdfLabel()
	case "cipher_plaintext_header_size":
		return strconv.Itoa(f.params.plaintextHeaderSize)
	default:
		return ""
	}
}

func parseSalt(s string) ([saltSize]byte, error) {
	var salt [saltSize]byte
	s = strings.TrimSpace(s)
	if len(s) >= 3 && (s[0] == 'x' || s[0] == 'X') && s[1] == '\'' && s[len(s)-1] == '\'' {
		s = s[2 : len(s)-1]
	}
	if len(s) != saltSize*2 || !isHexString(s) {
		return salt, errors.New("sqlcipher: invalid salt")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return salt, errors.New("sqlcipher: invalid salt")
	}
	copy(salt[:], b)
	return salt, nil
}
