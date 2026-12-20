package sqlcipher

import (
	"fmt"
	"strconv"
	"strings"
)

// params are the resolved SQLCipher database parameters for one file.
type params struct {
	pageSize            int
	kdfIter             int
	kdfAlgo             hashAlg
	hmacAlgo            hashAlg
	useHMAC             bool
	plaintextHeaderSize int
}

const aesBlockSize = 16

func (p *params) setCompatibility(version int) {
	switch version {
	case 1:
		p.pageSize = 1024
		p.hmacAlgo = algSHA1
		p.kdfAlgo = algSHA1
		p.kdfIter = 4000
		p.useHMAC = false
	case 2:
		p.pageSize = 1024
		p.hmacAlgo = algSHA1
		p.kdfAlgo = algSHA1
		p.kdfIter = 4000
		p.useHMAC = true
	case 3:
		p.pageSize = 1024
		p.hmacAlgo = algSHA1
		p.kdfAlgo = algSHA1
		p.kdfIter = 64000
		p.useHMAC = true
	default:
		p.pageSize = 4096
		p.hmacAlgo = algSHA512
		p.kdfAlgo = algSHA512
		p.kdfIter = 256000
		p.useHMAC = true
	}
}

func (p params) hmacSize() int {
	if !p.useHMAC {
		return 0
	}
	return p.hmacAlgo.digestSize()
}

func (p params) reserveSize() int {
	reserve := ivSize + p.hmacSize()
	if rem := reserve % aesBlockSize; rem != 0 {
		reserve += aesBlockSize - rem
	}
	return reserve
}

func (p params) validate() error {
	if p.pageSize < 512 || p.pageSize > 65536 || p.pageSize&(p.pageSize-1) != 0 {
		return fmt.Errorf("sqlcipher: page size %d must be a power of two between 512 and 65536", p.pageSize)
	}
	if p.kdfIter <= 0 {
		return fmt.Errorf("sqlcipher: KDF iteration count %d must be positive", p.kdfIter)
	}
	if p.kdfAlgo == 0 {
		return fmt.Errorf("sqlcipher: invalid KDF algorithm")
	}
	if p.hmacAlgo == 0 {
		return fmt.Errorf("sqlcipher: invalid HMAC algorithm")
	}

	reserve := p.reserveSize()
	if reserve >= p.pageSize {
		return fmt.Errorf("sqlcipher: reserve size %d is too large for page size %d", reserve, p.pageSize)
	}
	if usable := p.pageSize - reserve; usable < 480 {
		return fmt.Errorf("sqlcipher: usable page size %d is less than 480", usable)
	}
	if p.plaintextHeaderSize < 0 ||
		p.plaintextHeaderSize%aesBlockSize != 0 ||
		p.plaintextHeaderSize > p.pageSize-reserve {
		return fmt.Errorf("sqlcipher: invalid plaintext header size %d for page size %d", p.plaintextHeaderSize, p.pageSize)
	}
	return nil
}

func resolveConfig(cfg Config) (params, error) {
	var p params
	if cfg.Compatibility == 0 {
		p.setCompatibility(4)
	} else if cfg.Compatibility >= 1 && cfg.Compatibility <= 4 {
		p.setCompatibility(cfg.Compatibility)
	} else {
		return params{}, fmt.Errorf("sqlcipher: unsupported compatibility version %d", cfg.Compatibility)
	}

	if cfg.PageSize != 0 {
		p.pageSize = cfg.PageSize
	}
	if cfg.KDFIter != 0 {
		p.kdfIter = cfg.KDFIter
	}
	if cfg.KDFAlgorithm != "" {
		alg, ok := parseHashAlgorithm(cfg.KDFAlgorithm)
		if !ok {
			return params{}, fmt.Errorf("sqlcipher: invalid KDF algorithm %q", cfg.KDFAlgorithm)
		}
		p.kdfAlgo = alg
	}
	if cfg.HMACAlgorithm != "" {
		alg, ok := parseHashAlgorithm(cfg.HMACAlgorithm)
		if !ok {
			return params{}, fmt.Errorf("sqlcipher: invalid HMAC algorithm %q", cfg.HMACAlgorithm)
		}
		p.hmacAlgo = alg
	}
	if cfg.UseHMAC != nil {
		p.useHMAC = *cfg.UseHMAC
	}
	if cfg.PlaintextHeaderSize != 0 {
		p.plaintextHeaderSize = cfg.PlaintextHeaderSize
	}

	if err := p.validate(); err != nil {
		return params{}, err
	}
	return p, nil
}

// applyCipherParam applies a SQLCipher PRAGMA-style parameter setter to p.
// The caller is responsible for validating (and rolling back) p.
func applyCipherParam(p *params, name, value string) (bool, error) {
	name = strings.ToLower(name)
	value = strings.TrimSpace(value)

	switch name {
	case "cipher_compatibility":
		version, err := strconv.Atoi(value)
		if err != nil || version < 1 || version > 4 {
			return true, fmt.Errorf("sqlcipher: invalid cipher_compatibility %q", value)
		}
		p.setCompatibility(version)
		return true, nil

	case "cipher_page_size":
		n, err := strconv.Atoi(value)
		if err != nil {
			return true, fmt.Errorf("sqlcipher: invalid cipher_page_size %q", value)
		}
		p.pageSize = n
		return true, nil

	case "cipher_kdf_iter", "kdf_iter":
		n, err := strconv.Atoi(value)
		if err != nil {
			return true, fmt.Errorf("sqlcipher: invalid %s %q", name, value)
		}
		p.kdfIter = n
		return true, nil

	case "cipher_use_hmac":
		b, ok := parseSQLiteBool(value)
		if !ok {
			return true, fmt.Errorf("sqlcipher: invalid cipher_use_hmac %q", value)
		}
		p.useHMAC = b
		return true, nil

	case "cipher_hmac_algorithm":
		alg, ok := parseHashAlgorithm(value)
		if !ok {
			return true, fmt.Errorf("sqlcipher: invalid cipher_hmac_algorithm %q", value)
		}
		p.hmacAlgo = alg
		return true, nil

	case "cipher_kdf_algorithm":
		alg, ok := parseHashAlgorithm(value)
		if !ok {
			return true, fmt.Errorf("sqlcipher: invalid cipher_kdf_algorithm %q", value)
		}
		p.kdfAlgo = alg
		return true, nil

	case "cipher_plaintext_header_size":
		n, err := strconv.Atoi(value)
		if err != nil {
			return true, fmt.Errorf("sqlcipher: invalid cipher_plaintext_header_size %q", value)
		}
		p.plaintextHeaderSize = n
		return true, nil
	}
	return false, nil
}

func parseURIBool(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) > 0 && s[0] >= '0' && s[0] <= '9' {
		n, err := strconv.Atoi(s)
		return err != nil || n != 0
	}
	switch strings.ToLower(s) {
	case "on", "yes", "true":
		return true
	default:
		return false
	}
}

func parseSQLiteBool(s string) (bool, bool) {
	s = strings.TrimSpace(s)
	if n, err := strconv.Atoi(s); err == nil {
		return n != 0, true
	}
	switch strings.ToLower(s) {
	case "on", "yes", "true", "1":
		return true, true
	case "no", "off", "false", "0":
		return false, true
	default:
		return false, false
	}
}
