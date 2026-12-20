package sqlcipher

import (
	"bytes"
	"testing"
)

func TestParseKeySpec(t *testing.T) {
	t.Parallel()
	raw := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	salt := "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"

	tests := []struct {
		name       string
		input      string
		wantRaw    int
		wantHMAC   int
		wantSalt   int
		wantPass   string
		wantParsed bool
	}{
		{name: "passphrase", input: "secret", wantPass: "secret"},
		{name: "raw key", input: "x'" + raw + "'", wantRaw: keySize, wantParsed: true},
		{name: "raw key uppercase", input: "X'" + raw + "'", wantRaw: keySize, wantParsed: true},
		{name: "raw key and salt", input: "x'" + raw + salt + "'", wantRaw: keySize, wantSalt: saltSize, wantParsed: true},
		{name: "raw key hmac and salt", input: "x'" + raw + raw + salt + "'", wantRaw: keySize, wantHMAC: keySize, wantSalt: saltSize, wantParsed: true},
		// Unsupported raw key lengths are treated as passphrases by SQLCipher.
		{name: "short x literal", input: "x'00112233'", wantPass: "x'00112233'"},
		{name: "non-hex x literal", input: "x'zzzz'", wantPass: "x'zzzz'"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			spec, err := parseKeySpec(tt.input)
			if err != nil {
				t.Fatal(err)
			}
			if len(spec.rawKey) != tt.wantRaw || len(spec.rawHMACKey) != tt.wantHMAC ||
				len(spec.rawSalt) != tt.wantSalt || string(spec.pass) != tt.wantPass {
				t.Fatalf("unexpected key spec: %+v", spec)
			}
			if spec.isRaw() != tt.wantParsed {
				t.Fatalf("isRaw = %v", spec.isRaw())
			}
		})
	}

	if _, err := parseKeySpec(""); err == nil {
		t.Fatal("expected error for empty key")
	}
}

func TestParseHexKey(t *testing.T) {
	t.Parallel()
	raw := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	for _, input := range []string{raw, "x'" + raw + "'", "X'" + raw + "'"} {
		spec, err := parseHexKey(input)
		if err != nil {
			t.Fatalf("%q: %v", input, err)
		}
		if !spec.isRaw() || len(spec.rawKey) != keySize {
			t.Fatalf("%q: unexpected spec %+v", input, spec)
		}
	}
	for _, input := range []string{"", "zz", "00", raw + "00"} {
		if _, err := parseHexKey(input); err == nil {
			t.Fatalf("%q: expected error", input)
		}
	}
}

func TestResolveConfig(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		config   Config
		pageSize int
		kdfIter  int
		useHMAC  bool
		hmacAlgo hashAlg
		kdfAlgo  hashAlg
	}{
		{name: "zero", pageSize: 4096, kdfIter: 256000, useHMAC: true, hmacAlgo: algSHA512, kdfAlgo: algSHA512},
		{name: "v1", config: Config{Compatibility: 1}, pageSize: 1024, kdfIter: 4000, useHMAC: false, hmacAlgo: algSHA1, kdfAlgo: algSHA1},
		{name: "v2", config: Config{Compatibility: 2}, pageSize: 1024, kdfIter: 4000, useHMAC: true, hmacAlgo: algSHA1, kdfAlgo: algSHA1},
		{name: "v3", config: Config{Compatibility: 3}, pageSize: 1024, kdfIter: 64000, useHMAC: true, hmacAlgo: algSHA1, kdfAlgo: algSHA1},
		{name: "v4", config: Config{Compatibility: 4}, pageSize: 4096, kdfIter: 256000, useHMAC: true, hmacAlgo: algSHA512, kdfAlgo: algSHA512},
		{name: "512 no hmac", config: Config{PageSize: 512, UseHMAC: ptr(false)}, pageSize: 512, kdfIter: 256000, useHMAC: false, hmacAlgo: algSHA512, kdfAlgo: algSHA512},
		{
			name: "overrides",
			config: Config{
				Compatibility: 3,
				PageSize:      2048,
				KDFIter:       1234,
				KDFAlgorithm:  "PBKDF2-HMAC-SHA256",
				HMACAlgorithm: "HMAC-SHA512",
				UseHMAC:       ptr(false),
			},
			pageSize: 2048, kdfIter: 1234, useHMAC: false, hmacAlgo: algSHA512, kdfAlgo: algSHA256,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := resolveConfig(tc.config)
			if err != nil {
				t.Fatal(err)
			}
			if p.pageSize != tc.pageSize || p.kdfIter != tc.kdfIter || p.useHMAC != tc.useHMAC ||
				p.hmacAlgo != tc.hmacAlgo || p.kdfAlgo != tc.kdfAlgo {
				t.Fatalf("unexpected params: %+v", p)
			}
		})
	}

	invalid := []Config{
		{Compatibility: 5},
		{PageSize: 1000},
		{PageSize: 256},
		{PageSize: 512}, // default v4 HMAC leaves only 432 usable bytes
		{KDFIter: -1},
		{KDFAlgorithm: "nope"},
		{HMACAlgorithm: "nope"},
		{PlaintextHeaderSize: 24},
	}
	for _, cfg := range invalid {
		if _, err := resolveConfig(cfg); err == nil {
			t.Fatalf("config %+v: expected error", cfg)
		}
	}
}

func TestReserveSize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		p    params
		want int
	}{
		{params{useHMAC: true, hmacAlgo: algSHA512}, 80},
		{params{useHMAC: true, hmacAlgo: algSHA256}, 48},
		// SHA1 HMAC is 20 bytes; IV+HMAC=36 is rounded up to a 16-byte block.
		{params{useHMAC: true, hmacAlgo: algSHA1}, 48},
		{params{useHMAC: false, hmacAlgo: algSHA512}, 16},
	}
	for _, tt := range tests {
		if got := tt.p.reserveSize(); got != tt.want {
			t.Errorf("%+v: got %d, want %d", tt.p, got, tt.want)
		}
	}
}

func TestHMACPage(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x11}, keySize)
	ciphertext := []byte("ciphertext")
	iv := bytes.Repeat([]byte{0x22}, ivSize)
	got := hmacPage(algSHA512, key, ciphertext, iv, 1)
	if len(got) != 64 {
		t.Fatalf("len = %d", len(got))
	}
	// Changing the page number must change the MAC.
	other := hmacPage(algSHA512, key, ciphertext, iv, 2)
	if bytes.Equal(got, other) {
		t.Fatal("page number was not authenticated")
	}
}

func ptr[T any](v T) *T {
	return &v
}
