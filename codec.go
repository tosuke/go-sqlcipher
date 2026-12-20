package sqlcipher

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"io"
	"sync"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/vfs"
)

const sqliteFileHeader = "SQLite format 3\x00"

var (
	errPlaintextHeaderSaltRequired = errors.New("sqlcipher: cipher_salt is required when plaintext header is enabled")
	errSaltTooShort                = errors.New("sqlcipher: database is too short to contain a salt")
)

type cipherFile struct {
	vfs.File

	mu sync.Mutex

	params params
	key    keySpec
	keySet bool

	headerProbed bool
	walBase      vfs.VFS
	walPath      string
	walOpener    func(string) (WALFile, error)

	owner             *cipherVFS
	protectedPaths    []string
	registeredWALPath string

	hasSaltOverride bool
	saltOverride    [saltSize]byte

	derived bool
	keyUsed bool

	salt    [saltSize]byte
	macKey  [keySize]byte
	aes     cipher.Block
	reserve int
	hmacLen int

	pageBuf []byte
	diskBuf []byte

	immutable bool

	walHeaderChecked bool
	walHeaderErr     error
	patchWALHeader   bool
}

func (f *cipherFile) setKeyLocked(spec keySpec) {
	spec = cloneKeySpec(spec)
	f.key.clear()
	f.key = spec
	f.keySet = true
	f.keyUsed = false
	f.resetDerivedLocked()
}

func (f *cipherFile) resetDerivedLocked() {
	f.derived = false
	f.aes = nil
	f.macKey = [keySize]byte{}
	if f.pageBuf != nil {
		clear(f.pageBuf)
		f.pageBuf = nil
		f.diskBuf = nil
	}
	f.walHeaderChecked = false
	f.walHeaderErr = nil
	f.patchWALHeader = false
}

func (f *cipherFile) deriveLocked() error {
	if f.derived {
		return nil
	}
	if !f.keySet {
		return vfs.SystemError(errors.New("sqlcipher: no key provided"), sqlite3.CANTOPEN)
	}
	if err := f.params.validate(); err != nil {
		return vfs.SystemError(err, sqlite3.CANTOPEN)
	}

	salt, err := f.resolveSaltLocked()
	if err != nil {
		switch {
		case errors.Is(err, errPlaintextHeaderSaltRequired):
			return vfs.SystemError(err, sqlite3.CANTOPEN)
		case errors.Is(err, errSaltTooShort):
			return vfs.SystemError(err, sqlite3.NOTADB)
		default:
			return err
		}
	}

	key, macKey, err := deriveKeyMaterial(f.key, salt[:], f.params)
	if err != nil {
		return vfs.SystemError(err, sqlite3.CANTOPEN)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return vfs.SystemError(err, sqlite3.CANTOPEN)
	}

	f.salt = salt
	if len(macKey) == keySize {
		copy(f.macKey[:], macKey)
	} else {
		f.macKey = [keySize]byte{}
	}
	f.aes = block
	f.reserve = f.params.reserveSize()
	f.hmacLen = f.params.hmacSize()
	f.derived = true
	return nil
}

func (f *cipherFile) decryptPageLocked(pgno uint32, disk, dst []byte) error {
	p := f.params
	if len(disk) != p.pageSize || len(dst) != p.pageSize {
		return vfs.SystemError(errors.New("sqlcipher: invalid page buffer size"), sqlite3.CORRUPT)
	}

	usable := p.pageSize - f.reserve
	offset := 0
	if pgno == 1 {
		if p.plaintextHeaderSize > 0 {
			offset = p.plaintextHeaderSize
		} else {
			offset = 16
		}
	}
	if offset > usable {
		return vfs.SystemError(errors.New("sqlcipher: plaintext header exceeds usable page size"), sqlite3.CORRUPT)
	}

	// SQLCipher's recovery mode leaves the entire usable first page plaintext.
	if pgno == 1 && offset == usable {
		clear(dst)
		copy(dst[:usable], disk[:usable])
		return nil
	}

	ivStart := usable
	iv := disk[ivStart : ivStart+ivSize]

	if p.useHMAC {
		mac := hmacPage(p.hmacAlgo, f.macKey[:], disk[offset:usable], iv, pgno)
		stored := disk[ivStart+ivSize : ivStart+ivSize+f.hmacLen]
		if subtle.ConstantTimeCompare(mac, stored) != 1 {
			if pgno == 1 {
				return vfs.SystemError(errors.New("sqlcipher: wrong key or corrupt database"), sqlite3.NOTADB)
			}
			return vfs.SystemError(errors.New("sqlcipher: page authentication failed"), sqlite3.CORRUPT)
		}
	}

	clear(dst)
	if pgno == 1 {
		if p.plaintextHeaderSize > 0 {
			copy(dst[:offset], disk[:offset])
		} else {
			copy(dst[:16], sqliteFileHeader)
		}
	}

	cipher.NewCBCDecrypter(f.aes, iv).CryptBlocks(dst[offset:usable], disk[offset:usable])

	copy(dst[usable:usable+ivSize], iv)
	if p.useHMAC {
		copy(dst[usable+ivSize:usable+ivSize+f.hmacLen], disk[usable+ivSize:usable+ivSize+f.hmacLen])
	}
	return nil
}

func (f *cipherFile) explicitSaltLocked() ([saltSize]byte, bool) {
	if len(f.key.rawSalt) == saltSize {
		var salt [saltSize]byte
		copy(salt[:], f.key.rawSalt)
		return salt, true
	}
	if f.hasSaltOverride {
		return f.saltOverride, true
	}
	return [saltSize]byte{}, false
}

func (f *cipherFile) resolveSaltLocked() ([saltSize]byte, error) {
	if salt, ok := f.explicitSaltLocked(); ok {
		return salt, nil
	}
	if f.params.plaintextHeaderSize > 0 {
		// With a plaintext header the start of page 1 is SQLite's header,
		// not a salt, so silently using it would only cause a confusing
		// decryption failure.
		return [saltSize]byte{}, errPlaintextHeaderSaltRequired
	}
	var salt [saltSize]byte
	n, err := f.File.ReadAt(salt[:], 0)
	if n != saltSize {
		if err != nil && err != io.EOF {
			return salt, err
		}
		return salt, errSaltTooShort
	}
	if err != nil && err != io.EOF {
		return salt, err
	}
	return salt, nil
}

func (f *cipherFile) currentSaltLocked() ([saltSize]byte, error) {
	if salt, ok := f.explicitSaltLocked(); ok {
		return salt, nil
	}
	if f.derived {
		return f.salt, nil
	}
	return f.resolveSaltLocked()
}

func (f *cipherFile) Close() error {
	f.mu.Lock()
	owner := f.owner
	paths := f.protectedPaths
	walPath := f.registeredWALPath
	f.owner = nil
	f.protectedPaths = nil
	f.registeredWALPath = ""
	err := f.File.Close()
	if f.pageBuf != nil {
		clear(f.pageBuf)
		f.pageBuf = nil
	}
	if f.diskBuf != nil {
		clear(f.diskBuf)
		f.diskBuf = nil
	}
	f.macKey = [keySize]byte{}
	f.salt = [saltSize]byte{}
	f.saltOverride = [saltSize]byte{}
	f.aes = nil
	f.key.clear()
	f.mu.Unlock()
	if owner != nil {
		owner.unprotect(paths...)
		if walPath != "" {
			owner.unregisterWALPath(walPath, f)
		}
	}
	return err
}
