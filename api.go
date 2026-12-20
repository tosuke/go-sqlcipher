// Package sqlcipher implements a read-only SQLite VFS that transparently
// decrypts SQLCipher databases for github.com/ncruces/go-sqlite3.
//
// The "sqlcipher" VFS wraps the default VFS. Importing this package registers
// the VFS:
//
//	import _ "github.com/tosuke/go-sqlcipher"
//
// A SQLCipher database can then be opened with a key supplied as a URI
// parameter:
//
//	db, err := sqlite3.Open("file:encrypted.db?vfs=sqlcipher&key=passphrase")
//
// or with PRAGMA statements immediately after opening:
//
//	db, err := sqlite3.Open("file:encrypted.db?vfs=sqlcipher")
//	if err == nil {
//		err = db.Exec("PRAGMA key = 'passphrase'")
//	}
//
// Supported URI parameters (and equivalent PRAGMAs) are:
//
//   - key: SQLCipher key specification (a passphrase, or x'<hex>' raw key)
//   - hexkey: raw key material as hex (PRAGMA hexkey)
//   - textkey: passphrase text (PRAGMA textkey)
//
// SQLCipher 4 defaults are used: AES-256-CBC, HMAC-SHA512, PBKDF2-HMAC-SHA512
// with 256000 iterations, and 4096-byte pages. Legacy SQLCipher 1/2/3
// databases are supported through [Config.Compatibility], the
// cipher_compatibility URI parameter, or PRAGMA cipher_compatibility, as well
// as the individual cipher_* PRAGMAs.
//
// Key and cipher parameters are fixed once the first page has been read;
// subsequent attempts to change them through PRAGMA fail.
//
// This VFS is read-only: writes to the main database return SQLITE_READONLY.
// WAL-mode databases are read using SQLite's own WAL protocol, including the
// shared -shm index and locks, so another SQLite/SQLCipher process can read,
// write, and checkpoint concurrently. WAL page payloads are decrypted and
// HMAC-verified on read, while complete frames and the WAL header are exposed
// as stored so SQLite's WAL recovery and shared-memory checksums remain
// compatible with the writer. I/O errors opening or reading a WAL file are
// returned to SQLite instead of silently falling back to the main database.
// Rollback journal files are not decrypted, so hot-journal recovery is not
// supported; normal concurrent access in rollback-journal mode is coordinated
// by SQLite's database file locks.
package sqlcipher

import (
	"io"

	"github.com/ncruces/go-sqlite3/vfs"
)

// SQLCipher PRAGMA-style algorithm names.
const (
	KDFAlgoSHA1   = "PBKDF2_HMAC_SHA1"
	KDFAlgoSHA256 = "PBKDF2_HMAC_SHA256"
	KDFAlgoSHA512 = "PBKDF2_HMAC_SHA512"

	HMACAlgoSHA1   = "HMAC_SHA1"
	HMACAlgoSHA256 = "HMAC_SHA256"
	HMACAlgoSHA512 = "HMAC_SHA512"
)

// Config configures the SQLCipher VFS.
//
// The zero Config uses SQLCipher 4's default parameters.
type Config struct {
	// Key is an optional default SQLCipher key specification for all
	// databases opened by this VFS. It accepts the same syntax as SQLCipher's
	// PRAGMA key: a passphrase or a raw key such as x'<64 hex digits>'.
	// URI key parameters and PRAGMA key override this value.
	Key string

	// Compatibility selects SQLCipher's default parameters for a major
	// version: 1, 2, 3, or 4. Zero means 4.
	//
	// Version 1: 1024-byte pages, 4000 KDF iterations, SHA1, no HMAC.
	// Version 2: 1024-byte pages, 4000 KDF iterations, SHA1, HMAC-SHA1.
	// Version 3: 1024-byte pages, 64000 KDF iterations, SHA1, HMAC-SHA1.
	// Version 4: 4096-byte pages, 256000 KDF iterations, SHA512, HMAC-SHA512.
	Compatibility int

	// PageSize overrides the SQLCipher page size. Zero keeps the
	// Compatibility default. It must be a power of two between 512 and 65536
	// and leave at least 480 usable bytes after the reserve area.
	PageSize int

	// KDFIter overrides the PBKDF2 iteration count. Zero keeps the
	// Compatibility default.
	KDFIter int

	// KDFAlgorithm overrides the PBKDF2 hash algorithm. Accepted values are
	// KDFAlgoSHA1, KDFAlgoSHA256, KDFAlgoSHA512 (hyphenated aliases are also
	// accepted). An empty string keeps the Compatibility default.
	KDFAlgorithm string

	// HMACAlgorithm overrides the HMAC hash algorithm. Accepted values are
	// HMACAlgoSHA1, HMACAlgoSHA256, HMACAlgoSHA512 (hyphenated aliases are also
	// accepted). An empty string keeps the Compatibility default.
	HMACAlgorithm string

	// UseHMAC overrides whether page HMAC authentication is enabled. A nil
	// pointer keeps the Compatibility default (disabled only for version 1).
	UseHMAC *bool

	// PlaintextHeaderSize sets the number of leading bytes of the first page
	// left in plaintext. Zero keeps the default (no plaintext header).
	PlaintextHeaderSize int

	// OpenWAL optionally opens the raw encrypted -wal file at path. Return a
	// nil file with an error matching fs.ErrNotExist when the WAL file does
	// not exist. It is useful when wrapping a custom VFS whose WAL file cannot
	// be opened through its OpenFilename method.
	//
	// If nil, the wrapped VFS's OpenFilename is used to open the -wal file
	// read-only (including with the default OS VFS).
	//
	// OpenWAL only replaces the WAL file handle. SQLite's WAL-index and locks
	// still use the shared memory (-shm) associated with the main database
	// path. Therefore every connection sharing that shared memory must
	// reference the same WAL content. To read a different WAL snapshot, use a
	// distinct database path (or copy the database and WAL together); mixing
	// different WAL sources for the same main database path can return stale
	// data.
	//
	// When configured, SQLite's SQLITE_ACCESS_EXISTS check for the
	// corresponding WAL path calls OpenWAL: fs.ErrNotExist reports that no WAL
	// is present, while a successful open reports that it is present. OpenWAL
	// may therefore be called multiple times for the same path and concurrently,
	// and must return a new open file handle each time; the handle returned for
	// an existence check is closed immediately.
	//
	// Custom WAL sources are handled on a best-effort basis and are intended
	// for verification/experimentation as well as stable custom VFSes. Because
	// vfs.Access has no connection identity, there is no guarantee of perfect
	// consistency if the WAL existence or contents change concurrently between
	// an access check and the actual open: the VFS detects disappearance when
	// possible and returns an I/O error instead of silently reading stale main
	// database data, but callers may need to retry after the WAL state settles.
	// For mutable snapshots, synchronize externally or use a distinct database
	// path per snapshot.
	OpenWAL func(path string) (WALFile, error)
}

// WALFile is an open read-only raw WAL file returned by [Config.OpenWAL].
// A [vfs.File] satisfies this interface.
type WALFile interface {
	io.ReaderAt
	Size() (int64, error)
	io.Closer
}

// Wrap wraps base with a read-only SQLCipher decrypting VFS.
func Wrap(base vfs.VFS, cfg Config) vfs.VFS {
	p, err := resolveConfig(cfg)
	var spec keySpec
	keySet := false
	if err == nil && cfg.Key != "" {
		spec, err = parseKeySpec(cfg.Key)
		if err == nil {
			keySet = true
		}
	}
	return &cipherVFS{
		VFS:       base,
		params:    p,
		key:       spec,
		keySet:    keySet,
		walOpener: cfg.OpenWAL,
		err:       err,
	}
}

func init() {
	vfs.Register("sqlcipher", Wrap(vfs.Find(""), Config{}))
}
