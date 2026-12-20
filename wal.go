package sqlcipher

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sync"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/vfs"
)

const (
	walHeaderSize      = 32
	walFrameHeaderSize = 24
	walMagic           = 0x377f0682
)

// readWALAt reads exactly len(buf) bytes from a WAL file, translating short
// reads and I/O errors into SQLITE_IOERR_READ.
func readWALAt(r io.ReaderAt, buf []byte, off int64) error {
	n, err := r.ReadAt(buf, off)
	if err != nil && err != io.EOF {
		return vfs.SystemError(err, sqlite3.IOERR_READ)
	}
	if n != len(buf) {
		return vfs.SystemError(io.ErrUnexpectedEOF, sqlite3.IOERR_READ)
	}
	return nil
}

// walFileAdapter adapts a Config.OpenWAL WALFile to vfs.File.
type walFileAdapter struct {
	WALFile
}

func (f walFileAdapter) WriteAt(p []byte, off int64) (int, error) {
	return 0, sqlite3.READONLY
}
func (f walFileAdapter) Truncate(size int64) error     { return sqlite3.READONLY }
func (f walFileAdapter) Sync(flags vfs.SyncFlag) error { return nil }
func (f walFileAdapter) Lock(lock vfs.LockLevel) error { return nil }
func (f walFileAdapter) Unlock(lock vfs.LockLevel) error {
	return nil
}
func (f walFileAdapter) CheckReservedLock() (bool, error) { return false, nil }
func (f walFileAdapter) SectorSize() int                  { return 0 }
func (f walFileAdapter) DeviceCharacteristics() vfs.DeviceCharacteristic {
	return 0
}

// walCipherFile exposes a raw SQLCipher WAL file to SQLite while decrypting
// page payloads on demand. It may start before the WAL file exists (for
// example when a reader connects before a writer creates the WAL) and lazily
// opens the underlying file once it appears.
//
// SQLite reads complete frames during WAL recovery to build/validate its
// shared-memory index, and later reads individual page payloads through
// sqlite3WalReadFrame. Full-frame and header reads are passed through as raw
// encrypted bytes so recovery checksums match the writer's shared-memory
// index. Reads that fall within a frame's page payload are decrypted.
//
// This relies on SQLite's current WAL read patterns rather than a public xRead
// contract: headers and complete frames are read raw, while page payloads are
// read at frameDataOffset in pageSize-or-smaller chunks. Fixture tests with
// real SQLCipher WAL files (including TestWALSnapshot) guard this assumption;
// re-verify it when upgrading ncruces/go-sqlite3 or SQLite.
type walCipherFile struct {
	main    *cipherFile
	openRaw func() (vfs.File, error)

	mu     sync.Mutex
	raw    vfs.File
	closed bool

	rawPageSize    int
	rawPageSizeSet bool

	disk  []byte
	plain []byte
}

func newWALCipherFile(raw vfs.File, main *cipherFile, openRaw func() (vfs.File, error)) *walCipherFile {
	return &walCipherFile{
		main:    main,
		openRaw: openRaw,
		raw:     raw,
	}
}

func (f *walCipherFile) currentPageSize() int {
	f.main.mu.Lock()
	defer f.main.mu.Unlock()
	return f.main.params.pageSize
}

func (f *walCipherFile) ensureRawLocked() (vfs.File, error) {
	if f.raw != nil {
		return f.raw, nil
	}
	if f.closed || f.openRaw == nil {
		return nil, nil
	}
	raw, err := f.openRaw()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// The WAL can be created later by another process. Keep this
			// handle empty and retry opening on subsequent calls.
			return nil, nil
		}
		return nil, vfs.SystemError(err, sqlite3.IOERR_READ)
	}
	if raw == nil {
		return nil, vfs.SystemError(
			errors.New("sqlcipher: WAL opener returned nil file"),
			sqlite3.IOERR_READ,
		)
	}
	f.raw = raw
	f.rawPageSize = 0
	f.rawPageSizeSet = false
	return f.raw, nil
}

// walPageSizeLocked detects the physical page size recorded in the WAL
// header. It is cached per raw WAL handle; invalid or incomplete headers are
// left for SQLite to reject.
func (f *walCipherFile) walPageSizeLocked(raw vfs.File) (int, error) {
	if f.rawPageSizeSet {
		return f.rawPageSize, nil
	}
	size, err := raw.Size()
	if err != nil {
		return 0, err
	}
	if size <= walHeaderSize {
		return 0, nil
	}
	var hdr [walHeaderSize]byte
	if err := readWALAt(raw, hdr[:], 0); err != nil {
		return 0, err
	}
	magic := binary.BigEndian.Uint32(hdr[0:4])
	pageSize := int(binary.BigEndian.Uint32(hdr[8:12]))
	if magic&0xfffffffe != walMagic ||
		pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 {
		return 0, nil
	}
	f.rawPageSize = pageSize
	f.rawPageSizeSet = true
	return pageSize, nil
}

func pageDataOffset(off int64, n, pageSize int) (int, bool) {
	if off < walHeaderSize {
		return 0, false
	}
	frameSize := int64(walFrameHeaderSize + pageSize)
	rel := (off - walHeaderSize) % frameSize
	if rel < walFrameHeaderSize {
		return 0, false
	}
	if int64(n) > frameSize-rel {
		return 0, false
	}
	return int(rel - walFrameHeaderSize), true
}

func (f *walCipherFile) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	raw, err := f.ensureRawLocked()
	if err != nil {
		return 0, err
	}
	if raw == nil {
		return 0, io.EOF
	}
	walPageSize, err := f.walPageSizeLocked(raw)
	if err != nil {
		return 0, err
	}
	if walPageSize != 0 {
		configured := f.currentPageSize()
		if walPageSize != configured {
			return 0, vfs.SystemError(
				fmt.Errorf("sqlcipher: WAL page size %d does not match configured cipher page size %d", walPageSize, configured),
				sqlite3.CORRUPT,
			)
		}
		if pageOff, ok := pageDataOffset(off, len(p), walPageSize); ok {
			return f.readPageAtLocked(raw, p, off, pageOff, walPageSize)
		}
	}
	if err := readWALAt(raw, p, off); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *walCipherFile) readPageAtLocked(raw vfs.File, p []byte, off int64, pageOff, pageSize int) (int, error) {
	frameSize := int64(walFrameHeaderSize + pageSize)
	rel := (off - walHeaderSize) % frameSize
	frameStart := off - rel

	var hdr [walFrameHeaderSize]byte
	if err := readWALAt(raw, hdr[:], frameStart); err != nil {
		return 0, err
	}
	pgno := binary.BigEndian.Uint32(hdr[0:4])
	if pgno == 0 {
		return 0, vfs.SystemError(
			errors.New("sqlcipher: invalid WAL frame page number"),
			sqlite3.CORRUPT,
		)
	}

	if len(f.disk) != pageSize {
		f.disk = make([]byte, pageSize)
		f.plain = make([]byte, pageSize)
	}
	if err := readWALAt(raw, f.disk, frameStart+walFrameHeaderSize); err != nil {
		return 0, err
	}
	if err := f.main.decryptWALPage(pgno, f.disk, f.plain); err != nil {
		return 0, err
	}
	return copy(p, f.plain[pageOff:]), nil
}

func (f *walCipherFile) Size() (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := f.ensureRawLocked()
	if err != nil {
		return 0, err
	}
	if raw == nil {
		return 0, nil
	}
	return raw.Size()
}

func (f *walCipherFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	if f.disk != nil {
		clear(f.disk)
		f.disk = nil
	}
	if f.plain != nil {
		clear(f.plain)
		f.plain = nil
	}
	if f.raw == nil {
		return nil
	}
	err := f.raw.Close()
	f.raw = nil
	return err
}

func (f *walCipherFile) WriteAt(p []byte, off int64) (int, error) {
	return 0, sqlite3.READONLY
}

func (f *walCipherFile) Truncate(size int64) error {
	return sqlite3.READONLY
}

func (f *walCipherFile) Sync(flags vfs.SyncFlag) error { return nil }
func (f *walCipherFile) Lock(lock vfs.LockLevel) error { return nil }
func (f *walCipherFile) Unlock(lock vfs.LockLevel) error {
	return nil
}
func (f *walCipherFile) CheckReservedLock() (bool, error) { return false, nil }
func (f *walCipherFile) SectorSize() int                  { return 0 }
func (f *walCipherFile) DeviceCharacteristics() vfs.DeviceCharacteristic {
	return 0
}

// decryptWALPage decrypts one SQLCipher page payload read from a WAL frame.
func (f *cipherFile) decryptWALPage(pgno uint32, disk, dst []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.keySet {
		return vfs.SystemError(errors.New("sqlcipher: no key provided"), sqlite3.CANTOPEN)
	}
	if err := f.deriveLocked(); err != nil {
		return err
	}
	if err := f.decryptPageLocked(pgno, disk, dst); err != nil {
		return err
	}
	f.headerProbed = true
	f.keyUsed = true
	return nil
}

// walFilePresent reports whether a WAL file exists for the main database.
// Errors other than "not found" are treated as "present" so that the normal
// WAL open path reports the actual I/O error rather than silently falling back
// to the main database alone.
func (f *cipherFile) walFilePresent() bool {
	if f.walPath == "" {
		return false
	}
	if f.walBase != nil {
		if exists, err := f.walBase.Access(f.walPath, vfs.ACCESS_EXISTS); err == nil {
			return exists
		}
	}
	return true
}

// patchMainPage1Locked only rewrites a WAL-mode header when immutable=1
// guarantees the database cannot change concurrently; otherwise SQLite keeps
// using the WAL protocol (including a lazily-opened WAL handle if the file is
// created after this connection opens).
func (f *cipherFile) patchMainPage1Locked(page []byte) error {
	if len(page) < 20 {
		return nil
	}
	if page[18] != 2 || page[19] != 2 {
		return nil
	}
	if !f.immutable {
		return nil
	}
	if !f.walHeaderChecked {
		f.walHeaderChecked = true
		exists, err := f.immutableWALExists()
		switch {
		case err != nil:
			f.walHeaderErr = err
		case exists:
			f.walHeaderErr = vfs.SystemError(
				errors.New("sqlcipher: immutable=1 is not supported when a WAL file exists"),
				sqlite3.CANTOPEN,
			)
		default:
			f.patchWALHeader = true
		}
	}
	if f.walHeaderErr != nil {
		return f.walHeaderErr
	}
	if f.patchWALHeader {
		page[18] = 1
		page[19] = 1
	}
	return nil
}

func (f *cipherFile) immutableWALExists() (bool, error) {
	if f.walOpener != nil {
		wal, err := f.walOpener(f.walPath)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return false, nil
			}
			return false, vfs.SystemError(err, sqlite3.IOERR_READ)
		}
		if wal != nil {
			wal.Close()
		}
		return true, nil
	}
	return f.walFilePresent(), nil
}
