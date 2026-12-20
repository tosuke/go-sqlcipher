package sqlcipher

import (
	"errors"
	"io"
	"io/fs"
	"sync"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/util/vfsutil"
	"github.com/ncruces/go-sqlite3/vfs"
)

type cipherVFS struct {
	vfs.VFS
	params    params
	key       keySpec
	keySet    bool
	walOpener func(string) (WALFile, error)
	err       error

	mu        sync.Mutex
	protected map[string]int

	// walFiles maps a WAL path to all open main-database files using it.
	walFiles map[string]map[*cipherFile]struct{}
	// vfs.Access has no connection identity, so the last observed presence of
	// a WAL path is tracked globally per path. Access updates it to false when
	// a subsequent check sees the WAL missing, and WAL opens use it only to
	// distinguish a disappearance after a confirmed check from an initial
	// absence.
	walPresent map[string]bool
}

var errWALDisappeared = errors.New("sqlcipher: WAL file disappeared after existence check")

func (v *cipherVFS) Open(name string, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	if flags&vfs.OPEN_WAL != 0 && flags&vfs.OPEN_MEMORY == 0 {
		return nil, flags, vfs.SystemError(
			errors.New("sqlcipher: cannot open WAL without SQLCipher main database"),
			sqlite3.CANTOPEN,
		)
	}
	wrap := flags&vfs.OPEN_MAIN_DB != 0 && flags&vfs.OPEN_MEMORY == 0
	openFlags := openReadOnlyFlags(flags, wrap)

	file, outFlags, err := vfsutil.WrapOpen(v.VFS, name, openFlags)
	if err != nil || !wrap {
		return file, outFlags, err
	}

	walPath := ""
	if wrap && name != "" {
		walPath = name + "-wal"
	}
	cf, err := v.newFile(file, nil, walPath, name)
	if err != nil {
		file.Close()
		return nil, outFlags, err
	}
	return cf, outFlags, nil
}

func (v *cipherVFS) OpenFilename(name *vfs.Filename, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	if name != nil && name.URIParameter("modeof") != "" {
		return nil, flags, vfs.SystemError(
			errors.New("sqlcipher: modeof is not supported"),
			sqlite3.CANTOPEN,
		)
	}
	if flags&vfs.OPEN_WAL != 0 && flags&vfs.OPEN_MEMORY == 0 {
		return v.openWALFilename(name, flags)
	}

	wrap := flags&vfs.OPEN_MAIN_DB != 0 && flags&vfs.OPEN_MEMORY == 0
	openFlags := openReadOnlyFlags(flags, wrap)

	file, outFlags, err := vfsutil.WrapOpenFilename(v.VFS, name, openFlags)
	if err != nil || !wrap {
		return file, outFlags, err
	}

	walPath := ""
	dbPath := ""
	if name != nil {
		walPath = name.WAL()
		dbPath = name.Database()
		if dbPath == "" {
			dbPath = name.String()
		}
	}
	cf, err := v.newFile(file, name, walPath, dbPath)
	if err != nil {
		file.Close()
		return nil, outFlags, err
	}
	return cf, outFlags, nil
}

func (v *cipherVFS) openWALFilename(name *vfs.Filename, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	readOnlyFlags := openReadOnlyFlags(flags, true)
	var main *cipherFile
	if name != nil {
		if f, ok := vfsutil.UnwrapFile[*cipherFile](name.DatabaseFile()); ok {
			main = f
		}
	}
	if main == nil {
		return nil, flags, vfs.SystemError(
			errors.New("sqlcipher: cannot open WAL without SQLCipher main database"),
			sqlite3.CANTOPEN,
		)
	}

	walPath := main.walPath
	if walPath == "" && name != nil {
		walPath = name.String()
	}
	openRaw := func() (vfs.File, error) {
		// Capture the last observed presence at the start of this open attempt.
		// Another connection may update it while the underlying open is in
		// progress; that must not turn a disappearance into an initial miss.
		confirmedAtStart := v.walPathPresent(walPath)
		var raw vfs.File
		var err error
		if main.walOpener != nil {
			wal, openErr := main.walOpener(walPath)
			if openErr != nil {
				err = openErr
			} else if wal == nil {
				err = errors.New("sqlcipher: OpenWAL returned nil file")
			} else {
				raw = walFileAdapter{WALFile: wal}
			}
		} else {
			raw, _, err = vfsutil.WrapOpenFilename(v.VFS, name, readOnlyFlags)
		}
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && confirmedAtStart {
				return nil, vfs.SystemError(errWALDisappeared, sqlite3.IOERR_READ)
			}
			return nil, err
		}
		v.setWALPresent(walPath, true)
		return raw, nil
	}

	raw, err := openRaw()
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, readOnlyFlags, err
		}
		// WAL does not exist yet; walCipherFile will retry opening it lazily.
		raw = nil
	}
	return newWALCipherFile(raw, main, openRaw), readOnlyFlags, nil
}

func openReadOnlyFlags(flags vfs.OpenFlag, wrap bool) vfs.OpenFlag {
	if !wrap {
		return flags
	}
	flags &^= vfs.OPEN_READWRITE | vfs.OPEN_CREATE
	flags |= vfs.OPEN_READONLY
	return flags
}

func (v *cipherVFS) newFile(base vfs.File, name *vfs.Filename, walPath, dbPath string) (*cipherFile, error) {
	if v.err != nil {
		return nil, vfs.SystemError(v.err, sqlite3.CANTOPEN)
	}

	p := v.params
	spec := v.key
	keySet := v.keySet
	immutable := false
	var saltOverride [saltSize]byte
	hasSaltOverride := false

	if name != nil {
		if u := name.URIParameters(); u != nil {
			if values := u["immutable"]; len(values) > 0 {
				immutable = parseURIBool(values[0])
			}
			// Apply compatibility before individual overrides so that the
			// result is independent of URI parameter order.
			order := []string{
				"cipher_compatibility",
				"cipher_page_size",
				"kdf_iter",
				"cipher_kdf_iter",
				"cipher_use_hmac",
				"cipher_hmac_algorithm",
				"cipher_kdf_algorithm",
				"cipher_plaintext_header_size",
			}
			for _, key := range order {
				values := u[key]
				if len(values) == 0 {
					continue
				}
				if _, err := applyCipherParam(&p, key, values[0]); err != nil {
					return nil, vfs.SystemError(err, sqlite3.CANTOPEN)
				}
			}
			if err := p.validate(); err != nil {
				return nil, vfs.SystemError(err, sqlite3.CANTOPEN)
			}

			if values := u["cipher_salt"]; len(values) > 0 {
				salt, err := parseSalt(values[0])
				if err != nil {
					return nil, vfs.SystemError(err, sqlite3.CANTOPEN)
				}
				saltOverride = salt
				hasSaltOverride = true
			}

			switch {
			case len(u["key"]) > 0:
				var err error
				spec, err = parseKeySpec(u["key"][0])
				if err != nil {
					return nil, vfs.SystemError(err, sqlite3.IOERR_BADKEY)
				}
				keySet = true
			case len(u["hexkey"]) > 0:
				var err error
				spec, err = parseHexKey(u["hexkey"][0])
				if err != nil {
					return nil, vfs.SystemError(err, sqlite3.IOERR_BADKEY)
				}
				keySet = true
			case len(u["textkey"]) > 0:
				var err error
				spec, err = parsePassphrase(u["textkey"][0])
				if err != nil {
					return nil, vfs.SystemError(err, sqlite3.IOERR_BADKEY)
				}
				keySet = true
			}
		}
	}
	if base.DeviceCharacteristics()&vfs.IOCAP_IMMUTABLE != 0 {
		immutable = true
	}

	cf := &cipherFile{
		File:            base,
		params:          p,
		key:             cloneKeySpec(spec),
		keySet:          keySet,
		immutable:       immutable,
		walBase:         v.VFS,
		walPath:         walPath,
		walOpener:       v.walOpener,
		saltOverride:    saltOverride,
		hasSaltOverride: hasSaltOverride,
	}
	var paths []string
	if dbPath != "" {
		paths = append(paths, dbPath, dbPath+"-shm")
	}
	if walPath != "" {
		paths = append(paths, walPath)
	}
	if len(paths) > 0 {
		v.protect(paths...)
		cf.owner = v
		cf.protectedPaths = paths
	}
	if walPath != "" {
		v.registerWALPath(walPath, cf)
		cf.registeredWALPath = walPath
	}
	return cf, nil
}

func (v *cipherVFS) protect(paths ...string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.protected == nil {
		v.protected = make(map[string]int)
	}
	for _, path := range paths {
		v.protected[path]++
	}
}

func (v *cipherVFS) unprotect(paths ...string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, path := range paths {
		if n := v.protected[path]; n <= 1 {
			delete(v.protected, path)
		} else {
			v.protected[path] = n - 1
		}
	}
}

func (v *cipherVFS) registerWALPath(path string, f *cipherFile) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.walFiles == nil {
		v.walFiles = make(map[string]map[*cipherFile]struct{})
	}
	files := v.walFiles[path]
	if files == nil {
		files = make(map[*cipherFile]struct{})
		v.walFiles[path] = files
	}
	files[f] = struct{}{}
}

func (v *cipherVFS) unregisterWALPath(path string, f *cipherFile) {
	v.mu.Lock()
	defer v.mu.Unlock()
	files := v.walFiles[path]
	if files == nil {
		return
	}
	delete(files, f)
	if len(files) == 0 {
		delete(v.walFiles, path)
		delete(v.walPresent, path)
	}
}

func (v *cipherVFS) setWALPresent(path string, present bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.walFiles[path]) == 0 {
		return
	}
	if v.walPresent == nil {
		v.walPresent = make(map[string]bool)
	}
	v.walPresent[path] = present
}

func (v *cipherVFS) walPathPresent(path string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.walPresent[path]
}

// Access uses Config.OpenWAL for SQLite's existence check when configured for
// an open main database, so SQLite can discover a WAL supplied from elsewhere
// even when no host file exists at that path. A WAL confirmed present by
// Access but missing on a later open is reported as an I/O error rather than
// silently falling back to the main database alone.
func (v *cipherVFS) Access(name string, flags vfs.AccessFlag) (bool, error) {
	if flags != vfs.ACCESS_EXISTS {
		return v.VFS.Access(name, flags)
	}
	v.mu.Lock()
	registered := len(v.walFiles[name]) > 0
	v.mu.Unlock()
	if !registered {
		return v.VFS.Access(name, flags)
	}
	if v.walOpener != nil {
		wal, err := v.walOpener(name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				v.setWALPresent(name, false)
				return false, nil
			}
			return false, err
		}
		if wal == nil {
			return false, errors.New("sqlcipher: OpenWAL returned nil file")
		}
		if err := wal.Close(); err != nil {
			return false, err
		}
		v.setWALPresent(name, true)
		return true, nil
	}
	exists, err := v.VFS.Access(name, flags)
	if err != nil {
		return false, err
	}
	v.setWALPresent(name, exists)
	return exists, nil
}

// Delete refuses to remove open SQLCipher main databases or their WAL/SHM
// files, while still allowing SQLite to delete ordinary journal and temporary
// files. Protected deletions report success without touching the filesystem.
func (v *cipherVFS) Delete(name string, syncDir bool) error {
	v.mu.Lock()
	protected := v.protected[name] > 0
	v.mu.Unlock()
	if protected {
		return nil
	}
	return v.VFS.Delete(name, syncDir)
}

// ReadAt decrypts SQLCipher pages on demand. SQLite's logical page stream has
// the same size and page boundaries as the encrypted file.
func (f *cipherFile) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("sqlcipher: negative read offset")
	}
	if len(p) == 0 {
		return 0, nil
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// Let SQLite's initial 100-byte header probe see an empty database. This
	// allows PRAGMA key to be issued after open, Config.Key to be overridden,
	// and SQLite to read page 1 from a valid WAL frame instead of failing on a
	// damaged main-database page 1 before the WAL is considered.
	if off == 0 && len(p) == 100 && (!f.keySet || !f.headerProbed) {
		f.headerProbed = true
		return 0, io.EOF
	}
	if !f.keySet {
		return 0, vfs.SystemError(errors.New("sqlcipher: no key provided"), sqlite3.CANTOPEN)
	}

	size, err := f.File.Size()
	if err != nil {
		return 0, err
	}
	if off >= size {
		return 0, io.EOF
	}
	if err := f.deriveLocked(); err != nil {
		return 0, err
	}

	pageSize := f.params.pageSize
	if len(f.pageBuf) != pageSize {
		f.pageBuf = make([]byte, pageSize)
		f.diskBuf = make([]byte, pageSize)
	}

	n := 0
	for n < len(p) && off+int64(n) < size {
		cur := off + int64(n)
		pgno := uint32(cur/int64(pageSize) + 1)
		pageStart := (int64(pgno) - 1) * int64(pageSize)

		// Decrypt on every read rather than retaining plaintext pages across
		// ReadAt calls. This also ensures key/parameter resets take effect.
		m, rerr := f.File.ReadAt(f.diskBuf, pageStart)
		if m != pageSize {
			if rerr != nil && rerr != io.EOF {
				return n, rerr
			}
			// A trailing partial page cannot be authenticated/decrypted.
			return n, io.EOF
		}
		if rerr != nil && rerr != io.EOF {
			return n, rerr
		}
		if err := f.decryptPageLocked(pgno, f.diskBuf, f.pageBuf); err != nil {
			return n, err
		}
		if pgno == 1 {
			if err := f.patchMainPage1Locked(f.pageBuf); err != nil {
				return n, err
			}
		}
		f.keyUsed = true

		within := cur - pageStart
		if within < 0 || within >= int64(pageSize) {
			return n, vfs.SystemError(errors.New("sqlcipher: invalid page offset"), sqlite3.CORRUPT)
		}
		copied := copy(p[n:], f.pageBuf[within:])
		n += copied
		if copied == 0 {
			break
		}
	}

	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *cipherFile) WriteAt(b []byte, off int64) (int, error) {
	return 0, sqlite3.READONLY
}

func (f *cipherFile) Truncate(size int64) error {
	return sqlite3.READONLY
}

// Wrap optional VFS file methods.

func (f *cipherFile) Unwrap() vfs.File {
	return f.File
}

func (f *cipherFile) SharedMemory() vfs.SharedMemory {
	return vfsutil.WrapSharedMemory(f.File)
}

func (f *cipherFile) LockState() vfs.LockLevel {
	return vfsutil.WrapLockState(f.File)
}

func (f *cipherFile) PersistWAL() bool {
	return vfsutil.WrapPersistWAL(f.File)
}

func (f *cipherFile) SetPersistWAL(keepWAL bool) {
	vfsutil.WrapSetPersistWAL(f.File, keepWAL)
}

func (f *cipherFile) HasMoved() (bool, error) {
	return vfsutil.WrapHasMoved(f.File)
}

func (f *cipherFile) Overwrite() error {
	return vfsutil.WrapOverwrite(f.File)
}

func (f *cipherFile) SyncSuper(super string) error {
	return vfsutil.WrapSyncSuper(f.File, super)
}

func (f *cipherFile) CommitPhaseTwo() error {
	return vfsutil.WrapCommitPhaseTwo(f.File)
}

func (f *cipherFile) BeginAtomicWrite() error {
	return vfsutil.WrapBeginAtomicWrite(f.File)
}

func (f *cipherFile) CommitAtomicWrite() error {
	return vfsutil.WrapCommitAtomicWrite(f.File)
}

func (f *cipherFile) RollbackAtomicWrite() error {
	return vfsutil.WrapRollbackAtomicWrite(f.File)
}

func (f *cipherFile) CheckpointStart() {
	vfsutil.WrapCheckpointStart(f.File)
}

func (f *cipherFile) CheckpointDone() {
	vfsutil.WrapCheckpointDone(f.File)
}

func (f *cipherFile) BusyHandler(handler func() bool) {
	vfsutil.WrapBusyHandler(f.File, handler)
}

func (f *cipherFile) ChunkSize(size int) {
	vfsutil.WrapChunkSize(f.File, size)
}

func (f *cipherFile) SizeHint(size int64) error {
	return vfsutil.WrapSizeHint(f.File, size)
}
