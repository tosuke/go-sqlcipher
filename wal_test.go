package sqlcipher

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"testing"

	"github.com/ncruces/go-sqlite3/vfs"
)

func TestWALPageDataOffset(t *testing.T) {
	t.Parallel()
	const pageSize = 1024
	const frameSize = walFrameHeaderSize + pageSize
	const frame1 = walHeaderSize + frameSize

	tests := []struct {
		name    string
		off     int64
		n       int
		wantOK  bool
		wantOff int
	}{
		{name: "wal header", off: 0, n: walHeaderSize, wantOK: false},
		{name: "frame header", off: walHeaderSize, n: walFrameHeaderSize, wantOK: false},
		{name: "frame checksum", off: walHeaderSize + 16, n: 8, wantOK: false},
		{name: "page start", off: walHeaderSize + walFrameHeaderSize, n: pageSize, wantOK: true, wantOff: 0},
		{name: "partial page", off: walHeaderSize + walFrameHeaderSize + 10, n: 20, wantOK: true, wantOff: 10},
		{name: "cross page boundary", off: walHeaderSize + walFrameHeaderSize, n: pageSize + 1, wantOK: false},
		{name: "second frame page start", off: frame1 + walFrameHeaderSize, n: pageSize, wantOK: true, wantOff: 0},
		{name: "second frame header", off: frame1, n: walFrameHeaderSize, wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			off, ok := pageDataOffset(tt.off, tt.n, pageSize)
			if ok != tt.wantOK || off != tt.wantOff {
				t.Fatalf("pageDataOffset(%d, %d) = (%d, %v), want (%d, %v)",
					tt.off, tt.n, off, ok, tt.wantOff, tt.wantOK)
			}
		})
	}
}

func TestReadWALAt(t *testing.T) {
	t.Parallel()
	data := []byte("0123456789abcdef")
	buf := make([]byte, 8)
	if err := readWALAt(bytes.NewReader(data), buf, 4); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "456789ab" {
		t.Fatalf("buf = %q", buf)
	}
	if err := readWALAt(bytes.NewReader(data), buf, 12); err == nil {
		t.Fatal("expected error for short read")
	}
	if err := readWALAt(errorReader{}, buf, 0); err == nil {
		t.Fatal("expected error for reader failure")
	}
}

type errorReader struct{}

func (errorReader) ReadAt(p []byte, off int64) (int, error) {
	return 0, errors.New("read failed")
}

func TestLazyWALMissing(t *testing.T) {
	t.Parallel()
	f := &walCipherFile{
		openRaw: func() (vfs.File, error) {
			return nil, fs.ErrNotExist
		},
	}
	if n, err := f.ReadAt(make([]byte, 1), 0); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt = (%d, %v)", n, err)
	}
	if size, err := f.Size(); size != 0 || err != nil {
		t.Fatalf("Size = (%d, %v)", size, err)
	}
	if _, err := f.WriteAt([]byte{1}, 0); err == nil {
		t.Fatal("expected WriteAt to fail")
	}
	if err := f.Truncate(1); err == nil {
		t.Fatal("expected Truncate to fail")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPatchMainPage1(t *testing.T) {
	t.Parallel()
	makePage := func() []byte {
		page := make([]byte, 100)
		page[18], page[19] = 2, 2
		return page
	}

	// Unknown format versions are left for SQLite to reject.
	f := &cipherFile{}
	page := makePage()
	page[18], page[19] = 3, 3
	if err := f.patchMainPage1Locked(page); err != nil {
		t.Fatal(err)
	}
	if page[18] != 3 || page[19] != 3 {
		t.Fatalf("unknown version was rewritten: %d/%d", page[18], page[19])
	}

	// Normal WAL-mode databases must keep their WAL header so SQLite maintains
	// WAL locking/snapshot semantics even if the WAL appears later.
	f = &cipherFile{walPath: t.TempDir() + "/missing-wal", walBase: vfs.Find("")}
	page = makePage()
	if err := f.patchMainPage1Locked(page); err != nil {
		t.Fatal(err)
	}
	if page[18] != 2 || page[19] != 2 {
		t.Fatalf("non-immutable WAL header was rewritten: %d/%d", page[18], page[19])
	}

	// immutable=1 with no WAL file can use rollback-journal mode.
	f = &cipherFile{
		immutable: true,
		walPath:   t.TempDir() + "/missing-wal",
		walBase:   vfs.Find(""),
	}
	page = makePage()
	if err := f.patchMainPage1Locked(page); err != nil {
		t.Fatal(err)
	}
	if page[18] != 1 || page[19] != 1 {
		t.Fatalf("immutable checkpointed WAL header was not patched: %d/%d", page[18], page[19])
	}

	// immutable=1 with OpenWAL succeeds when the opener reports no WAL.
	calls := 0
	f = &cipherFile{
		immutable: true,
		walOpener: func(string) (WALFile, error) {
			calls++
			return nil, fs.ErrNotExist
		},
	}
	page = makePage()
	if err := f.patchMainPage1Locked(page); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || page[18] != 1 || page[19] != 1 {
		t.Fatalf("immutable+OpenWAL missing: calls=%d version=%d/%d", calls, page[18], page[19])
	}

	// immutable=1 with OpenWAL rejects an actually provided WAL.
	f = &cipherFile{
		immutable: true,
		walOpener: func(string) (WALFile, error) { return dummyWALFile{}, nil },
	}
	page = makePage()
	if err := f.patchMainPage1Locked(page); err == nil {
		t.Fatal("expected immutable error when OpenWAL exists")
	}
}

type dummyWALFile struct{}

func (dummyWALFile) ReadAt(p []byte, off int64) (int, error) { return 0, io.EOF }
func (dummyWALFile) Size() (int64, error)                    { return 0, nil }
func (dummyWALFile) Close() error                            { return nil }

func TestOpenWALFilenameWithoutMainRejected(t *testing.T) {
	t.Parallel()
	v := &cipherVFS{VFS: vfs.Find("")}
	flags := vfs.OPEN_WAL | vfs.OPEN_READWRITE | vfs.OPEN_CREATE
	if _, _, err := v.openWALFilename(nil, flags); err == nil {
		t.Fatal("expected openWALFilename without main database to fail")
	}
}
