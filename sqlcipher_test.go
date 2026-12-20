package sqlcipher_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
	_ "github.com/ncruces/go-sqlite3/driver"
	"github.com/ncruces/go-sqlite3/util/vfsutil"
	"github.com/ncruces/go-sqlite3/vfs"

	"github.com/tosuke/go-sqlcipher"
)

func fixturePath(t *testing.T, name string) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func copyFixture(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(fixturePath(t, name))
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, name)
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatal(err)
	}
	// Match the canonical path SQLite passes to the VFS (symlinks on macOS,
	// short names on Windows).
	resolved, err := filepath.EvalSymlinks(dst)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func fileURI(path string, params map[string]string) string {
	u := "file:" + filepath.ToSlash(path)
	if len(params) == 0 {
		return u
	}
	var parts []string
	for k, v := range params {
		// SQLite's URI parser does not convert '+' to a space, unlike
		// net/url.QueryEscape, so escape spaces explicitly.
		escaped := strings.ReplaceAll(url.QueryEscape(v), "+", "%20")
		parts = append(parts, url.QueryEscape(k)+"="+escaped)
	}
	return u + "?" + strings.Join(parts, "&")
}

func registerVFS(t *testing.T, name string, v vfs.VFS) {
	t.Helper()
	vfs.Register(name, v)
	t.Cleanup(func() { vfs.Unregister(name) })
}

func queryOne(db *sqlite3.Conn, query string, dest ...any) error {
	stmt, _, err := db.Prepare(query)
	if err != nil {
		return err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return err
		}
		return io.EOF
	}
	vals := make([]any, len(dest))
	if err := stmt.Columns(vals...); err != nil {
		return err
	}
	for i, d := range dest {
		switch d := d.(type) {
		case *int:
			*d = int(vals[i].(int64))
		case *int64:
			*d = vals[i].(int64)
		case *string:
			*d = vals[i].(string)
		default:
			panic("unsupported destination type")
		}
	}
	return nil
}

func TestV4URIKey(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v4.db")
	uri := fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "correct horse battery staple",
	})

	db, err := sqlite3.Open(uri)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count, total int64
	if err := queryOne(db, `SELECT count(*), sum(length(data)) FROM items`, &count, &total); err != nil {
		t.Fatal(err)
	}
	if count != 200 || total != 200*109 {
		t.Fatalf("count=%d total=%d", count, total)
	}

	var name string
	if err := queryOne(db, `SELECT name FROM items WHERE name = 'item-0123'`, &name); err != nil {
		t.Fatal(err)
	}
	if name != "item-0123" {
		t.Fatalf("name=%q", name)
	}
}

func TestV4PRAGMAKey(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v4.db")
	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.Exec(`PRAGMA key = 'correct horse battery staple'`); err != nil {
		t.Fatal(err)
	}

	var name string
	if err := queryOne(db, `SELECT name FROM items WHERE id = 42`, &name); err != nil {
		t.Fatal(err)
	}
	if name != "item-0042" {
		t.Fatalf("name=%q", name)
	}

	var version int64
	if err := queryOne(db, `PRAGMA user_version`, &version); err != nil {
		t.Fatal(err)
	}
	if version != 42 {
		t.Fatalf("user_version = %d", version)
	}
}

func TestDatabaseSQL(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v4.db")
	dsn := fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "correct horse battery staple",
	})

	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	var count int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM items`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 200 {
		t.Fatalf("count = %d", count)
	}
}

func TestWrongKey(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v4.db")
	uri := fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "definitely-wrong",
	})

	db, err := sqlite3.Open(uri)
	if err == nil {
		defer db.Close()
		var count int
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("query with wrong key unexpectedly succeeded")
	}
	if !errors.Is(err, sqlite3.NOTADB) {
		t.Fatalf("expected NOTADB, got %v", err)
	}
}

func TestReadOnly(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v4.db")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	uri := fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "correct horse battery staple",
	})
	db, err := sqlite3.Open(uri)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Exec(`INSERT INTO items(name, data) VALUES ('new', x'00')`)
	db.Close()
	if err == nil {
		t.Fatal("expected write to fail")
	}
	if !errors.Is(err, sqlite3.READONLY) {
		t.Fatalf("expected READONLY, got %v", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("encrypted fixture was modified")
	}
}

func TestCompatibilityFixtures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		file   string
		params map[string]string
		query  string
		want   string
	}{
		{
			name: "v3 pragma",
			file: "v3.db",
			params: map[string]string{
				"vfs":                  "sqlcipher",
				"key":                  "legacy-secret",
				"cipher_compatibility": "3",
			},
			query: `SELECT count(*) || ':' || group_concat(body) FROM notes`,
			want:  "3:first,second,third",
		},
		{
			name: "v2 pragma",
			file: "v2.db",
			params: map[string]string{
				"vfs":                  "sqlcipher",
				"key":                  "legacy-secret",
				"cipher_compatibility": "2",
			},
			query: `SELECT CAST(count(*) AS TEXT) FROM notes`,
			want:  "3",
		},
		{
			name: "v1 pragma",
			file: "v1.db",
			params: map[string]string{
				"vfs":                  "sqlcipher",
				"key":                  "legacy-secret",
				"cipher_compatibility": "1",
			},
			query: `SELECT CAST(count(*) AS TEXT) FROM notes`,
			want:  "3",
		},
		{
			name: "raw hexkey",
			file: "raw.db",
			params: map[string]string{
				"vfs":    "sqlcipher",
				"hexkey": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			},
			query: `SELECT value FROM secrets`,
			want:  "raw-key-works",
		},
		{
			name: "plain header",
			file: "plain.db",
			params: map[string]string{
				"vfs":                          "sqlcipher",
				"key":                          "plain-secret",
				"cipher_plaintext_header_size": "16",
				"cipher_salt":                  "x'000102030405060708090a0b0c0d0e0f'",
			},
			query: `SELECT body FROM blurbs`,
			want:  "plain header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := fixturePath(t, tt.file)
			db, err := sqlite3.Open(fileURI(path, tt.params))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()

			var got string
			if err := queryOne(db, tt.query, &got); err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPRAGMAEmptyKeyRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "v4.db")

	t.Run("before read", func(t *testing.T) {
		db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := db.Exec(`PRAGMA key = ''`); err == nil {
			t.Fatal("expected empty PRAGMA key to fail before read")
		}
		if err := db.Exec(`PRAGMA key = 'correct horse battery staple'`); err != nil {
			t.Fatal(err)
		}
		var count int64
		if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
			t.Fatal(err)
		}
		if count != 200 {
			t.Fatalf("count = %d, want 200", count)
		}
	})

	t.Run("after read", func(t *testing.T) {
		db, err := sqlite3.Open(fileURI(path, map[string]string{
			"vfs": "sqlcipher",
			"key": "correct horse battery staple",
		}))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var count int64
		if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
			t.Fatal(err)
		}
		if err := db.Exec(`PRAGMA key = ''`); err == nil {
			t.Fatal("expected empty PRAGMA key to fail after read")
		}
		if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
			t.Fatal(err)
		}
		if count != 200 {
			t.Fatalf("count = %d, want 200", count)
		}
	})

	t.Run("config default", func(t *testing.T) {
		registerVFS(t, "sqlcipher_empty_key_config_test", sqlcipher.Wrap(vfs.Find(""), sqlcipher.Config{
			Key: "correct horse battery staple",
		}))
		db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher_empty_key_config_test"}))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := db.Exec(`PRAGMA key = ''`); err == nil {
			t.Fatal("expected empty PRAGMA key to fail with Config.Key")
		}
		var count int64
		if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
			t.Fatal(err)
		}
		if count != 200 {
			t.Fatalf("count = %d, want 200", count)
		}
	})
}

func TestPRAGMAKdfIterAlias(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "v3.db")

	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec(`PRAGMA key = 'legacy-secret'`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA cipher_page_size = 1024`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA cipher_hmac_algorithm = HMAC_SHA1`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA kdf_iter = 64000`); err != nil {
		t.Fatal(err)
	}
	var iter string
	if err := queryOne(db, `PRAGMA kdf_iter`, &iter); err != nil {
		t.Fatal(err)
	}
	if iter != "64000" {
		t.Fatalf("kdf_iter = %q, want 64000", iter)
	}
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM notes`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("count = %d, want 3", count)
	}
}

func TestOpenWALMultipleConnections(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	altDir := t.TempDir()
	altWAL := copyFixture(t, altDir, "wal.db-wal")

	registerVFS(t, "sqlcipher_openwal_multi_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			f, err := os.Open(altWAL)
			if err != nil {
				return nil, err
			}
			return testWALFile{File: f}, nil
		},
	}))

	const connections = 4
	var wg sync.WaitGroup
	for i := 0; i < connections; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			db, err := sqlite3.Open(fileURI(path, map[string]string{
				"vfs": "sqlcipher_openwal_multi_test",
				"key": "wal-secret",
			}))
			if err != nil {
				t.Errorf("open: %v", err)
				return
			}
			defer db.Close()
			if err := db.Exec(`PRAGMA busy_timeout = 5000`); err != nil {
				t.Errorf("busy_timeout: %v", err)
				return
			}
			for j := 0; j < 3; j++ {
				var count int64
				if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
					t.Errorf("query: %v", err)
					return
				}
				if count != 504 {
					t.Errorf("count = %d, want 504", count)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestModeOfRejected(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("permission bits differ on Windows")
	}
	dir := t.TempDir()
	mainPath := copyFixture(t, dir, "wal.db")
	walPath := copyFixture(t, dir, "wal.db-wal")
	ref := filepath.Join(dir, "reference")
	if err := os.WriteFile(ref, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ref, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{mainPath, walPath} {
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	db, err := sqlite3.Open(fileURI(mainPath, map[string]string{
		"vfs":    "sqlcipher",
		"key":    "wal-secret",
		"modeof": ref,
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected modeof to be rejected")
	}
	for _, path := range []string{mainPath, walPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s mode = %o, want 600", path, perm)
		}
	}
}

func TestPRAGMAPageSizeTypeAndValue(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "v3.db")

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs":                  "sqlcipher",
		"key":                  "legacy-secret",
		"cipher_compatibility": "3",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM notes`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("count = %d, want 3", count)
	}
	var pageSize int64
	if err := queryOne(db, `PRAGMA page_size`, &pageSize); err != nil {
		t.Fatal(err)
	}
	if pageSize != 1024 {
		t.Fatalf("PRAGMA page_size = %d, want 1024", pageSize)
	}
	var typ string
	var equal int64
	if err := queryOne(db, `SELECT typeof(page_size), page_size = 1024 FROM pragma_page_size`, &typ, &equal); err != nil {
		t.Fatal(err)
	}
	if typ != "integer" || equal != 1 {
		t.Fatalf("typeof(page_size)=%q, page_size=1024: %d", typ, equal)
	}
}

func TestInvalidCipherParamsRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "v4.db")

	invalid := []map[string]string{
		{"cipher_compatibility": "bogus"},
		{"cipher_compatibility": "99"},
		{"cipher_use_hmac": "flase"},
		{"cipher_salt": ""},
		{"cipher_page_size": "512"},
	}
	for _, extra := range invalid {
		params := map[string]string{
			"vfs": "sqlcipher",
			"key": "correct horse battery staple",
		}
		for k, v := range extra {
			params[k] = v
		}
		db, err := sqlite3.Open(fileURI(path, params))
		if err == nil {
			defer db.Close()
			var count int64
			err = queryOne(db, `SELECT count(*) FROM items`, &count)
		}
		if err == nil {
			t.Errorf("expected error for URI params %v", extra)
		}
	}

	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec(`PRAGMA key = 'correct horse battery staple'`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA cipher_compatibility = bogus`); err == nil {
		t.Fatal("expected invalid cipher_compatibility PRAGMA to fail")
	}
	if err := db.Exec(`PRAGMA cipher_use_hmac = flase`); err == nil {
		t.Fatal("expected invalid cipher_use_hmac PRAGMA to fail")
	}
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 200 {
		t.Fatalf("count = %d, want 200", count)
	}
}

func TestOpenWALMultipleConnectionsAbnormal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	altDir := t.TempDir()
	altWAL := copyFixture(t, altDir, "wal.db-wal")

	var mu sync.Mutex
	mode := "present"
	vanishCalls := 0
	openAlt := func() (sqlcipher.WALFile, error) {
		f, err := os.Open(altWAL)
		if err != nil {
			return nil, err
		}
		return testWALFile{File: f}, nil
	}
	registerVFS(t, "sqlcipher_openwal_multi_abnormal_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			mu.Lock()
			defer mu.Unlock()
			switch mode {
			case "present":
				return openAlt()
			case "vanish":
				vanishCalls++
				if vanishCalls == 1 {
					return openAlt()
				}
				return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
			default:
				return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
			}
		},
	}))

	openConn := func() (*sqlite3.Conn, error) {
		db, err := sqlite3.Open(fileURI(path, map[string]string{
			"vfs": "sqlcipher_openwal_multi_abnormal_test",
			"key": "wal-secret",
		}))
		if err != nil {
			return nil, err
		}
		if err := db.Exec(`PRAGMA busy_timeout = 5000`); err != nil {
			db.Close()
			return nil, err
		}
		return db, nil
	}

	dbB, err := openConn()
	if err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := queryOne(dbB, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("B count = %d, want 504", count)
	}

	// Connection A's existence check succeeds, but the actual open fails.
	mu.Lock()
	mode = "vanish"
	vanishCalls = 0
	mu.Unlock()
	dbA, err := openConn()
	if err == nil {
		err = queryOne(dbA, `SELECT count(*) FROM items`, &count)
		dbA.Close()
	}
	if err == nil {
		t.Fatal("expected connection A to fail after WAL disappearance")
	}
	if !errors.Is(err, sqlite3.IOERR_READ) {
		t.Fatalf("expected IOERR_READ for connection A, got %v", err)
	}

	// Keeping B open while A failed/closed must not disturb B.
	mu.Lock()
	mode = "present"
	mu.Unlock()
	if err := queryOne(dbB, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("B count = %d, want 504", count)
	}
	if err := dbB.Close(); err != nil {
		t.Fatal(err)
	}

	// A connection closing after an existence check must not leave a stale
	// confirmation for other connections using the same path.
	dbB2, err := openConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := queryOne(dbB2, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("B2 count = %d, want 504", count)
	}
	dbA2, err := openConn()
	if err != nil {
		t.Fatal(err)
	}
	if exists, err := vfs.Find("sqlcipher_openwal_multi_abnormal_test").Access(path+"-wal", vfs.ACCESS_EXISTS); err != nil || !exists {
		dbA2.Close()
		t.Fatalf("Access = (%v, %v), want (true, nil)", exists, err)
	}
	if err := dbA2.Close(); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(dbB2, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("B2 count after A2 close = %d, want 504", count)
	}
	if err := dbB2.Close(); err != nil {
		t.Fatal(err)
	}

	// Opening C after the WAL is gone must not return stale WAL data and must
	// not fail due to A2's unconsumed existence check.
	mu.Lock()
	mode = "missing"
	mu.Unlock()
	dbC, err := openConn()
	if err == nil {
		defer dbC.Close()
		err = queryOne(dbC, `SELECT count(*) FROM items`, &count)
	}
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("C count = %d, want 2", count)
	}
}

func TestOpenWALConfirmationSurvivesOtherClose(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	altDir := t.TempDir()
	altWAL := copyFixture(t, altDir, "wal.db-wal")

	var mu sync.Mutex
	phase := "normal"
	calls := 0
	openStarted := make(chan struct{})
	releaseOpen := make(chan struct{})
	var openStartedOnce sync.Once

	registerVFS(t, "sqlcipher_openwal_other_close_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			mu.Lock()
			mode := phase
			if mode != "race" {
				mu.Unlock()
				f, err := os.Open(altWAL)
				if err != nil {
					return nil, err
				}
				return testWALFile{File: f}, nil
			}
			calls++
			call := calls
			mu.Unlock()

			if call == 1 {
				f, err := os.Open(altWAL)
				if err != nil {
					return nil, err
				}
				return testWALFile{File: f}, nil
			}
			if call == 2 {
				// Pause A's actual WAL open while another connection observes
				// that the WAL has disappeared.
				openStartedOnce.Do(func() { close(openStarted) })
				<-releaseOpen
			}
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
		},
	}))

	uri := fileURI(path, map[string]string{
		"vfs": "sqlcipher_openwal_other_close_test",
		"key": "wal-secret",
	})
	dbA, err := sqlite3.Open(uri)
	if err != nil {
		t.Fatal(err)
	}
	defer dbA.Close()
	dbB, err := sqlite3.Open(uri)
	if err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	phase = "race"
	calls = 0
	mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		var count int64
		errCh <- queryOne(dbA, `SELECT count(*) FROM items`, &count)
	}()

	select {
	case <-openStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for WAL open")
	}
	// While A's WAL open is in progress, B observes the WAL as missing and
	// reads the main database. This must not mask A's later open failure.
	var bCount int64
	if err := queryOne(dbB, `SELECT count(*) FROM items`, &bCount); err != nil {
		t.Fatal(err)
	}
	if bCount != 2 {
		t.Fatalf("B count = %d, want 2", bCount)
	}
	if err := dbB.Close(); err != nil {
		t.Fatal(err)
	}
	close(releaseOpen)

	err = <-errCh
	if err == nil {
		t.Fatal("expected IOERR_READ after WAL disappearance")
	}
	if !errors.Is(err, sqlite3.IOERR_READ) {
		t.Fatalf("expected IOERR_READ, got %v", err)
	}
}

func TestOpenWALConfirmationNotPropagated(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal_checkpointed.db")
	uri := fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	})

	dbA, err := sqlite3.Open(uri)
	if err != nil {
		t.Fatal(err)
	}
	defer dbA.Close()

	walPath := path + "-wal"
	if err := os.WriteFile(walPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dbB, err := sqlite3.Open(uri)
	if err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := queryOne(dbB, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("B count = %d, want 2", count)
	}
	if err := dbB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(walPath); err != nil {
		t.Fatal(err)
	}

	// B checked the WAL while it existed, but A has not checked it yet. A's
	// first query must observe that the WAL is now gone rather than inherit
	// B's confirmation and fail.
	count = 0
	if err := queryOne(dbA, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("A count = %d, want 2", count)
	}
}

func TestURIAndPRAGMATextKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "v4.db")

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs":     "sqlcipher",
		"textkey": "correct horse battery staple",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 200 {
		t.Fatalf("textkey URI count = %d, want 200", count)
	}

	db2, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if err := db2.Exec(`PRAGMA textkey = 'correct horse battery staple'`); err != nil {
		t.Fatal(err)
	}
	count = 0
	if err := queryOne(db2, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 200 {
		t.Fatalf("textkey PRAGMA count = %d, want 200", count)
	}
}

func TestPRAGMACipherSalt(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "v4.db")

	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var before string
	if err := queryOne(db, `PRAGMA cipher_salt`, &before); err != nil {
		t.Fatal(err)
	}
	if len(before) != 32 {
		t.Fatalf("cipher_salt before read = %q, want 32 hex chars", before)
	}
	if err := db.Exec(`PRAGMA key = 'correct horse battery staple'`); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := queryOne(db, `PRAGMA cipher_salt`, &after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("cipher_salt changed: before=%q after=%q", before, after)
	}

	plainPath := copyFixture(t, dir, "plain.db")
	db2, err := sqlite3.Open(fileURI(plainPath, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	const saltHex = "000102030405060708090a0b0c0d0e0f"
	if err := db2.Exec(`PRAGMA key = 'plain-secret'`); err != nil {
		t.Fatal(err)
	}
	if err := db2.Exec(`PRAGMA cipher_plaintext_header_size = 16`); err != nil {
		t.Fatal(err)
	}
	if err := db2.Exec(`PRAGMA cipher_salt = "x'` + saltHex + `'"`); err != nil {
		t.Fatal(err)
	}
	var salt string
	if err := queryOne(db2, `PRAGMA cipher_salt`, &salt); err != nil {
		t.Fatal(err)
	}
	if salt != saltHex {
		t.Fatalf("explicit cipher_salt = %q, want %q", salt, saltHex)
	}
	var body string
	if err := queryOne(db2, `SELECT body FROM blurbs`, &body); err != nil {
		t.Fatal(err)
	}
	if body != "plain header" {
		t.Fatalf("body = %q", body)
	}
	salt = ""
	if err := queryOne(db2, `PRAGMA cipher_salt`, &salt); err != nil {
		t.Fatal(err)
	}
	if salt != saltHex {
		t.Fatalf("cipher_salt after read = %q, want %q", salt, saltHex)
	}
}

func TestPlaintextHeaderRequiresSalt(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "plain.db")

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs":                          "sqlcipher",
		"key":                          "plain-secret",
		"cipher_plaintext_header_size": "16",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var salt string
	if err := queryOne(db, `PRAGMA cipher_salt`, &salt); err == nil {
		t.Fatalf("expected cipher_salt getter to fail without explicit salt, got %q", salt)
	}
	var body string
	err = queryOne(db, `SELECT body FROM blurbs`, &body)
	if err == nil {
		t.Fatal("expected query to fail without explicit salt")
	}
	if !errors.Is(err, sqlite3.CANTOPEN) {
		t.Fatalf("expected CANTOPEN, got %v", err)
	}
	if err := db.Exec(`PRAGMA cipher_salt = "x'000102030405060708090a0b0c0d0e0f'"`); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(db, `SELECT body FROM blurbs`, &body); err != nil {
		t.Fatal(err)
	}
	if body != "plain header" {
		t.Fatalf("body = %q, want plain header", body)
	}
}

func TestInvalidPRAGMAKeepsConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "v4.db")

	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec(`PRAGMA key = 'correct horse battery staple'`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA cipher_page_size = 4096`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA cipher_kdf_iter = 256000`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA cipher_use_hmac = 1`); err != nil {
		t.Fatal(err)
	}

	invalid := []string{
		`PRAGMA cipher_compatibility = 99`,
		`PRAGMA cipher_compatibility = bogus`,
		`PRAGMA cipher_use_hmac = flase`,
		`PRAGMA cipher_page_size = 1000`,
		`PRAGMA cipher_kdf_iter = -1`,
	}
	for _, pragma := range invalid {
		if err := db.Exec(pragma); err == nil {
			t.Errorf("%s: expected error", pragma)
		}
	}

	var pageSize, kdfIter, useHMAC, plainHeader string
	if err := queryOne(db, `PRAGMA cipher_page_size`, &pageSize); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(db, `PRAGMA cipher_kdf_iter`, &kdfIter); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(db, `PRAGMA cipher_use_hmac`, &useHMAC); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(db, `PRAGMA cipher_plaintext_header_size`, &plainHeader); err != nil {
		t.Fatal(err)
	}
	if pageSize != "4096" || kdfIter != "256000" || useHMAC != "1" || plainHeader != "0" {
		t.Fatalf("config changed after invalid PRAGMA: page=%s iter=%s hmac=%s header=%s",
			pageSize, kdfIter, useHMAC, plainHeader)
	}
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 200 {
		t.Fatalf("count = %d, want 200", count)
	}
}

func TestPragmaParamsAndKeyOrder(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v3.db")
	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// PRAGMAs may be issued in either order before the first page read.
	if err := db.Exec(`PRAGMA cipher_compatibility = 3`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA key = 'legacy-secret'`); err != nil {
		t.Fatal(err)
	}

	var count int
	if err := queryOne(db, `SELECT count(*) FROM notes`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("count = %d", count)
	}

	var pageSizeStr, kdfIterStr, useHMACStr string
	var hmacAlgo, kdfAlgo string
	if err := queryOne(db, `PRAGMA cipher_page_size`, &pageSizeStr); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(db, `PRAGMA cipher_kdf_iter`, &kdfIterStr); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(db, `PRAGMA cipher_use_hmac`, &useHMACStr); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(db, `PRAGMA cipher_hmac_algorithm`, &hmacAlgo); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(db, `PRAGMA cipher_kdf_algorithm`, &kdfAlgo); err != nil {
		t.Fatal(err)
	}
	pageSize, _ := strconv.Atoi(pageSizeStr)
	kdfIter, _ := strconv.Atoi(kdfIterStr)
	useHMAC, _ := strconv.Atoi(useHMACStr)
	if pageSize != 1024 || kdfIter != 64000 || useHMAC != 1 ||
		hmacAlgo != sqlcipher.HMACAlgoSHA1 || kdfAlgo != sqlcipher.KDFAlgoSHA1 {
		t.Fatalf("unexpected params: page=%d iter=%d hmac=%d %s %s",
			pageSize, kdfIter, useHMAC, hmacAlgo, kdfAlgo)
	}
}

func TestPRAGMAKeyRawSpec(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "raw.db")
	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.Exec(`PRAGMA key = "x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'"`); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := queryOne(db, `SELECT value FROM secrets`, &got); err != nil {
		t.Fatal(err)
	}
	if got != "raw-key-works" {
		t.Fatalf("got %q", got)
	}
}

func TestPRAGMAsPlainHeader(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "plain.db")
	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.Exec(`PRAGMA key = 'plain-secret'`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA cipher_plaintext_header_size = 16`); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`PRAGMA cipher_salt = "x'000102030405060708090a0b0c0d0e0f'"`); err != nil {
		t.Fatal(err)
	}

	var got string
	if err := queryOne(db, `SELECT body FROM blurbs`, &got); err != nil {
		t.Fatal(err)
	}
	if got != "plain header" {
		t.Fatalf("got %q", got)
	}
}

func TestWALSnapshot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	walPath := copyFixture(t, dir, "wal.db-wal")
	beforeMain, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	beforeWAL, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("count = %d, want 504", count)
	}

	var length int64
	var prefix string
	if err := queryOne(db, `SELECT length(body), substr(body, 1, 9) FROM items WHERE id = 504`, &length, &prefix); err != nil {
		t.Fatal(err)
	}
	if length != 209 || prefix != "wal-0500-" {
		t.Fatalf("last row: length=%d prefix=%q", length, prefix)
	}

	var integrity string
	if err := queryOne(db, `PRAGMA integrity_check`, &integrity); err != nil {
		t.Fatal(err)
	}
	if integrity != "ok" {
		t.Fatalf("integrity_check = %q", integrity)
	}

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	afterMain, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	afterWAL, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeMain, afterMain) || !bytes.Equal(beforeWAL, afterWAL) {
		t.Fatal("WAL snapshot files were modified")
	}
}

func TestWALPRAGMAKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.Exec(`PRAGMA key = 'wal-secret'`); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("count = %d, want 504", count)
	}
}

func TestWALInvalidTailIgnored(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	walPath := copyFixture(t, dir, "wal.db-wal")

	data, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt the final frame's payload. Its checksum no longer validates, so
	// the entire final transaction must be treated as uncommitted.
	data[len(data)-1] ^= 0xff
	if err := os.WriteFile(walPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 4 {
		t.Fatalf("count = %d, want 4 (writes after last valid commit must be ignored)", count)
	}

	var integrity string
	if err := queryOne(db, `PRAGMA integrity_check`, &integrity); err != nil {
		t.Fatal(err)
	}
	if integrity != "ok" {
		t.Fatalf("integrity_check = %q", integrity)
	}
}

func testWALChecksum(data []byte, initial [2]uint32, bigEndWords bool) [2]uint32 {
	s1, s2 := initial[0], initial[1]
	for len(data) >= 8 {
		var a, b uint32
		if bigEndWords {
			a = binary.BigEndian.Uint32(data[0:4])
			b = binary.BigEndian.Uint32(data[4:8])
		} else {
			a = binary.LittleEndian.Uint32(data[0:4])
			b = binary.LittleEndian.Uint32(data[4:8])
		}
		s1 += a + s2
		s2 += b + s1
		data = data[8:]
	}
	return [2]uint32{s1, s2}
}

func TestWALPageHMACFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	walPath := copyFixture(t, dir, "wal.db-wal")
	data, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 32 {
		t.Fatal("WAL too short")
	}
	magic := binary.BigEndian.Uint32(data[0:4])
	pageSize := int(binary.BigEndian.Uint32(data[8:12]))
	frameSize := 24 + pageSize
	frameCount := (len(data) - 32) / frameSize

	// Find the last frame for page 2 (the table root). Corrupt its payload
	// but recompute all WAL checksums so SQLite's WAL recovery accepts it and
	// the failure is detected by SQLCipher's page HMAC check.
	corruptFrame := -1
	for i := 0; i < frameCount; i++ {
		off := 32 + i*frameSize
		if binary.BigEndian.Uint32(data[off:off+4]) == 2 {
			corruptFrame = i
		}
	}
	if corruptFrame < 0 {
		t.Fatal("no frame for page 2")
	}
	off := 32 + corruptFrame*frameSize
	data[off+24+100] ^= 0xff

	bigEndWords := magic&1 != 0
	sum := testWALChecksum(data[:24], [2]uint32{}, bigEndWords)
	for i := 0; i < frameCount; i++ {
		off := 32 + i*frameSize
		fh := data[off : off+24]
		sum = testWALChecksum(fh[:8], sum, bigEndWords)
		sum = testWALChecksum(data[off+24:off+frameSize], sum, bigEndWords)
		binary.BigEndian.PutUint32(fh[16:20], sum[0])
		binary.BigEndian.PutUint32(fh[20:24], sum[1])
	}
	if err := os.WriteFile(walPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected WAL page HMAC failure")
	}
	if !errors.Is(err, sqlite3.CORRUPT) {
		t.Fatalf("expected CORRUPT, got %v", err)
	}
}

func TestWALEmptyFileFallback(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	if err := os.WriteFile(path+"-wal", nil, 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}
	var integrity string
	if err := queryOne(db, `PRAGMA integrity_check`, &integrity); err != nil {
		t.Fatal(err)
	}
	if integrity != "ok" {
		t.Fatalf("integrity_check = %q", integrity)
	}
}

func TestWALCompatV3(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal_v3.db")
	copyFixture(t, dir, "wal_v3.db-wal")

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs":                  "sqlcipher",
		"key":                  "legacy-secret",
		"cipher_compatibility": "3",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM notes`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 102 {
		t.Fatalf("count = %d, want 102", count)
	}
	var length int64
	var prefix string
	if err := queryOne(db, `SELECT length(body), substr(body, 1, 9) FROM notes WHERE id = 102`, &length, &prefix); err != nil {
		t.Fatal(err)
	}
	if length != 209 || prefix != "wal-0100-" {
		t.Fatalf("last row: length=%d prefix=%q", length, prefix)
	}
	var integrity string
	if err := queryOne(db, `PRAGMA integrity_check`, &integrity); err != nil {
		t.Fatal(err)
	}
	if integrity != "ok" {
		t.Fatalf("integrity_check = %q", integrity)
	}
}

func TestWALCompatV3AfterConnect(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal_v3.db")
	copyFixture(t, dir, "wal_v3.db-wal")

	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec(`PRAGMA key = 'legacy-secret'`); err != nil {
		t.Fatal(err)
	}

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM notes`, &count); err == nil {
		t.Fatal("expected first query with default parameters to fail")
	}
	if err := db.Exec(`PRAGMA cipher_compatibility = 3`); err != nil {
		t.Fatal(err)
	}
	if err := queryOne(db, `SELECT count(*) FROM notes`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 102 {
		t.Fatalf("count = %d, want 102", count)
	}
	var integrity string
	if err := queryOne(db, `PRAGMA integrity_check`, &integrity); err != nil {
		t.Fatal(err)
	}
	if integrity != "ok" {
		t.Fatalf("integrity_check = %q", integrity)
	}
}

func TestWALCorruptMainPage1OpenWAL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	altDir := t.TempDir()
	altWAL := copyFixture(t, altDir, "wal.db-wal")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[512] ^= 0xff // corrupt main-database page 1 ciphertext
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var openerCalled bool
	registerVFS(t, "sqlcipher_corrupt_openwal_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			openerCalled = true
			f, err := os.Open(altWAL)
			if err != nil {
				return nil, err
			}
			return testWALFile{File: f}, nil
		},
	}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_corrupt_openwal_test",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("count = %d, want 504", count)
	}
	if !openerCalled {
		t.Fatal("OpenWAL was not called")
	}
}

func TestWALCheckpointedFallback(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal_checkpointed.db")

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}

	var integrity string
	if err := queryOne(db, `PRAGMA integrity_check`, &integrity); err != nil {
		t.Fatal(err)
	}
	if integrity != "ok" {
		t.Fatalf("integrity_check = %q", integrity)
	}
}

type customVFSNoOpen struct {
	vfs.VFS
}

func (c *customVFSNoOpen) Open(name string, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	return nil, flags, sqlite3.CANTOPEN
}

func (c *customVFSNoOpen) OpenFilename(name *vfs.Filename, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	return vfsutil.WrapOpenFilename(c.VFS, name, flags)
}

type immutableFile struct {
	vfs.File
}

func (f immutableFile) DeviceCharacteristics() vfs.DeviceCharacteristic {
	return f.File.DeviceCharacteristics() | vfs.IOCAP_IMMUTABLE
}

type immutableVFS struct {
	vfs.VFS
}

func (c immutableVFS) OpenFilename(name *vfs.Filename, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	file, outFlags, err := vfsutil.WrapOpenFilename(c.VFS, name, flags)
	if err != nil {
		return file, outFlags, err
	}
	return immutableFile{File: file}, outFlags, nil
}

type customVFSRejectWAL struct {
	vfs.VFS
}

func (c *customVFSRejectWAL) Open(name string, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	return nil, flags, sqlite3.CANTOPEN
}

func (c *customVFSRejectWAL) OpenFilename(name *vfs.Filename, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	if flags&vfs.OPEN_WAL != 0 {
		return nil, flags, sqlite3.CANTOPEN
	}
	return vfsutil.WrapOpenFilename(c.VFS, name, flags)
}

type testWALFile struct {
	*os.File
}

func (f testWALFile) Size() (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func TestWALUnreadable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	var openerCalled bool
	registerVFS(t, "sqlcipher_wal_perm_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			openerCalled = true
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
		},
	}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_wal_perm_test",
		"key": "wal-secret",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected an error when the WAL file cannot be read")
	}
	if !openerCalled {
		t.Fatal("OpenWAL was not called")
	}
}

func TestWALMissingFromOpener(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")

	registerVFS(t, "sqlcipher_wal_missing_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
		},
	}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_wal_missing_test",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2 from main database", count)
	}
}

func TestCustomVFSWALViaOpenFilename(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	registerVFS(t, "sqlcipher_custom_no_open_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_custom_no_open_test",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("count = %d, want 504", count)
	}
}

func TestCustomVFSRejectWALNoHostFallback(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	registerVFS(t, "sqlcipher_custom_reject_wal_test", sqlcipher.Wrap(&customVFSRejectWAL{VFS: vfs.Find("")}, sqlcipher.Config{}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_custom_reject_wal_test",
		"key": "wal-secret",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected an error instead of falling back to the host filesystem")
	}
}

func TestCustomVFSOpenWAL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	registerVFS(t, "sqlcipher_custom_opener_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			return testWALFile{File: f}, nil
		},
	}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_custom_opener_test",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("count = %d, want 504", count)
	}
}

func TestDeleteProtectsWAL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(mainPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	walPath := mainPath + "-wal"
	walData, err := os.ReadFile(fixturePath(t, "wal.db-wal"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(walPath, walData, 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(mainPath, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM sqlite_master`, &count); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	after, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("WAL file was removed: %v", err)
	}
	if !bytes.Equal(walData, after) {
		t.Fatal("WAL file was modified")
	}

	// Ordinary temporary files can still be deleted through the VFS.
	tempPath := filepath.Join(dir, "temp-journal")
	if err := os.WriteFile(tempPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := vfs.Find("sqlcipher").Delete(tempPath, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tempPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("temporary file still exists: %v", err)
	}
}

func TestWALDefaultOSRejectsSymlink(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink privilege behavior differs on Windows")
	}
	dir := t.TempDir()
	mainPath := copyFixture(t, dir, "wal.db")
	targetDir := t.TempDir()
	targetWAL := copyFixture(t, targetDir, "wal.db-wal")
	if err := os.Symlink(targetWAL, mainPath+"-wal"); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(mainPath, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected a symlinked WAL file to be rejected")
	}
}

func TestImmutableDeviceCharacteristicWithWALRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	registerVFS(t, "sqlcipher_immutable_device_test", sqlcipher.Wrap(immutableVFS{VFS: vfs.Find("")}, sqlcipher.Config{}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_immutable_device_test",
		"key": "wal-secret",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected IOCAP_IMMUTABLE with a WAL file to fail")
	}
	if !errors.Is(err, sqlite3.CANTOPEN) {
		t.Fatalf("expected CANTOPEN, got %v", err)
	}
}

func TestOpenWALMissingKeepsRollbackMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "v4.db")

	registerVFS(t, "sqlcipher_openwal_missing_rollback_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
		},
	}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_openwal_missing_rollback_test",
		"key": "correct horse battery staple",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 200 {
		t.Fatalf("count = %d, want 200", count)
	}
	var mode string
	if err := queryOne(db, `PRAGMA journal_mode`, &mode); err != nil {
		t.Fatal(err)
	}
	if strings.ToLower(mode) != "delete" {
		t.Fatalf("journal_mode = %q, want delete", mode)
	}
	if _, err := os.Stat(path + "-shm"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected SHM file: %v", err)
	}
}

func TestOpenWALDisappearsAfterAccess(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	altDir := t.TempDir()
	altWAL := copyFixture(t, altDir, "wal.db-wal")

	calls := 0
	registerVFS(t, "sqlcipher_openwal_disappears_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			calls++
			if calls > 1 {
				return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
			}
			f, err := os.Open(altWAL)
			if err != nil {
				return nil, err
			}
			return testWALFile{File: f}, nil
		},
	}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_openwal_disappears_test",
		"key": "wal-secret",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected WAL disappearance after existence check to fail")
	}
	if !errors.Is(err, sqlite3.IOERR_READ) {
		t.Fatalf("expected IOERR_READ, got %v", err)
	}
}

func TestWALPageSizeMismatchError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs":              "sqlcipher",
		"key":              "wal-secret",
		"cipher_page_size": "1024",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected WAL page size mismatch to fail")
	}
	if !errors.Is(err, sqlite3.CORRUPT) {
		t.Fatalf("expected CORRUPT, got %v", err)
	}
}

func TestOpenWALWithoutMainRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	walPath := filepath.Join(dir, "orphan.db-wal")
	f, _, err := vfs.Find("sqlcipher").Open(walPath, vfs.OPEN_WAL|vfs.OPEN_READWRITE|vfs.OPEN_CREATE)
	if err == nil {
		if f != nil {
			f.Close()
		}
		t.Fatal("expected WAL open without SQLCipher main database to fail")
	}
	if _, statErr := os.Stat(walPath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("WAL path was created: %v", statErr)
	}
}

func TestWALOnlyFromOpenWAL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	// Keep the WAL outside the main database directory so the base VFS sees
	// no host-side -wal file; only Config.OpenWAL can provide it.
	altDir := t.TempDir()
	altWAL := copyFixture(t, altDir, "wal.db-wal")

	var openerCalled bool
	registerVFS(t, "sqlcipher_openwal_only_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			openerCalled = true
			f, err := os.Open(altWAL)
			if err != nil {
				return nil, err
			}
			return testWALFile{File: f}, nil
		},
	}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_openwal_only_test",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("count = %d, want 504", count)
	}
	if !openerCalled {
		t.Fatal("OpenWAL was not called")
	}
}

func TestImmutableWithWALRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs":       "sqlcipher",
		"key":       "wal-secret",
		"immutable": "1",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected immutable=1 with a WAL file to fail")
	}
	if !errors.Is(err, sqlite3.CANTOPEN) {
		t.Fatalf("expected CANTOPEN, got %v", err)
	}
}

func TestImmutableCheckpointed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal_checkpointed.db")

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs":       "sqlcipher",
		"key":       "wal-secret",
		"immutable": "1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}
}

func TestWALDefaultOSOpenError(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink loop behavior differs on Windows")
	}
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	walPath := path + "-wal"
	if err := os.Symlink(filepath.Base(walPath), walPath); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected an error for an unreadable WAL path")
	}
}

type limitedWALFile struct {
	testWALFile
	limit int64
}

func (f limitedWALFile) ReadAt(p []byte, off int64) (int, error) {
	if off >= f.limit {
		return 0, io.EOF
	}
	if int64(len(p)) > f.limit-off {
		p = p[:f.limit-off]
	}
	return f.testWALFile.ReadAt(p, off)
}

func TestWALShortReadIsError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		limit int64
	}{
		{name: "header", limit: 16},
		{name: "frame", limit: 60000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := copyFixture(t, dir, "wal.db")
			copyFixture(t, dir, "wal.db-wal")

			limit := tc.limit
			registerVFS(t, "sqlcipher_wal_short_"+tc.name, sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
				OpenWAL: func(path string) (sqlcipher.WALFile, error) {
					f, err := os.Open(path)
					if err != nil {
						return nil, err
					}
					return limitedWALFile{
						testWALFile: testWALFile{File: f},
						limit:       limit,
					}, nil
				},
			}))

			db, err := sqlite3.Open(fileURI(path, map[string]string{
				"vfs": "sqlcipher_wal_short_" + tc.name,
				"key": "wal-secret",
			}))
			if err == nil {
				defer db.Close()
				var count int64
				err = queryOne(db, `SELECT count(*) FROM items`, &count)
			}
			if err == nil {
				t.Fatal("expected error for unexpected short WAL read")
			}
			if !errors.Is(err, sqlite3.IOERR_READ) {
				t.Fatalf("expected IOERR_READ, got %v", err)
			}
		})
	}
}

type failPageWALFile struct {
	testWALFile
}

func (f failPageWALFile) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 4096 {
		return 0, io.EOF
	}
	return f.testWALFile.ReadAt(p, off)
}

func TestWALPageReadShortIsError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	registerVFS(t, "sqlcipher_wal_page_short_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			return failPageWALFile{testWALFile: testWALFile{File: f}}, nil
		},
	}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_wal_page_short_test",
		"key": "wal-secret",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT count(*) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected error for short WAL page read")
	}
	if !errors.Is(err, sqlite3.IOERR_READ) {
		t.Fatalf("expected IOERR_READ, got %v", err)
	}
}

func TestWALTruncatedMidFrame(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	walPath := copyFixture(t, dir, "wal.db-wal")
	data, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(walPath, data[:len(data)/2], 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 4 {
		t.Fatalf("count = %d, want 4", count)
	}
	var integrity string
	if err := queryOne(db, `PRAGMA integrity_check`, &integrity); err != nil {
		t.Fatal(err)
	}
	if integrity != "ok" {
		t.Fatalf("integrity_check = %q", integrity)
	}
}

func TestConfigKeyOverrides(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v4.db")

	registerVFS(t, "sqlcipher_config_key_pragma", sqlcipher.Wrap(vfs.Find(""), sqlcipher.Config{
		Key: "wrong-default-key",
	}))
	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher_config_key_pragma"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec(`PRAGMA key = 'correct horse battery staple'`); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 200 {
		t.Fatalf("count = %d, want 200", count)
	}

	registerVFS(t, "sqlcipher_config_key_uri", sqlcipher.Wrap(vfs.Find(""), sqlcipher.Config{
		Key: "wrong-default-key",
	}))
	db2, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher_config_key_uri",
		"key": "correct horse battery staple",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if err := queryOne(db2, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 200 {
		t.Fatalf("count = %d, want 200", count)
	}
}

func TestPRAGMAFrozenAfterRead(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v4.db")
	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "correct horse battery staple",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}

	pragmas := []string{
		`PRAGMA key = 'other'`,
		`PRAGMA hexkey = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'`,
		`PRAGMA textkey = 'other'`,
		`PRAGMA cipher_salt = "x'000102030405060708090a0b0c0d0e0f'"`,
		`PRAGMA cipher_compatibility = 3`,
		`PRAGMA cipher_page_size = 1024`,
		`PRAGMA cipher_kdf_iter = 64000`,
		`PRAGMA cipher_use_hmac = 0`,
		`PRAGMA cipher_hmac_algorithm = HMAC_SHA1`,
		`PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1`,
		`PRAGMA cipher_plaintext_header_size = 16`,
	}
	for _, pragma := range pragmas {
		if err := db.Exec(pragma); err == nil {
			t.Errorf("%s: expected error after database read", pragma)
		}
	}

	var pageSize string
	if err := queryOne(db, `PRAGMA cipher_page_size`, &pageSize); err != nil {
		t.Fatal(err)
	}
	if pageSize != "4096" {
		t.Fatalf("cipher_page_size = %q, want 4096", pageSize)
	}
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 200 {
		t.Fatalf("count = %d, want 200", count)
	}
}

func TestPRAGMAFrozenAfterWALRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")

	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec(`PRAGMA key = 'wal-secret'`); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("count = %d, want 504", count)
	}
	if err := db.Exec(`PRAGMA key = 'other'`); err == nil {
		t.Fatal("expected key change after WAL read to fail")
	}
	if err := db.Exec(`PRAGMA cipher_page_size = 512`); err == nil {
		t.Fatal("expected cipher_page_size change after WAL read to fail")
	}
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("count = %d, want 504", count)
	}
}

func TestWALRecoversCorruptMainPage1(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "wal.db")
	copyFixture(t, dir, "wal.db-wal")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[512] ^= 0xff // corrupt main-database page 1 ciphertext
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int64
	if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 504 {
		t.Fatalf("count = %d, want 504", count)
	}
}

func TestPageCorruptionError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := copyFixture(t, dir, "v4.db")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt page 2 ciphertext (page size is 4096 bytes).
	data[4096+200] ^= 0xff
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "correct horse battery staple",
	}))
	if err == nil {
		defer db.Close()
		var count int64
		err = queryOne(db, `SELECT sum(length(data)) FROM items`, &count)
	}
	if err == nil {
		t.Fatal("expected corruption error")
	}
	if !errors.Is(err, sqlite3.CORRUPT) {
		t.Fatalf("expected CORRUPT, got %v", err)
	}
}

func TestConfigKeyMultipleConnections(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v4.db")
	registerVFS(t, "sqlcipher_config_key_multi_test", sqlcipher.Wrap(vfs.Find(""), sqlcipher.Config{
		Key: "correct horse battery staple",
	}))
	uri := fileURI(path, map[string]string{"vfs": "sqlcipher_config_key_multi_test"})
	open := func() *sqlite3.Conn {
		t.Helper()
		db, err := sqlite3.Open(uri)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	check := func(db *sqlite3.Conn) {
		t.Helper()
		var count int64
		if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
			t.Fatal(err)
		}
		if count != 200 {
			t.Fatalf("count = %d, want 200", count)
		}
	}

	// Closing a connection that has already used the key must not affect an
	// existing connection that has not yet derived its own key.
	db1 := open()
	check(db1)
	db2 := open()
	if err := db1.Close(); err != nil {
		t.Fatal(err)
	}
	check(db2)
	if err := db2.Close(); err != nil {
		t.Fatal(err)
	}

	// Closing a connection before first use must not affect another existing
	// connection, and the Config.Key itself must remain intact for new ones.
	db3 := open()
	db4 := open()
	if err := db3.Close(); err != nil {
		t.Fatal(err)
	}
	check(db4)
	if err := db4.Close(); err != nil {
		t.Fatal(err)
	}
	db5 := open()
	check(db5)
	if err := db5.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCustomVFSConfig(t *testing.T) {
	t.Parallel()
	path := fixturePath(t, "v3.db")
	registerVFS(t, "sqlcipher_v3_test", sqlcipher.Wrap(vfs.Find(""), sqlcipher.Config{
		Compatibility: 3,
		Key:           "legacy-secret",
	}))

	db, err := sqlite3.Open(fileURI(path, map[string]string{"vfs": "sqlcipher_v3_test"}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var count int
	if err := queryOne(db, `SELECT count(*) FROM notes`, &count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("count = %d", count)
	}
}
