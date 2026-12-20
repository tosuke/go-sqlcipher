package sqlcipher_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ncruces/go-sqlite3"
)

func benchmarkFixture(b *testing.B, dir, name string) string {
	b.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		b.Fatal(err)
	}
	dst := filepath.Join(dir, name)
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		b.Fatal(err)
	}
	return dst
}

func openBenchmarkDB(b *testing.B, dir, fixture, key string) *sqlite3.Conn {
	b.Helper()
	path := benchmarkFixture(b, dir, fixture)
	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": key,
	}))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	return db
}

func BenchmarkOpenAndFirstQuery(b *testing.B) {
	dir := b.TempDir()
	path := benchmarkFixture(b, dir, "v4.db")
	uri := fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "correct horse battery staple",
	})
	preflight, err := sqlite3.Open(uri)
	if err != nil {
		b.Fatal(err)
	}
	var count int64
	if err := queryOne(preflight, `SELECT count(*) FROM items`, &count); err != nil {
		b.Fatal(err)
	}
	if count != 200 {
		b.Fatalf("count = %d, want 200", count)
	}
	if err := preflight.Close(); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		db, err := sqlite3.Open(uri)
		if err != nil {
			b.Fatal(err)
		}
		count = 0
		if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
			b.Fatal(err)
		}
		if count != 200 {
			b.Fatalf("count = %d, want 200", count)
		}
		if err := db.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPointLookup(b *testing.B) {
	db := openBenchmarkDB(b, b.TempDir(), "v4.db", "correct horse battery staple")
	if err := db.Exec(`PRAGMA cache_size = 1`); err != nil {
		b.Fatal(err)
	}
	var length int64
	if err := queryOne(db, `SELECT length(data) FROM items WHERE id = 1`, &length); err != nil {
		b.Fatal(err)
	}
	if length != 109 {
		b.Fatalf("length = %d, want 109", length)
	}
	stmt, _, err := db.Prepare(`SELECT length(data) FROM items WHERE id = ?`)
	if err != nil {
		b.Fatal(err)
	}
	defer stmt.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		if err := stmt.Reset(); err != nil {
			b.Fatal(err)
		}
		if err := stmt.BindInt64(1, int64(i%200+1)); err != nil {
			b.Fatal(err)
		}
		if !stmt.Step() {
			b.Fatalf("step: %v", stmt.Err())
		}
		_ = stmt.ColumnInt64(0)
	}
}

func BenchmarkFullScan(b *testing.B) {
	db := openBenchmarkDB(b, b.TempDir(), "v4.db", "correct horse battery staple")
	if err := db.Exec(`PRAGMA cache_size = 1`); err != nil {
		b.Fatal(err)
	}
	var count, total int64
	if err := queryOne(db, `SELECT count(*), sum(length(data)) FROM items`, &count, &total); err != nil {
		b.Fatal(err)
	}
	if count != 200 || total != 200*109 {
		b.Fatalf("count=%d total=%d", count, total)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := queryOne(db, `SELECT count(*), sum(length(data)) FROM items`, &count, &total); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWALRead(b *testing.B) {
	dir := b.TempDir()
	path := benchmarkFixture(b, dir, "wal.db")
	benchmarkFixture(b, dir, "wal.db-wal")
	db, err := sqlite3.Open(fileURI(path, map[string]string{
		"vfs": "sqlcipher",
		"key": "wal-secret",
	}))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec(`PRAGMA cache_size = 1`); err != nil {
		b.Fatal(err)
	}
	var count, total int64
	if err := queryOne(db, `SELECT count(*), sum(length(body)) FROM items`, &count, &total); err != nil {
		b.Fatal(err)
	}
	if count != 504 || total != 104520 {
		b.Fatalf("count=%d total=%d, want 504/104520", count, total)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := queryOne(db, `SELECT sum(length(body)) FROM items`, &total); err != nil {
			b.Fatal(err)
		}
	}
}
