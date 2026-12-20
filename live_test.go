package sqlcipher_test

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/vfs"

	"github.com/tosuke/go-sqlcipher"
)

type liveCLI struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr bytes.Buffer
}

func startLiveCLI(t *testing.T, dbPath string) *liveCLI {
	t.Helper()
	cli := os.Getenv("SQLCIPHER_TEST_CLI")
	if cli == "" {
		t.Skip("SQLCIPHER_TEST_CLI is not set")
	}
	cmd := exec.Command(cli, dbPath)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	c := &liveCLI{t: t, cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout)}
	cmd.Stderr = &c.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("SQLCipher CLI stderr:\n%s", c.stderr.String())
		}
	})
	return c
}

func (c *liveCLI) exec(sql string) string {
	c.t.Helper()
	if _, err := io.WriteString(c.stdin, sql+"\n.print READY\n"); err != nil {
		c.t.Fatal(err)
	}
	type lineResult struct {
		line string
		err  error
	}
	var out []string
	for {
		ch := make(chan lineResult, 1)
		go func() {
			line, err := c.stdout.ReadString('\n')
			ch <- lineResult{line: line, err: err}
		}()
		var res lineResult
		select {
		case res = <-ch:
		case <-time.After(10 * time.Second):
			c.t.Fatal("timeout waiting for SQLCipher CLI")
		}
		if res.err != nil {
			c.t.Fatalf("reading SQLCipher CLI: %v", res.err)
		}
		text := strings.TrimSpace(res.line)
		if text == "READY" {
			return strings.Join(out, "\n")
		}
		if text != "" {
			out = append(out, text)
		}
	}
}

func TestLiveWALWriter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.db")
	cli := startLiveCLI(t, dbPath)

	cli.exec(`.bail on`)
	cli.exec(`PRAGMA key='live-secret';`)
	if got := strings.ToLower(strings.TrimSpace(cli.exec(`PRAGMA journal_mode=WAL;`))); got != "wal" {
		t.Fatalf("journal_mode = %q, want wal", got)
	}
	cli.exec(`PRAGMA wal_autocheckpoint=0;`)
	cli.exec(`CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT);`)
	cli.exec(`INSERT INTO items(body) VALUES('first');`)

	openReader := func() *sqlite3.Conn {
		t.Helper()
		db, err := sqlite3.Open(fileURI(dbPath, map[string]string{
			"vfs": "sqlcipher",
			"key": "live-secret",
		}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	db1 := openReader()
	db2 := openReader()

	queryCount := func(db *sqlite3.Conn, want int64) {
		t.Helper()
		var count int64
		if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Fatalf("count=%d want=%d", count, want)
		}
	}
	queryCount(db1, 1)
	queryCount(db2, 1)

	// Uncommitted writes from another process are not visible.
	cli.exec(`BEGIN; INSERT INTO items(body) VALUES('uncommitted');`)
	queryCount(db1, 1)
	queryCount(db2, 1)
	cli.exec(`ROLLBACK;`)
	queryCount(db1, 1)

	// A read transaction keeps its snapshot while another process writes and
	// checkpoints; a second reader sees the new commit.
	if err := db1.Exec(`BEGIN`); err != nil {
		t.Fatal(err)
	}
	queryCount(db1, 1)
	cli.exec(`INSERT INTO items(body) VALUES('second');`)
	queryCount(db1, 1)
	queryCount(db2, 2)
	cli.exec(`PRAGMA wal_checkpoint(PASSIVE);`)
	queryCount(db1, 1)
	queryCount(db2, 2)
	if err := db1.Exec(`COMMIT`); err != nil {
		t.Fatal(err)
	}
	queryCount(db1, 2)

	for i := 0; i < 20; i++ {
		cli.exec(`INSERT INTO items(body) VALUES('row');`)
	}
	queryCount(db1, 22)
	queryCount(db2, 22)

	out := strings.TrimSpace(cli.exec(`PRAGMA wal_checkpoint(TRUNCATE);`))
	if out != "0|0|0" {
		t.Fatalf("wal_checkpoint(TRUNCATE) = %q, want 0|0|0", out)
	}
	queryCount(db1, 22)
	queryCount(db2, 22)

	// Reuse the WAL after truncation.
	cli.exec(`INSERT INTO items(body) VALUES('after-reuse');`)
	queryCount(db1, 23)
	queryCount(db2, 23)

	for _, db := range []*sqlite3.Conn{db1, db2} {
		var integrity string
		if err := queryOne(db, `PRAGMA integrity_check`, &integrity); err != nil {
			t.Fatal(err)
		}
		if integrity != "ok" {
			t.Fatalf("integrity_check = %q", integrity)
		}
	}
}

func TestLiveWALReaderFirst(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	dbPath := copyFixture(t, dir, "wal_checkpointed.db")

	registerVFS(t, "sqlcipher_live_openwal_first_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{
		OpenWAL: func(path string) (sqlcipher.WALFile, error) {
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			return testWALFile{File: f}, nil
		},
	}))
	registerVFS(t, "sqlcipher_live_custom_first_test", sqlcipher.Wrap(&customVFSNoOpen{VFS: vfs.Find("")}, sqlcipher.Config{}))

	openReader := func(vfsName string) *sqlite3.Conn {
		t.Helper()
		db, err := sqlite3.Open(fileURI(dbPath, map[string]string{
			"vfs": vfsName,
			"key": "wal-secret",
		}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	readers := []*sqlite3.Conn{
		openReader("sqlcipher"),
		openReader("sqlcipher_live_openwal_first_test"),
		openReader("sqlcipher_live_custom_first_test"),
	}

	queryCount := func(db *sqlite3.Conn, want int64) {
		t.Helper()
		var count int64
		if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Fatalf("count=%d want=%d", count, want)
		}
	}

	// All readers open the database before any WAL file exists.
	for _, db := range readers {
		if err := db.Exec(`PRAGMA cache_size=1`); err != nil {
			t.Fatal(err)
		}
		if err := db.Exec(`BEGIN`); err != nil {
			t.Fatal(err)
		}
		queryCount(db, 2)
	}

	cli := startLiveCLI(t, dbPath)
	cli.exec(`.bail on`)
	cli.exec(`PRAGMA key='wal-secret';`)
	cli.exec(`INSERT INTO items(body) VALUES('live');`)
	for _, db := range readers {
		queryCount(db, 2)
	}
	cli.exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
	for _, db := range readers {
		queryCount(db, 2)
	}

	for _, db := range readers {
		if err := db.Exec(`COMMIT`); err != nil {
			t.Fatal(err)
		}
		queryCount(db, 3)
	}

	if out := strings.TrimSpace(cli.exec(`PRAGMA wal_checkpoint(TRUNCATE);`)); out != "0|0|0" {
		t.Fatalf("wal_checkpoint(TRUNCATE) = %q, want 0|0|0", out)
	}
	for _, db := range readers {
		queryCount(db, 3)
	}
	cli.exec(`INSERT INTO items(body) VALUES('again');`)
	for _, db := range readers {
		queryCount(db, 4)
	}
}

func TestLiveRollbackWriter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rollback.db")
	cli := startLiveCLI(t, dbPath)

	cli.exec(`.bail on`)
	cli.exec(`PRAGMA key='live-secret';`)
	cli.exec(`CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT);`)
	cli.exec(`INSERT INTO items(body) VALUES('first');`)

	db, err := sqlite3.Open(fileURI(dbPath, map[string]string{
		"vfs": "sqlcipher",
		"key": "live-secret",
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	queryCount := func(want int64) {
		t.Helper()
		var count int64
		if err := queryOne(db, `SELECT count(*) FROM items`, &count); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Fatalf("count=%d want=%d", count, want)
		}
	}
	queryCount(1)
	cli.exec(`INSERT INTO items(body) VALUES('second');`)
	queryCount(2)
	cli.exec(`BEGIN; INSERT INTO items(body) VALUES('uncommitted');`)
	queryCount(2)
	cli.exec(`COMMIT;`)
	queryCount(3)
}
