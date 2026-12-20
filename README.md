# go-sqlcipher

English | [日本語](README.ja.md)

A **read-only** SQLite VFS for [ncruces/go-sqlite3](https://github.com/ncruces/go-sqlite3). Query existing SQLCipher databases with ordinary SQL, even while another process writes to the WAL.

[Using the VFS](#using-the-vfs) · [Custom VFS](#custom-vfs) · [Contributing](#contributing)

## Using the VFS

### Quick start

```sh
go get github.com/tosuke/go-sqlcipher
```

Import the package to register the `sqlcipher` VFS, then select it with `vfs=sqlcipher`. Set the key and cipher parameters **before the first page read**. Once reading starts, attempts to change them fail.

```go
package main

import (
    "log"

    "github.com/ncruces/go-sqlite3"
    _ "github.com/tosuke/go-sqlcipher"
)

func main() {
    db, err := sqlite3.Open("file:encrypted.db?vfs=sqlcipher")
    if err != nil {
        log.Fatal(err)
    }
    defer db.Close()

    if err := db.Exec("PRAGMA key = 'passphrase'"); err != nil {
        log.Fatal(err)
    }
    if err := db.Exec("SELECT count(*) FROM sqlite_schema"); err != nil {
        log.Fatal(err)
    }
}
```

### Using `database/sql`

A single `db.Exec("PRAGMA key = ...")` only sets the key on one connection in the pool. Use the initialization callback in `driver.Open` to set it on **every physical connection**.

```go
import (
    "github.com/ncruces/go-sqlite3"
    "github.com/ncruces/go-sqlite3/driver"
    _ "github.com/tosuke/go-sqlcipher"
)

db, err := driver.Open("file:encrypted.db?vfs=sqlcipher", func(conn *sqlite3.Conn) error {
    return conn.Exec("PRAGMA key = 'passphrase'")
})
```

### Keys in connection URIs

Both `sqlite3.Open` and `sql.Open` accept keys in the URI. For `sql.Open`, also import `_ "github.com/ncruces/go-sqlite3/driver"`.

> [!WARNING]
> Keys in URIs can leak through logs, errors, or traces. Consider `PRAGMA key` or `Config.Key` instead, and keep secrets out of SQL logs too.

Percent-encode query values. SQLite treats `+` literally, so replace the spaces encoded as `+` by Go's `url.QueryEscape` with `%20`.

```go
escaped := strings.ReplaceAll(url.QueryEscape(passphrase), "+", "%20")
dsn := "file:encrypted.db?vfs=sqlcipher&textkey=" + escaped
db, err := sql.Open("sqlite3", dsn)
```

### Cipher settings

The defaults match SQLCipher 4: AES-256-CBC, HMAC-SHA512, PBKDF2-HMAC-SHA512 with 256,000 iterations, and 4096-byte pages. For SQLCipher 1, 2, or 3, select the matching version before applying individual overrides. For example:

```sql
PRAGMA key = 'legacy-secret';
PRAGMA cipher_compatibility = 3;
```

For a plaintext header, supply the missing 16-byte salt via `cipher_salt` or append it to a raw key as `x'<key><salt>'`. Without the salt, reading fails.

```sql
PRAGMA key = 'plain-secret';
PRAGMA cipher_plaintext_header_size = 16;
PRAGMA cipher_salt = "x'000102030405060708090a0b0c0d0e0f'";
```

The following names work as URI parameters and PRAGMAs. To inspect a setting, omit the PRAGMA argument (except for keys and `cipher_compatibility`). Empty keys, bare `PRAGMA key`, and invalid parameter values are rejected.

| Name | Value |
| --- | --- |
| `key` | Passphrase or SQLCipher raw key (`x'<hex>'`) |
| `hexkey` | Raw key in hexadecimal |
| `textkey` | Literal passphrase |
| `cipher_compatibility` | 1, 2, 3, 4 |
| `cipher_page_size` | Page size in bytes |
| `cipher_kdf_iter` / `kdf_iter` | PBKDF2 iterations |
| `cipher_use_hmac` | 0 (off) / 1 (on) |
| `cipher_hmac_algorithm` | `HMAC_SHA1` / `HMAC_SHA256` / `HMAC_SHA512` |
| `cipher_kdf_algorithm` | `PBKDF2_HMAC_SHA1` / `PBKDF2_HMAC_SHA256` / `PBKDF2_HMAC_SHA512` |
| `cipher_plaintext_header_size` | Plaintext bytes at the start of page 1 |
| `cipher_salt` | Salt (`x'<32 hex digits>'`) |

### WAL and concurrent reads

SQLite's WAL protocol gives each read transaction a stable snapshot of committed changes, even while another process writes or checkpoints. SQLite can also recover committed changes from an offline, uncheckpointed WAL. Keep the matching `-wal` file alongside the database.

- SQLite may create or update `-shm`. Concurrent readers and writers must share it and use compatible locking. A read-only directory without `-shm` cannot support WAL access.
- If an existing WAL cannot be read, disappears after detection, or has a different page size from the cipher settings, the default VFS reports an error instead of returning stale data.
- Use `immutable=1` or a base VFS with `IOCAP_IMMUTABLE` only if there is no WAL file. SQLite skips WAL processing in immutable mode, so the VFS rejects WAL-mode databases with a WAL file in this mode.

### Limitations and troubleshooting

- **Read-only:** The VFS cannot create databases, write to the database or WAL, or run checkpoints. Database writes return `SQLITE_READONLY`. The VFS prevents WAL deletion and rejects `modeof` to avoid changing file permissions or ownership.
- **Rollback journals:** SQLite file locks coordinate normal concurrent access. The VFS cannot decrypt rollback journals or recover an encrypted hot journal.
- **Authentication:** When HMAC is enabled, the VFS verifies each page, including WAL pages. A failed check returns `SQLITE_NOTADB` for page 1 and `SQLITE_CORRUPT` for later pages. SQLCipher 1 defaults to no HMAC.
- **Page size:** At least 480 bytes must remain usable per page after reserved space. For example, 512-byte pages cannot use the default HMAC-SHA512 settings.
- **Legacy databases:** Before the first read, `PRAGMA page_size` may report SQLite's default of 4096. For 1024-byte pages, also set `PRAGMA page_size=1024` before the first query or add `_pragma=page_size(1024)` to the URI. This avoids decrypting and verifying adjacent pages when loading the schema.

## Custom VFS

Use `Wrap` to register a VFS with custom defaults. Select it with `vfs=sqlcipher_v3` in this example. URI key parameters or `PRAGMA key` before the first read override `Config.Key`.

```go
import (
    "github.com/ncruces/go-sqlite3/vfs"
    "github.com/tosuke/go-sqlcipher"
)

vfs.Register("sqlcipher_v3", sqlcipher.Wrap(vfs.Find(""), sqlcipher.Config{
    Compatibility: 3,
    Key:           "legacy-secret",
}))
```

### `Config.OpenWAL`

By default, the wrapped VFS opens the encrypted WAL read-only via `OpenFilename`. If your VFS cannot do this, supply `Config.OpenWAL`.

- Return a fresh handle to the raw encrypted WAL on every call, or `nil` and an error matching `fs.ErrNotExist` if absent. Calls can be concurrent. SQLite also invokes the callback for existence checks and closes those handles immediately.
- Only the WAL handle changes. The WAL index and locks still use the main database's `-shm`. All connections sharing it must see the same WAL content, or a stale index may return old data. Use a separate database path for each snapshot, for example by copying the database and WAL together.
- If the WAL changes between an existence check and opening, consistency is not guaranteed. The VFS reports an I/O error when it detects disappearance, but cannot detect every race. Synchronize changes externally or retry after the WAL stabilizes.

## Contributing

### Running tests

The standard suite uses [checked-in fixtures](testdata/README.md). It does not require the SQLCipher CLI.

```sh
go test ./...
```

To test concurrent access with a separate SQLCipher process, set `SQLCIPHER_TEST_CLI`:

```sh
SQLCIPHER_TEST_CLI=/path/to/sqlcipher/sqlite3 go test -run TestLive ./...
```

### Regenerating fixtures

The fixtures were generated with the SQLCipher 4.22.0 CLI. Run this from the repository root with a SQLCipher build of `sqlite3`. The script checks `PRAGMA cipher_version`, generates files in a temporary directory, and replaces only known fixtures.

```sh
SQLCIPHER=/path/to/sqlcipher/sqlite3 sh testdata/generate.sh testdata
```

### Updating go-sqlite3

Re-run the WAL fixture tests when updating `github.com/ncruces/go-sqlite3`. The VFS relies on SQLite reading WAL headers and complete frames as stored for checksum verification, then reading page payloads separately for decryption.

## License

[MIT](LICENSE)
