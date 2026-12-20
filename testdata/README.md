# Test fixtures

These databases were generated with the SQLCipher 4.22.0 command line shell
(`sqlite3` built from https://github.com/sqlcipher/sqlcipher). Regenerate them
with:

```sh
SQLCIPHER=/path/to/sqlcipher/sqlite3 sh generate.sh .
```

| File | Format / key |
| --- | --- |
| `v4.db` | SQLCipher 4 defaults, passphrase `correct horse battery staple` |
| `v3.db` | SQLCipher 3 compatibility mode, passphrase `legacy-secret` |
| `v2.db` | SQLCipher 2 compatibility mode, passphrase `legacy-secret` |
| `v1.db` | SQLCipher 1 compatibility mode (no HMAC), passphrase `legacy-secret` |
| `raw.db` | SQLCipher 4 defaults, raw key `000102...1e1f` (32 bytes) |
| `plain.db` | SQLCipher 4 defaults, 16-byte plaintext header, passphrase `plain-secret`, salt `000102030405060708090a0b0c0d0e0f` |
| `wal.db` + `wal.db-wal` | SQLCipher 4 defaults, uncheckpointed WAL fixture, passphrase `wal-secret`; main file has 2 pages, committed WAL has 30 pages |
| `wal_v3.db` + `wal_v3.db-wal` | SQLCipher 3 compatibility mode, 1024-byte pages, uncheckpointed WAL fixture, passphrase `legacy-secret` |
| `wal_checkpointed.db` | SQLCipher 4 defaults, WAL-mode header with no `-wal` file, passphrase `wal-secret` |
