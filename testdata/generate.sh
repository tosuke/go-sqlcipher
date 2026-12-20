#!/bin/sh
# Regenerates the SQLCipher test fixtures. Requires a SQLCipher 4 command-line
# shell (the sqlite3 binary built from https://github.com/sqlcipher/sqlcipher).
set -eu

SQLCIPHER=${SQLCIPHER:-sqlite3}
if ! command -v "$SQLCIPHER" >/dev/null 2>&1; then
  echo "SQLCIPHER command not found: $SQLCIPHER" >&2
  exit 1
fi
SQLCIPHER=$(command -v "$SQLCIPHER")
case "$SQLCIPHER" in
  /*) ;;
  *) SQLCIPHER="$(cd "$(dirname "$SQLCIPHER")" && pwd)/$(basename "$SQLCIPHER")" ;;
esac

OUT=${1:-$(dirname "$0")}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

# Verify that the binary is actually SQLCipher before touching any output.
if ! "$SQLCIPHER" :memory: "PRAGMA cipher_version;" 2>/dev/null | grep -Eq '[0-9]+\.[0-9]+'; then
  echo "SQLCIPHER does not appear to be a SQLCipher-enabled sqlite3 binary (PRAGMA cipher_version failed)" >&2
  exit 1
fi

# Generate into a private staging directory first, then replace only the known
# fixture files in OUT. Never delete unrelated files in the output directory.
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/sqlcipher-fixtures.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM

# SQLCipher 4 defaults (AES-256-CBC, HMAC-SHA512, PBKDF2-HMAC-SHA512 256000, 4096-byte pages).
"$SQLCIPHER" "$STAGE/v4.db" <<'SQL'
PRAGMA key = 'correct horse battery staple';
CREATE TABLE items (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  data BLOB
);
CREATE INDEX items_name_idx ON items(name);
WITH RECURSIVE seq(x) AS (
  SELECT 1 UNION ALL SELECT x + 1 FROM seq WHERE x < 200
)
INSERT INTO items(name, data)
  SELECT printf('item-%04d', x),
         CAST(printf('payload-%04d-', x) || hex(zeroblob(48)) AS BLOB)
  FROM seq;
PRAGMA user_version = 42;
SQL

# SQLCipher 3 compatibility mode (1024-byte pages, HMAC-SHA1, PBKDF2-HMAC-SHA1 64000).
"$SQLCIPHER" "$STAGE/v3.db" <<'SQL'
PRAGMA key = 'legacy-secret';
PRAGMA cipher_compatibility = 3;
CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO notes(body) VALUES ('first'), ('second'), ('third');
SQL

# SQLCipher 2 compatibility mode (1024-byte pages, HMAC-SHA1, PBKDF2-HMAC-SHA1 4000).
"$SQLCIPHER" "$STAGE/v2.db" <<'SQL'
PRAGMA key = 'legacy-secret';
PRAGMA cipher_compatibility = 2;
CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO notes(body) VALUES ('first'), ('second'), ('third');
SQL

# SQLCipher 1 compatibility mode (1024-byte pages, no HMAC, PBKDF2-HMAC-SHA1 4000).
"$SQLCIPHER" "$STAGE/v1.db" <<'SQL'
PRAGMA key = 'legacy-secret';
PRAGMA cipher_compatibility = 1;
CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO notes(body) VALUES ('first'), ('second'), ('third');
SQL

# Raw 256-bit key (x'<64 hex digits>') without a passphrase.
"$SQLCIPHER" "$STAGE/raw.db" <<'SQL'
PRAGMA key = "x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'";
CREATE TABLE secrets (id INTEGER PRIMARY KEY, value TEXT);
INSERT INTO secrets(value) VALUES ('raw-key-works');
SQL

# SQLCipher 4 with a 16-byte plaintext header and an explicit salt. The salt
# is not stored in the file when a plaintext header is used, so it must be
# supplied when reopening (PRAGMA cipher_salt).
"$SQLCIPHER" "$STAGE/plain.db" <<'SQL'
PRAGMA key = 'plain-secret';
PRAGMA cipher_salt = "x'000102030405060708090a0b0c0d0e0f'";
PRAGMA cipher_plaintext_header_size = 16;
CREATE TABLE blurbs (id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO blurbs(body) VALUES ('plain header');
SQL

# WAL-mode database with committed transactions that have not been
# checkpointed into the main database. The main file has 2 pages (8192 bytes)
# while the WAL snapshot contains committed changes up to 30 pages.
(
  cd "$STAGE"
  "$SQLCIPHER" wal-tmp.db <<'SQL'
PRAGMA key = 'wal-secret';
CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO items(body) VALUES ('main1'), ('main2');
PRAGMA journal_mode = WAL;
PRAGMA wal_autocheckpoint = 0;
INSERT INTO items(body) VALUES ('wal-1'), ('wal-2');
WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM seq WHERE x < 500)
INSERT INTO items(body)
  SELECT printf('wal-%04d-', x) || hex(zeroblob(100)) FROM seq;
.shell cp wal-tmp.db wal.db
.shell cp wal-tmp.db-wal wal.db-wal
SQL
)
rm -f "$STAGE"/wal-tmp.db*

# SQLCipher 3 compatibility mode with an uncheckpointed WAL (1024-byte pages).
(
  cd "$STAGE"
  "$SQLCIPHER" walv3-tmp.db <<'SQL'
PRAGMA key = 'legacy-secret';
PRAGMA cipher_compatibility = 3;
CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO notes(body) VALUES ('main1'), ('main2');
PRAGMA journal_mode = WAL;
PRAGMA wal_autocheckpoint = 0;
WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM seq WHERE x < 100)
INSERT INTO notes(body)
  SELECT printf('wal-%04d-', x) || hex(zeroblob(100)) FROM seq;
.shell cp walv3-tmp.db wal_v3.db
.shell cp walv3-tmp.db-wal wal_v3.db-wal
SQL
)
rm -f "$STAGE"/walv3-tmp.db*

# WAL-mode database that has been checkpointed (header still advertises WAL
# mode, but no -wal file is present).
"$SQLCIPHER" "$STAGE/wal_checkpointed.db" <<'SQL'
PRAGMA key = 'wal-secret';
CREATE TABLE items(id INTEGER PRIMARY KEY, body TEXT);
PRAGMA journal_mode = WAL;
INSERT INTO items(body) VALUES ('checkpointed-1'), ('checkpointed-2');
PRAGMA wal_checkpoint(TRUNCATE);
SQL
rm -f "$STAGE/wal_checkpointed.db-wal" "$STAGE/wal_checkpointed.db-shm"

FIXTURES="v4.db v3.db v2.db v1.db raw.db plain.db wal.db wal.db-wal wal_v3.db wal_v3.db-wal wal_checkpointed.db"
for name in $FIXTURES; do
  if [ ! -f "$STAGE/$name" ]; then
    echo "missing generated fixture: $name" >&2
    exit 1
  fi
done
for name in $FIXTURES; do
  cp "$STAGE/$name" "$OUT/.$name.tmp"
  mv "$OUT/.$name.tmp" "$OUT/$name"
done

# Clean stale sidecars only for the generated fixture basenames.
for name in v4.db v3.db v2.db v1.db raw.db plain.db wal_checkpointed.db; do
  rm -f "$OUT/$name-journal" "$OUT/$name-shm" "$OUT/$name-wal"
done
rm -f "$OUT/wal.db-shm" "$OUT/wal_v3.db-shm"
