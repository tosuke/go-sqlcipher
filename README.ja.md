# go-sqlcipher

[English](README.md) | 日本語

[ncruces/go-sqlite3](https://github.com/ncruces/go-sqlite3) 用の**読み取り専用** SQLite VFS です。SQLCipher で暗号化された既存のデータベースに、通常の SQL でクエリを実行できます。別のプロセスが WAL に書き込んでいる間も読み取れます。

[VFS の使い方](#vfs-の使い方) · [カスタム VFS](#カスタム-vfs) · [開発者向け](#開発者向け)

## VFS の使い方

### クイックスタート

```sh
go get github.com/tosuke/go-sqlcipher
```

パッケージをインポートすると `sqlcipher` という名前の VFS が登録されます。接続 URI で `vfs=sqlcipher` を指定し、**最初のページを読み込む前に**鍵と暗号パラメータを設定してください。読み込み開始後に変更しようとするとエラーになります。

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

### `database/sql` を使う場合

`db.Exec("PRAGMA key = ...")` を一度実行しても、プール内の他の接続には鍵が設定されません。`driver.Open` の初期化コールバックで**物理接続ごとに**鍵を設定してください。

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

### 接続 URI で鍵を渡す場合

`sqlite3.Open` と `sql.Open` はどちらも URI で鍵を指定できます。`sql.Open` を使う場合は `_ "github.com/ncruces/go-sqlite3/driver"` もインポートしてください。

> [!WARNING]
> URI に含めた鍵はログ、エラー、トレースに残る可能性があります。`PRAGMA key` や `Config.Key` の利用も検討し、SQL のログにも鍵が残らないようにしてください。

クエリ値はパーセントエンコードしてください。SQLite は `+` を空白と解釈しないため、Go の `url.QueryEscape` が空白を変換した `+` は `%20` に置き換えます。

```go
escaped := strings.ReplaceAll(url.QueryEscape(passphrase), "+", "%20")
dsn := "file:encrypted.db?vfs=sqlcipher&textkey=" + escaped
db, err := sql.Open("sqlite3", dsn)
```

### 暗号設定

既定値は SQLCipher 4 と同じです（AES-256-CBC、HMAC-SHA512、PBKDF2-HMAC-SHA512 256,000 回、4096 バイトページ）。SQLCipher 1 / 2 / 3 の場合は、個別の設定を上書きする前に互換バージョンを指定します。以下は SQLCipher 3 の例です。

```sql
PRAGMA key = 'legacy-secret';
PRAGMA cipher_compatibility = 3;
```

平文ヘッダーを使う場合、ファイルにソルトが保存されません。16 バイトのソルトを `cipher_salt` で指定するか、raw key の末尾に付けて `x'<key><salt>'` としてください。ソルトがないと読み取りに失敗します。

```sql
PRAGMA key = 'plain-secret';
PRAGMA cipher_plaintext_header_size = 16;
PRAGMA cipher_salt = "x'000102030405060708090a0b0c0d0e0f'";
```

以下の項目は URI パラメータと PRAGMA の両方で指定できます。鍵と `cipher_compatibility` を除き、引数なしの PRAGMA で現在値を取得できます。空の鍵、引数なしの `PRAGMA key`、不正な設定値はエラーになります。

| 名前 | 値 |
| --- | --- |
| `key` | パスフレーズまたは SQLCipher 形式の raw key（`x'<hex>'`） |
| `hexkey` | 16 進数の raw key |
| `textkey` | 文字列として扱うパスフレーズ |
| `cipher_compatibility` | 1, 2, 3, 4 |
| `cipher_page_size` | ページサイズ（バイト） |
| `cipher_kdf_iter` / `kdf_iter` | PBKDF2 の反復回数 |
| `cipher_use_hmac` | 0（無効）/ 1（有効） |
| `cipher_hmac_algorithm` | `HMAC_SHA1` / `HMAC_SHA256` / `HMAC_SHA512` |
| `cipher_kdf_algorithm` | `PBKDF2_HMAC_SHA1` / `PBKDF2_HMAC_SHA256` / `PBKDF2_HMAC_SHA512` |
| `cipher_plaintext_header_size` | 先頭ページの平文ヘッダー長（バイト） |
| `cipher_salt` | ソルト（`x'<32 桁の 16 進数>'`） |

### WAL と並行読み取り

SQLite の WAL プロトコルにより、別プロセスが書き込みやチェックポイントを実行しても、読み取りトランザクション中はコミット済みの同じスナップショットを参照できます。オフラインの未チェックポイント WAL からもコミット済みの変更を読み取れます。対応する `-wal` ファイルはデータベースと同じ場所に置いてください。

- SQLite は共有メモリファイル `-shm` を作成・更新することがあります。並行アクセスするプロセス間で `-shm` を共有し、互換性のあるロック方式を使ってください。読み取り専用ディレクトリに `-shm` がない場合は WAL を利用できません。
- 既定の VFS では、既存の WAL を読み取れない場合、存在確認後に消失した場合、ページサイズが暗号設定と異なる場合は、古いデータを返さずエラーにします。
- `immutable=1` や `IOCAP_IMMUTABLE` を持つベース VFS は、WAL ファイルがない場合にのみ使えます。このモードでは SQLite が WAL を参照しないため、WAL ファイルがある WAL モードのデータベースを開くとエラーになります。

### 制限事項とトラブルシューティング

- **読み取り専用:** DB の作成、DB や WAL への書き込み、チェックポイントはできません。DB への書き込みは `SQLITE_READONLY` を返します。VFS は WAL の削除を防ぎ、権限や所有者を変更しないよう `modeof` を拒否します。
- **ロールバックジャーナル:** 通常の並行アクセスには SQLite のファイルロックを使います。ジャーナルの復号や暗号化されたホットジャーナルからの復旧はできません。
- **認証:** HMAC が有効なら WAL を含めてページごとに検証します。検証に失敗すると、先頭ページでは `SQLITE_NOTADB`、それ以降では `SQLITE_CORRUPT` を返します。SQLCipher 1 では既定で HMAC が無効です。
- **ページサイズ:** 予約領域を除いて 1 ページに 480 バイト以上の使用可能領域が必要です。例えば、既定の HMAC-SHA512 設定では 512 バイトページを使えません。
- **旧バージョンの DB:** 最初の読み込み前は `PRAGMA page_size` が SQLite の既定値 4096 を返す場合があります。1024 バイトページの場合は、互換モードに加えて最初のクエリ前に `PRAGMA page_size=1024` を実行するか、URI に `_pragma=page_size(1024)` を追加すると、スキーマ取得時に隣接ページまで復号・検証するのを避けられます。

## カスタム VFS

`Wrap` で既定値を変更した VFS を登録できます。以下の例では URI で `vfs=sqlcipher_v3` を指定します。`Config.Key` は URI の鍵パラメータや最初の読み込み前の `PRAGMA key` で上書きできます。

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

既定ではラップした VFS の `OpenFilename` で暗号化された WAL を読み取り専用で開きます。この方法で開けない場合は `Config.OpenWAL` を指定します。

- 呼び出しのたびに暗号化されたままの WAL の新しいハンドルを返してください。WAL がなければ `nil` と `fs.ErrNotExist` に一致するエラーを返します。呼び出しは並行する場合があります。SQLite は存在確認にもこの関数を使い、確認用のハンドルはすぐに閉じます。
- 差し替わるのは WAL のハンドルだけです。WAL インデックスとロックにはメイン DB の `-shm` を使います。これを共有する全接続が同じ WAL 内容を参照しないと、古いインデックスが再利用されて古いデータが返ることがあります。DB と WAL をペアでコピーするなど、スナップショットごとに DB のパスを分けてください。
- 存在確認から実際に開くまでに WAL が変化した場合、整合性は保証されません。消失を検出すると I/O エラーを返しますが、すべての競合は検出できません。外部で排他制御するか、WAL の状態が安定してから再試行してください。

## 開発者向け

### テストの実行

通常のテストは[リポジトリ内のテストデータ](testdata/README.md)を使うため、SQLCipher CLI は不要です。

```sh
go test ./...
```

別プロセスの SQLCipher と並行して読み書きするテストには `SQLCIPHER_TEST_CLI` を指定します。

```sh
SQLCIPHER_TEST_CLI=/path/to/sqlcipher/sqlite3 go test -run TestLive ./...
```

### テストデータの再生成

テストデータは SQLCipher 4.22.0 の CLI で生成しました。SQLCipher 版の `sqlite3` を指定して、リポジトリのルートで実行してください。スクリプトは `PRAGMA cipher_version` で SQLCipher か確認し、一時ディレクトリで生成してから既知のファイルだけを置き換えます。

```sh
SQLCIPHER=/path/to/sqlcipher/sqlite3 sh testdata/generate.sh testdata
```

### go-sqlite3 の更新時

`github.com/ncruces/go-sqlite3` を更新するときは、WAL のテストデータで再検証してください。VFS の復号処理は、SQLite がチェックサム検証用に WAL ヘッダーとフレーム全体をそのまま読み、ページのペイロードを別途読み出すことに依存しています。

## ライセンス

[MIT](LICENSE)
