# MySQL

Shared design is [overview.md](overview.md). If this file disagrees with the overview, the overview wins. This file is `sql_stream_store_crypto_mysql` and its SQL. Do not edit `SQLStreamStore_erlang`.

## Package

`sql_stream_store_crypto_mysql` depends on `sql_stream_store_crypto`. It does not depend on `mysql` or the store application. The caller already lists the store. A missing `mysql` fails when this adapter is used, not when the common application compiles. Publish from `apps/sql_stream_store_crypto_mysql`. Do not publish from the repository root.

## What this module is

`sql_stream_store_crypto_mysql`. `exec/3` and `exec_script/2` only. It does not return `shredded`.

```erlang
#{
  connect => fun(() -> {ok, pid()} | {error, term()}),
  app => sql_stream_store_crypto_mysql
}
```

The caller does not pass `app`. `start_link/1` inserts it. The machine loads `code:priv_dir(sql_stream_store_crypto_mysql)` plus `stream_encryption_keys.sql`. There is no `priv/mysql/` directory.

The pid is a `mysql` connection, the same one `sql_stream_store_mysql` uses (`mysql` 1.9.1). Each call connects, queries, and `mysql:stop/1` in `after`. Do not share a long-lived connection with the store. The store stops its own.

There is no schema prefix. The connection's database is the scope. The key table sits next to `streams` in that database. A second database is not required, and is wrong: the foreign key targets `streams` in the same database. Do not document a second stream store for keys.

## Schema

`priv/stream_encryption_keys.sql` in this application. No `__schema__` token.

```sql
-- op: ensure
CREATE TABLE IF NOT EXISTS stream_encryption_keys (
  id_original        VARCHAR(1000) NOT NULL,
  id_hash            BINARY(32) NOT NULL,
  stream_id_internal INT NULL,
  key_material       VARBINARY(1024) NOT NULL,
  algorithm          VARCHAR(64) NOT NULL DEFAULT 'AES-256-GCM',
  wrapped            BOOLEAN NOT NULL DEFAULT FALSE,
  created_utc        TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id_hash),
  CONSTRAINT fk_stream_encryption_keys_stream
    FOREIGN KEY (stream_id_internal) REFERENCES streams (id_internal)
    ON DELETE CASCADE
) ENGINE = InnoDB
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;
DROP TRIGGER IF EXISTS stream_encryption_keys_hash;
CREATE TRIGGER stream_encryption_keys_hash
BEFORE INSERT ON stream_encryption_keys
FOR EACH ROW
SET NEW.id_hash = UNHEX(SHA2(NEW.id_original, 256));

-- op: insert_key
INSERT INTO stream_encryption_keys (id_original, key_material, algorithm)
VALUES (?, ?, ?);

-- op: select_key
SELECT key_material, algorithm, wrapped
FROM stream_encryption_keys
WHERE id_hash = UNHEX(SHA2(?, 256));
```

`VARBINARY(1024)` so a later wrap fits. Do not use `BINARY(32)` for `key_material`. Do not use `BLOB` for `id_original`. utf8mb4 matches the store tables.

A primary key on `id_original` does not succeed on the sibling MySQL 5.6 server. `VARCHAR(1000)` with `utf8mb4` is 4000 bytes. The observed error is `Specified key was too long; max key length is 3072 bytes` (`1071` / `42000`). The column is not shortened. A prefix key would treat two stream ids as one. The unique key is `UNHEX(SHA2(id_original, 256))`, the whole value, stored in `id_hash BINARY(32)`. A `BEFORE INSERT` trigger sets it, so `insert_key` still has three `?` markers and `key_material` is bound into `VARBINARY` rather than padded by a `CAST`. Lookup, link, and delete use that same hash, not a prefix of the text.

MySQL has no `ON CONFLICT`. This adapter maps mysql error `1062` only to `duplicate` and returns everything else as `{error, Reason}`. SQLSTATE `23000` is also a foreign-key failure (`1452`) and must stay `{error, Reason}`. Do not `INSERT IGNORE`. A bad bind must not look like a race. The parameter marker is `?`.

Binaries often come back as lists. `iolist_to_binary` before returning the row. A list key will not decrypt. The common module does not do this conversion.

`wrapped` may come back as `0` or `1`. Return `false` or `true`.

`link_internal` is a scalar subquery, not `UPDATE ... JOIN`. The join picked an arbitrary row and did not error. Spiked on mysql 1.9.1 / MySQL 5.6.51: `ok`, `affected_rows` 1, one `id_internal` chosen. The scalar subquery uses the same one `?` and errors instead. The adapter maps MySQL `1242` (`Subquery returns more than 1 row`) to `{error, {ambiguous_stream, IdOriginal}}`. No `LIMIT 1`. No `MERGE`.

The connection must be utf8mb4. `SET NAMES utf8mb4` is connection setup, not a new op. Run it on each connection this module opens, unless the caller's connect fun already does. A latin1 connection misses a non-ascii shred. MySQL 5.6 creates a database as latin1 unless `character_set_server` is utf8mb4. Store procedure parameters take that charset and then reject a non-ascii stream id. The integration test sets the server default before the fixture creates the database. It uses one non-ascii stream id.

`ensure` twice is `ok`. Missing `streams` fails the foreign key. Do not create `streams`.

A unique index on `stream_id_internal` is optional. MySQL allows many `NULL`s in a unique index. Add it only if a trial accepts it. Do not fail `ensure` on a server that already has the table without that index.

## Integration test

The test profile depends on `sql_stream_store_mysql` from Hex, and on nothing else from this library. The fixture and container are symlinks to the sibling. Do not copy them. If `docker version` fails, stop and report that. Do not delete the suite. Do not shorten `id_original` to make `CREATE TABLE` pass.

- `ensure_schema_twice`
- `append_stores_envelope_not_plaintext`
- `read_returns_original`
- `shred_leaves_ciphertext_and_read_fails`
- `set_stream_metadata_keeps_maxage`
- `get_or_create_twice_one_row`
- `delete_stream_removes_key`
- `non_ascii_stream_id_round_trips`

## Done

- Adapter is connect, bind, type normalize, `duplicate`. No envelope code.
- The package does not list `mysql` or the store application.
- `id_original` stays `VARCHAR(1000)`. The unique key is a hash of the entire id, not a prefix.
- No change under `../SQLStreamStore_erlang`.
