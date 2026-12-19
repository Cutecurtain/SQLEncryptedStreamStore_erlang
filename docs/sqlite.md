# SQLite

Shared design is [overview.md](overview.md). If this file disagrees with the overview, the overview wins. This file is `sql_stream_store_crypto_sqlite` and its SQL. Do not edit `SQLStreamStore_erlang`.

## Package

`sql_stream_store_crypto_sqlite` depends on `sql_stream_store_crypto` and `sql_stream_store_common`. It does not depend on `esqlite` or the store application. A missing `esqlite` fails when this adapter is used, not when the common application compiles. Publish from `apps/sql_stream_store_crypto_sqlite`. Do not publish from the repository root.

## What this module is

`sql_stream_store_crypto_sqlite`. `exec/3` and `exec_script/2` only. It does not encrypt, does not call `sql_stream_store`, and does not return `shredded`.

```erlang
#{file => File :: binary() | string()}
```

The application supervisor owns a `simple_one_for_one` pool. Its template lists `sql_stream_store_crypto_sqlite`. Public `start_link/1` still returns `{ok, {keys, Module, State}}`. `State` is not a bare pid. The machine has to read `app`, and it must not call `maps:get` on a pid:

```erlang
#{app => sql_stream_store_crypto_sqlite, pid => Pid}
```

The connection stays inside the adapter process. The machine loads `code:priv_dir(sql_stream_store_crypto_sqlite)` plus `stream_encryption_keys.sql`. There is no `priv/sqlite/` directory.

The store holds its connection inside its `gen_server`. Do not take that connection. Two processes on one `esqlite` connection is undefined, and the store is inside `handle_call` while this adapter links a key.

Hold one connection in this adapter's process. Set a busy timeout so a store write does not fail the shred. Close it on terminate.

On open:

```sql
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

SQLite does not enforce foreign keys unless that pragma is on for this connection. The store sets it on its own connection. This one must too, or the cascade is fiction. Do not set `journal_mode`. The store already set WAL on the file.

The sibling tests call `esqlite3:q/2` and `esqlite3:q/3` (`esqlite` 0.10.1). `{bytes, Bin}` is bound as a blob. A raw binary would be text. `?1` used three times is still one value. Normalize a list before returning the row.

## Schema

`priv/stream_encryption_keys.sql` in this application. No schema prefix. The file is the database.

```sql
-- op: ensure
CREATE TABLE IF NOT EXISTS stream_encryption_keys (
  id_original        TEXT NOT NULL PRIMARY KEY,
  stream_id_internal INTEGER NULL
    REFERENCES streams (id_internal) ON DELETE CASCADE,
  key_material       BLOB NOT NULL,
  algorithm          TEXT NOT NULL DEFAULT 'AES-256-GCM',
  wrapped            INTEGER NOT NULL DEFAULT 0,
  created_utc        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_stream_encryption_keys_internal
  ON stream_encryption_keys (stream_id_internal)
  WHERE stream_id_internal IS NOT NULL;

-- op: insert_key
INSERT INTO stream_encryption_keys (id_original, key_material, algorithm)
VALUES (?1, ?2, ?3);

-- op: select_key
SELECT key_material, algorithm, wrapped
FROM stream_encryption_keys
WHERE id_original = ?1;

-- op: link_internal
UPDATE stream_encryption_keys
SET stream_id_internal = (
  SELECT id_internal FROM streams WHERE id_original = ?1
)
WHERE id_original = ?1
  AND stream_id_internal IS NULL
  AND (SELECT COUNT(*) FROM streams WHERE id_original = ?1) = 1;

-- op: delete_original
DELETE FROM stream_encryption_keys WHERE id_original = ?1;

-- op: delete_internal
DELETE FROM stream_encryption_keys WHERE stream_id_internal = ?1;
```

`wrapped` is an integer. Return `true` when it is `1`, `false` otherwise. `created_utc` is text, UTC, `T` and `Z`. Do not store a Julian day.

Map `SQLITE_CONSTRAINT` on insert to `duplicate`. Do not `INSERT OR IGNORE`. A missing table is not `duplicate`.

`link_internal` updates nothing when the count is not 1. If the count is greater than 1, return `{error, {ambiguous_stream, IdOriginal}}`. Count 0 is `ok`. The common machine treats a failed link as non-fatal for append. An ambiguous id is not that case. Return the error. No `LIMIT 1`.

`ensure` twice is `ok`. Missing `streams` fails table creation. Do not create `streams`. The test calls the store's `create_schema_if_not_exists/1` first.

The store connection has foreign keys on, so its `DELETE FROM streams` removes a linked key. The wrapper still deletes by `id_original` on `delete_stream`. The integration test shreds with an explicit delete, and also deletes a stream through the wrapper and asserts the key row is gone when it had been linked.

## Integration test

A temp file. No Docker. Prefer `/tmp/opencode` when that directory can be created. Otherwise `TMPDIR`, then `/tmp`. Create the directory and the empty file before the store opens it. A missing parent is exit 14 (`SQLITE_CANTOPEN`), not `{error, enoent}`. Delete the file in `end_per_testcase`. The test profile depends on `sql_stream_store_sqlite` from Hex, and on nothing else from this library. This suite does not call a sibling fixture.

Store `start/1` with that file. `create_schema_if_not_exists`. Adapter with `#{file => File}`.

- `ensure_schema_twice`
- `append_stores_envelope_not_plaintext`
- `read_returns_original`
- `shred_leaves_ciphertext_and_read_fails`
- `set_stream_metadata_keeps_maxage`
- `get_or_create_twice_one_row`
- `delete_stream_removes_key`
- `linked_internal_id_after_append`

## Done

- The adapter never receives the store's connection.
- `app` is in the map the machine reads. The connection stays in this process.
- No envelope code in this module.
- The package does not list `esqlite`.
- No change under `../SQLStreamStore_erlang`.
