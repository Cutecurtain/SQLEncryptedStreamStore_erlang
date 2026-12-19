# Postgres

Shared design is [overview.md](overview.md). If this file disagrees with the overview, the overview wins. This file is `sql_stream_store_crypto_postgres` and its SQL. Do not edit `SQLStreamStore_erlang`. Do not put wrapper logic here.

## Package

`sql_stream_store_crypto_postgres` depends on `sql_stream_store_crypto`. It does not depend on `epgsql`, `sql_stream_store_postgres`, or another dialect. The caller already lists the store:

```erlang
{deps, [
    {sql_stream_store_postgres, "1.1.0"},
    {sql_stream_store_crypto_postgres, "1.1.0"}
]}.
```

A missing `epgsql` fails when this adapter is used, not when the common application compiles. Publish this application from `apps/sql_stream_store_crypto_postgres`. Do not publish from the repository root.

## What this module is

`sql_stream_store_crypto_postgres`. It implements `exec/3` and `exec_script/2`. It does not encrypt. It does not decide shred policy. It does not return `shredded`.

`start_link/1` takes the same shape the store uses, and puts the application in the state:

```erlang
#{
  connect => fun(() -> {ok, Conn} | {error, term()}),
  schema => <<"dbo">>,
  app => sql_stream_store_crypto_postgres
}
```

The caller does not pass `app`. `start_link/1` inserts it. The machine loads `code:priv_dir(sql_stream_store_crypto_postgres)` plus `stream_encryption_keys.sql`. There is no `priv/postgres/` directory.

Same `connect` fun as `sql_stream_store_postgres_store:start/1` is the normal choice. Each call connects, runs one statement or the ensure script, and `epgsql:close/1`. Do not register the store codec. These statements are not composites. Do not take a connection from the store process.

## Schema

`priv/stream_encryption_keys.sql` in this application. The common loader replaces `__schema__`. It rejects a schema name that is not `^[A-Za-z_][A-Za-z0-9_]*$`. Do not quote a caller-supplied string into the SQL in this module. The check is common code. This file only says the token is `__schema__`.

```sql
-- op: ensure
CREATE TABLE IF NOT EXISTS __schema__.stream_encryption_keys (
  id_original        VARCHAR(1000) NOT NULL,
  stream_id_internal INT NULL
    REFERENCES __schema__.streams (id_internal) ON DELETE CASCADE,
  key_material       BYTEA NOT NULL,
  algorithm          TEXT NOT NULL DEFAULT 'AES-256-GCM',
  wrapped            BOOLEAN NOT NULL DEFAULT FALSE,
  created_utc        TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT pk_stream_encryption_keys PRIMARY KEY (id_original)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_stream_encryption_keys_internal
  ON __schema__.stream_encryption_keys (stream_id_internal)
  WHERE stream_id_internal IS NOT NULL;

-- op: insert_key
INSERT INTO __schema__.stream_encryption_keys (id_original, key_material, algorithm)
VALUES ($1, $2, $3)
ON CONFLICT (id_original) DO NOTHING
RETURNING key_material, algorithm, wrapped;

-- op: select_key
SELECT key_material, algorithm, wrapped
FROM __schema__.stream_encryption_keys
WHERE id_original = $1;

-- op: link_internal
UPDATE __schema__.stream_encryption_keys AS k
SET stream_id_internal = s.id_internal
FROM __schema__.streams AS s
WHERE k.id_original = $1
  AND s.id_original = $1
  AND k.stream_id_internal IS NULL;

-- op: delete_original
DELETE FROM __schema__.stream_encryption_keys WHERE id_original = $1;

-- op: delete_internal
DELETE FROM __schema__.stream_encryption_keys WHERE stream_id_internal = $1;
```

`BYTEA` is unbounded. Do not add a length. A later wrap has to fit.

`insert_key` returns no row on conflict. This adapter maps that empty `RETURNING` to `duplicate`, so the common machine can `select_key`. Do not treat a real error as `duplicate`. SQLSTATE `23505` is `duplicate` if it surfaces. `ON CONFLICT DO NOTHING` usually does not raise. Spiked tuple on epgsql 4.7.1 is `{error, error, <<"23505">>, unique_violation, Message, Extra}`.

Bind `{bytes, _}` as `bytea`, `{text, _}` as `varchar`, `{int, _}` as `int4`. Do not interpolate the stream id.

`link_internal` updating zero rows is `ok`. More than one `streams` row for that `id_original` should not happen. If the update reports an unexpected error, return it. Do not add `LIMIT 1`.

`wrapped` comes back as `true` or `false`. Map `t`/`f` if the driver returns those. The common module expects a boolean.

`ensure` twice is `ok`. Missing `streams` fails the foreign key. `{error, {schema, Reason}}` is the common mapping when the adapter returns the driver error. Do not catch it here and create `streams`.

## Integration test

The test profile depends on `sql_stream_store_postgres` from Hex, and on nothing else from this library. The fixture and container are symlinks to the sibling. Do not copy them. Do not start a second Postgres. If `docker version` fails, stop and report that. Do not change group membership. Do not delete the suite.

- `ensure_schema_twice`
- `append_stores_envelope_not_plaintext`
- `read_returns_original`
- `shred_leaves_ciphertext_and_read_fails`
- `set_stream_metadata_keeps_maxage`
- `get_or_create_twice_one_row`
- `delete_stream_removes_key`

## Done

- This module is the connect, the binds, and the `duplicate` mapping. No envelope code.
- The package does not list `epgsql` or the store application.
- No change under `../SQLStreamStore_erlang`.
