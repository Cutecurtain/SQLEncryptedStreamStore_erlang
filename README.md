# sql_stream_store_crypto

Transparent AES-256-GCM encryption and crypto-shredding for any `sql_stream_store` handle. The messages table is not altered. Ciphertext is a versioned JSON envelope in the existing JSON columns. The key table is per database. The wrapper is not.

OTP 27 or newer. OTP `json` and OTP `crypto` only. No jsx, jiffy, thoas, or a crypto NIF.

These are separate Hex packages. Depend on the store you already use and the matching crypto package. That must not pull MySQL, SQLite, SQL Server, Cowboy, or the other crypto packages.

| Package | Depends on | Does not depend on |
| --- | --- | --- |
| [sql_stream_store_crypto](apps/sql_stream_store_crypto) | `sql_stream_store_common` 1.0.0 | any driver, any store app, any dialect |
| [sql_stream_store_crypto_postgres](apps/sql_stream_store_crypto_postgres) | `sql_stream_store_crypto` | `epgsql`, `sql_stream_store_postgres`, the other dialects |
| [sql_stream_store_crypto_mysql](apps/sql_stream_store_crypto_mysql) | `sql_stream_store_crypto` | `mysql`, the store app |
| [sql_stream_store_crypto_sqlite](apps/sql_stream_store_crypto_sqlite) | `sql_stream_store_crypto` | `esqlite`, the store app |
| [sql_stream_store_crypto_mssql](apps/sql_stream_store_crypto_mssql) | `sql_stream_store_crypto` | a store app |

There is no `sql_stream_store_crypto_hal` package. HAL and HTTP use the dialect behind the store, or the memory adapter. [docs/overview.md](docs/overview.md) is the contract.

## Wiring

Start the store you already use. Start the matching key adapter with the same connect fun. Wrap. `ensure_schema` creates the key table. It does not create `streams`, and it does not start a second stream store for keys.

```erlang
{deps, [
    {sql_stream_store_postgres, "1.0.0"},
    {sql_stream_store_crypto_postgres, "1.0.0"}
]}.
```

```erlang
{ok, Keys} = sql_stream_store_crypto_postgres:start_link(#{
    connect => Connect,
    schema => <<"dbo">>
}),
{ok, Store} = sql_stream_store_crypto:start_link(EventStore, #{keys => Keys}),
ok = sql_stream_store_crypto:ensure_schema(Store).
```

`Keys` is `{keys, Module, State}`. `start_link/1` puts the dialect application in that state:

```erlang
#{connect => Connect, schema => <<"dbo">>, app => sql_stream_store_crypto_postgres}
```

The machine loads `code:priv_dir(App)` plus `stream_encryption_keys.sql`. It does not name a dialect. Adapters call the driver as a remote call. A missing driver fails when that adapter is used, not when the common application compiles. `odbc` is OTP. No dialect application starts it.

`EventStore` is any `{store, Module, State}`. After the wrap, keep calling `sql_stream_store:*`. Append encrypts `json_data`. `json_metadata` is encrypted by default. Read, `read_next`, `get_json_data`, and subscriptions return plaintext.

Other adapters, same wrap:

- MySQL: `sql_stream_store_crypto_mysql:start_link(#{connect => Connect})`.
- SQL Server: `sql_stream_store_crypto_mssql:start_link(#{connect => Connect})`.
- SQLite: `sql_stream_store_crypto_sqlite:start_link(#{file => File})`. The state is `#{app => sql_stream_store_crypto_sqlite, pid => Pid}`. The connection stays inside the adapter process. The adapter does not take the store's connection.

The caller owns the key-adapter process. `dispose/1` on the wrapper disposes the event store when `dispose_inner` is true. It does not stop the key adapter.

HAL has no key table. Pass the wrapper to `sql_stream_store_hal:start_link/2`. Clients of that listener see plaintext. The wire is plaintext. TLS is separate. Stop the listener before disposing the wrapper.

A client that cannot open the database wraps the HTTP client and uses `sql_stream_store_crypto_keys_memory`. Those keys die with the node. Do not also wrap the store behind HAL. Two DEKs, and one side cannot read the other. Do not point a key adapter at a HAL URL.

## Shred

`sql_stream_store_crypto:crypto_shred/2` deletes the key row. It does not delete events. `crypto_shred_internal/2` deletes by `id_internal` after that column has been linked. Both are idempotent. The atom `shredded` is returned by the common machine, never by an adapter.

- A stream read of a shredded envelope is `{error, shredded}`, unless `on_shredded` is `{redact, Binary}`.
- Read-all and subscriptions redact that message and do not fail the page. The type stays plaintext.
- No key and a non-envelope is plaintext. Encryption can be turned on without rewriting history.
- A key that does not open the envelope is `{error, decrypt_failed}`, not `shredded`.
- Append after shred creates a new DEK. Old events stay unreadable. New events are readable. v1 does not seal the stream.
- `delete_stream` is passed to the event store and the key row is deleted too. That is hygiene. Shred does not delete events.

Shredding is permanent against the running database. A backup that contains the key row undoes it on restore. A backup of messages without the key table does not. The key table is the secret. A role that can read both has the plaintext. Back up the key table if you need to read the events. Do not back it up into the dump you would restore after a shred, if that shred is supposed to survive the restore.

`ON DELETE CASCADE` removes a linked key when the store deletes the stream row. The wrapper still deletes by `id_original` on `delete_stream`, so a key that was never linked does not survive.

## Metadata

`set_stream_metadata` is delegated raw. `MetaJson` is plaintext. Shred does not erase max-age, max-count, or the metadata document. `$stream-metadata`, `$stream-deleted`, `$message-deleted`, `$deleted`, and a stream id that starts with `$$` are not encrypted. Postgres, MySQL, and SQL Server read `"MaxAge":` and `"MaxCount":` out of that JSON in SQL. Encrypting it would break max-age and max-count on every backend.

Event `type`, stream id, message id, version, position, and `created_utc` stay plaintext. Existence of a stream is not a secret.

A JSON object is an envelope only when `v` is the integer `1`, `alg` is `AES-256-GCM`, and `n`, `c`, and `t` are strings. Anything else is returned unchanged. A user payload that is itself that object will be treated as an envelope. There is no prefix outside JSON. Postgres `JSONB` would reject it.

AES-256 under Grover is about 128-bit work. This is not quantum-proof. A later wrap of the DEK is a column value, not a new table. v1 has no NIF and no Kyber.

## Design note

Full-payload JSON envelope, not field-level encryption:

- The messages schema cannot change. An envelope is valid JSON, so Postgres `JSONB` accepts it and the other dialects store it as text.
- Field-level encryption leaves identifiers and structure in the column. That leftover is often enough to re-identify a person. The envelope hides the document.
- One DEK per stream matches the store's consistency boundary. Shredding is one delete.
- The database cannot filter on encrypted fields. Stream id and event type remain the indexes the store already has.
- A stolen messages table plus a stolen key table is the plaintext. Back up the key table if you need to read the events. Do not back it up into the dump you would restore after a shred, if that shred is supposed to survive the restore.

## Building

`rebar3 compile` at this root compiles every application. It does not fetch a driver. Do not run the test profile from this root. That would lock every store package into the umbrella lock.

Common tests, including HAL, run from the common application. Each dialect application tests only itself. Its test profile depends on that one store package from Hex. Fixture modules are not published. The suite symlinks the sibling fixture. Do not copy it. Do not modify `../SQLStreamStore_erlang`.

Until `sql_stream_store_crypto` is on Hex, a dialect test needs a checkout:

```
mkdir -p apps/sql_stream_store_crypto_postgres/_checkouts
ln -sfn ../../sql_stream_store_crypto apps/sql_stream_store_crypto_postgres/_checkouts/sql_stream_store_crypto
( cd apps/sql_stream_store_crypto && rebar3 ct )
( cd apps/sql_stream_store_crypto_sqlite && rebar3 ct )
```

Postgres, MySQL, and SQL Server need `docker version` to succeed. A missing Docker daemon is a report. It is not a skipped assertion, and the suite stays. Each suite removes the container it used.

`script/ci` compiles the umbrella, then runs each application's suite from that application's directory. GitHub runs that script on a push or a pull request to `main`. A change that only updates a version runs that application's suite. A common version runs every application. Any other diff runs every suite. SQL Server also needs ODBC Driver 18. The workflow builds the missing `odbcserver` port the same way `SQLStreamStore_erlang` does.

## Publishing

Publish from the application directory. `rebar3 hex publish --app` at this root uses the umbrella lock. `sql_stream_store_crypto` goes first. The dialect packages depend on it.

```
script/hex-build sql_stream_store_crypto --unpack
script/hex-publish sql_stream_store_crypto
script/hex-publish sql_stream_store_crypto_postgres
```

`hex-build` writes the tarball under that application's `_build` directory. `--unpack` leaves the files there so the requirements can be checked before publishing. Do not publish a package that depends on more than one dialect.
