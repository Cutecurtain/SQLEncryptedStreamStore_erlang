# sql_stream_store_crypto

Transparent AES-256-GCM encryption and crypto-shredding for any `sql_stream_store` handle. The messages table is not altered. Ciphertext is a versioned JSON envelope in the existing JSON columns.

The key table is per database, because the types and the drivers differ. That code is a thin adapter in its own application. The wrapper, the envelope, and the key state machine live in `sql_stream_store_crypto` and do not know which driver is underneath. They do not name a dialect.

Postgres is [postgres.md](postgres.md). MySQL is [mysql.md](mysql.md). SQL Server is [mssql.md](mssql.md). SQLite is [sqlite.md](sqlite.md). HAL and HTTP are [hal-http.md](hal-http.md). They have no key table and no `sql_stream_store_crypto_hal` application. HAL uses the dialect behind the store, or the memory adapter.

The sibling library lives at `../SQLStreamStore_erlang`. Do not modify it. OTP 27+ is the floor. Use OTP `json` and OTP `crypto`. Do not add jsx, jiffy, thoas, or a crypto NIF in v1.

This file is the contract. If a dialect file disagrees with it, this file wins. Envelope wrap, group keys, migration, and rotation are [envelope-encryption.md](envelope-encryption.md). Those features use this library's own key table. They do not change SQLStreamStore SQL.

## Packages

Publish each application from its own directory. Do not publish from the repository root. `rebar3 hex publish --app` there uses the umbrella lock. Do not publish a package that depends on more than one dialect. An umbrella lock must not pin every driver into every package.

| Package | Depends on | Does not depend on |
| --- | --- | --- |
| `sql_stream_store_crypto` | `sql_stream_store_common` 1.1.0 | any driver, any store app, any dialect |
| `sql_stream_store_crypto_postgres` | `sql_stream_store_crypto` | `epgsql`, `sql_stream_store_postgres`, the other dialects |
| `sql_stream_store_crypto_mysql` | `sql_stream_store_crypto` | `mysql`, the store app |
| `sql_stream_store_crypto_sqlite` | `sql_stream_store_crypto` | `esqlite`, the store app |
| `sql_stream_store_crypto_mssql` | `sql_stream_store_crypto` | a store app |

A caller lists the store they already use and the matching crypto package:

```erlang
{deps, [
    {sql_stream_store_postgres, "1.1.0"},
    {sql_stream_store_crypto_postgres, "2.1.2"}
]}.
```

That must not pull MySQL, SQLite, SQL Server, Cowboy, or the other crypto packages. Adapters call the driver as a remote call. A missing driver fails when that adapter is used, not when the common application compiles. `odbc` is OTP. No dialect application starts it. The store application does, when that store is the one in use.

The root `rebar.config` has no dependencies. `erl_opts` are `debug_info` and `warnings_as_errors`. No parse transform.

## Goal

A caller swaps the store handle and keeps calling `sql_stream_store:*`.

- Append encrypts `json_data` before the inner store sees it. `json_metadata` is encrypted by default. That default is an option.
- Read, `read_next`, `get_json_data`, and subscriptions return plaintext.
- One data-encryption key (DEK) per stream, in a table this library owns. Deleting that row makes the stream's events unreadable. The events stay in the messages table.
- Event `type` stays plaintext. Stream id, message id, version, position, and `created_utc` stay plaintext. Existence of a stream is not a secret.

## What stays common

`apps/sql_stream_store_crypto`:

- `sql_stream_store_crypto` and its supervisor. The store pool owns `sql_stream_store_crypto_store`. The caller does not start that process with a bare `gen_server:start_link`.
- `sql_stream_store_crypto_store`, the behaviour wrapper.
- `sql_stream_store_crypto_encrypt`, AES-256-GCM and the envelope.
- `sql_stream_store_crypto_keys`, the state machine and SQL loader, and `sql_stream_store_crypto_keys_memory`.

The common application loads SQL. It does not name a dialect, and it does not map a module name to a `priv/<dialect>/` directory. There is no such directory.

## What moves

Each dialect application gets one module and one SQL file. The application is the dialect. Drop `priv/<dialect>/`.

- `sql_stream_store_crypto_postgres` and `priv/stream_encryption_keys.sql`
- `sql_stream_store_crypto_mysql` and `priv/stream_encryption_keys.sql`
- `sql_stream_store_crypto_mssql` and `priv/stream_encryption_keys.sql`
- `sql_stream_store_crypto_sqlite` and `priv/stream_encryption_keys.sql`

Nothing on Hex calls `sql_stream_store_crypto_pg`, `_my`, or `_ms`. Those names are gone.

A dialect module does not encrypt, does not touch `#stream_message{}`, and does not call `sql_stream_store`. It opens a connection, runs the SQL the common module hands it, normalizes driver values to Erlang terms, and maps a unique-violation to the atom `duplicate`.

## What this is not

- Not field-level encryption. See the design note at the bottom.
- Not a change to SQLStreamStore schema, SQL, or Erlang. Do not modify `../SQLStreamStore_erlang`.
- Not encryption of `$stream-metadata` bodies. See "Do not encrypt".
- Not a post-quantum payload cipher. A later wrap of the DEK is a column value, not a new table.
- Not a HAL route, and not a HAL crypto application.
- Not a second stream store for keys.

## Facts the wrapper lives with

- Subscriptions do not use the caller's handle. Each store passes `{store, SelfModule, self()}` into `sql_stream_store_subscription`. Delegating `subscribe_to_*` delivers ciphertext. The wrapper starts the subscription with the wrapper handle.
- `read_next` and `get_json_data` close over the inner store. Replace both.
- Postgres `AppendToStream.sql` treats `ExpectedVersion.NoStream` (`-3`) as "the stream row already existed" when its insert conflicts, and then it does not write the messages. Pre-inserting a `streams` row so a foreign key can be satisfied breaks no-stream append. The key table cannot require `stream_id_internal` before the first successful append. This is why every dialect uses `id_original` as the primary key.
- Postgres, MySQL, and SQL Server read `"MaxAge":` and `"MaxCount":` out of the metadata stream's `json_data` in SQL. SQLite parses that JSON inside the store. Encrypting a `$stream-metadata` body breaks max-age and max-count on every backend.
- Postgres `JSONB` may reorder keys. The envelope decoder parses JSON. It does not match bytes. The envelope must be valid JSON. The other dialects store the same text.
- Idempotent append compares message ids, not payloads. A replay must use the stored DEK. Get-or-create covers that. It is common code.
- Each SQL store opens a connection per operation and closes it, except SQLite, which holds one connection inside its process. The adapter must not borrow the store's connection. The caller passes a `connect` fun, or a file path for SQLite. The store and the adapter each open their own.

## Public API

2.1.2 requires a key provider. `ensure_schema/1`, `crypto_shred/2`, and `crypto_shred_internal/2` keep their meaning. A caller stream whose id starts with `$`, such as `$foo`, is readable on 2.1.1 and on 2.1.2. The same stream cannot be read after a downgrade to 2.1.0, because 2.1.0 reserves every id that starts with `$`.

```erlang
{ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
    kid => <<"local-1">>,
    key => MasterKey32
}),
{ok, Store} = sql_stream_store_crypto:start_link(EventStore, #{
    keys => Keys,
    key_provider => Provider
}),
ok = sql_stream_store_crypto:ensure_schema(Store),
ok = sql_stream_store_crypto:crypto_shred(Store, StreamId),
ok = sql_stream_store_crypto:crypto_shred_internal(Store, IdInternal).
```

A start without `key_provider` returns `{error, key_provider_required}`. New keys are wrapped. A 1.1.0 plaintext row still reads until `migrate_keys/1` wraps it. `bind_stream/3`, `ensure_group/2`, `crypto_shred_group/2`, `migrate_keys/1`, and `rotate_keys/1` are the wrap API. A group is never inferred from the stream id. Migration for 1.x callers is in [CHANGELOG.md](../CHANGELOG.md) and [envelope-encryption.md](envelope-encryption.md).

`EventStore` is any `{store, Module, State}`. The wrapper handle is `{store, sql_stream_store_crypto_store, Pid}`. `Keys` is `{keys, AdapterModule, State}`. `start_link/1` on an adapter still returns `{ok, {keys, Module, State}}`. Swapping Postgres for MySQL is swapping the adapter package. The wrapper module does not change.

`start_link/1` puts the dialect application in the state:

```erlang
{ok, Keys} = sql_stream_store_crypto_postgres:start_link(#{
    connect => Connect,
    schema => <<"dbo">>
}),
%% Keys = {keys, sql_stream_store_crypto_postgres,
%%         #{connect => Connect, schema => <<"dbo">>,
%%           app => sql_stream_store_crypto_postgres}}
```

The machine loads `filename:join(code:priv_dir(App), "stream_encryption_keys.sql")`. The schema check `^[A-Za-z_][A-Za-z0-9_]*$` and `__schema__` substitution stay in common. SQLite's connection is a pid inside the adapter process. The state the machine reads is a map, `#{app => sql_stream_store_crypto_sqlite, pid => Pid}`. Do not call `maps:get` on a bare pid.

`ensure_schema/1` asks the adapter to create the key table. It does not create the store schema. `streams` must already exist, because of the foreign key. If it does not, return `{error, {schema, Reason}}`. Do not create `streams`. Do not insert into `streams`. Do not create a second database for the MySQL key table.

`crypto_shred/2` deletes by the caller's stream id. `crypto_shred_internal/2` deletes by `id_internal` after that column has been linked. Both are idempotent. The atom `shredded` is returned by the common machine, never by an adapter.

Options:

| Key | Default | Meaning |
| --- | --- | --- |
| `keys` | required | `{keys, Module, State}` |
| `encrypt_metadata` | `true` | Encrypt `json_metadata` on user messages |
| `on_shredded` | `error` | `error` or `{redact, Binary}` for stream-scoped reads. Read-all and subscriptions always redact |
| `redact_payload` | `<<"{\"shredded\":true}">>` | Placeholder |
| `dispose_inner` | `true` | `dispose/1` stops the crypto store and disposes the event store. It does not stop the key adapter. SQLite's pool owns that process |
| `aad` | `true` | Bind GCM additional data to stream id, message id, and field name |

Passthrough, no crypto: `delete_message`, `set_stream_metadata`, `get_stream_metadata`, `list_streams`, head position, head version. `delete_stream` is passed to the event store and the key row is deleted too, so a deleted stream does not leave a DEK. That is hygiene. Shred does not delete events.

## Adapter contract

The wrapper calls `sql_stream_store_crypto_keys`. That module calls the adapter. Callbacks are only `exec/3` and `exec_script/2`.

```erlang
-callback exec(term(), binary(), [param()]) ->
    {ok, rows()} | {ok, non_neg_integer()} | duplicate | {error, term()}.
-callback exec_script(term(), binary()) -> ok | {error, term()}.
```

`param()` is `{text, binary()} | {bytes, binary()} | {int, integer()}`. `rows()` is a list of lists. Cells are `binary()`, `integer()`, `boolean()`, or `null`. The adapter does that conversion. The common module does not pattern-match on `{sql_binary, _}`, epgsql types, or MySQL lists.

`duplicate` is only a unique violation on insert. Any other error stays `{error, Reason}`. Do not map a missing table to `duplicate`. No row from `select_key` is `{ok, []}`. The adapter returns that. The common module returns `shredded`.

`exec_script/2` runs the `ensure` section. Postgres, MySQL, and SQLite can run it as one string. The SQL Server adapter splits batches if `odbc` rejects the script. That split is the adapter's. The SQL file stays in the dialect application. Do not put the key-table SQL back into Erlang modules. `SET NAMES utf8mb4` on a MySQL connection is connection setup, not a new op.

Operations the common loader pulls out of `stream_encryption_keys.sql`, split on a line that is exactly `-- op: <name>`:

| Op | Params | Result the machine uses |
| --- | --- | --- |
| `ensure` | none, via `exec_script/2` | `ok` |
| `insert_key` | id_original, key_material, algorithm | a row, or `duplicate` |
| `select_key` | id_original | `[key_material, algorithm, wrapped]` or `[]` |
| `link_internal` | id_original | `{ok, N}` updated, from `exec`'s row count if the driver gives one. `0` is `ok` |
| `delete_original` | id_original | `ok` when no row matched |
| `delete_internal` | stream_id_internal | `ok` when no row matched |
| `update_key` | key_material, algorithm, wrapped 0 or 1, id_original | `ok` |
| `list_keys` | none | rows of `[id_original, key_material, algorithm, wrapped]` |

Column order of `select_key` is fixed: `key_material`, `algorithm`, `wrapped`. The common module zips it. Adapters do not name columns.

The state machine, in the common module:

1. `crypto:strong_rand_bytes(32)`.
2. Wrap that DEK with the provider. Insert the wrap blob with `wrapped = true`. On `duplicate`, `select_key` and use that row. Two racers then share one DEK. A missing provider is `{error, key_provider_required}` and writes nothing.
3. If `algorithm` is not `<<"AES-256-GCM">>`, `{error, unsupported_algorithm}`.
4. If `wrapped` is false and `key_material` is 32 bytes, that is the DEK. A 1.1.0 row stays readable.
5. If the row is wrapped, unwrap it with the configured provider. A missing provider is `{error, key_provider_required}`. A wrap that names a group loads the `$kek:` row. A missing group row is `shredded`. Do not use the blob as an AES key.
6. The wrapper encrypts with that DEK and appends.
7. After `{ok, AppendResult}`, `link_internal`. Failure to link does not fail the append. Reads and shred use `id_original`.

`select_key` with no row is the atom `shredded`, returned by the common module, not by the adapter. The adapter returns `{ok, []}`. The wrapper decides the read policy. The adapter does not know what an envelope is.

No cache of DEKs in v1. A cache would keep serving plaintext after a shred from another process.

## Logical table

Every dialect file creates this table. Names and types differ. The columns do not.

| Column | v1 |
| --- | --- |
| `id_original` | The caller's stream id. Known before the first append. Primary key where the engine can index it |
| `stream_id_internal` | Nullable foreign key to `streams.id_internal`, `ON DELETE CASCADE`. Filled after append |
| `key_material` | Raw 32 bytes now, opaque blob later. Size the column for a wrap, not for 32 bytes |
| `algorithm` | `AES-256-GCM` |
| `wrapped` | false |
| `created_utc` | UTC timestamp. The dialect type differs |

Do not insert into `streams` from this library. On Postgres that insert makes `ExpectedVersion.NoStream` skip the write. The other dialects create the stream row inside their own append. The nullable internal id is the common answer.

`id_original` is the lookup. The wrapper does not reimplement SHA1 stream-id hashing, `CHAR(42)` padding, or the SQL Server "do not pad" rule. MySQL InnoDB cannot index `VARCHAR(1000)` `utf8mb4` (4000 bytes; the limit is 3072). That column is not shortened, and it is not a prefix key. The MySQL unique key is SHA-256 of the entire id. The bound parameter is still the stream id.

SQL Server and MySQL `link_internal` are scalar subqueries, not `UPDATE ... JOIN`. The join picked an arbitrary row and did not error. More than one `streams` row is `{error, {ambiguous_stream, Id}}`. No `TOP 1`. No `LIMIT 1`. No `MERGE`.

## Payload envelope

`crypto:crypto_one_time_aead(aes_256_gcm, Key, IV, Plain, AAD, true)`.

- Nonce: `crypto:strong_rand_bytes(12)`. New nonce for every field of every message. Never reuse a nonce under the same DEK.
- Tag: 16 bytes. `crypto_one_time_aead` returns `{CipherText, Tag}`. The tag is its own field. Without it the ciphertext cannot be checked.

```json
{"v":1,"alg":"AES-256-GCM","n":"<standard base64 nonce>","c":"<standard base64 ciphertext>","t":"<standard base64 tag>"}
```

Encode with OTP `json`. Decode by parsing. Do not match key order. Standard base64, not base64url. AAD, when enabled, is `stream_id || <<0>> || message_id || <<0>> || field` with field `<<"json_data">>` or `<<"json_metadata">>`. The stream id is the caller's id. AAD is not stored. A mismatch is `{error, decrypt_failed}`, not `{error, shredded}`.

AES-256 under Grover is about 128-bit work. Write that. Do not write "quantum-proof". A later KEM wrap stores an opaque blob in `key_material`, sets `wrapped` true, and uses a new `algorithm` value. v1 has no NIF and no Kyber.

## Detecting an envelope

A JSON object is an envelope only when `v` is the integer `1`, `alg` is `<<"AES-256-GCM">>`, and `n`, `c`, and `t` are binaries. Anything else is returned unchanged. Legacy rows, metadata messages, and `$deleted` pass through.

A user payload that is itself that object will be treated as an envelope. Document the collision. Do not add a prefix outside JSON. Postgres `JSONB` would reject it.

No key row, and the payload is an envelope: shredded. Apply `on_shredded`.

No key row, and the payload is not an envelope: plaintext. Encryption can be turned on without rewriting history.

Key present, decrypt fails: `{error, decrypt_failed}` on a stream read. On read-all, redact that message. Do not fail the page.

## Do not encrypt

- `type`, ids, versions, positions, timestamps.
- `type` of `<<"$stream-metadata">>`, `<<"$stream-deleted">>`, or `<<"$message-deleted">>`.
- Stream id `<<"$deleted">>` or a stream id that starts with `<<"$$">>`.
- `set_stream_metadata`. Delegate it raw. `MetaJson` is plaintext in v1. Shred does not erase max-age, max-count, or the metadata document. Do not re-encode those messages. MySQL and SQL Server find `"MaxAge":` with `INSTR` / `CHARINDEX`.
- `json_metadata` when the value is `undefined`. Leave it undefined so the inner store keeps its null rule. Encrypt a binary, including `<<>>`, when `encrypt_metadata` is true.

`json_data` on a user message is always encrypted.

## Reads and subscriptions

Stream read: decrypt each message. `on_shredded = error` returns `{error, shredded}` for the page. `{redact, Bin}` returns the page with those payloads replaced.

Read-all: never fail the page because one stream was shredded. Redact that message.

Replace `read_next` and `get_json_data` with `{sql_stream_store_crypto_store, Function, Args}`. That function applies the inner tuple, then decrypts. A local fun does not survive a purge. If `json_data` is already a binary, decrypt it in place.

`subscribe_to_stream` and `subscribe_to_all` call `sql_stream_store_subscription:start/2` with the wrapper handle. Start `sql_stream_store_notifier` on the wrapper. Do not call the inner `subscribe_to_*`. On `dispose/1`, dispose those subscriptions, stop the notifier, then dispose the event store if `dispose_inner` is true.

The wrapper is a supervised `gen_server` so dispose is visible to later calls and a relup can suspend it. It calls the inner store through `sql_stream_store:*`, which is another process. It calls the key adapter through `sql_stream_store_crypto_keys`, which opens its own connection. Do not run key SQL on a connection the store process is using. Do not supervise the inner store, the subscription worker, or the notifier.

## Shred

`DELETE` the key row. Do not update messages.

- Stream read: `{error, shredded}` or a redacted page, per `on_shredded`.
- Read-all and subscriptions: redacted payload. Type stays plaintext.
- Append after shred creates a new DEK. Old events stay unreadable. New events are readable. v1 does not seal the stream.

Shredding is permanent against the running database. A backup that contains the key row undoes it on restore. A backup of messages without the key table does not. The key table is the secret. A role that can read both has the plaintext. Back up the key table if you need to read the events. Do not back it up into the dump you would restore after a shred, if that shred is supposed to survive the restore.

`ON DELETE CASCADE` removes a linked key when the store deletes the stream row. The wrapper still deletes by `id_original` on `delete_stream`, so a key that was never linked does not survive.

## Tests

Common tests stay in `sql_stream_store_crypto`: envelope, loader, wrapper, memory adapter. No Docker. No driver. The HAL suite runs from that application's test profile, which may depend on `sql_stream_store_in_memory`, `sql_stream_store_hal`, and `sql_stream_store_http`.

Each dialect application tests only itself. Its test profile depends on that one store package from Hex, and on nothing else from this library. Postgres must not compile the MySQL suite. Fixture modules are not published. Symlink the sibling fixture the suite calls. Do not copy it. Do not modify the sibling.

A missing Docker daemon is a report, not a skipped assertion. Do not delete a suite that cannot run.

Required dialect case names:

- `ensure_schema_twice`
- `append_stores_envelope_not_plaintext`
- `read_returns_original`
- `shred_leaves_ciphertext_and_read_fails`
- `set_stream_metadata_keeps_maxage`
- `get_or_create_twice_one_row`
- `delete_stream_removes_key`

MySQL also has `non_ascii_stream_id_round_trips`. SQLite also has `linked_internal_id_after_append`.

## Design note

Full-payload JSON envelope, not field-level encryption:

- The messages schema cannot change. An envelope is valid JSON, so Postgres `JSONB` accepts it and the other dialects store it as text.
- Field-level encryption leaves identifiers and structure in the column. That leftover is often enough to re-identify a person. The envelope hides the document.
- One DEK per stream matches the store's consistency boundary. Shredding is one delete.
- The database cannot filter on encrypted fields. Stream id and event type remain the indexes the store already has.
- A stolen messages table plus a stolen key table is the plaintext. Back up the key table if you need to read the events. Do not back it up into the dump you would restore after a shred, if that shred is supposed to survive the restore.

## Out of scope for v1

- Encrypting `MetaJson`.
- Blocking append after shred.
- A DEK cache.
- A KEM wrap, a NIF, or a cloud KMS adapter. The local key provider and the wrap behaviour are in 2.1.1 and later.
- A HAL route, or a `sql_stream_store_crypto_hal` application.
- Rewriting historical plaintext. It passes through.
- A package that depends on every dialect.
