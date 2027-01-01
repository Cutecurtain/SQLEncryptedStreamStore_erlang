# Changelog

## 2.1.2

`sql_stream_store_crypto` and the dialect packages
`sql_stream_store_crypto_postgres`, `sql_stream_store_crypto_mysql`,
`sql_stream_store_crypto_mssql`, and `sql_stream_store_crypto_sqlite`
are 2.1.2.

**2.0.0 must not be used.** It was tagged and must not be published.
The `v2.0.0`, `v2.1.0`, and `v2.1.1` tags stay where they are.
This tree is 2.1.2. It is not tagged here and it is not published
from this change.

A stream whose id starts with `$`, such as `$foo`, can be created
and read on 2.1.1 and on 2.1.2. Only `$kek:`, `$bind:`, and
`$strict` are reserved. **A `$` stream created under 2.1.1 cannot
be read after a downgrade to 2.1.0.** 2.1.0 treats every id that
starts with `$` as reserved. `read_key` then returns
`{error, {reserved_stream_id, Id}}`, and a stream read of that
envelope fails with the same error. Stay on 2.1.1 or later if any
such stream exists.

### Tests and CI

- Crash tests raise inside the store and provider callbacks, wait
  for the DOWN message and for the logger handler, and check that
  the captured report does not contain the master key.
- Dialect suites and `script/ci` remove Postgres, MySQL, and SQL
  Server test containers even when a suite fails or the run is
  killed.

### Upgrade

`.appup` upgrades from 2.1.1, from 2.1.0, from 2.0.0, and from
1.1.0. The 2.1.1 path loads no module: this release does not change
running modules or process state.

## 2.1.1

`sql_stream_store_crypto` and the dialect packages
`sql_stream_store_crypto_postgres`, `sql_stream_store_crypto_mysql`,
`sql_stream_store_crypto_mssql`, and `sql_stream_store_crypto_sqlite`
are 2.1.1.

**2.0.0 must not be used.** It was tagged and must not be published.
The `v2.0.0` and `v2.1.0` tags stay where they are. 2.1.0 remains the
approved release candidate until 2.1.1 is tagged. After that, publish
2.1.1, not 2.0.0 and not 2.1.0.

The upgrade from 1.1.0 to 2.x is a **major** upgrade. No 2.x package
is on Hex yet. `start_link/2` requires `key_provider`. A 1.1.0 reader
cannot read `wrapped = true`.

### Fixes

- Only the internal ids `$kek:`, `$bind:`, and `$strict` are reserved.
  A 1.1.0 stream such as `$foo` stays readable, and `crypto_shred/2`
  and `delete_stream` still work for that id.
- The appup loads `sql_stream_store_crypto_local_key` before it updates
  the store, and the store update names that module and
  `sql_stream_store_crypto_keys` as dependencies. This covers the path
  from 2.0.0 and from 2.1.0.
- `sql_stream_store_crypto_local_key:start_link/1` returns
  `{error, bad_options}` without the key bytes.
- The local provider process is started by the caller and stays owned
  by the caller. The crypto supervisor does not own it. Monitor the
  pid if the caller must notice that the provider died.

### Upgrade

`.appup` upgrades from 2.1.0, from 2.0.0, and from 1.1.0.

## 2.1.0

`sql_stream_store_crypto` and the dialect packages
`sql_stream_store_crypto_postgres`, `sql_stream_store_crypto_mysql`,
`sql_stream_store_crypto_mssql`, and `sql_stream_store_crypto_sqlite`
are 2.1.0.

**2.0.0 must not be used.** It was tagged and must not be published.
The `v2.0.0` tag stays where it is. Callers go from 1.1.0 to 2.1.0,
or from a 2.0.0 node that was never published.

### Fixes

- Master key bytes stay in the local provider process. Store and
  provider `format_status` hide `key_provider`, `group_for`, `binds`,
  and key bytes from `sys:get_status` and crash reports.
- `crypto_shred/2`, `delete_original/2`, and other public calls reject
  a stream id that starts with `$`, including `$kek:`. Group shred
  still deletes the group row.
- `bind_stream/3` writes the stream-to-group binding in
  `stream_encryption_keys` as a `$bind:` row. A restart keeps the
  group wrap, so `crypto_shred_group/2` still covers that stream.
  The bind row is deleted with the stream key. SQL files in
  SQLStreamStore are not changed.
- `{bad_key_row, ...}` no longer carries key material.
- `enable_strict/1` is opt-in. After it, a `wrapped = false` 32-byte
  row returns `{error, unwrapped_key_rejected}`. Call it after
  `migrate_keys/1`.

### Upgrade

`.appup` upgrades from 2.0.0 and from 1.1.0.

A relup from 1.1.0 still has no provider in the old process. Restart
the wrapper with `key_provider` before appending. `code_change/3`
uses `application:get_env(sql_stream_store_crypto, key_provider)` when
that env is set. Without it, a new append returns
`{error, key_provider_required}`.

A downgrade to 1.1.0 cannot read wrapped rows. A 1.1.0 reader returns
`{error, unsupported_algorithm}` for `wrapped = true`.

## 2.0.0

`sql_stream_store_crypto` and the dialect packages
`sql_stream_store_crypto_postgres`, `sql_stream_store_crypto_mysql`,
`sql_stream_store_crypto_mssql`, and `sql_stream_store_crypto_sqlite`
are 2.0.0. 1.2.0 was not published. The upgrade path is from 1.1.0.

### Breaking

- `sql_stream_store_crypto:start_link/2` requires `key_provider`.
  A start without it returns `{error, key_provider_required}`.
- New stream keys are never stored as 32 raw bytes. They are wrapped
  with the provider and stored with `wrapped = true`.
- `get_or_create/2` without a provider does not create a key.

`ensure_schema/1`, `crypto_shred/2`, and `crypto_shred_internal/2`
keep their meaning. The store handle is unchanged. Payload envelope
`v=1` is unchanged.

### Still readable

A 1.1.0 row with `wrapped = false` and 32 raw bytes still decrypts
after the node is on 2.0.0 and a provider is configured. Call
`migrate_keys/1` to wrap those rows. Until that finishes, a database
or backup still contains the old plaintext keys.

### Migration for a 1.x caller

1. Publish or depend on 2.0.0 of the crypto package and the matching
   dialect package together. A 1.1.0 reader cannot read `wrapped = true`
   and returns `{error, unsupported_algorithm}`.
2. Stop every 1.1.0 reader, or upgrade every reader, before any 2.0.0
   writer starts. 2.0.0 writes wrapped keys on the first append.
3. Create a provider. The local provider is for development and for a
   process that is given the master key bytes:

```erlang
{ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
    kid => <<"local-1">>,
    key => MasterKey32
}),
{ok, Store} = sql_stream_store_crypto:start_link(Inner, #{
    keys => Keys,
    key_provider => Provider
}).
```

4. Restart the wrapper with that provider. A relup from 1.1.0 loads
   the new code, but the old process has no provider. After relup,
   reads of old plaintext keys still work. A new append returns
   `{error, key_provider_required}` until the wrapper is started again
   with a provider. Do not relup and then append.
5. Call `migrate_keys/1`. It rewrites each remaining `wrapped = false`
   stream row. It is safe to run while 2.0.0 is reading.
6. Optional: `bind_stream/3` or `group_for` for a customer group, then
   `migrate_keys/1` again. Optional: `rotate_keys/1` after adding a new
   master kid and keeping the old kid in `previous`.

There is no automatic migration in `ensure_schema/1`. The key table
schema does not change. SQL files in SQLStreamStore are not part of
this migration.

### Also in this release

- Envelope wrap, `migrate_keys/1`, `rotate_keys/1`, `ensure_group/2`,
  `bind_stream/3`, and `crypto_shred_group/2`.
- Per-stream `crypto_shred/2` still deletes only that stream's row.
- Group membership is explicit. The library does not infer a tenant
  from the stream id.
- `.appup` from 1.1.0 to 2.0.0.

## 1.1.0

Boot version. Stream keys were stored as 32 raw bytes with
`wrapped = false`. No `.appup`.
