# Changelog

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
