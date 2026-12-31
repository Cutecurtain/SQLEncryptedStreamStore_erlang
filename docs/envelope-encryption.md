# Envelope encryption and group keys

This note is the design for wrapping stream keys. The payload envelope in [overview.md](overview.md) does not change. Event ciphertext stays AES-256-GCM JSON `v=1`. What changes is how the 32-byte stream key (DEK) is stored.

`sql_stream_store` and `sql_stream_store_actors` do not need a code change for this to work. They never read `stream_encryption_keys`.

SQL files in `SQLStreamStore_erlang` are copied from the C# library. This design does not change them. Key wrap, group keys, migration, and rotation use only the crypto library's own table `stream_encryption_keys` and that library's own SQL. The messages table and the store schema stay as they are.

## Problem in 1.1.0

Each stream key is 32 raw bytes, `algorithm = AES-256-GCM`, `wrapped = false`, in `stream_encryption_keys`, in the same database and schema as the messages. There is no master key. Anyone who can read the database or a backup can decrypt every stream. Keys exist only per stream, so a whole customer cannot be crypto-shredded in one step.

1.1.0 `accept/3` refuses `wrapped = true` with `{error, unsupported_algorithm}`. A release that writes wrapped rows cannot be read by a 1.1.0 node.

## What stays the same

These calls keep their 1.1.0 meaning:

```erlang
{ok, Store} = sql_stream_store_crypto:start_link(Inner, #{keys => Keys}),
ok = sql_stream_store_crypto:ensure_schema(Store),
ok = sql_stream_store_crypto:crypto_shred(Store, StreamId).
```

`crypto_shred_internal/2` stays. The store handle stays `{store, sql_stream_store_crypto_store, Pid}`. Append still creates the DEK on first write. `sql_stream_store:*` is unchanged. Payload envelope detection, AAD, `$stream-metadata`, and the shred read policy are unchanged.

Without a key provider, new keys are still stored as in 1.1.0: 32 raw bytes, `wrapped = false`. That default keeps existing callers, including Ephemeral Ticket 1.1.0 pins, working. It does **not** close the backup hole. Closing that hole is opt-in: pass a provider. See "Decisions for Aron".

## Key hierarchy

```
master key (outside the database; local provider now, KMS later)
    wraps group key (optional; one row, many streams)
        wraps stream DEK
            encrypts json_data / json_metadata
```

- Master key: held by a `sql_stream_store_crypto_key_provider` callback module. Not stored in `stream_encryption_keys`.
- Group key: optional. Several streams can share one group. Deleting the group row makes every stream whose wrap names that group undecryptable. The stream rows can stay.
- Stream DEK: still one per stream. `crypto_shred/2` still deletes that stream's row. Per-stream shred keeps working under a group key.

The crypto layer does **not** parse `t/<tenant>/...` and does **not** bind a stream to a tenant. Group membership is explicit: `bind_stream/3`, or a caller-supplied `group_for` fun. Inferring the tenant from the stream id is a decision for Aron, not a library default.

Control streams (`leadership`, `customers`, …) are not tenant-prefixed. They use a different wrapper handle (Ephemeral Ticket already opens control and customer separately). A control wrap key is whatever provider and optional group that handle is given. The library does not invent a control group.

Edge and central have separate key tables and sync plaintext. This design does not share a group key across edge and central.

## Key-provider behaviour

```erlang
-callback wrap(State, PlainKey, Aad) -> {ok, Blob} | {error, term()}.
-callback unwrap(State, Blob, Aad) -> {ok, PlainKey} | {error, term()}.
-callback current_kid(State) -> binary().
```

`PlainKey` is 32 bytes. `Blob` is the wrap envelope below. `Aad` binds the wrap to its row id.

Local provider, for development and for a process that is given the master key bytes:

```erlang
{ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
    kid => <<"local-1">>,
    key => MasterKey32,
    %% optional older masters, kept for unwrap during rotation
    previous => [{<<"local-0">>, OldMasterKey32}]
}).
```

A KMS adapter is a later module that implements the same behaviour. This release does not add a cloud SDK.

`start_link/2` option `key_provider` is `{provider, Module, State}`. Omitted means no wrap.

## On-disk format

The table is still `stream_encryption_keys`. No new table. Group keys are rows in that table.

### Stream row, unwrapped (1.1.0, and 1.2.0 with no provider)

| Column | Value |
| --- | --- |
| `id_original` | caller stream id |
| `key_material` | 32 raw bytes |
| `algorithm` | `AES-256-GCM` |
| `wrapped` | false |

### Stream row, wrapped

| Column | Value |
| --- | --- |
| `id_original` | caller stream id |
| `key_material` | wrap envelope, UTF-8 JSON |
| `algorithm` | `AES-256-GCM` (payload algorithm; wrap is inside the blob) |
| `wrapped` | true |

### Group row

| Column | Value |
| --- | --- |
| `id_original` | `<<"$kek:", GroupId/binary>>` |
| `key_material` | wrap envelope of the 32-byte group key, wrapped by the master |
| `algorithm` | `AES-256-GCM` |
| `wrapped` | true |
| `stream_id_internal` | left null; `link_internal` finds no stream and is ok |

`$kek:` is reserved. The wrapper already skips encryption for a stream id that starts with `$$`, but `$kek:` is a single `$`. Callers must not use a stream id that starts with `$kek:`. Actor ids already reject a leading `$`.

### Wrap envelope

```json
{"v":1,"wrap":"AES-256-GCM","kid":"<master or group kid>","n":"<base64 nonce>","c":"<base64 ciphertext>","t":"<base64 tag>","g":"<group id, omitted if wrapped by the master>"}
```

- AES-256-GCM, 12-byte nonce, 16-byte tag. OTP `crypto` only.
- Standard base64.
- AAD for a stream DEK wrapped by the master: `<<"dek:", StreamId/binary>>`.
- AAD for a stream DEK wrapped by a group: `<<"dek:", StreamId/binary, 0, GroupId/binary>>`.
- AAD for a group key wrapped by the master: `<<"kek:", GroupId/binary>>`.
- `kid` is the master kid when `g` is omitted. When `g` is present, unwrap loads the group row and ignores master `kid` until the group key itself is unwrapped.
- Decode by parsing JSON. Key order is not part of the format.

MySQL `VARBINARY(1024)` and SQL Server `VARBINARY(1024)` already sized the column for a wrap. A wrap envelope is well under 1024 bytes. Postgres `BYTEA` and SQLite `BLOB` are unbounded.

`select_key` column order stays `key_material`, `algorithm`, `wrapped`.

## Read path

1. `select_key`. No row: `shredded`, as today.
2. `wrapped = false` and 32 bytes and `algorithm = AES-256-GCM`: use the bytes as the DEK. A provider is not required. This is the migration read of 1.1.0 rows.
3. `wrapped = true`: a provider is required. Missing provider: `{error, key_provider_required}`.
4. If the blob has `g`, load `<<"$kek:", GroupId/binary>>`. Missing group row: `shredded`. Unwrap the group key with the master, then unwrap the DEK with the group key.
5. If the blob has no `g`, unwrap the DEK with the master.
6. Unwrap failure is `{error, decrypt_failed}` on a stream read, same as a payload that does not authenticate. It is not `shredded`. Shred is a missing key row, including a missing group row.

`get_or_create` and `read_key` return the unwrapped 32-byte DEK to the store. The store still encrypts payloads with that DEK. There is still no DEK cache.

## Write path

No provider: insert 32 raw bytes, `wrapped = false`, as 1.1.0.

Provider, no group: generate DEK, wrap with master, insert blob with `wrapped = true`.

Provider, group `G` from `bind_stream` or `group_for`: ensure group row `G` exists (create and wrap a new group key if missing), wrap DEK with the group key, insert blob with `g = G`.

`group_for` is `fun((StreamId) -> undefined | GroupId)`. The library calls it. It does not inspect the stream id itself.

A stream already bound keeps that group. Binding is stored in the wrap blob, not in a new column.

## Public API additions

Additive. Existing arities stay.

```erlang
%% start_link/2 options, all optional:
%%   key_provider => {provider, Module, State}
%%   group_for    => fun((binary()) -> undefined | binary())

ok = sql_stream_store_crypto:bind_stream(Store, StreamId, GroupId).
ok = sql_stream_store_crypto:ensure_group(Store, GroupId).
ok = sql_stream_store_crypto:crypto_shred_group(Store, GroupId).
{ok, #{wrapped := N, skipped := M}} = sql_stream_store_crypto:migrate_keys(Store).
{ok, #{rewrapped := N}} = sql_stream_store_crypto:rotate_keys(Store).
```

`bind_stream/3` records the group for the next `get_or_create` of that stream. If the stream row already exists, it rewraps that DEK under the group. It does not create a payload key by itself.

`ensure_group/2` creates the group row if it is missing. Requires a provider.

`crypto_shred_group/2` deletes the group row. Idempotent. Stream rows stay. Reads of those streams become `shredded`. A later append that still names the group creates a **new** group key. Old wraps stay undecryptable, same as append-after-stream-shred today. The library does not seal the group.

`migrate_keys/1` rewrites every `wrapped = false` stream row into a wrap under the current master, or under the stream's group if `group_for` or a prior bind names one. Requires a provider. Safe to run while 1.2.0 is reading: each row is updated in place; readers accept both forms.

`rotate_keys/1` unwraps each wrapped row with the provider (current and `previous` kids) and wraps again with `current_kid`. Unwrapped rows are left for `migrate_keys/1`.

`crypto_shred/2` still deletes only that stream's row. Under a group key, other streams in the group stay readable.

## Migration steps

1. Deploy 1.2.0 packages. Do not pass a provider yet. Reads and writes match 1.1.0. 1.1.0 readers can still read these rows.
2. Restart or relup every reader onto 1.2.0 **before** any writer stores `wrapped = true`. A 1.1.0 reader that sees `wrapped = true` returns `{error, unsupported_algorithm}`.
3. Start each wrapper with `key_provider`. New streams are wrapped. Old `wrapped = false` rows still decrypt.
4. Call `migrate_keys/1` until `wrapped` count covers the table. After that, a database or backup without the master key cannot decrypt.
5. Optional: `bind_stream` / `group_for`, then `migrate_keys` again so existing DEKs sit under the group.
6. Optional: add a new master kid, keep the old kid in `previous`, call `rotate_keys/1`, then drop the old kid.

There is no automatic migration on `ensure_schema/1`. Schema ensure still creates the key table only. The 1.1.0 table already has `wrapped` and a `key_material` column sized for a blob. No `ALTER TABLE`.

Dialect SQL gains `update_key` and `list_keys`. `SQL_CACHE_GENERATION` becomes 2.

## Rotation

Local provider holds `kid` plus optional `previous`. Unwrap tries `kid` first, then `previous`. Wrap always uses `current_kid`. After `rotate_keys/1`, every wrapped blob names the new kid. Then `previous` can be dropped.

A KMS adapter would map `kid` to a KMS key version. Not in this release.

## Shredding semantics

| Operation | Effect |
| --- | --- |
| `crypto_shred/2` | Delete that stream's row. Other streams unchanged. Messages stay. |
| `crypto_shred_internal/2` | Same, by `id_internal`. |
| `crypto_shred_group/2` | Delete the `$kek:` row. Stream rows stay. Reads of wraps that name the group are `shredded`. |
| `delete_stream` | Inner delete, then delete the stream key row. Group row stays. |

Forget of one ticket remains `crypto_shred/2` of that stream. `customer_closed` is not a library event. Whether close should call `crypto_shred_group/2` is a product decision. The library only provides the operation.

A backup that still contains the shredded row, or the group row, undoes shred on restore. After wrap, restore also needs the master key. Back up the master separately from the dump you would restore after a shred.

## Hot upgrade

1.1.0 is the boot version and has no `.appup`. 1.2.0 ships `.appup` from 1.1.0 for every changed application.

Store process state gains `key_provider`, `group_for`, and an ETS table for explicit binds. `code_change/3` fills defaults: no provider, no `group_for`, new bind table. That is `{update, sql_stream_store_crypto_store, {advanced, []}}`.

Changed plain modules are `{load_module, Mod}`. New modules are `{add_module, Mod}`. Supervisors are `{load_module, Sup}` unless the child spec changes.

SQL `persistent_term` is not cleared in `code_change`. Generation 2 misses the old term.

A 1.1.0 process that never passed a provider keeps writing unwrapped keys after relup, matching the default. Passing a provider requires a new `start_link`, not a relup of an old handle.

SQLite adapter state does not change. Its appup updates the callback because the module list of the child names it only if that module changed. If only `priv/stream_encryption_keys.sql` changes, the SQLite application still bumps version so the new SQL is published, and the appup loads nothing extra if no `.erl` changed. If the adapter `.erl` is unchanged, `{load_module, sql_stream_store_crypto_keys}` is not in the SQLite appup; the common application owns that module.

## What would break the public API

These would be breaking, and are **not** done in 1.2.0:

- Requiring `key_provider` on `start_link/2`.
- Writing `wrapped = true` when no provider was passed.
- Changing `crypto_shred/2` to shred a group.
- Inferring a group from the stream id.
- Changing payload envelope `v=1`.
- Changing `select_key` column order.
- Returning wrapped bytes from `read_key` as if they were a DEK.

1.2.0 is a minor version: old `start_link/2`, `ensure_schema/1`, and `crypto_shred/2` keep working.

A later major that refuses to start without a provider would force Ephemeral Ticket to pass `key_provider` in `ephemeral_ticket_store_factory`. That is not this release.

## Ephemeral Ticket

Current production calls: adapter `start_link/1`, `sql_stream_store_crypto:start_link(Inner, #{keys => Keys})`, `ensure_schema/1`, `crypto_shred/2`. Keys are created on first append. Edge and central sync plaintext. Control and customer are separate schemas and separate wrappers.

To keep running on 1.2.0 with no factory change: bump the Hex pins together (`sql_stream_store_crypto`, `sql_stream_store_crypto_postgres`, `sql_stream_store_crypto_sqlite`). Keys stay unwrapped until a provider is passed. The backup hole stays open.

To close the hole, the factory must pass `key_provider` on each wrapper. Control and customer should not share a master only by accident: they can share one operator master, or use two providers. Group keys for tenants need explicit `ensure_group` / `bind_stream` or a `group_for` fun the product writes. The library will not parse `t/<tenant>/`.

Forget stays `crypto_shred/2`. Edge shred and central shred stay two calls. `customer_closed` shred is not implemented here.

`reject_ciphertext/1` still keys off payload `v=1` and `alg=AES-256-GCM`. The payload envelope is unchanged.

## Other libraries

- `sql_stream_store`: no change. Messages schema unchanged. No SQLStreamStore SQL file is edited. If a later key-management idea needed a store SQL change, that would stop for Aron; this release does not need one.
- `sql_stream_store_actors`: no change required. `shred_tree/2` still calls `crypto_shred/2` per stream. Optional later follow-up: a tenant-level shred that calls `crypto_shred_group/2`. Not required for wrap to work.

## Decisions for Aron

1. **Require a provider in a later major?** 1.2.0 leaves wrap opt-in so `start_link(Inner, #{keys => Keys})` keeps working. Until Ephemeral Ticket passes a provider, keys stay plaintext in the database.
2. **Where does the master key live in production?** Process env, file, or KMS. This release ships the behaviour and the local provider only.
3. **Should the library infer a group from `t/<tenant>/...`?** Default is no. Membership is explicit.
4. **Should edge and central share a customer group key?** Default is no. They keep separate key tables and plaintext sync.
5. **Should control streams use a wrap key separate from customer keys?** The two wrapper handles already allow that. Which provider each handle gets is an operator choice.
6. **Should `customer_closed` call `crypto_shred_group/2`?** Product decision. Not implemented in the library.
7. **Should forget of one ticket stay per-stream shred under a customer key?** This design keeps that. Confirm if product wants otherwise.
8. **Rolling upgrade:** confirm that every 1.1.0 reader is gone, or on 1.2.0, before any writer stores wrapped rows.

## Version

Recommend **1.2.0** for `sql_stream_store_crypto` and each dialect package in this repository. Appup from 1.1.0 is included. Do not publish from this change set; Aron publishes after merge, in order: `sql_stream_store` (unchanged), then these crypto packages, then `sql_stream_store_actors` (unchanged).
