# sql_stream_store_crypto

Encryption and crypto-shredding for [SQL Stream Store](https://github.com/Cutecurtain/SQLStreamStore_erlang).

A wrapper for any `sql_stream_store` handle. The messages table is not altered. Ciphertext is a versioned JSON envelope in the existing JSON columns. The key table is per database. The wrapper is not.

OTP 27 or newer. OTP `json` and OTP `crypto` only. No jsx, jiffy, thoas, or a crypto NIF.

Depend on the store you already use and the matching crypto package. The others are not pulled in.

| Application | What it is |
| --- | --- |
| [sql_stream_store_crypto](apps/sql_stream_store_crypto/README.md) | Wrapper, envelope, and the key state machine. Every dialect package depends on this. |
| [sql_stream_store_crypto_postgres](apps/sql_stream_store_crypto_postgres/README.md) | Postgres key adapter |
| [sql_stream_store_crypto_mysql](apps/sql_stream_store_crypto_mysql/README.md) | MySQL key adapter |
| [sql_stream_store_crypto_mssql](apps/sql_stream_store_crypto_mssql/README.md) | SQL Server key adapter |
| [sql_stream_store_crypto_sqlite](apps/sql_stream_store_crypto_sqlite/README.md) | SQLite key adapter |

These applications are separate Hex packages. Until they are published, depend on this repository and the application name in the table.

There is no `sql_stream_store_crypto_hal` package. HAL and HTTP use the dialect behind the store, or the memory adapter. [docs/overview.md](docs/overview.md) is the contract.

# Design considerations

- One data-encryption key per stream. Deleting that row makes the stream's events unreadable. The events stay in the messages table.
- The envelope is valid JSON in the existing JSON columns. Event type, ids, versions, positions, and timestamps stay plaintext.
- `$stream-metadata`, `$stream-deleted`, `$message-deleted`, `$deleted`, and a stream id that starts with `$$` are not encrypted. Encrypting the metadata stream would break max-age and max-count.
- `set_stream_metadata` is delegated raw. Shred does not erase max-age, max-count, or the metadata document.
- Shredding is permanent against the running database. A backup that contains the key row undoes it on restore. Back up the key table if you need to read the events. Do not back it up into the dump you would restore after a shred, if that shred is supposed to survive the restore.
- Do not start a second stream store for keys. `ensure_schema` creates the key table only. It does not create `streams`.
- Adapters call the driver as a remote call. A missing driver fails when that adapter is used, not when the common application compiles. `odbc` is OTP. No dialect application starts it.
- AES-256 under Grover is about 128-bit work. This is not quantum-proof. v1 has no NIF and no Kyber.

# Shred

`sql_stream_store_crypto:crypto_shred/2` deletes the key row. It does not delete events. `crypto_shred_internal/2` deletes by `id_internal` after that column has been linked. Both are idempotent. The atom `shredded` is returned by the common machine, never by an adapter.

- A stream read of a shredded envelope is `{error, shredded}`, unless `on_shredded` is `{redact, Binary}`.
- Read-all and subscriptions redact that message and do not fail the page. The type stays plaintext.
- No key and a non-envelope is plaintext. Encryption can be turned on without rewriting history.
- A key that does not open the envelope is `{error, decrypt_failed}`, not `shredded`.
- Append after shred creates a new DEK. Old events stay unreadable. New events are readable. v1 does not seal the stream.
- `delete_stream` is passed to the event store and the key row is deleted too. That is hygiene. Shred does not delete events.

`ON DELETE CASCADE` removes a linked key when the store deletes the stream row. The wrapper still deletes by `id_original` on `delete_stream`, so a key that was never linked does not survive.

The application supervisor owns the crypto store. SQLite's supervisor owns the key-adapter process. `dispose/1` stops the store and, when `dispose_inner` is true, disposes the event store. It does not stop the key adapter. Postgres, MySQL, and MSSQL key adapters start no process.

# Building

```
rebar3 compile
```

That compiles every application. It does not fetch a driver. Do not run the test profile from this root. That would lock every store package into the umbrella lock.

Each application is tested from its own directory. `script/ci` does that. GitHub runs it on a push or a pull request to `main`. A change that only updates a version runs that application's suite. A common version runs every application. Any other diff runs every suite.

Postgres, MySQL, and SQL Server need Docker. SQL Server also needs ODBC Driver 18. A missing Docker daemon is a report, not a skipped assertion. Each suite removes the container it used, including when the suite fails. `script/ci` removes the same containers on exit, including when the run is killed. SQLite does not start one.

Until `sql_stream_store_crypto` is on Hex, a dialect test needs a checkout. `script/ci` creates it. Fixture modules are not published. The suite symlinks the sibling fixture. Do not copy it. Do not modify `../SQLStreamStore_erlang`.

The cross-store check is separate. It writes one stream through the wrapper on every store and compares the plaintext. It is not part of root `rebar3 ct`, because that lock would pin every driver.

```
mkdir -p identity_test/_checkouts
ln -sfn ../../apps/sql_stream_store_crypto identity_test/_checkouts/sql_stream_store_crypto
( cd identity_test && rebar3 ct )
```

# Publishing

Publish from the application directory. `rebar3 hex publish --app` at this root uses the umbrella lock, and that lock would pin every driver. `sql_stream_store_crypto` goes first. The dialect packages depend on it.

```
script/hex-build sql_stream_store_crypto --unpack
script/hex-publish sql_stream_store_crypto
script/hex-publish sql_stream_store_crypto_postgres
```

`hex-build` writes the tarball under that application's `_build` directory. `--unpack` leaves the files there so the requirements can be checked before publishing. Do not publish a package that depends on more than one dialect.

That publishes the package, not the docs. edoc cannot read the markdown backticks in the module comments, so `rebar3 hex publish` fails while generating documentation. The docs config is in each application's `rebar.config` for when those comments are accepted.

# Upgrades

1.1.0 is the boot version. It has no `.appup`. A node on 1.0.0 cannot relup to it. Restart onto 1.1.0.

Every later version of a changed application must ship an `.appup` in `src/`, beside the `.app.src`. Bumping `vsn` does not create a relup. `systools:make_relup` fails when the version moved and the file is missing. Publish the file with the package. The consumer rebuilds the release. They do not write the instructions.

Give that application an upgrade and a downgrade from each of its published versions since 1.1.0. Not from 1.0.0. An unchanged application keeps its version.

`{update, Callback}` for a changed `gen_server`. That suspends the children whose `modules` list names it, loads, and resumes. It does not call `code_change/3`. `{load_module, Mod}` for every other changed module, including supervisors. Do not `{update, Sup}` a supervisor. The release handler then asks a suspended supervisor for its children and the relup fails. If `init/1` changed the child spec, use `{update, Sup, supervisor}`. Do not use `{restart_application, App}`.

Update a callback only when that module changed:

- `sql_stream_store_crypto_store`
- `sql_stream_store_crypto_sqlite`

The purge is brutal. A process that is not that child, or that is still inside a module that was only loaded, is killed. Keep long-lived work in those callbacks. Continuations stay `{Module, Function, Args}`. `read_next` is `{sql_stream_store_crypto_store, continue_read, Args}`. `get_json_data` is `{sql_stream_store_crypto_store, decrypt_json, Args}`. Do not put a local fun in a page or a message.

The inner store, `sql_stream_store_subscription`, and `sql_stream_store_notifier` are SQLStreamStore processes. Do not name them in a crypto appup. Do not put the inner callback in a crypto child spec. Postgres, MySQL, and MSSQL key adapters start no process. `sql_stream_store_crypto_keys_memory` is an ETS table. `sql_stream_store_crypto_encrypt` is plain functions. Do not add `code_change` to those modules. The user's connect fun stays the user's fun.

A state change is `{update, Mod, {advanced, Extra}}` and a real `code_change/3`. The stubs already in some modules do not run for `{update, Mod}`. Do not append a stream event from any callback. Do not clear the SQL `persistent_term` from `code_change`. Bump `SQL_CACHE_GENERATION` in `sql_stream_store_crypto_keys` when `priv/stream_encryption_keys.sql` or the parser changes.

A crypto appup cannot name a SQLStreamStore module. If `sql_stream_store_common` changes, suspend these callbacks in the same relup before those modules load, or the purge kills a process that is inside them.

2.1.2 is the version in this tree. 2.1.1 is tagged. 2.0.0 must not be used and must not be published. The upgrade from 1.1.0 to 2.x is major, and no 2.x package is on Hex yet. The store callback is `{update, sql_stream_store_crypto_store, {advanced, []}, DepMods}`, and `sql_stream_store_crypto_local_key` is loaded before that update. A relup from 1.1.0 does not invent a provider. Restart the wrapper with `key_provider` before appending, or set `application:set_env(sql_stream_store_crypto, key_provider, Provider)` before the relup. A downgrade to 1.1.0 cannot read wrapped rows. A `$` stream created under 2.1.1 cannot be read after a downgrade to 2.1.0: 2.1.0 treats every id that starts with `$` as reserved, and `read_key` returns `{error, {reserved_stream_id, Id}}`. The shipped file is `apps/sql_stream_store_crypto/src/sql_stream_store_crypto.appup`. Migration for 1.x callers is [CHANGELOG.md](CHANGELOG.md). SQLStreamStore SQL is not edited.

```erlang
%% src/sql_stream_store_crypto_sqlite.appup
{"2.1.2",
 [{"2.1.1", []},
  {"2.1.0", []},
  {"2.0.0", []},
  {"1.1.0", [
     {update, sql_stream_store_crypto_sqlite},
     {load_module, sql_stream_store_crypto_sqlite_sup}
 ]}],
 [{"2.1.1", []},
  {"2.1.0", []},
  {"2.0.0", []},
  {"1.1.0", [
     {update, sql_stream_store_crypto_sqlite},
     {load_module, sql_stream_store_crypto_sqlite_sup}
 ]}]
}.
```

# Licence

Licensed under [MIT](LICENSE). [SQLStreamStore_erlang](https://github.com/Cutecurtain/SQLStreamStore_erlang) is MIT as well. The [original library](https://github.com/SQLStreamStore/SQLStreamStore) is MIT too.
