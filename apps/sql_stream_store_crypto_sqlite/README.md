# sql_stream_store_crypto_sqlite

SQLite key adapter. One module. SQL is `priv/stream_encryption_keys.sql`.

The adapter opens its own connection. It does not take the store's. Two processes on one `esqlite` connection is undefined.

## Depend

```erlang
{deps, [
    {sql_stream_store_sqlite, "1.1.0"},
    {sql_stream_store_crypto_sqlite, "2.1.0"}
]}.
```

That pulls `sql_stream_store_crypto` and, through the store, `esqlite`. This package does not depend on `esqlite` or the store application. A missing driver fails when this adapter is used. The package is not on Hex yet. Until it is, depend on this repository.

## Usage

`file` is the same path the store opened. A binary or a string is accepted. Do not pass the store connection.

```erlang
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

application:ensure_all_started(sql_stream_store_sqlite),

File = "/var/lib/events/store.sqlite",

{ok, Pid} = sql_stream_store_sqlite_store:start(#{
    path => File,
    get_utc_now => fun() -> erlang:system_time(microsecond) end
}),
ok = sql_stream_store_sqlite_store:create_schema_if_not_exists(Pid),
EventStore = sql_stream_store:store(sql_stream_store_sqlite_store, Pid),

{ok, Keys} = sql_stream_store_crypto_sqlite:start_link(#{file => File}),
{ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
    kid => <<"local-1">>,
    key => MasterKey32
}),
{ok, Store} = sql_stream_store_crypto:start_link(EventStore, #{
    keys => Keys,
    key_provider => Provider
}),
ok = sql_stream_store_crypto:ensure_schema(Store).
```

`Keys` is `{keys, Module, #{app => sql_stream_store_crypto_sqlite, pid => Pid}}`. The connection stays inside the adapter process. On open it sets `PRAGMA foreign_keys = ON` and `busy_timeout = 5000`. It does not set `journal_mode`. The store already set WAL.

Append, read, and shred go through `sql_stream_store` and `sql_stream_store_crypto`. See [sql_stream_store_crypto](../sql_stream_store_crypto/README.md).
