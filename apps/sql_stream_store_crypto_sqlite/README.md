# sql_stream_store_crypto_sqlite

SQLite key adapter. One module. SQL is `priv/stream_encryption_keys.sql`.

```erlang
{deps, [
    {sql_stream_store_sqlite, "1.0.0"},
    {sql_stream_store_crypto_sqlite, "1.0.0"}
]}.
```

This package depends on `sql_stream_store_crypto`. It does not depend on `esqlite` or the store application. The adapter opens its own connection. It does not take the store's.

```erlang
{ok, Keys} = sql_stream_store_crypto_sqlite:start_link(#{file => File}).
```

`Keys` is `{keys, Module, #{app => sql_stream_store_crypto_sqlite, pid => Pid}}`. The connection stays inside the adapter process.
