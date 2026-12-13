# sql_stream_store_crypto_postgres

Postgres key adapter. One module. SQL is `priv/stream_encryption_keys.sql`.

```erlang
{deps, [
    {sql_stream_store_postgres, "1.0.0"},
    {sql_stream_store_crypto_postgres, "1.0.0"}
]}.
```

This package depends on `sql_stream_store_crypto`. It does not depend on `epgsql`, `sql_stream_store_postgres`, or another dialect. The store you already run puts the driver on the code path. A missing driver fails when this adapter is used.

```erlang
{ok, Keys} = sql_stream_store_crypto_postgres:start_link(#{
    connect => Connect,
    schema => <<"dbo">>
}).
```

`Keys` is `{keys, sql_stream_store_crypto_postgres, #{connect => Connect, schema => <<"dbo">>, app => sql_stream_store_crypto_postgres}}`.
