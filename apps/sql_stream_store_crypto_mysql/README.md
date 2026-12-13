# sql_stream_store_crypto_mysql

MySQL key adapter. One module. SQL is `priv/stream_encryption_keys.sql`.

```erlang
{deps, [
    {sql_stream_store_mysql, "1.0.0"},
    {sql_stream_store_crypto_mysql, "1.0.0"}
]}.
```

This package depends on `sql_stream_store_crypto`. It does not depend on `mysql` or the store application. A missing driver fails when this adapter is used.

`VARCHAR(1000)` `utf8mb4` is not the primary key. InnoDB rejects that index at 3072 bytes. The column is not shortened. The unique key is SHA-256 of the entire id. See [docs/mysql.md](../../docs/mysql.md).
