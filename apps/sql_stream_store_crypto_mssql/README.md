# sql_stream_store_crypto_mssql

SQL Server key adapter. One module. SQL is `priv/stream_encryption_keys.sql`. Driver is OTP `odbc`. This application does not start it and does not depend on a store application.

```erlang
{deps, [
    {sql_stream_store_mssql, "1.0.0"},
    {sql_stream_store_crypto_mssql, "1.0.0"}
]}.
```

`insert_key` binds hex and converts with `CONVERT(VARBINARY(1024), ?, 2)`. OTP `odbc` has no `VARBINARY` parameter.
