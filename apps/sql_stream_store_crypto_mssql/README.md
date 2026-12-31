# sql_stream_store_crypto_mssql

SQL Server key adapter. One module. SQL is `priv/stream_encryption_keys.sql`.

The driver is OTP `odbc`. This application does not start it and does not depend on a store application. The machine needs ODBC Driver 18 for SQL Server.

## Depend

```erlang
{deps, [
    {sql_stream_store_mssql, "1.1.0"},
    {sql_stream_store_crypto_mssql, "2.0.0"}
]}.
```

That pulls `sql_stream_store_crypto`. It does not pull Postgres, MySQL, or SQLite. The store application starts `odbc` when that store is in use. The package is not on Hex yet. Until it is, depend on this repository.

## Usage

The database and the store schema must already exist. Use the connection string the store already uses. `Encrypt=no` matches that port: no certificate is installed, and Driver 18 encrypts by default.

```erlang
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

application:ensure_all_started(sql_stream_store_mssql),

Connect = fun() ->
    odbc:connect(
        "Driver={ODBC Driver 18 for SQL Server};"
        "Server=127.0.0.1,1433;Uid=sa;Pwd={password};"
        "Database=events;Encrypt=no",
        []
    )
end,

{ok, Pid} = sql_stream_store_mssql_store:start(#{
    connect => Connect,
    schema => <<"dbo">>,
    get_utc_now => fun() -> erlang:system_time(microsecond) end
}),
ok = sql_stream_store_mssql_store:create_schema_if_not_exists(Pid),
EventStore = sql_stream_store:store(sql_stream_store_mssql_store, Pid),

{ok, Keys} = sql_stream_store_crypto_mssql:start_link(#{connect => Connect}),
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

OTP `odbc` has no `VARBINARY` parameter. `insert_key` binds hex and converts with `CONVERT(VARBINARY(1024), ?, 2)`. A duplicate key from Driver 18 is often `{"01000", 3621, Message}`, not SQLSTATE `23000`. Both are mapped. A missing table is not a duplicate.

Append, read, and shred go through `sql_stream_store` and `sql_stream_store_crypto`. See [sql_stream_store_crypto](../sql_stream_store_crypto/README.md).
