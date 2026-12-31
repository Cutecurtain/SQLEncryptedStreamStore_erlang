# sql_stream_store_crypto_postgres

Postgres key adapter. One module. SQL is `priv/stream_encryption_keys.sql`.

## Depend

```erlang
{deps, [
    {sql_stream_store_postgres, "1.1.0"},
    {sql_stream_store_crypto_postgres, "2.1.0"}
]}.
```

That pulls `sql_stream_store_crypto` and, through the store, `epgsql`. This package does not depend on `epgsql`, `sql_stream_store_postgres`, or another dialect. A missing driver fails when this adapter is used, not when it compiles. The package is not on Hex yet. Until it is, depend on this repository.

## Usage

The database and the store schema must already exist. Use the same `connect` fun as the store. Each call connects, runs one statement, and closes. It does not take the store's connection.

```erlang
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

application:ensure_all_started(sql_stream_store_postgres),

Connect = fun() ->
    epgsql:connect(#{
        host => "127.0.0.1",
        username => "postgres",
        database => "events",
        port => 5432
    })
end,

{ok, Pid} = sql_stream_store_postgres_store:start(#{
    connect => Connect,
    schema => <<"dbo">>,
    get_utc_now => fun() -> erlang:system_time(microsecond) end
}),
ok = sql_stream_store_postgres_store:create_schema_if_not_exists(Pid),
EventStore = sql_stream_store:store(sql_stream_store_postgres_store, Pid),

{ok, Keys} = sql_stream_store_crypto_postgres:start_link(#{
    connect => Connect,
    schema => <<"dbo">>
}),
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

`schema` defaults to `<<"dbo">>`. `start_link/1` puts `app => sql_stream_store_crypto_postgres` in the state. The machine loads `priv/stream_encryption_keys.sql` from that application.

Append, read, and shred go through `sql_stream_store` and `sql_stream_store_crypto`. See [sql_stream_store_crypto](../sql_stream_store_crypto/README.md).

`ensure_schema/1` creates the key table. It does not create `streams`. This adapter starts no process. `dispose/1` on the wrapper does not stop a key adapter.
