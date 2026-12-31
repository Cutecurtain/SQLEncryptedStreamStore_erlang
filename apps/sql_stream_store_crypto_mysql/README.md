# sql_stream_store_crypto_mysql

MySQL key adapter. One module. SQL is `priv/stream_encryption_keys.sql`.

Tested against MySQL 5.6, which is what [SQL Stream Store](https://github.com/Cutecurtain/SQLStreamStore_erlang) uses.

## Depend

```erlang
{deps, [
    {sql_stream_store_mysql, "1.1.0"},
    {sql_stream_store_crypto_mysql, "2.0.0"}
]}.
```

That pulls `sql_stream_store_crypto` and, through the store, `mysql`. This package does not depend on `mysql` or the store application. A missing driver fails when this adapter is used. The package is not on Hex yet. Until it is, depend on this repository.

## Usage

The database and the store schema must already exist. There is no schema name. The key table sits next to `streams` in the database you connect to. Do not create a second database for keys.

```erlang
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

application:ensure_all_started(sql_stream_store_mysql),

Connect = fun() ->
    mysql:start_link([
        {host, "127.0.0.1"},
        {port, 3306},
        {user, "root"},
        {password, "secret"},
        {database, "events"}
    ])
end,

{ok, Pid} = sql_stream_store_mysql_store:start(#{
    connect => Connect,
    get_utc_now => fun() -> erlang:system_time(microsecond) end
}),
ok = sql_stream_store_mysql_store:create_schema_if_not_exists(Pid),
EventStore = sql_stream_store:store(sql_stream_store_mysql_store, Pid),

{ok, Keys} = sql_stream_store_crypto_mysql:start_link(#{connect => Connect}),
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

Each call connects, runs `SET NAMES utf8mb4`, then the statement, and `mysql:stop/1`. MySQL 5.6 creates a database as latin1 unless `character_set_server` is utf8mb4. Store procedure parameters take that charset. A non-ascii stream id needs the database created as utf8mb4.

`id_original` stays `VARCHAR(1000)`. InnoDB cannot index that column under utf8mb4. The unique key is SHA-256 of the entire id, not a prefix.

Append, read, and shred go through `sql_stream_store` and `sql_stream_store_crypto`. See [sql_stream_store_crypto](../sql_stream_store_crypto/README.md).
