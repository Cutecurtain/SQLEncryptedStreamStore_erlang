# sql_stream_store_crypto

Wrapper, envelope, and the key state machine. This application does not open a database and does not name a dialect.

A Postgres, MySQL, SQL Server, or SQLite package gives you the key adapter. This application does not.

## Depend

This comes in with whichever crypto package you depend on. You do not usually list it yourself.

```erlang
{deps, [
    {sql_stream_store_crypto, "2.1.1"}
]}.
```

That pulls `sql_stream_store_common` 1.1.0. It does not pull a driver, a store application, or a dialect package. The package is not on Hex yet. Until it is, depend on this repository.

## Usage

Start the store you already use, start the matching key adapter, then wrap. After the wrap, keep calling `sql_stream_store:*`. See the dialect README for the connect fun.

```erlang
-include_lib("sql_stream_store_common/include/sql_stream_store.hrl").

{ok, Provider} = sql_stream_store_crypto_local_key:start_link(#{
    kid => <<"local-1">>,
    key => MasterKey32
}),
{ok, Store} = sql_stream_store_crypto:start_link(EventStore, #{
    keys => Keys,
    key_provider => Provider
}),
ok = sql_stream_store_crypto:ensure_schema(Store),

{ok, #append_result{}} = sql_stream_store:append_to_stream(
    Store,
    <<"orders-1">>,
    ?EXPECTED_VERSION_NO_STREAM,
    [
        #new_stream_message{
            message_id = <<"00000000-0000-0000-0000-000000000001">>,
            type = <<"OrderPlaced">>,
            json_data = <<"{\"id\":1}">>,
            json_metadata = <<"{}">>
        }
    ]
),

{ok, #read_stream_page{messages = [Message]}} = sql_stream_store:read_stream_forwards(
    Store,
    <<"orders-1">>,
    ?STREAM_VERSION_START,
    10,
    true
),
<<"{\"id\":1}">> = Message#stream_message.json_data,

ok = sql_stream_store_crypto:crypto_shred(Store, <<"orders-1">>).
```

`EventStore` is any `{store, Module, State}`. `Keys` is `{keys, Module, State}`. `ensure_schema/1` creates the key table. It does not create `streams`.

Append encrypts `json_data`. `json_metadata` is encrypted by default. The read above is the same call as on an unwrapped store. `json_data` is the original binary, not the envelope. `read_next`, `get_json_data`, and subscriptions return plaintext too. A read with prefetch `false` leaves `json_data` unset. Call `sql_stream_store:get_json_data/1`.

A stream read after shred is `{error, shredded}`, unless `on_shredded` is `{redact, Binary}`. Read-all and subscriptions redact that message and do not fail the page. Shred, the backup warning, and the metadata-stream gap are in the [root README](../../README.md).

A client that cannot open the database uses `sql_stream_store_crypto_keys_memory`. Those keys die with the node. Do not also wrap the store behind HAL.
