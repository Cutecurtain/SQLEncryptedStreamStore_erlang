# HAL and HTTP

Shared design is [overview.md](overview.md). If this file disagrees with the overview, the overview wins. There is no key table on this path, and no `sql_stream_store_crypto_hal` application. HAL and HTTP use the dialect behind the store, or the memory adapter. Do not edit `SQLStreamStore_erlang`.

## Server-side

Wrap the SQL store with the adapter for that database. Pass the wrapper to HAL.

```erlang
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
ok = sql_stream_store_crypto:ensure_schema(Store),
{ok, Listener} = sql_stream_store_hal:start_link(Store, #{}),
```

`Keys` carries `app => sql_stream_store_crypto_postgres`. Swap the adapter for MySQL, SQL Server, or SQLite. The wrapper module does not change. Do not add a crypto package that depends on every dialect.

HAL and every HTTP client of that listener see plaintext. The wire is plaintext. TLS is separate. The messages table holds envelopes. The key table is the Postgres, MySQL, SQL Server, or SQLite table. Shred is `crypto_shred/2` on the server. Do not add a HAL route.

Stop the listener before disposing the wrapper. `stop/1` does not dispose the store. The wrapper does not stop the key adapter.

A stream read of a shredded stream is `{error, shredded}` at the wrapper. HAL maps unknown errors the way it already does. Do not teach HAL the atom. Record the status in a comment if a test observes it. Do not assert a status that has not been seen.

Read-all redacts. That is the wrapper.

## Client-side

Wrap the HTTP client. Keys are not in the server database unless this client is also allowed to open it.

A client that can open the database uses the same adapter as the server (`sql_stream_store_crypto_postgres` and so on) and is the server-side deployment plus a hop. Do not also wrap the store behind HAL. Two DEKs, and one side cannot read the other.

A client that cannot open the database uses `sql_stream_store_crypto_keys_memory`. Those keys die with the node. v1 does not add a file backend that is not the SQLite adapter. A client that can open a local SQLite file uses `sql_stream_store_crypto_sqlite` for keys and the HTTP client for events. That is still the common wrapper. No HTTP key table.

Do not point the key adapter at a HAL URL. There is no key API on the wire, and a DEK in a header is the opposite of this library.

## Tests

The HAL suite lives in the common application. Its test profile may depend on `sql_stream_store_in_memory`, `sql_stream_store_hal`, and `sql_stream_store_http`. No Docker. No driver. No dialect package. The sibling prefix stripper is not copied. The HTTP client talks to HAL on port 0 at `http://127.0.0.1:{port}/`.

- Server-side: HAL on the wrapper. HTTP client reads plaintext. A read on the unwrapped in-memory store returns an envelope.
- Shred on the wrapper. The HTTP client's stream read fails the way HAL already fails an unknown error.
- `set_stream_metadata` through the HTTP client still round-trips.
- Client-side: plain store behind HAL, wrapper around the HTTP client, memory adapter. Unwrapped store read is an envelope. Shred on the wrapper. A new wrapper with an empty memory adapter cannot read the event.

## Done

- No new module under `sql_stream_store_hal` or `sql_stream_store_http`.
- No `sql_stream_store_crypto_hal` application.
- No fifth key table.
- README shows the server-side wrap, and one paragraph for the client-side wrap.
