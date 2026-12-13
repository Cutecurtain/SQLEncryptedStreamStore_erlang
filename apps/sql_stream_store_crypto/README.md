# sql_stream_store_crypto

Wrapper, envelope, and key state machine. This application does not open a database and does not name a dialect.

Depend on it only if you are writing an adapter. A caller depends on the store they already use and the matching `sql_stream_store_crypto_*` package. That package depends on this one.

```erlang
{deps, [
    {sql_stream_store_crypto, "1.0.0"}
]}.
```

That pulls `sql_stream_store_common` 1.0.0. It does not pull a driver, a store application, or a dialect package.

The contract is [docs/overview.md](../../docs/overview.md) in the repository.
