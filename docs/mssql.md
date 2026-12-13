# SQL Server

Shared design is [overview.md](overview.md). If this file disagrees with the overview, the overview wins. This file is `sql_stream_store_crypto_mssql` and its SQL. Do not edit `SQLStreamStore_erlang`.

## Package

`sql_stream_store_crypto_mssql` depends on `sql_stream_store_crypto`. It does not depend on a store application. `odbc` is OTP. This application does not start it and does not list it. The caller already lists `sql_stream_store_mssql`, which starts `odbc` when that store is in use. Publish from `apps/sql_stream_store_crypto_mssql`. Do not publish from the repository root.

## What this module is

`sql_stream_store_crypto_mssql`. `exec/3` and `exec_script/2` only. It does not encrypt, does not call `sql_stream_store`, and does not return `shredded`.

```erlang
#{
  connect => fun(() -> {ok, Ref} | {error, term()}),
  app => sql_stream_store_crypto_mssql
}
```

The caller does not pass `app`. `start_link/1` inserts it. The machine loads `code:priv_dir(sql_stream_store_crypto_mssql)` plus `stream_encryption_keys.sql`. There is no `priv/mssql/` directory.

Use the connection string the store already uses. Do not copy `sql_stream_store_mssql_conn` into this repo. Disconnect in `after`. A failed disconnect must not hide the query result.

The store's tables are `dbo.Streams`, `IdInternal`, `IdOriginal`. The key table uses that casing so the foreign key is obvious. The common machine still talks about `id_original`. The SQL file is the only place the casing lives.

## Schema

`priv/stream_encryption_keys.sql` in this application. SQL Server 2012+ rejects `CREATE TABLE IF NOT EXISTS`. The `ensure` section checks `OBJECT_ID`.

`odbc` may reject a multi-statement batch. `exec_script/2` splits on a line that is only `GO` and runs the pieces in order. The other operations are single statements and go through `exec/3`. Parameter marker is `?`.

```sql
-- op: ensure
IF OBJECT_ID(N'dbo.StreamEncryptionKeys', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.StreamEncryptionKeys (
        IdOriginal       NVARCHAR(1000) NOT NULL,
        StreamIdInternal INT NULL,
        KeyMaterial      VARBINARY(1024) NOT NULL,
        Algorithm        NVARCHAR(64) NOT NULL
            CONSTRAINT DF_StreamEncryptionKeys_Algorithm DEFAULT N'AES-256-GCM',
        Wrapped          BIT NOT NULL
            CONSTRAINT DF_StreamEncryptionKeys_Wrapped DEFAULT 0,
        CreatedUtc       DATETIME2 NOT NULL
            CONSTRAINT DF_StreamEncryptionKeys_CreatedUtc DEFAULT SYSUTCDATETIME(),
        CONSTRAINT PK_StreamEncryptionKeys PRIMARY KEY CLUSTERED (IdOriginal),
        CONSTRAINT FK_StreamEncryptionKeys_Streams
            FOREIGN KEY (StreamIdInternal) REFERENCES dbo.Streams (IdInternal)
            ON DELETE CASCADE
    );
END
GO
IF NOT EXISTS (
    SELECT 1 FROM sys.indexes
    WHERE name = N'UQ_StreamEncryptionKeys_StreamIdInternal'
      AND object_id = OBJECT_ID(N'dbo.StreamEncryptionKeys', N'U'))
BEGIN
    CREATE UNIQUE NONCLUSTERED INDEX UQ_StreamEncryptionKeys_StreamIdInternal
        ON dbo.StreamEncryptionKeys (StreamIdInternal)
        WHERE StreamIdInternal IS NOT NULL;
END

-- op: insert_key
-- OTP odbc has no VARBINARY parameter. A varchar marker is not
-- implicitly converted (SQLSTATE 42000, native 257). Style 2 is hex
-- without a 0x prefix. The marker stays ?.
INSERT INTO dbo.StreamEncryptionKeys (IdOriginal, KeyMaterial, Algorithm)
VALUES (?, CONVERT(VARBINARY(1024), ?, 2), ?);

-- op: select_key
SELECT KeyMaterial, Algorithm, Wrapped
FROM dbo.StreamEncryptionKeys
WHERE IdOriginal = ?;

-- op: link_internal
-- UPDATE...FROM picks an arbitrary Streams.IdInternal when more than
-- one row matches, and does not error. A scalar subquery does. Do not
-- take TOP 1. Zero matching streams updates nothing.
UPDATE k
SET k.StreamIdInternal = (
    SELECT s.IdInternal
    FROM dbo.Streams AS s
    WHERE s.IdOriginal = k.IdOriginal
)
FROM dbo.StreamEncryptionKeys AS k
WHERE k.IdOriginal = ?
  AND k.StreamIdInternal IS NULL
  AND EXISTS (
      SELECT 1
      FROM dbo.Streams AS s
      WHERE s.IdOriginal = k.IdOriginal
  );

-- op: delete_original
DELETE FROM dbo.StreamEncryptionKeys WHERE IdOriginal = ?;

-- op: delete_internal
DELETE FROM dbo.StreamEncryptionKeys WHERE StreamIdInternal = ?;
```

`VARBINARY(1024)`, not `VARBINARY(32)`. `BIT`, not `BOOLEAN`. `SYSUTCDATETIME()`, not `GETDATE()`.

Do not use `MERGE` for get-or-create. Map SQLSTATE `23000` to `duplicate`. Driver 18 with the store's connect options did not return `23000` for a primary-key clash. The spiked tuple was `{"01000", 3621, Message}` and the message contained `Violation of PRIMARY KEY constraint` and `duplicate key`. Map that message too. A missing table was `{"42S02", 208, _}` and is not `duplicate`.

OTP `odbc` has no `VARBINARY` parameter. Bind the key as hex and let the `CONVERT` in `insert_key` turn it into bytes. `VARBINARY` comes back as a hex character list, or as a hex binary when `binary_strings` is on. Decode it. `NVARCHAR` comes back as UTF-16LE. Decode `algorithm` to a UTF-8 binary. `BIT` came back as `true` or `false`. `0` and `1` are accepted too.

`sql_wlongvarchar` is ntext and cannot be compared to `NVARCHAR`. Text parameters are `sql_wvarchar` UTF-16.

`IdOriginal` compare uses the database collation. Do not set a different collation on this column. A binary collation would miss the row the store treats as the same stream.

More than one `Streams` row for that `IdOriginal` is `{error, {ambiguous_stream, IdOriginal}}`. Do not take `TOP 1`. No `MERGE`.

`ensure` twice is `ok`. Missing `dbo.Streams` fails the foreign key. Do not create `Streams`.

## Integration test

The test profile depends on `sql_stream_store_mssql` from Hex, and on nothing else from this library. The fixture and container are symlinks to the sibling. Do not copy them. If Docker or the ODBC driver is missing, stop and report that. Do not install a driver unless the user asks. Do not delete the suite.

Export both `init_per_suite/1` and `end_per_suite/1`. Common Test calls the missing one and fails with `undef`. `init_per_suite` runs in another process, so a linked store dies with it. Start the store in `init_per_testcase`. `end_per_suite` removes the container.

- `ensure_schema_twice`
- `append_stores_envelope_not_plaintext`
- `read_returns_original`
- `shred_leaves_ciphertext_and_read_fails`
- `set_stream_metadata_keeps_maxage`
- `get_or_create_twice_one_row`
- `delete_stream_removes_key`

## Done

- Adapter is connect, bind, type normalize, batch split, `duplicate`. No envelope code.
- This application does not start `odbc` and does not depend on a store application.
- No change under `../SQLStreamStore_erlang`.
