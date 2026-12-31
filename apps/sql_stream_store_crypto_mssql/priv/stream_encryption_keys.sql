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
-- OTP odbc has no VARBINARY parameter type. A varchar marker is not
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

-- op: update_key
-- Placeholders follow statement order: key, algorithm, wrapped, id.
UPDATE dbo.StreamEncryptionKeys
SET KeyMaterial = CONVERT(VARBINARY(1024), ?, 2),
    Algorithm = ?,
    Wrapped = ?
WHERE IdOriginal = ?;

-- op: list_keys
SELECT IdOriginal, KeyMaterial, Algorithm, Wrapped
FROM dbo.StreamEncryptionKeys;
