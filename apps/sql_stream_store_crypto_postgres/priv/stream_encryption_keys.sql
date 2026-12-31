-- op: ensure
CREATE TABLE IF NOT EXISTS __schema__.stream_encryption_keys (
  id_original        VARCHAR(1000) NOT NULL,
  stream_id_internal INT NULL
    REFERENCES __schema__.streams (id_internal) ON DELETE CASCADE,
  key_material       BYTEA NOT NULL,
  algorithm          TEXT NOT NULL DEFAULT 'AES-256-GCM',
  wrapped            BOOLEAN NOT NULL DEFAULT FALSE,
  created_utc        TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT pk_stream_encryption_keys PRIMARY KEY (id_original)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_stream_encryption_keys_internal
  ON __schema__.stream_encryption_keys (stream_id_internal)
  WHERE stream_id_internal IS NOT NULL;

-- op: insert_key
INSERT INTO __schema__.stream_encryption_keys (id_original, key_material, algorithm)
VALUES ($1, $2, $3)
ON CONFLICT (id_original) DO NOTHING
RETURNING key_material, algorithm, wrapped;

-- op: select_key
SELECT key_material, algorithm, wrapped
FROM __schema__.stream_encryption_keys
WHERE id_original = $1;

-- op: link_internal
UPDATE __schema__.stream_encryption_keys AS k
SET stream_id_internal = s.id_internal
FROM __schema__.streams AS s
WHERE k.id_original = $1
  AND s.id_original = $1
  AND k.stream_id_internal IS NULL;

-- op: delete_original
DELETE FROM __schema__.stream_encryption_keys WHERE id_original = $1;

-- op: delete_internal
DELETE FROM __schema__.stream_encryption_keys WHERE stream_id_internal = $1;

-- op: update_key
UPDATE __schema__.stream_encryption_keys
SET key_material = $1,
    algorithm = $2,
    wrapped = ($3 <> 0)
WHERE id_original = $4;

-- op: list_keys
SELECT id_original, key_material, algorithm, wrapped
FROM __schema__.stream_encryption_keys;
