-- op: ensure
CREATE TABLE IF NOT EXISTS stream_encryption_keys (
  id_original        TEXT NOT NULL PRIMARY KEY,
  stream_id_internal INTEGER NULL
    REFERENCES streams (id_internal) ON DELETE CASCADE,
  key_material       BLOB NOT NULL,
  algorithm          TEXT NOT NULL DEFAULT 'AES-256-GCM',
  wrapped            INTEGER NOT NULL DEFAULT 0,
  created_utc        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_stream_encryption_keys_internal
  ON stream_encryption_keys (stream_id_internal)
  WHERE stream_id_internal IS NOT NULL;

-- op: insert_key
INSERT INTO stream_encryption_keys (id_original, key_material, algorithm)
VALUES (?1, ?2, ?3);

-- op: select_key
SELECT key_material, algorithm, wrapped
FROM stream_encryption_keys
WHERE id_original = ?1;

-- op: link_internal
UPDATE stream_encryption_keys
SET stream_id_internal = (
  SELECT id_internal FROM streams WHERE id_original = ?1
)
WHERE id_original = ?1
  AND stream_id_internal IS NULL
  AND (SELECT COUNT(*) FROM streams WHERE id_original = ?1) = 1;

-- op: delete_original
DELETE FROM stream_encryption_keys WHERE id_original = ?1;

-- op: delete_internal
DELETE FROM stream_encryption_keys WHERE stream_id_internal = ?1;

-- op: update_key
UPDATE stream_encryption_keys
SET key_material = ?1,
    algorithm = ?2,
    wrapped = ?3
WHERE id_original = ?4;

-- op: list_keys
SELECT id_original, key_material, algorithm, wrapped
FROM stream_encryption_keys;
