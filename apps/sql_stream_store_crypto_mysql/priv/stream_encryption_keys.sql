-- VARCHAR(1000) utf8mb4 is 4000 bytes. InnoDB rejects a key on
-- id_original: Specified key was too long; max key length is 3072
-- bytes. The column is not shortened. A prefix key would treat two
-- stream ids as one. id_hash is SHA-256 of the entire id. The trigger
-- sets it so insert_key still has three markers and key_material is
-- bound straight into VARBINARY, not padded by a CAST.

-- op: ensure
CREATE TABLE IF NOT EXISTS stream_encryption_keys (
  id_original        VARCHAR(1000) NOT NULL,
  id_hash            BINARY(32) NOT NULL DEFAULT x'0000000000000000000000000000000000000000000000000000000000000000',
  stream_id_internal INT NULL,
  key_material       VARBINARY(1024) NOT NULL,
  algorithm          VARCHAR(64) NOT NULL DEFAULT 'AES-256-GCM',
  wrapped            BOOLEAN NOT NULL DEFAULT FALSE,
  created_utc        TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id_hash),
  CONSTRAINT fk_stream_encryption_keys_stream
    FOREIGN KEY (stream_id_internal) REFERENCES streams (id_internal)
    ON DELETE CASCADE
) ENGINE = InnoDB
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;
DROP TRIGGER IF EXISTS stream_encryption_keys_hash;
CREATE TRIGGER stream_encryption_keys_hash
BEFORE INSERT ON stream_encryption_keys
FOR EACH ROW
SET NEW.id_hash = UNHEX(SHA2(NEW.id_original, 256));

-- op: insert_key
INSERT INTO stream_encryption_keys (id_original, key_material, algorithm)
VALUES (?, ?, ?);

-- op: select_key
SELECT key_material, algorithm, wrapped
FROM stream_encryption_keys
WHERE id_hash = UNHEX(SHA2(?, 256));

-- op: link_internal
-- The plan JOIN updates one arbitrary streams row and does not error.
-- A scalar subquery errors when more than one row matches. One marker.
-- No LIMIT 1. Zero matches sets nothing.
UPDATE stream_encryption_keys AS k
SET k.stream_id_internal = (
  SELECT s.id_internal FROM streams AS s WHERE s.id_original = k.id_original
)
WHERE k.id_hash = UNHEX(SHA2(?, 256))
  AND k.stream_id_internal IS NULL;

-- op: delete_original
DELETE FROM stream_encryption_keys WHERE id_hash = UNHEX(SHA2(?, 256));

-- op: delete_internal
DELETE FROM stream_encryption_keys WHERE stream_id_internal = ?;

-- op: update_key
-- Placeholders follow statement order: key, algorithm, wrapped, id.
UPDATE stream_encryption_keys
SET key_material = ?,
    algorithm = ?,
    wrapped = ?
WHERE id_hash = UNHEX(SHA2(?, 256));

-- op: list_keys
SELECT id_original, key_material, algorithm, wrapped
FROM stream_encryption_keys;
