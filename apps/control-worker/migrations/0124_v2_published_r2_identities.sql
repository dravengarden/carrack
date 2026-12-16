-- Class C. Permanent, independently verified R2 identity for a published
-- V2 attempt. This is evidence, NOT a new retention or GC authority.
CREATE TABLE v2_published_r2_identities (
    attempt_id TEXT PRIMARY KEY REFERENCES v2_write_attempts(attempt_id),
    bucket TEXT NOT NULL CHECK (bucket IN (
        'carrack-v2-staging-apac-tokyo', 'carrack-v2-ciphertext-apac-tokyo'
    )),
    physical_key TEXT NOT NULL,
    incarnation_id TEXT NOT NULL,
    r2_etag TEXT NOT NULL CHECK (
        length(r2_etag) BETWEEN 1 AND 256
        AND instr(r2_etag, '"') = 0
        AND instr(CAST(r2_etag AS BLOB), X'00') = 0
    ),
    encoded_bytes INTEGER NOT NULL CHECK (encoded_bytes > 0),
    sha256_hex TEXT NOT NULL CHECK (
        length(sha256_hex) = 64 AND sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    UNIQUE (bucket, physical_key, incarnation_id)
) WITHOUT ROWID;

CREATE INDEX v2_published_r2_identity_key_idx
    ON v2_published_r2_identities(physical_key, incarnation_id);

CREATE TRIGGER v2_published_r2_identity_insert_guard
BEFORE INSERT ON v2_published_r2_identities
WHEN EXISTS (
    SELECT 1 FROM v2_published_r2_identities i WHERE i.attempt_id = NEW.attempt_id
)
OR NOT EXISTS (
    SELECT 1
      FROM v2_write_attempts a
      JOIN v2_publication_winners w ON w.winning_attempt_id = a.attempt_id
     WHERE a.attempt_id = NEW.attempt_id
       AND a.state = 'published'
       AND ((a.attempt_kind = 'client_staging_upload' AND NEW.bucket = 'carrack-v2-staging-apac-tokyo')
         OR (a.attempt_kind = 'crypto_seal_encrypt' AND NEW.bucket = 'carrack-v2-ciphertext-apac-tokyo'))
       AND a.bucket = NEW.bucket AND w.bucket = NEW.bucket
       AND a.physical_key = NEW.physical_key AND w.physical_key = NEW.physical_key
       AND a.incarnation_id = NEW.incarnation_id AND w.incarnation_id = NEW.incarnation_id
       AND w.encoded_bytes = NEW.encoded_bytes
       AND w.cipher_sha256_hex = NEW.sha256_hex
)
BEGIN
    SELECT RAISE(ABORT, 'published R2 identity must bind an exact verified V2 winner');
END;

CREATE TRIGGER v2_published_r2_identity_no_update
BEFORE UPDATE ON v2_published_r2_identities
BEGIN
    SELECT RAISE(ABORT, 'published R2 identity is immutable');
END;

CREATE TRIGGER v2_published_r2_identity_no_delete
BEFORE DELETE ON v2_published_r2_identities
BEGIN
    SELECT RAISE(ABORT, 'published R2 identity is permanent');
END;

-- This immutable fence records the *existing* linearized decision. It is
-- permanent even when Class B ingest deletion evidence is compacted.
CREATE TABLE v2_committed_r2_retirement_fences (
    attempt_id TEXT PRIMARY KEY REFERENCES v2_published_r2_identities(attempt_id),
    copy_table TEXT NOT NULL CHECK (copy_table IN ('staging_copies', 'ingest_copy_deletions')),
    commit_request_id TEXT NOT NULL CHECK (
        length(commit_request_id) = 64 AND commit_request_id NOT GLOB '*[^0-9a-f]*'
    )
) WITHOUT ROWID;

CREATE TRIGGER v2_committed_r2_retirement_no_update
BEFORE UPDATE ON v2_committed_r2_retirement_fences
BEGIN
    SELECT RAISE(ABORT, 'committed R2 retirement fence is immutable');
END;

CREATE TRIGGER v2_committed_r2_retirement_no_delete
BEFORE DELETE ON v2_committed_r2_retirement_fences
BEGIN
    SELECT RAISE(ABORT, 'committed R2 retirement fence is permanent');
END;

CREATE TRIGGER staging_copies_published_r2_no_active_pins
BEFORE UPDATE OF state ON staging_copies
WHEN NEW.state = 'delete_committed' AND OLD.state != 'delete_committed'
 AND EXISTS (
    SELECT 1 FROM v2_published_r2_identities i
    JOIN storage_pools sp ON sp.bucket_name = i.bucket
    JOIN v2_write_attempts a ON a.attempt_id = i.attempt_id
    JOIN v2_attempt_pins p ON p.attempt_id = i.attempt_id
    WHERE i.physical_key = NEW.physical_key AND i.incarnation_id = NEW.incarnation_id
      AND a.dataset_id = NEW.dataset_id AND sp.storage_pool_id = NEW.storage_pool_id
      AND p.released_at_ms IS NULL
)
BEGIN
    SELECT RAISE(ABORT, 'R2 retirement requires all attempt pins released');
END;

CREATE TRIGGER staging_copies_published_r2_fence
AFTER UPDATE OF state ON staging_copies
WHEN NEW.state = 'delete_committed' AND OLD.state != 'delete_committed'
BEGIN
    INSERT INTO v2_committed_r2_retirement_fences (
        attempt_id, copy_table, commit_request_id
    )
    SELECT i.attempt_id, 'staging_copies', NEW.commit_request_id
      FROM v2_published_r2_identities i
      JOIN storage_pools sp ON sp.bucket_name = i.bucket
      JOIN v2_write_attempts a ON a.attempt_id = i.attempt_id
     WHERE i.physical_key = NEW.physical_key AND i.incarnation_id = NEW.incarnation_id
       AND a.dataset_id = NEW.dataset_id AND sp.storage_pool_id = NEW.storage_pool_id;
END;

CREATE TRIGGER ingest_copy_deletions_published_r2_no_active_pins
BEFORE UPDATE OF state ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed' AND OLD.state != 'delete_committed'
 AND EXISTS (
    SELECT 1 FROM v2_published_r2_identities i
    JOIN storage_pools sp ON sp.bucket_name = i.bucket
    JOIN v2_write_attempts a ON a.attempt_id = i.attempt_id
    JOIN v2_attempt_pins p ON p.attempt_id = i.attempt_id
    WHERE i.physical_key = NEW.physical_key AND i.incarnation_id = NEW.incarnation_id
      AND a.dataset_id = NEW.dataset_id AND sp.storage_pool_id = NEW.storage_pool_id
      AND p.released_at_ms IS NULL
)
BEGIN
    SELECT RAISE(ABORT, 'R2 retirement requires all attempt pins released');
END;

CREATE TRIGGER ingest_copy_deletions_published_r2_fence
AFTER UPDATE OF state ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed' AND OLD.state != 'delete_committed'
BEGIN
    INSERT INTO v2_committed_r2_retirement_fences (
        attempt_id, copy_table, commit_request_id
    )
    SELECT i.attempt_id, 'ingest_copy_deletions', NEW.commit_request_id
      FROM v2_published_r2_identities i
      JOIN storage_pools sp ON sp.bucket_name = i.bucket
      JOIN v2_write_attempts a ON a.attempt_id = i.attempt_id
     WHERE i.physical_key = NEW.physical_key AND i.incarnation_id = NEW.incarnation_id
       AND a.dataset_id = NEW.dataset_id AND sp.storage_pool_id = NEW.storage_pool_id;
END;

CREATE TRIGGER v2_committed_r2_retirement_insert_guard
BEFORE INSERT ON v2_committed_r2_retirement_fences
WHEN EXISTS (
    SELECT 1 FROM v2_committed_r2_retirement_fences f WHERE f.attempt_id = NEW.attempt_id
)
OR NOT EXISTS (
    SELECT 1 FROM v2_published_r2_identities i
    JOIN storage_pools sp ON sp.bucket_name = i.bucket
    JOIN v2_write_attempts a ON a.attempt_id = i.attempt_id
    WHERE i.attempt_id = NEW.attempt_id AND (
        (NEW.copy_table = 'staging_copies' AND EXISTS (
            SELECT 1 FROM staging_copies c
             WHERE c.physical_key = i.physical_key AND c.incarnation_id = i.incarnation_id
               AND c.storage_pool_id = sp.storage_pool_id AND c.dataset_id = a.dataset_id
               AND c.state = 'delete_committed' AND c.commit_request_id = NEW.commit_request_id
        ))
        OR (NEW.copy_table = 'ingest_copy_deletions' AND EXISTS (
            SELECT 1 FROM ingest_copy_deletions c
             WHERE c.physical_key = i.physical_key AND c.incarnation_id = i.incarnation_id
               AND c.storage_pool_id = sp.storage_pool_id AND c.dataset_id = a.dataset_id
               AND c.state = 'delete_committed' AND c.commit_request_id = NEW.commit_request_id
        ))

    )
)
BEGIN
    SELECT RAISE(ABORT, 'R2 retirement fence requires the exact linearized commit');
END;

CREATE TRIGGER v2_pin_no_committed_r2_retirement
BEFORE INSERT ON v2_attempt_pins
WHEN EXISTS (
    SELECT 1 FROM v2_committed_r2_retirement_fences f WHERE f.attempt_id = NEW.attempt_id
)
BEGIN
    SELECT RAISE(ABORT, 'cannot pin an attempt after linearized copy retirement');
END;
