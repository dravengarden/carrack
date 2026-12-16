PRAGMA foreign_keys = ON;

-- A claim response is not durable evidence that Hawk persisted the assignment.
-- Credential recovery is the acknowledgement sent only after the local claim
-- file has been fsynced. Unacknowledged claims may therefore return to the
-- queue quickly without stealing acknowledged in-flight downloads.
ALTER TABLE task_materialization_claims
    ADD COLUMN acknowledged_at_ms INTEGER;

CREATE INDEX task_materialization_claims_acknowledgement
    ON task_materialization_claims(state, acknowledged_at_ms, claimed_at_ms);
