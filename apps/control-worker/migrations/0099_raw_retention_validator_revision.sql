-- Allow one bounded revalidation of accepted legacy direct-mirror ledgers.
-- No decision is released by this migration. The controller must re-read the
-- exact digest-bound reference and pass all current policy and object checks.
ALTER TABLE task_raw_retirement_decisions
    ADD COLUMN validator_revision INTEGER NOT NULL DEFAULT 1
        CHECK (validator_revision BETWEEN 1 AND 2);
