CREATE TABLE catalog_commit_decisions (
    decision_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL REFERENCES catalogs(catalog_id),
    generation INTEGER NOT NULL CHECK (generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    state_root_hex TEXT NOT NULL CHECK (length(state_root_hex) = 64),
    audit_reason TEXT NOT NULL CHECK (length(audit_reason) BETWEEN 8 AND 512),
    decided_by TEXT NOT NULL,
    decided_at_ms INTEGER NOT NULL,
    UNIQUE (catalog_id, generation, sequence)
);

CREATE INDEX catalog_commit_decisions_catalog
    ON catalog_commit_decisions(catalog_id, generation, sequence);
