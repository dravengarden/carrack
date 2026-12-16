CREATE TABLE catalog_consumer_acceptances (
    acceptance_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL REFERENCES catalogs(catalog_id),
    consumer_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    state_root_hex TEXT NOT NULL CHECK (length(state_root_hex) = 64),
    accepted_at_ms INTEGER NOT NULL,
    UNIQUE (catalog_id, consumer_id, generation, sequence)
);

CREATE INDEX catalog_consumer_acceptances_progress
    ON catalog_consumer_acceptances(
        catalog_id, consumer_id, generation, sequence
    );
