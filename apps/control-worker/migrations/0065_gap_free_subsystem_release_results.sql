ALTER TABLE release_deployment_results
RENAME TO release_deployment_results_legacy;

CREATE TABLE release_deployment_results (
    intent_id TEXT PRIMARY KEY REFERENCES operator_intents(operator_intent_id),
    dispatch_id TEXT NOT NULL UNIQUE REFERENCES release_deployment_dispatches(dispatch_id),
    plan_digest_hex TEXT NOT NULL CHECK (length(plan_digest_hex) = 64),
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    observed_release_sha256_hex TEXT CHECK (
        observed_release_sha256_hex IS NULL OR length(observed_release_sha256_hex) = 64
    ),
    stopped_at_ms INTEGER,
    started_at_ms INTEGER,
    actual_gap_seconds INTEGER,
    gap_evidence_sha256_hex TEXT CHECK (
        gap_evidence_sha256_hex IS NULL OR length(gap_evidence_sha256_hex) = 64
    ),
    evidence_summary TEXT NOT NULL,
    error_code TEXT,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    reported_at_ms INTEGER NOT NULL,
    CHECK (
        (
            outcome = 'succeeded' AND
            observed_release_sha256_hex IS NOT NULL AND
            error_code IS NULL AND
            (
                (
                    stopped_at_ms IS NULL AND
                    started_at_ms IS NULL AND
                    actual_gap_seconds IS NULL AND
                    gap_evidence_sha256_hex IS NULL
                ) OR
                (
                    stopped_at_ms IS NOT NULL AND
                    started_at_ms IS NOT NULL AND
                    started_at_ms >= stopped_at_ms AND
                    actual_gap_seconds IS NOT NULL AND
                    actual_gap_seconds >= 0 AND
                    gap_evidence_sha256_hex IS NOT NULL
                )
            )
        ) OR
        (outcome = 'failed' AND error_code IS NOT NULL)
    )
);

INSERT INTO release_deployment_results (
    intent_id,
    dispatch_id,
    plan_digest_hex,
    outcome,
    observed_release_sha256_hex,
    stopped_at_ms,
    started_at_ms,
    actual_gap_seconds,
    gap_evidence_sha256_hex,
    evidence_summary,
    error_code,
    idempotency_key,
    request_sha256_hex,
    reported_at_ms
)
SELECT
    intent_id,
    dispatch_id,
    plan_digest_hex,
    outcome,
    observed_release_sha256_hex,
    stopped_at_ms,
    started_at_ms,
    actual_gap_seconds,
    gap_evidence_sha256_hex,
    evidence_summary,
    error_code,
    idempotency_key,
    request_sha256_hex,
    reported_at_ms
FROM release_deployment_results_legacy;

DROP TABLE release_deployment_results_legacy;
