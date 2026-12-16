//! Deterministic compilation of scheduled catalog scans into finite tasks.

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::preset::{
    AutomationPresetDocument, CatalogScanConfiguration, ProgramConfiguration, ProgramKind,
};
use crate::storage_placement;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Catalog scan compiler outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CatalogScanOutcome {
    /// Exact scan task exists.
    Planned {
        /// Task identity.
        task_id: String,
        /// Catalog identity.
        catalog_id: String,
        /// Frozen catalog generation.
        catalog_generation: u64,
    },
    /// Preset document or schedule no longer decodes exactly.
    InvalidPreset,
    /// Catalog is inactive or absent.
    CatalogInactive {
        /// Configured catalog identity.
        catalog_id: String,
        /// Preset policy generation.
        expected_generation: u64,
    },
    /// Catalog policy generation differs from the preset.
    PolicyGenerationDrift {
        /// Configured catalog identity.
        catalog_id: String,
        /// Preset policy generation.
        expected_generation: u64,
    },
    /// One adjacent candidate still awaits an explicit commit decision.
    CatalogCandidatePending {
        /// Catalog identity.
        catalog_id: String,
        /// Active catalog generation.
        catalog_generation: u64,
    },
    /// No active regional staging pool is available.
    NoStoragePool {
        /// Configured catalog identity.
        catalog_id: String,
        /// Active catalog generation.
        catalog_generation: u64,
    },
}

#[derive(Deserialize)]
struct PresetRow {
    document_json: String,
}

#[derive(Deserialize)]
struct CatalogRow {
    catalog_id: String,
    dataset_id: String,
    source: String,
    source_region: String,
    sync_policy_json: String,
    source_bucket: String,
    source_scope_digest_hex: String,
    policy_generation: u64,
    active_generation: u64,
    committed_sequence: u64,
    committed_state_root_hex: Option<String>,
    predecessor_snapshot_artifact_id: Option<String>,
    predecessor_snapshot_storage_pool_id: Option<String>,
    predecessor_snapshot_bucket: Option<String>,
    predecessor_snapshot_object_key: Option<String>,
    predecessor_snapshot_object_generation: Option<String>,
    predecessor_snapshot_schema_id: Option<String>,
    predecessor_snapshot_compressed_bytes: Option<u64>,
    predecessor_snapshot_sha256_hex: Option<String>,
}

#[derive(Deserialize)]
struct ExistingTaskRow {
    task_id: String,
    spec_sha256_hex: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn value_string(value: &str) -> JsValue {
    JsValue::from_str(value)
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn canonical(value: &Value) -> String {
    match value {
        Value::Array(values) => format!(
            "[{}]",
            values.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by_key(|(key, _)| *key);
            format!(
                "{{{}}}",
                entries
                    .into_iter()
                    .map(|(key, value)| format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("object key serializes"),
                        canonical(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        _ => serde_json::to_string(value).expect("JSON value serializes"),
    }
}

async fn configuration(
    database: &D1Database,
    preset_id: &str,
    preset_revision: u64,
    schedule_id: &str,
) -> Result<Option<CatalogScanConfiguration>> {
    let row = database
        .prepare(
            "SELECT document_json FROM automation_presets
              WHERE preset_id = ?1 AND revision = ?2",
        )
        .bind(&[value_string(preset_id), value_u64(preset_revision)?])?
        .first::<PresetRow>(None)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let Ok(document) = serde_json::from_str::<AutomationPresetDocument>(&row.document_json) else {
        return Ok(None);
    };
    Ok(document
        .schedules
        .into_iter()
        .find(|schedule| {
            schedule.schedule_id == schedule_id && schedule.program_kind == ProgramKind::CatalogScan
        })
        .and_then(|schedule| {
            schedule
                .configuration
                .map(|ProgramConfiguration::CatalogScan(configuration)| configuration)
        }))
}

async fn catalog(database: &D1Database, catalog_id: &str) -> Result<Option<CatalogRow>> {
    database
        .prepare(
            "SELECT c.catalog_id, c.dataset_id, s.name AS source,
                    d.source_region, d.sync_policy_json, c.source_bucket,
                    c.source_scope_digest_hex, c.policy_generation,
                    c.active_generation, c.committed_sequence,
                    c.committed_state_root_hex,
                    a.catalog_artifact_id AS predecessor_snapshot_artifact_id,
                    a.storage_pool_id AS predecessor_snapshot_storage_pool_id,
                    predecessor_pool.bucket_name AS predecessor_snapshot_bucket,
                    a.object_key AS predecessor_snapshot_object_key,
                    a.object_generation AS predecessor_snapshot_object_generation,
                    a.schema_id AS predecessor_snapshot_schema_id,
                    a.compressed_bytes AS predecessor_snapshot_compressed_bytes,
                    a.artifact_sha256_hex AS predecessor_snapshot_sha256_hex
               FROM catalogs c
               JOIN datasets d USING (dataset_id)
               JOIN sources s USING (source_id)
          LEFT JOIN catalog_versions v
                 ON v.catalog_id = c.catalog_id
                AND v.generation = c.active_generation
                AND v.sequence = c.committed_sequence
                AND v.state = 'committed'
          LEFT JOIN catalog_artifacts a
                 ON a.catalog_artifact_id = v.snapshot_artifact_id
                AND a.state IN ('staged', 'verified')
          LEFT JOIN storage_pools predecessor_pool
                 ON predecessor_pool.storage_pool_id = a.storage_pool_id
              WHERE c.catalog_id = ?1 AND c.state = 'active'
                AND d.status = 'active' AND s.status = 'active'",
        )
        .bind(&[value_string(catalog_id)])?
        .first::<CatalogRow>(None)
        .await
}

async fn candidate_pending(database: &D1Database, catalog: &CatalogRow) -> Result<bool> {
    let next_sequence = catalog
        .committed_sequence
        .checked_add(1)
        .ok_or_else(|| worker::Error::RustError("catalog sequence overflow".to_owned()))?;
    Ok(database
        .prepare(
            "SELECT 1 AS candidate_pending FROM catalog_versions
              WHERE catalog_id = ?1 AND generation = ?2 AND sequence = ?3
                AND state IN ('staged', 'quarantined')",
        )
        .bind(&[
            value_string(&catalog.catalog_id),
            value_u64(catalog.active_generation)?,
            value_u64(next_sequence)?,
        ])?
        .first::<u8>(Some("candidate_pending"))
        .await?
        .is_some())
}

struct PersistTask<'a> {
    run_id: &'a str,
    catalog: &'a CatalogRow,
    configuration: &'a CatalogScanConfiguration,
    storage_pool_id: &'a str,
    storage_bucket: &'a str,
    task_id: &'a str,
    spec_json: &'a str,
    spec_digest: &'a str,
    due_at_ms: u64,
    deadline_ms: u64,
    now_ms: u64,
}

struct CompiledSpec {
    json: String,
    digest: String,
    task_id: String,
}

fn compile_spec(
    run_id: &str,
    catalog: &CatalogRow,
    configuration: &CatalogScanConfiguration,
    storage_pool_id: &str,
    storage_bucket: &str,
) -> Result<CompiledSpec> {
    let sync_policy = serde_json::from_str::<Value>(&catalog.sync_policy_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let predecessor_snapshot = predecessor_snapshot(catalog)?;
    let value = json!({
        "discovery_run_id": run_id,
        "catalog_id": catalog.catalog_id,
        "dataset_id": catalog.dataset_id,
        "source_region": catalog.source_region,
        "source_bucket": catalog.source_bucket,
        "source_scope_digest_hex": catalog.source_scope_digest_hex,
        "sync_policy": sync_policy,
        "policy_generation": catalog.policy_generation,
        "catalog_generation": catalog.active_generation,
        "predecessor_sequence": catalog.committed_sequence,
        "predecessor_state_root_hex": catalog.committed_state_root_hex,
        "predecessor_snapshot": predecessor_snapshot,
        "storage_pool_id": storage_pool_id,
        "storage_bucket": storage_bucket,
        "generator_release_digest_hex": configuration.generator_release_digest_hex,
        "executor_pool_id": configuration.executor_pool_id,
        "recovery_class": configuration.recovery_class,
        "paid_fallback_window_ms": configuration.paid_fallback_window_ms,
        "maximum_observation_age_ms": configuration.maximum_observation_age_ms,
        "placement_ttl_ms": configuration.placement_ttl_ms,
        "runtime_limit_ms": configuration.runtime_limit_ms,
        "maximum_listed_pages": configuration.maximum_listed_pages,
        "maximum_listed_objects": configuration.maximum_listed_objects,
        "maximum_memory_bytes": configuration.maximum_memory_bytes,
        "maximum_temporary_bytes": configuration.maximum_temporary_bytes,
        "maximum_artifact_bytes": configuration.maximum_artifact_bytes,
        "maximum_network_bytes": configuration.maximum_network_bytes
    });
    let json = canonical(&value);
    let digest = sha256_hex(&json);
    let task_id = format!(
        "task_{}",
        &sha256_hex(format!("catalog-scan:v1:{run_id}:{digest}"))[..40]
    );
    Ok(CompiledSpec {
        json,
        digest,
        task_id,
    })
}

fn predecessor_snapshot(catalog: &CatalogRow) -> Result<Value> {
    let fields = [
        catalog.predecessor_snapshot_artifact_id.as_ref(),
        catalog.predecessor_snapshot_storage_pool_id.as_ref(),
        catalog.predecessor_snapshot_bucket.as_ref(),
        catalog.predecessor_snapshot_object_key.as_ref(),
        catalog.predecessor_snapshot_schema_id.as_ref(),
        catalog.predecessor_snapshot_sha256_hex.as_ref(),
    ];
    if catalog.committed_sequence == 0 {
        if catalog.committed_state_root_hex.is_some()
            || fields.into_iter().any(|field| field.is_some())
            || catalog.predecessor_snapshot_compressed_bytes.is_some()
            || catalog.predecessor_snapshot_object_generation.is_some()
        {
            return Err(worker::Error::RustError(
                "empty catalog head has predecessor artifact evidence".to_owned(),
            ));
        }
        return Ok(Value::Null);
    }
    if catalog.committed_state_root_hex.is_none()
        || fields.into_iter().any(|field| field.is_none())
        || catalog.predecessor_snapshot_compressed_bytes.is_none()
    {
        return Err(worker::Error::RustError(
            "committed catalog head is missing predecessor snapshot evidence".to_owned(),
        ));
    }
    Ok(json!({
        "artifact_id": catalog.predecessor_snapshot_artifact_id,
        "storage_pool_id": catalog.predecessor_snapshot_storage_pool_id,
        "bucket": catalog.predecessor_snapshot_bucket,
        "object_key": catalog.predecessor_snapshot_object_key,
        "object_generation": catalog.predecessor_snapshot_object_generation,
        "schema_id": catalog.predecessor_snapshot_schema_id,
        "compressed_bytes": catalog.predecessor_snapshot_compressed_bytes,
        "artifact_sha256_hex": catalog.predecessor_snapshot_sha256_hex
    }))
}

async fn persist(database: &D1Database, task: &PersistTask<'_>) -> Result<()> {
    let destination = format!(
        "catalog:{}:generation:{}:sequence:{}",
        task.catalog.catalog_id,
        task.catalog.active_generation,
        task.catalog.committed_sequence + 1
    );
    let statements = vec![
        database
            .prepare(
                "INSERT INTO tasks
                    (task_id, task_kind, task_schema, source, dataset, source_region,
                     observation_id, member_set_root_hex, member_count, source_bytes,
                     destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                     not_before_ms, deadline_ms, state, idempotency_key, created_by,
                     audit_reason, created_at_ms, updated_at_ms)
                 SELECT ?1, 'catalog.scan', 1, ?2, ?3, ?4, ?5, ?6, 1, 0,
                        ?7, ?8, ?9, ?10, ?11, 'pending', ?12,
                        'automation-run', ?13, ?14, ?14
                   FROM catalogs c
                   JOIN datasets d USING (dataset_id)
                  WHERE c.catalog_id = ?15 AND c.state = 'active'
                    AND d.status = 'active' AND c.policy_generation = ?16
                    AND c.active_generation = ?17 AND c.committed_sequence = ?18
                    AND EXISTS (
                        SELECT 1 FROM storage_pools
                         WHERE storage_pool_id = ?19 AND bucket_name = ?20
                           AND status = 'active'
                    )
                 ON CONFLICT(task_id) DO NOTHING",
            )
            .bind(&[
                value_string(task.task_id),
                value_string(&task.catalog.source),
                value_string(&task.catalog.dataset_id),
                value_string(&task.catalog.source_region),
                value_string(task.run_id),
                value_string(task.spec_digest),
                value_u64(task.configuration.maximum_artifact_bytes)?,
                value_u64(task.configuration.maximum_network_bytes)?,
                value_u64(task.configuration.runtime_limit_ms)?,
                value_u64(task.due_at_ms)?,
                value_u64(task.deadline_ms)?,
                value_string(&format!("automation-run:{}", task.run_id)),
                value_string(&format!(
                    "Compile catalog scan for automation run {}",
                    task.run_id
                )),
                value_u64(task.now_ms)?,
                value_string(&task.catalog.catalog_id),
                value_u64(task.configuration.expected_policy_generation)?,
                value_u64(task.catalog.active_generation)?,
                value_u64(task.catalog.committed_sequence)?,
                value_string(task.storage_pool_id),
                value_string(task.storage_bucket),
            ])?,
        database
            .prepare(
                "INSERT INTO task_members
                    (task_id, member_sequence, source_identity, source_bytes,
                     source_digest_hex, destination_identity)
                 SELECT ?1, 0, ?2, 0, ?3, ?4
                  WHERE EXISTS (SELECT 1 FROM tasks WHERE task_id = ?1)
                 ON CONFLICT(task_id, member_sequence) DO NOTHING",
            )
            .bind(&[
                value_string(task.task_id),
                value_string(&format!("s3://{}", task.catalog.source_bucket)),
                value_string(&task.catalog.source_scope_digest_hex),
                value_string(&destination),
            ])?,
        database
            .prepare(
                "INSERT INTO task_specs
                    (task_id, spec_kind, spec_schema, spec_json, spec_sha256_hex)
                 SELECT ?1, 'catalog.scan', 1, ?2, ?3
                  WHERE EXISTS (SELECT 1 FROM tasks WHERE task_id = ?1)
                 ON CONFLICT(task_id) DO NOTHING",
            )
            .bind(&[
                value_string(task.task_id),
                value_string(task.spec_json),
                value_string(task.spec_digest),
            ])?,
    ];
    database.batch(statements).await?;
    Ok(())
}

/// Compile one exact catalog scan for a scheduled run.
///
/// # Errors
///
/// Returns D1, JSON, or checked-arithmetic failures without advancing the run.
pub async fn compile(
    database: &D1Database,
    run_id: &str,
    preset_id: &str,
    preset_revision: u64,
    schedule_id: &str,
    due_at_ms: u64,
    now_ms: u64,
) -> Result<CatalogScanOutcome> {
    let Some(configuration) =
        configuration(database, preset_id, preset_revision, schedule_id).await?
    else {
        return Ok(CatalogScanOutcome::InvalidPreset);
    };
    let Some(catalog) = catalog(database, &configuration.catalog_id).await? else {
        return Ok(CatalogScanOutcome::CatalogInactive {
            catalog_id: configuration.catalog_id,
            expected_generation: configuration.expected_policy_generation,
        });
    };
    if catalog.policy_generation != configuration.expected_policy_generation {
        return Ok(CatalogScanOutcome::PolicyGenerationDrift {
            catalog_id: catalog.catalog_id,
            expected_generation: configuration.expected_policy_generation,
        });
    }
    if candidate_pending(database, &catalog).await? {
        return Ok(CatalogScanOutcome::CatalogCandidatePending {
            catalog_id: catalog.catalog_id,
            catalog_generation: catalog.active_generation,
        });
    }
    let Some(storage_pool) =
        storage_placement::select_for_region(database, &catalog.source_region).await?
    else {
        return Ok(CatalogScanOutcome::NoStoragePool {
            catalog_id: catalog.catalog_id,
            catalog_generation: catalog.active_generation,
        });
    };
    let deadline_ms = due_at_ms
        .checked_add(configuration.deadline_offset_ms)
        .ok_or_else(|| worker::Error::RustError("catalog task deadline overflow".to_owned()))?;
    let spec = compile_spec(
        run_id,
        &catalog,
        &configuration,
        &storage_pool.storage_pool_id,
        &storage_pool.bucket_name,
    )?;
    let existing = database
        .prepare(
            "SELECT t.task_id, s.spec_sha256_hex
               FROM tasks t JOIN task_specs s USING (task_id)
              WHERE t.task_id = ?1",
        )
        .bind(&[value_string(&spec.task_id)])?
        .first::<ExistingTaskRow>(None)
        .await?;
    if let Some(existing) = existing {
        if existing.spec_sha256_hex != spec.digest {
            return Err(worker::Error::RustError(
                "catalog scan task identity conflict".to_owned(),
            ));
        }
        return Ok(CatalogScanOutcome::Planned {
            task_id: existing.task_id,
            catalog_id: catalog.catalog_id,
            catalog_generation: catalog.active_generation,
        });
    }
    persist(
        database,
        &PersistTask {
            run_id,
            catalog: &catalog,
            configuration: &configuration,
            storage_pool_id: &storage_pool.storage_pool_id,
            storage_bucket: &storage_pool.bucket_name,
            task_id: &spec.task_id,
            spec_json: &spec.json,
            spec_digest: &spec.digest,
            due_at_ms,
            deadline_ms,
            now_ms,
        },
    )
    .await?;
    let exact = database
        .prepare(
            "SELECT t.task_id, s.spec_sha256_hex
               FROM tasks t JOIN task_specs s USING (task_id)
              WHERE t.task_id = ?1",
        )
        .bind(&[value_string(&spec.task_id)])?
        .first::<ExistingTaskRow>(None)
        .await?;
    match exact {
        Some(row) if row.spec_sha256_hex == spec.digest => Ok(CatalogScanOutcome::Planned {
            task_id: spec.task_id,
            catalog_id: catalog.catalog_id,
            catalog_generation: catalog.active_generation,
        }),
        _ => Err(worker::Error::RustError(
            "catalog scan task persistence conflict".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> CatalogRow {
        CatalogRow {
            catalog_id: "catalog".to_owned(),
            dataset_id: "dataset".to_owned(),
            source: "source".to_owned(),
            source_region: "aws:ap-northeast-1".to_owned(),
            sync_policy_json: "{}".to_owned(),
            source_bucket: "bucket".to_owned(),
            source_scope_digest_hex: "ab".repeat(32),
            policy_generation: 1,
            active_generation: 1,
            committed_sequence: 0,
            committed_state_root_hex: None,
            predecessor_snapshot_artifact_id: None,
            predecessor_snapshot_storage_pool_id: None,
            predecessor_snapshot_bucket: None,
            predecessor_snapshot_object_key: None,
            predecessor_snapshot_object_generation: None,
            predecessor_snapshot_schema_id: None,
            predecessor_snapshot_compressed_bytes: None,
            predecessor_snapshot_sha256_hex: None,
        }
    }

    #[test]
    fn predecessor_is_all_or_nothing_and_bound_into_later_scans() {
        assert_eq!(
            predecessor_snapshot(&catalog()).expect("empty"),
            Value::Null
        );
        let mut committed = catalog();
        committed.committed_sequence = 1;
        committed.committed_state_root_hex = Some("cd".repeat(32));
        committed.predecessor_snapshot_artifact_id = Some("artifact".to_owned());
        committed.predecessor_snapshot_storage_pool_id = Some("pool".to_owned());
        committed.predecessor_snapshot_bucket = Some("bucket".to_owned());
        committed.predecessor_snapshot_object_key = Some("catalog/snapshot.zst".to_owned());
        committed.predecessor_snapshot_schema_id =
            Some("carrack-source-catalog-snapshot/v1".to_owned());
        committed.predecessor_snapshot_compressed_bytes = Some(123);
        committed.predecessor_snapshot_sha256_hex = Some("ef".repeat(32));
        let predecessor = predecessor_snapshot(&committed).expect("committed");
        assert_eq!(predecessor["compressed_bytes"], 123);
        committed.predecessor_snapshot_sha256_hex = None;
        assert!(predecessor_snapshot(&committed).is_err());
    }
}
