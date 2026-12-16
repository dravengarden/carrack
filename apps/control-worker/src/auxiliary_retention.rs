//! Audited manual retirement of exact, expired task auxiliary objects.

use crate::auxiliary_retention_policy::{self as policy, Object};
use futures_util::{StreamExt as _, stream};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::{Env, Request, Response, Result, wasm_bindgen::JsValue};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    bucket: String,
    execute: bool,
    audit_reason: String,
    objects: Vec<Object>,
}

#[derive(Deserialize)]
struct Decision {
    state: String,
}

pub async fn handle(request: &mut Request, env: &Env, database: &D1Database) -> Result<Response> {
    let body = request.text().await?;
    if body.len() > 128 * 1024 {
        return crate::http::error_response(
            "request_too_large",
            "Auxiliary requests are limited to 128 KiB",
            413,
        );
    }
    let input: Input = match serde_json::from_str(&body) {
        Ok(input) => input,
        Err(_) => {
            return crate::http::error_response(
                "invalid_request",
                "Expected a typed auxiliary retirement request",
                400,
            );
        }
    };
    if input.schema != "carrack-auxiliary-r2-retirement/v1"
        || input.objects.is_empty()
        || input.objects.len() > 32
        || !(10..=512).contains(&input.audit_reason.len())
    {
        return crate::http::error_response(
            "invalid_request",
            "Expected 1-32 objects and a bounded audit reason",
            400,
        );
    }
    let keys: std::collections::BTreeSet<_> =
        input.objects.iter().map(|object| &object.key).collect();
    if keys.len() != input.objects.len() {
        return crate::http::error_response(
            "duplicate_key",
            "Object keys must be unique within a request",
            400,
        );
    }
    let bucket = crate::catalog_artifact_proxy::raw_retention_bucket(env, &input.bucket)?;
    let results: Vec<_> = stream::iter(input.objects.iter())
        .map(|object| async {
            match retire_one(database, &bucket, &input, object).await {
                Ok(result) => result,
                Err(_) => result(object, "retryable_error", Some("controller_error")),
            }
        })
        .buffer_unordered(16)
        .collect()
        .await;
    Ok(Response::from_json(&json!({
        "schema": "carrack-auxiliary-r2-retirement-result/v1",
        "bucket": input.bucket, "execute": input.execute,
        "observed_at_ms": worker::Date::now().as_millis(), "objects": results
    }))?
    .with_headers(crate::http::no_store_headers()?))
}

fn result(object: &Object, state: &str, reason: Option<&str>) -> Value {
    json!({"key": object.key, "state": state, "reason": reason, "object_bytes": object.bytes})
}

fn same_object(expected: &Object, actual: &worker::Object) -> bool {
    expected.bytes == actual.size()
        && expected.etag == actual.etag()
        && expected.uploaded_at_ms == actual.uploaded().as_millis()
}

async fn retire_one(
    database: &D1Database,
    bucket: &worker::Bucket,
    input: &Input,
    object: &Object,
) -> Result<Value> {
    let now = worker::Date::now().as_millis();
    if policy::metadata_kind(&object.key).is_none() {
        return Ok(result(
            object,
            "blocked",
            Some("not_supported_auxiliary_metadata"),
        ));
    }
    let owner = policy::owner(database, &input.bucket, object, now).await?;
    if let Some(reason) = policy::blocker(object, owner.as_ref(), now) {
        return Ok(result(object, "blocked", Some(reason)));
    }
    let Some(owner) = owner else {
        return Ok(result(
            object,
            "blocked",
            Some("exact_task_owner_unresolved"),
        ));
    };
    let id = format!(
        "aux_{}",
        hex::encode(Sha256::digest(serde_json::to_vec(&json!([
            input.bucket,
            object
        ]))?))
    );
    let existing = database
        .prepare("SELECT state FROM auxiliary_r2_retirements WHERE retirement_id = ?1")
        .bind(&[JsValue::from_str(&id)])?
        .first::<Decision>(None)
        .await?;
    let observed = bucket.head(&object.key).await?;
    if observed.is_none() {
        if input.execute
            && existing
                .as_ref()
                .is_some_and(|row| row.state == "deletion_verified")
        {
            return Ok(result(
                object,
                "already_verified",
                Some("durable_deletion_receipt"),
            ));
        }
        if input.execute && existing.is_some() {
            verify_absence(database, &id, now).await?;
            return Ok(result(
                object,
                "deletion_verified",
                Some("durable_decision_absence_reconciled"),
            ));
        }
        return Ok(result(
            object,
            "absent",
            Some("absence_without_new_deletion"),
        ));
    }
    if !observed
        .as_ref()
        .is_some_and(|actual| same_object(object, actual))
    {
        return Ok(result(object, "blocked", Some("object_identity_changed")));
    }
    if existing.is_some_and(|row| row.state == "deletion_verified") {
        return Ok(result(
            object,
            "blocked",
            Some("object_reappeared_after_retirement"),
        ));
    }
    if !input.execute {
        return Ok(result(object, "eligible", None));
    }
    prepare(database, &id, input, object, &owner, now).await?;
    // Reevaluate holds and task state immediately before the external mutation.
    let current = policy::owner(
        database,
        &input.bucket,
        object,
        worker::Date::now().as_millis(),
    )
    .await?;
    if let Some(reason) = policy::blocker(object, current.as_ref(), worker::Date::now().as_millis())
    {
        return Ok(result(object, "blocked", Some(reason)));
    }
    bucket.delete(&object.key).await?;
    if bucket.head(&object.key).await?.is_some() {
        return Ok(result(
            object,
            "retryable_error",
            Some("delete_not_yet_absent"),
        ));
    }
    verify_absence(database, &id, worker::Date::now().as_millis()).await?;
    Ok(result(object, "deletion_verified", None))
}

async fn prepare(
    database: &D1Database,
    id: &str,
    input: &Input,
    object: &Object,
    owner: &policy::Owner,
    now: u64,
) -> Result<()> {
    let detail =
        json!({"schema": "carrack-auxiliary-r2-retirement-decision/v1", "bucket": input.bucket,
        "object": object, "task_id": owner.task_id, "dataset": owner.dataset,
        "minimum_age_ms": policy::MINIMUM_AGE_MS, "audit_reason": input.audit_reason})
        .to_string();
    database.batch(vec![
        database.prepare("INSERT INTO auxiliary_r2_retirements
            (retirement_id,bucket_name,object_key,object_etag,object_bytes,uploaded_at_ms,task_id,state,audit_reason,prepared_at_ms)
            VALUES (?1,?2,?3,?4,CAST(?5 AS INTEGER),CAST(?6 AS INTEGER),?7,'prepared',?8,CAST(?9 AS INTEGER))
            ON CONFLICT(retirement_id) DO NOTHING")
            .bind(&[id.into(),input.bucket.as_str().into(),object.key.as_str().into(),object.etag.as_str().into(),
                object.bytes.to_string().into(),object.uploaded_at_ms.to_string().into(),owner.task_id.as_str().into(),input.audit_reason.as_str().into(),now.to_string().into()])?,
        database.prepare("INSERT INTO audit_events (audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
            VALUES (?1,'operator','prepare_auxiliary_r2_retirement','auxiliary_r2_retirement',?2,?3,CAST(?4 AS INTEGER))
            ON CONFLICT(audit_event_id) DO NOTHING")
            .bind(&[format!("audit_{id}").into(),id.into(),detail.into(),now.to_string().into()])?
    ]).await?;
    Ok(())
}

async fn verify_absence(database: &D1Database, id: &str, now: u64) -> Result<()> {
    database
        .prepare(
            "UPDATE auxiliary_r2_retirements SET state = 'deletion_verified',
        verified_at_ms = COALESCE(verified_at_ms, CAST(?2 AS INTEGER)) WHERE retirement_id = ?1",
        )
        .bind(&[id.into(), now.to_string().into()])?
        .run()
        .await?;
    Ok(())
}
