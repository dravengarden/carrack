//! Deterministic region-aware staging-pool selection.

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct PoolRow {
    storage_pool_id: String,
    name: String,
    bucket_name: String,
    location_hint: String,
    jurisdiction: Option<String>,
    failure_domain: String,
    source_region: String,
    preference: i64,
}

/// Stable storage identity selected for internal task compilation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectedPool {
    /// Control-plane pool identity.
    pub storage_pool_id: String,
    /// Exact R2 bucket name.
    pub bucket_name: String,
}

#[derive(Serialize)]
struct Resolution<'a> {
    source_region: &'a str,
    storage_pool: PoolRow,
}

fn valid_source_region(value: &str) -> bool {
    (3..=64).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b':' | b'-' => index > 0,
            _ => false,
        })
}

fn source_region(request: &Request) -> Result<Option<String>> {
    let url = request.url()?;
    let parameters = url.query_pairs().collect::<Vec<_>>();
    if parameters.len() != 1 || parameters[0].0 != "source_region" {
        return Ok(None);
    }
    let value = parameters[0].1.to_string();
    Ok(valid_source_region(&value).then_some(value))
}

fn select(mut pools: Vec<PoolRow>) -> Option<PoolRow> {
    pools.retain(|pool| pool.preference >= 0);
    pools.sort_by(|left, right| {
        left.preference
            .cmp(&right.preference)
            .then_with(|| left.failure_domain.cmp(&right.failure_domain))
            .then_with(|| left.storage_pool_id.cmp(&right.storage_pool_id))
    });
    pools.into_iter().next()
}

/// Resolve one active staging pool for the exact source region.
///
/// # Errors
///
/// Returns a Workers runtime error for URL, D1, or response failures.
pub async fn resolve(request: &Request, database: &D1Database) -> Result<Response> {
    let Some(source_region) = source_region(request)? else {
        return error_response(
            "invalid_source_region",
            "Exactly one valid source_region query parameter is required",
            400,
        );
    };
    let rows = database
        .prepare(
            "SELECT p.storage_pool_id, p.name, p.bucket_name, p.location_hint,
                    p.jurisdiction, p.failure_domain, r.source_region, r.preference
               FROM storage_pool_regions r
               JOIN storage_pools p USING (storage_pool_id)
              WHERE r.source_region = ?1 AND p.status = 'active'
              ORDER BY r.preference, p.write_priority, p.failure_domain, p.storage_pool_id",
        )
        .bind(&[source_region.clone().into()])?
        .all()
        .await?
        .results::<PoolRow>()?;
    let Some(storage_pool) = select(rows) else {
        return error_response(
            "no_eligible_storage_pool",
            "No active storage pool serves this source region",
            409,
        );
    };
    Ok(Response::from_json(&Resolution {
        source_region: &source_region,
        storage_pool,
    })?
    .with_headers(no_store_headers()?))
}

/// Select the same active regional pool used by the operator resolution API.
///
/// # Errors
///
/// Returns a D1 failure. No eligible pool is represented by `None`.
pub async fn select_for_region(
    database: &D1Database,
    source_region: &str,
) -> Result<Option<SelectedPool>> {
    let rows = database
        .prepare(
            "SELECT p.storage_pool_id, p.name, p.bucket_name, p.location_hint,
                    p.jurisdiction, p.failure_domain, r.source_region, r.preference
               FROM storage_pool_regions r
               JOIN storage_pools p USING (storage_pool_id)
              WHERE r.source_region = ?1 AND p.status = 'active'
              ORDER BY r.preference, p.write_priority, p.failure_domain, p.storage_pool_id",
        )
        .bind(&[source_region.into()])?
        .all()
        .await?
        .results::<PoolRow>()?;
    Ok(select(rows).map(|pool| SelectedPool {
        storage_pool_id: pool.storage_pool_id,
        bucket_name: pool.bucket_name,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(id: &str, preference: i64, failure_domain: &str) -> PoolRow {
        PoolRow {
            storage_pool_id: id.to_owned(),
            name: id.to_owned(),
            bucket_name: format!("bucket-{id}"),
            location_hint: "apac".to_owned(),
            jurisdiction: None,
            failure_domain: failure_domain.to_owned(),
            source_region: "aws:ap-northeast-1".to_owned(),
            preference,
        }
    }

    #[test]
    fn region_shape_is_bounded_and_lowercase() {
        assert!(valid_source_region("aws:ap-northeast-1"));
        assert!(!valid_source_region("AWS:ap-northeast-1"));
        assert!(!valid_source_region("a"));
        assert!(!valid_source_region("aws/ap-northeast-1"));
    }

    #[test]
    fn selection_is_stable_and_fails_closed_on_invalid_preference() {
        let selected = select(vec![
            pool("z", 10, "r2:apac:z"),
            pool("a", 10, "r2:apac:a"),
            pool("invalid", -1, "r2:apac:invalid"),
            pool("far", 20, "r2:apac:far"),
        ])
        .expect("one eligible pool");
        assert_eq!(selected.storage_pool_id, "a");
        assert!(select(vec![pool("invalid", -1, "r2:apac:invalid")]).is_none());
    }
}
