//! Strict contract for one disposable real-source acceptance campaign.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MIN_CLEANUP_MARGIN_SECONDS: u64 = 900;
const MAX_CAMPAIGN_RUNTIME_SECONDS: u64 = 21_600;
const MAX_EXECUTOR_LIFETIME_SECONDS: u64 = 86_400;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SampleCampaign {
    environment: Environment,
    campaign_id: String,
    source_id: String,
    source_region: String,
    executor: LightsailExecutor,
    sample: Sample,
    budget: CampaignBudget,
    acceptance: Acceptance,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct CompiledSampleCampaign {
    schema: u8,
    campaign_id: String,
    campaign_digest_hex: String,
    source_id: String,
    source_region: String,
    pub(crate) executor_proposal: Value,
    pub(crate) executor_proposal_digest_hex: String,
    task_spec: Value,
    task_spec_digest_hex: String,
    acceptance: Value,
    pub(crate) absolute_delete_deadline_ms: u64,
    pub(crate) maximum_cost_microusd: u64,
    pub(crate) plan_digest_hex: String,
}

impl CompiledSampleCampaign {
    pub(crate) fn plan_digest_hex(&self) -> &str {
        &self.plan_digest_hex
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Environment {
    Test,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LightsailExecutor {
    provider: LightsailProvider,
    account_id: String,
    region: String,
    availability_zone: String,
    blueprint_id: String,
    bundle_id: String,
    ssh_key_pair_name: String,
    ssh_key_pair_fingerprint: String,
    public_ipv4_required: bool,
    static_ipv4: bool,
    maximum_lifetime_seconds: u64,
    maximum_cost_microusd: u64,
    agent_release_sha256_hex: String,
    capabilities_digest_hex: String,
    recorder_release_sha256_hex: String,
    relay_release_sha256_hex: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum LightsailProvider {
    AwsLightsail,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Sample {
    Realtime {
        recorder_spec: Value,
        recorder_spec_sha256_hex: String,
        relay_spec: Value,
        relay_spec_sha256_hex: String,
        selection_manifest: Value,
        selection_manifest_sha256_hex: String,
        subscription_count: u64,
        strata: Vec<String>,
        forced_reconnect_after_seconds: u64,
    },
    Historical {
        source_snapshot_sha256_hex: String,
        selection_manifest_sha256_hex: String,
        member_count: u64,
        maximum_listed_pages: u64,
        strata: Vec<String>,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CampaignBudget {
    runtime_seconds: u64,
    maximum_source_bytes: u64,
    maximum_network_bytes: u64,
    maximum_local_spool_bytes: u64,
    maximum_r2_bytes: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Acceptance {
    Realtime {
        minimum_received_messages: u64,
        minimum_sealed_segments: u64,
        require_forced_reconnect_evidence: bool,
        require_hawk_materialization: bool,
    },
    Historical {
        minimum_verified_members: u64,
        require_hawk_materialization: bool,
    },
}

fn valid_identifier(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_key_pair_fingerprint(value: &str) -> bool {
    let valid_md5 = value.len() == 47
        && value.split(':').count() == 16
        && value.split(':').all(|part| {
            part.len() == 2
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        });
    let sha256 = value.strip_suffix('=').unwrap_or(value);
    valid_md5
        || (sha256.len() == 43
            && value.len() <= 44
            && sha256
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')))
}

fn valid_region(value: &str) -> bool {
    let parts = value.split('-').collect::<Vec<_>>();
    (parts.len() == 3 || (parts.len() == 4 && parts[1] == "gov"))
        && parts.first().is_some_and(|part| part.len() == 2)
        && parts
            .last()
            .is_some_and(|part| part.len() == 1 && part.bytes().all(|byte| byte.is_ascii_digit()))
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_strata(values: &[String]) -> bool {
    (2..=16).contains(&values.len())
        && values.iter().all(|value| valid_identifier(value))
        && values.iter().collect::<BTreeSet<_>>().len() == values.len()
}

impl SampleCampaign {
    fn valid(&self) -> bool {
        if !valid_identifier(&self.campaign_id)
            || !valid_identifier(&self.source_id)
            || !valid_region(&self.source_region)
            || !self.executor.valid(&self.source_region)
            || !self.budget.valid()
            || self.executor.maximum_lifetime_seconds
                < self
                    .budget
                    .runtime_seconds
                    .saturating_add(MIN_CLEANUP_MARGIN_SECONDS)
        {
            return false;
        }
        match (&self.sample, &self.acceptance) {
            (
                Sample::Realtime {
                    recorder_spec,
                    recorder_spec_sha256_hex,
                    relay_spec,
                    relay_spec_sha256_hex,
                    selection_manifest,
                    selection_manifest_sha256_hex,
                    subscription_count,
                    strata,
                    forced_reconnect_after_seconds,
                },
                Acceptance::Realtime {
                    minimum_received_messages,
                    minimum_sealed_segments,
                    require_forced_reconnect_evidence,
                    require_hawk_materialization,
                },
            ) => {
                valid_realtime_recorder_spec(recorder_spec)
                    && valid_sha256(recorder_spec_sha256_hex)
                    && digest(canonical(recorder_spec)) == *recorder_spec_sha256_hex
                    && valid_realtime_relay_spec(relay_spec, &self.source_region)
                    && valid_sha256(relay_spec_sha256_hex)
                    && digest(canonical(relay_spec)) == *relay_spec_sha256_hex
                    && valid_realtime_selection(selection_manifest, *subscription_count)
                    && valid_sha256(selection_manifest_sha256_hex)
                    && (1..=10_000).contains(subscription_count)
                    && valid_strata(strata)
                    && (30..self.budget.runtime_seconds).contains(forced_reconnect_after_seconds)
                    && *minimum_received_messages > 0
                    && *minimum_received_messages <= MAX_D1_SAFE_INTEGER
                    && (1..=1_000).contains(minimum_sealed_segments)
                    && *require_forced_reconnect_evidence
                    && *require_hawk_materialization
            }
            (
                Sample::Historical {
                    source_snapshot_sha256_hex,
                    selection_manifest_sha256_hex,
                    member_count,
                    maximum_listed_pages,
                    strata,
                },
                Acceptance::Historical {
                    minimum_verified_members,
                    require_hawk_materialization,
                },
            ) => {
                valid_sha256(source_snapshot_sha256_hex)
                    && valid_sha256(selection_manifest_sha256_hex)
                    && (1..=1_000_000).contains(member_count)
                    && (1..=10_000).contains(maximum_listed_pages)
                    && valid_strata(strata)
                    && *minimum_verified_members == *member_count
                    && *require_hawk_materialization
            }
            _ => false,
        }
    }
}

fn valid_realtime_relay_spec(value: &Value, source_region: &str) -> bool {
    let Some(spec) = value.as_object() else {
        return false;
    };
    spec.len() == 6
        && spec.get("schema") == Some(&Value::String("carrack-segment-relay-spec/v1".to_owned()))
        && spec
            .get("endpoint")
            .and_then(Value::as_str)
            .is_some_and(|endpoint| endpoint.starts_with("https://") && endpoint.len() <= 256)
        && spec
            .get("bucket")
            .and_then(Value::as_str)
            .is_some_and(valid_identifier)
        && spec
            .get("prefix")
            .and_then(Value::as_str)
            .is_some_and(|prefix| {
                (3..=256).contains(&prefix.len())
                    && !prefix.starts_with('/')
                    && !prefix.contains("..")
            })
        && spec.get("source_region").and_then(Value::as_str) == Some(source_region)
        && spec
            .get("compression_level")
            .and_then(Value::as_i64)
            .is_some_and(|level| (1..=3).contains(&level))
}

fn valid_realtime_recorder_spec(value: &Value) -> bool {
    let Some(spec) = value.as_object() else {
        return false;
    };
    spec.len() == 5
        && spec.get("schema")
            == Some(&Value::String(
                "carrack-hyperliquid-recorder-spec/v1".to_owned(),
            ))
        && spec.get("shard_index").and_then(Value::as_u64) == Some(0)
        && spec.get("shard_count").and_then(Value::as_u64) == Some(1)
        && spec
            .get("segment_bytes")
            .and_then(Value::as_u64)
            .is_some_and(|value| (1_048_576..=268_435_456).contains(&value))
        && spec
            .get("segment_seconds")
            .and_then(Value::as_u64)
            .is_some_and(|value| (30..=900).contains(&value))
}

fn valid_realtime_selection(value: &Value, subscription_count: u64) -> bool {
    value.as_object().is_some_and(|manifest| {
        manifest.len() == 2
            && manifest.get("schema")
                == Some(&Value::String(
                    "carrack-hyperliquid-realtime-selection/v1".to_owned(),
                ))
            && manifest
                .get("subscriptions")
                .and_then(Value::as_array)
                .is_some_and(|subscriptions| {
                    u64::try_from(subscriptions.len()) == Ok(subscription_count)
                })
    }) && serde_json::to_vec(value).is_ok_and(|encoded| encoded.len() <= 64 * 1024)
}

impl LightsailExecutor {
    fn valid(&self, source_region: &str) -> bool {
        self.account_id.len() == 12
            && self.account_id.bytes().all(|byte| byte.is_ascii_digit())
            && self.region == source_region
            && valid_region(&self.region)
            && self.availability_zone.starts_with(&self.region)
            && self.availability_zone.len() == self.region.len() + 1
            && self
                .availability_zone
                .bytes()
                .last()
                .is_some_and(|byte| byte.is_ascii_lowercase())
            && valid_identifier(&self.blueprint_id)
            && valid_identifier(&self.bundle_id)
            && self.public_ipv4_required
            && !self.static_ipv4
            && (1_200..=MAX_EXECUTOR_LIFETIME_SECONDS).contains(&self.maximum_lifetime_seconds)
            && self.maximum_cost_microusd > 0
            && self.maximum_cost_microusd <= MAX_D1_SAFE_INTEGER
            && valid_sha256(&self.agent_release_sha256_hex)
            && valid_identifier(&self.ssh_key_pair_name)
            && valid_key_pair_fingerprint(&self.ssh_key_pair_fingerprint)
            && valid_sha256(&self.capabilities_digest_hex)
            && valid_sha256(&self.recorder_release_sha256_hex)
            && valid_sha256(&self.relay_release_sha256_hex)
    }
}

impl CampaignBudget {
    fn valid(&self) -> bool {
        (300..=MAX_CAMPAIGN_RUNTIME_SECONDS).contains(&self.runtime_seconds)
            && self.maximum_source_bytes > 0
            && self.maximum_source_bytes <= MAX_D1_SAFE_INTEGER
            && self.maximum_network_bytes >= self.maximum_source_bytes
            && self.maximum_network_bytes <= MAX_D1_SAFE_INTEGER
            && self.maximum_local_spool_bytes >= self.maximum_source_bytes
            && self.maximum_local_spool_bytes <= MAX_D1_SAFE_INTEGER
            && self.maximum_r2_bytes >= self.maximum_source_bytes
            && self.maximum_r2_bytes <= MAX_D1_SAFE_INTEGER
    }
}

pub(crate) fn canonical(value: &Value) -> String {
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
                        serde_json::to_string(key).expect("key serialization cannot fail"),
                        canonical(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        _ => serde_json::to_string(value).expect("value serialization cannot fail"),
    }
}

fn digest(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

pub(crate) fn validate(payload: &Map<String, Value>) -> bool {
    serde_json::from_value::<SampleCampaign>(Value::Object(payload.clone()))
        .is_ok_and(|campaign| campaign.valid())
}

#[allow(dead_code)]
pub(crate) fn digest_hex(payload: &Map<String, Value>) -> Option<String> {
    validate(payload).then(|| digest(canonical(&Value::Object(payload.clone()))))
}

pub(crate) fn compile(
    payload: &Map<String, Value>,
    planned_at_ms: u64,
) -> Option<CompiledSampleCampaign> {
    let campaign = serde_json::from_value::<SampleCampaign>(Value::Object(payload.clone())).ok()?;
    if !campaign.valid() {
        return None;
    }
    let campaign_digest_hex = digest_hex(payload)?;
    let short_digest = &campaign_digest_hex[..20];
    let role = match &campaign.sample {
        Sample::Realtime { .. } => "test-realtime-recorder",
        Sample::Historical { .. } => "test-historical-sampler",
    };
    let absolute_delete_deadline_ms = planned_at_ms.checked_add(
        campaign
            .executor
            .maximum_lifetime_seconds
            .checked_mul(1_000)?,
    )?;
    if absolute_delete_deadline_ms > MAX_D1_SAFE_INTEGER {
        return None;
    }
    let instance_name = format!("carrack-test-{}", &short_digest[..16]);
    let executor_proposal = serde_json::json!({
        "provider": "aws-lightsail",
        "account_id": campaign.executor.account_id,
        "region": campaign.executor.region,
        "availability_zone": campaign.executor.availability_zone,
        "blueprint_id": campaign.executor.blueprint_id,
        "bundle_id": campaign.executor.bundle_id,
        "ssh_key_pair_name": campaign.executor.ssh_key_pair_name,
        "ssh_key_pair_fingerprint": campaign.executor.ssh_key_pair_fingerprint,
        "public_ipv4_required": true,
        "static_ipv4": false,
        "maximum_lifetime_seconds": campaign.executor.maximum_lifetime_seconds,
        "maximum_cost_microusd": campaign.executor.maximum_cost_microusd,
        "release_sha256_hex": campaign.executor.agent_release_sha256_hex,
        "capabilities_digest_hex": campaign.executor.capabilities_digest_hex,
        "role": role,
        "executor_id": format!("test-{short_digest}"),
        "executor_generation": 1,
        "instance_name": instance_name,
        "provider_resource_identity": format!(
            "aws:lightsail:{}:{}:instance/{instance_name}",
            campaign.executor.account_id,
            campaign.executor.region
        ),
        "absolute_delete_deadline_ms": absolute_delete_deadline_ms,
        "avoid_failure_domains": [],
        "replacement_target": null,
        "sequence": ["provision", "enroll", "verify_ready"]
    });
    let executor_proposal_digest_hex = digest(canonical(&executor_proposal));
    let sample = serde_json::to_value(&campaign.sample).ok()?;
    let budget = serde_json::to_value(&campaign.budget).ok()?;
    let task_spec = serde_json::json!({
        "schema": 1,
        "work_kind": match &campaign.sample {
            Sample::Realtime { .. } => "test.realtime_sample",
            Sample::Historical { .. } => "test.historical_sample",
        },
        "campaign_id": campaign.campaign_id,
        "campaign_digest_hex": campaign_digest_hex,
        "source_id": campaign.source_id,
        "source_region": campaign.source_region,
        "recorder_release_sha256_hex": campaign.executor.recorder_release_sha256_hex,
        "relay_release_sha256_hex": campaign.executor.relay_release_sha256_hex,
        "sample": sample,
        "budget": budget,
        "deadline_ms": absolute_delete_deadline_ms
            .checked_sub(MIN_CLEANUP_MARGIN_SECONDS * 1_000)?
    });
    let task_spec_digest_hex = digest(canonical(&task_spec));
    let acceptance = serde_json::to_value(&campaign.acceptance).ok()?;
    let unsigned_plan = serde_json::json!({
        "schema": 1,
        "campaign_id": campaign.campaign_id,
        "campaign_digest_hex": campaign_digest_hex,
        "source_id": campaign.source_id,
        "source_region": campaign.source_region,
        "executor_proposal": executor_proposal,
        "executor_proposal_digest_hex": executor_proposal_digest_hex,
        "task_spec": task_spec,
        "task_spec_digest_hex": task_spec_digest_hex,
        "acceptance": acceptance,
        "absolute_delete_deadline_ms": absolute_delete_deadline_ms,
        "maximum_cost_microusd": campaign.executor.maximum_cost_microusd
    });
    let plan_digest_hex = digest(canonical(&unsigned_plan));
    serde_json::from_value::<CompiledSampleCampaign>(unsigned_plan.as_object().map_or(
        Value::Null,
        |object| {
            let mut object = object.clone();
            object.insert("plan_digest_hex".to_owned(), Value::String(plan_digest_hex));
            Value::Object(object)
        },
    ))
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn realtime_payload() -> Map<String, Value> {
        let mut payload = json!({
            "environment": "test",
            "campaign_id": "hyperliquid-tokyo-smoke-20260725",
            "source_id": "hyperliquid",
            "source_region": "ap-northeast-1",
            "executor": {
                "provider": "aws-lightsail",
                "account_id": "123456789012",
                "region": "ap-northeast-1",
                "availability_zone": "ap-northeast-1a",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "ssh_key_pair_name": "carrack-bootstrap-hawk-v1",
                "ssh_key_pair_fingerprint":
                    "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef",
                "public_ipv4_required": true,
                "static_ipv4": false,
                "maximum_lifetime_seconds": 3600,
                "maximum_cost_microusd": 100_000,
                "agent_release_sha256_hex": "11".repeat(32),
                "capabilities_digest_hex": "66".repeat(32),
                "recorder_release_sha256_hex": "22".repeat(32),
                "relay_release_sha256_hex": "33".repeat(32)
            },
            "sample": {
                "kind": "realtime",
                "recorder_spec": {
                    "schema": "carrack-hyperliquid-recorder-spec/v1",
                    "shard_index": 0,
                    "shard_count": 1,
                    "segment_bytes": 33_554_432,
                    "segment_seconds": 300
                },
                "recorder_spec_sha256_hex": "00".repeat(32),
                "relay_spec": {
                    "schema": "carrack-segment-relay-spec/v1",
                    "endpoint": "https://example.r2.cloudflarestorage.com",
                    "bucket": "carrack-test-tokyo",
                    "prefix": "hyperliquid/realtime/test-campaign",
                    "source_region": "ap-northeast-1",
                    "compression_level": 1
                },
                "relay_spec_sha256_hex": "00".repeat(32),
                "selection_manifest": {
                    "schema": "carrack-hyperliquid-realtime-selection/v1",
                    "subscriptions": [
                        {"market":"BTC","feed":"trades","stratum":"high_rate"},
                        {"market":"BTC","feed":"l2Book","stratum":"high_rate"},
                        {"market":"ETH","feed":"trades","stratum":"ordinary_rate"},
                        {"market":"ETH","feed":"l2Book","stratum":"ordinary_rate"},
                        {"market":"HYPE","feed":"trades","stratum":"third_party_dex"},
                        {"market":"HYPE","feed":"l2Book","stratum":"third_party_dex"},
                        {"market":"PURR/USDC","feed":"trades","stratum":"third_party_dex"},
                        {"market":"PURR/USDC","feed":"l2Book","stratum":"third_party_dex"},
                        {"market":"SOL","feed":"trades","stratum":"ordinary_rate"},
                        {"market":"SOL","feed":"l2Book","stratum":"ordinary_rate"},
                        {"market":"XYZ100","feed":"trades","stratum":"high_rate"},
                        {"market":"XYZ100","feed":"l2Book","stratum":"high_rate"}
                    ]
                },
                "selection_manifest_sha256_hex": "55".repeat(32),
                "subscription_count": 12,
                "strata": ["high_rate", "ordinary_rate", "third_party_dex"],
                "forced_reconnect_after_seconds": 300
            },
            "budget": {
                "runtime_seconds": 1800,
                "maximum_source_bytes": 1_073_741_824,
                "maximum_network_bytes": 3_221_225_472_u64,
                "maximum_local_spool_bytes": 2_147_483_648_u64,
                "maximum_r2_bytes": 2_147_483_648_u64
            },
            "acceptance": {
                "kind": "realtime",
                "minimum_received_messages": 1000,
                "minimum_sealed_segments": 2,
                "require_forced_reconnect_evidence": true,
                "require_hawk_materialization": true
            }
        });
        payload["sample"]["recorder_spec_sha256_hex"] =
            json!(digest(canonical(&payload["sample"]["recorder_spec"])));
        payload["sample"]["relay_spec_sha256_hex"] =
            json!(digest(canonical(&payload["sample"]["relay_spec"])));
        payload.as_object().expect("fixture is an object").clone()
    }

    #[test]
    fn accepts_bounded_real_realtime_campaign() {
        let payload = realtime_payload();
        assert!(validate(&payload));
        assert_eq!(digest_hex(&payload).expect("digest").len(), 64);
    }

    #[test]
    fn rejects_production_or_unbounded_and_mismatched_campaigns() {
        let mut payload = realtime_payload();
        payload.insert("environment".to_owned(), json!("production"));
        assert!(!validate(&payload));

        let mut payload = realtime_payload();
        payload["executor"]["region"] = json!("us-east-1");
        assert!(!validate(&payload));

        let mut payload = realtime_payload();
        payload["acceptance"]["kind"] = json!("historical");
        assert!(!validate(&payload));

        let mut payload = realtime_payload();
        payload["sample"]["subscription_count"] = json!(11);
        assert!(!validate(&payload));

        let mut payload = realtime_payload();
        payload["executor"]["maximum_lifetime_seconds"] = json!(1800);
        assert!(!validate(&payload));
    }

    #[test]
    fn canonical_digest_ignores_object_key_order() {
        let payload = realtime_payload();
        let reversed = payload
            .iter()
            .rev()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        assert_eq!(digest_hex(&payload), digest_hex(&reversed));
    }

    #[test]
    fn historical_campaign_requires_exact_member_acceptance() {
        let mut payload = realtime_payload();
        payload["sample"] = json!({
            "kind": "historical",
            "source_snapshot_sha256_hex": "66".repeat(32),
            "selection_manifest_sha256_hex": "77".repeat(32),
            "member_count": 128,
            "maximum_listed_pages": 4,
            "strata": ["small_object", "large_object", "active_partition"]
        });
        payload["acceptance"] = json!({
            "kind": "historical",
            "minimum_verified_members": 128,
            "require_hawk_materialization": true
        });
        assert!(validate(&payload));

        payload["acceptance"]["minimum_verified_members"] = json!(127);
        assert!(!validate(&payload));
    }

    #[test]
    fn compiler_freezes_one_finite_non_executable_plan() {
        let payload = realtime_payload();
        let plan = compile(&payload, 1_700_000_000_000).expect("compiled plan");
        assert_eq!(plan.schema, 1);
        assert_eq!(
            plan.absolute_delete_deadline_ms,
            1_700_000_000_000 + 3_600_000
        );
        assert_eq!(
            plan.executor_proposal["sequence"],
            json!(["provision", "enroll", "verify_ready"])
        );
        assert_eq!(
            plan.executor_proposal["provider_resource_identity"],
            json!(
                "aws:lightsail:123456789012:ap-northeast-1:instance/carrack-test-603cc56d09cc445a"
            )
        );
        assert_eq!(
            plan.task_spec["deadline_ms"],
            json!(1_700_000_000_000_u64 + 2_700_000)
        );
        assert_eq!(plan.plan_digest_hex.len(), 64);
        assert_eq!(
            compile(&payload, 1_700_000_000_000)
                .expect("same plan")
                .plan_digest_hex,
            plan.plan_digest_hex
        );
    }

    #[test]
    fn compiler_digest_changes_with_budget_or_planning_time() {
        let payload = realtime_payload();
        let first = compile(&payload, 1_700_000_000_000).expect("first");
        let later = compile(&payload, 1_700_000_001_000).expect("later");
        assert_ne!(first.plan_digest_hex, later.plan_digest_hex);

        let mut changed = payload;
        changed["budget"]["maximum_network_bytes"] = json!(4_294_967_296_u64);
        let changed = compile(&changed, 1_700_000_000_000).expect("changed");
        assert_ne!(first.plan_digest_hex, changed.plan_digest_hex);
    }
}
