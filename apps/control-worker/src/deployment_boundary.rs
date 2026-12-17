//! Fail-closed validation for independently deployable Carrack subsystems.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const MAX_ACTIVE_RECORDER_GENERATIONS: usize = 64;
const MIN_PRE_GA_INTERRUPTION_SECONDS: u64 = 90;
const MAX_PRE_GA_INTERRUPTION_SECONDS: u64 = 24 * 60 * 60;
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Environment {
    Test,
    Production,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum AvailabilityStage {
    PreGa,
    Ga,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum DeploymentUnit {
    ControlPlane,
    ControlWeb,
    Agent,
    Recorder,
    SegmentRelay,
    Telemetry,
    HawkMaterializer,
    Processor,
    V2BackupRunner,
    CryptoWorker,
    ByteMoverWorker,
    OffsiteWorker,
}

impl DeploymentUnit {
    const fn is_finite_service(self) -> bool {
        matches!(
            self,
            Self::V2BackupRunner | Self::CryptoWorker | Self::ByteMoverWorker | Self::OffsiteWorker
        )
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RecorderGeneration {
    executor_id: String,
    executor_generation: u64,
    release_sha256_hex: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeploymentTarget {
    executor_id: String,
    executor_generation: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PreGaInterruption {
    target_executor_id: String,
    target_executor_generation: u64,
    maximum_gap_seconds: u64,
    data_loss_accepted: bool,
    gap_evidence_required: bool,
    reason: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeploymentPlan {
    schema: String,
    environment: Environment,
    availability_stage: AvailabilityStage,
    deployment_id: String,
    unit: DeploymentUnit,
    current_release_sha256_hex: String,
    desired_release_sha256_hex: String,
    artifacts: Option<DeploymentArtifacts>,
    restart_units: Vec<DeploymentUnit>,
    active_recorders: Vec<RecorderGeneration>,
    target_executor: Option<DeploymentTarget>,
    pre_ga_interruption: Option<PreGaInterruption>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeploymentArtifacts {
    executable_sha256_hex: String,
    configuration_sha256_hex: String,
    service_unit_sha256_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    telemetry_pool_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sysusers_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shard_index: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shard_count: Option<u16>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CompiledDeploymentPlan {
    schema: &'static str,
    plan_digest_hex: String,
    deployment: DeploymentPlan,
}

fn valid_identifier(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

impl DeploymentPlan {
    fn valid(&self) -> bool {
        if self.schema != "carrack-release-deployment/v2"
            || !valid_identifier(&self.deployment_id)
            || !valid_sha256(&self.current_release_sha256_hex)
            || !valid_sha256(&self.desired_release_sha256_hex)
            || self.current_release_sha256_hex == self.desired_release_sha256_hex
            || self.restart_units != [self.unit]
            || self.active_recorders.len() > MAX_ACTIVE_RECORDER_GENERATIONS
            || !self.active_recorders.iter().all(RecorderGeneration::valid)
            || self
                .active_recorders
                .iter()
                .map(|recorder| (&recorder.executor_id, recorder.executor_generation))
                .collect::<BTreeSet<_>>()
                .len()
                != self.active_recorders.len()
        {
            return false;
        }

        if self.unit == DeploymentUnit::Telemetry {
            return self.pre_ga_interruption.is_none()
                && self
                    .target_executor
                    .as_ref()
                    .is_some_and(DeploymentTarget::valid)
                && self
                    .artifacts
                    .as_ref()
                    .is_some_and(|artifacts| artifacts.valid_telemetry(self));
        }

        if self.unit == DeploymentUnit::Agent {
            return self.pre_ga_interruption.is_none()
                && self.artifacts.is_none()
                && self
                    .target_executor
                    .as_ref()
                    .is_some_and(DeploymentTarget::valid);
        }

        if self.unit == DeploymentUnit::SegmentRelay {
            let target = self
                .target_executor
                .as_ref()
                .filter(|target| target.valid());
            return self.pre_ga_interruption.is_none()
                && target.is_some()
                && self
                    .artifacts
                    .as_ref()
                    .is_some_and(|artifacts| artifacts.valid_shard_service(self, false))
                && target.is_some_and(|target| {
                    self.active_recorders.iter().any(|recorder| {
                        recorder.executor_id == target.executor_id
                            && recorder.executor_generation == target.executor_generation
                    })
                });
        }

        if self.unit.is_finite_service() {
            return self.valid_finite_service();
        }

        if self.unit != DeploymentUnit::Recorder {
            return self.pre_ga_interruption.is_none()
                && self.target_executor.is_none()
                && self.artifacts.is_none();
        }

        let Some(target) = self
            .target_executor
            .as_ref()
            .filter(|target| target.valid())
        else {
            return false;
        };
        if !self
            .artifacts
            .as_ref()
            .is_some_and(|artifacts| artifacts.valid_shard_service(self, true))
        {
            return false;
        }
        match self.availability_stage {
            AvailabilityStage::PreGa if self.current_release_sha256_hex == EMPTY_SHA256_HEX => {
                self.pre_ga_interruption.is_none()
                    && !self.active_recorders.iter().any(|recorder| {
                        recorder.executor_id == target.executor_id
                            && recorder.executor_generation == target.executor_generation
                    })
            }
            AvailabilityStage::PreGa => {
                self.pre_ga_interruption
                    .as_ref()
                    .is_some_and(|interruption| {
                        interruption.target_executor_id == target.executor_id
                            && interruption.target_executor_generation == target.executor_generation
                            && interruption.valid_for(self)
                    })
            }
            // GA recorder rollout remains disabled until Carrack has a
            // separately implemented and accepted redundant handoff protocol.
            AvailabilityStage::Ga => false,
        }
    }

    fn valid_finite_service(&self) -> bool {
        let exact_target = if self.unit == DeploymentUnit::V2BackupRunner {
            // One independently enrolled executor generation, not a recorder
            // identity or a fleet-wide executable replacement.
            self.target_executor.as_ref().is_some_and(|target| {
                target.valid()
                    && !self
                        .active_recorders
                        .iter()
                        .any(|r| r.executor_id == target.executor_id)
            })
        } else {
            // Finite Workers have independent Cloudflare service identities,
            // not host executor generations.
            self.target_executor.is_none()
        };
        exact_target
            && self.pre_ga_interruption.is_none()
            && self
                .artifacts
                .as_ref()
                .is_some_and(|a| a.valid_finite_service(self))
    }
}

impl DeploymentArtifacts {
    fn valid_common(&self, plan: &DeploymentPlan) -> bool {
        valid_sha256(&self.executable_sha256_hex)
            && self.executable_sha256_hex == plan.desired_release_sha256_hex
            && valid_sha256(&self.configuration_sha256_hex)
            && valid_sha256(&self.service_unit_sha256_hex)
    }

    fn valid_finite_service(&self, plan: &DeploymentPlan) -> bool {
        self.valid_common(plan)
            && self.telemetry_pool_id.is_none()
            && self.sysusers_sha256_hex.is_none()
            && self.shard_index.is_none()
            && self.shard_count.is_none()
    }

    fn valid_telemetry(&self, plan: &DeploymentPlan) -> bool {
        self.valid_common(plan)
            && self
                .telemetry_pool_id
                .as_deref()
                .is_some_and(valid_identifier)
            && self.sysusers_sha256_hex.is_none()
            && self.shard_index.is_none()
            && self.shard_count.is_none()
    }

    fn valid_shard_service(&self, plan: &DeploymentPlan, recorder: bool) -> bool {
        let valid_shard = self
            .shard_index
            .zip(self.shard_count)
            .is_some_and(|(index, count)| count > 0 && count <= 64 && index < count);
        let valid_sysusers = if recorder {
            self.sysusers_sha256_hex
                .as_deref()
                .is_some_and(valid_sha256)
        } else {
            self.sysusers_sha256_hex.is_none()
        };
        self.valid_common(plan) && self.telemetry_pool_id.is_none() && valid_sysusers && valid_shard
    }
}

impl RecorderGeneration {
    fn valid(&self) -> bool {
        valid_identifier(&self.executor_id)
            && self.executor_generation > 0
            && valid_sha256(&self.release_sha256_hex)
    }
}

impl DeploymentTarget {
    fn valid(&self) -> bool {
        valid_identifier(&self.executor_id) && self.executor_generation > 0
    }
}

impl PreGaInterruption {
    fn valid_for(&self, plan: &DeploymentPlan) -> bool {
        (MIN_PRE_GA_INTERRUPTION_SECONDS..=MAX_PRE_GA_INTERRUPTION_SECONDS)
            .contains(&self.maximum_gap_seconds)
            && self.data_loss_accepted
            && self.gap_evidence_required
            && (8..=256).contains(&self.reason.chars().count())
            && !self.reason.chars().any(char::is_control)
            && plan.active_recorders.iter().any(|recorder| {
                recorder.executor_id == self.target_executor_id
                    && recorder.executor_generation == self.target_executor_generation
                    && recorder.release_sha256_hex == plan.current_release_sha256_hex
            })
    }
}

pub(crate) fn validate(payload: &Map<String, Value>) -> bool {
    compile(payload).is_some()
}

pub(crate) fn compile(payload: &Map<String, Value>) -> Option<CompiledDeploymentPlan> {
    let mut deployment =
        serde_json::from_value::<DeploymentPlan>(Value::Object(payload.clone())).ok()?;
    if !deployment.valid() {
        return None;
    }
    deployment.active_recorders.sort_by(|left, right| {
        (&left.executor_id, left.executor_generation)
            .cmp(&(&right.executor_id, right.executor_generation))
    });
    let canonical =
        serde_json::to_vec(&("carrack-release-deployment-plan/v2", &deployment)).ok()?;
    Some(CompiledDeploymentPlan {
        schema: "carrack-release-deployment-plan/v2",
        plan_digest_hex: hex::encode(Sha256::digest(canonical)),
        deployment,
    })
}

impl CompiledDeploymentPlan {
    pub(crate) fn plan_digest_hex(&self) -> &str {
        &self.plan_digest_hex
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn processor_deployment() -> Map<String, Value> {
        json!({
            "schema": "carrack-release-deployment/v2",
            "environment": "production",
            "availability_stage": "pre_ga",
            "deployment_id": "processor-20260725-1",
            "unit": "processor",
            "current_release_sha256_hex": "11".repeat(32),
            "desired_release_sha256_hex": "22".repeat(32),
            "artifacts": null,
            "restart_units": ["processor"],
            "active_recorders": [{
                "executor_id": "tokyo-recorder-0",
                "executor_generation": 1,
                "release_sha256_hex": "33".repeat(32)
            }],
            "target_executor": null,
            "pre_ga_interruption": null
        })
        .as_object()
        .expect("fixture is an object")
        .clone()
    }

    fn recorder_artifacts() -> Value {
        json!({
            "executable_sha256_hex": "22".repeat(32),
            "configuration_sha256_hex": "44".repeat(32),
            "service_unit_sha256_hex": "55".repeat(32),
            "sysusers_sha256_hex": "66".repeat(32),
            "shard_index": 0,
            "shard_count": 2
        })
    }

    fn bind_recorder_target(payload: &mut Map<String, Value>, executor_id: &str) {
        payload["target_executor"] = json!({
            "executor_id": executor_id,
            "executor_generation": 1
        });
        payload["artifacts"] = recorder_artifacts();
    }

    #[test]
    fn subsystem_deployment_cannot_restart_recorder() {
        let payload = processor_deployment();
        assert!(validate(&payload));

        let mut payload = processor_deployment();
        payload["restart_units"] = json!(["processor", "recorder"]);
        assert!(!validate(&payload));
    }

    #[test]
    fn v2_runner_and_finite_workers_are_independent_pinned_units() {
        for unit in [
            "v2_backup_runner",
            "crypto_worker",
            "byte_mover_worker",
            "offsite_worker",
        ] {
            let mut payload = processor_deployment();
            payload["unit"] = json!(unit);
            payload["restart_units"] = json!([unit]);
            if unit == "v2_backup_runner" {
                payload["target_executor"] = json!({
                    "executor_id": "local-v2-runner",
                    "executor_generation": 1
                });
            }
            assert!(!validate(&payload), "unpinned unit {unit}");
            let artifacts = json!({
                "executable_sha256_hex": "22".repeat(32),
                "configuration_sha256_hex": "44".repeat(32),
                "service_unit_sha256_hex": "55".repeat(32)
            });
            payload["artifacts"] = artifacts.clone();
            let baseline = compile(&payload).expect("exact independent release");
            payload["artifacts"]["configuration_sha256_hex"] = json!("66".repeat(32));
            assert_ne!(
                baseline.plan_digest_hex(),
                compile(&payload).unwrap().plan_digest_hex()
            );
            payload["artifacts"] = artifacts.clone();

            for other in [
                "recorder",
                "control_plane",
                "agent",
                "hawk_materializer",
                "processor",
                "segment_relay",
                "telemetry",
            ] {
                payload["restart_units"] = json!([unit, other]);
                assert!(!validate(&payload), "{unit} must not restart {other}");
            }
            payload["restart_units"] = json!([unit]);
            payload["artifacts"]["executable_sha256_hex"] = json!("77".repeat(32));
            assert!(!validate(&payload));
            payload["artifacts"] = artifacts;
            payload["target_executor"] = json!({
                "executor_id": "tokyo-recorder-0",
                "executor_generation": 1
            });
            assert!(!validate(&payload), "cannot target the recorder generation");
            payload["target_executor"]["executor_generation"] = json!(2);
            assert!(!validate(&payload), "cannot reuse an active recorder ID");
        }
    }

    #[test]
    fn agent_deployment_requires_one_exact_executor_generation() {
        let mut payload = processor_deployment();
        payload["unit"] = json!("agent");
        payload["restart_units"] = json!(["agent"]);
        assert!(!validate(&payload));

        payload["target_executor"] = json!({
            "executor_id": "executor-tokyo-transfer-0",
            "executor_generation": 1
        });
        assert!(validate(&payload));

        payload["target_executor"]["executor_generation"] = json!(0);
        assert!(!validate(&payload));
    }

    #[test]
    fn telemetry_deployment_requires_one_exact_executor_generation() {
        let mut payload = processor_deployment();
        payload["unit"] = json!("telemetry");
        payload["restart_units"] = json!(["telemetry"]);
        assert!(!validate(&payload));

        payload["target_executor"] = json!({
            "executor_id": "executor-virginia-transfer-0",
            "executor_generation": 1
        });
        payload["artifacts"] = json!({
            "executable_sha256_hex": "22".repeat(32),
            "configuration_sha256_hex": "44".repeat(32),
            "service_unit_sha256_hex": "55".repeat(32),
            "telemetry_pool_id": "virginia-telemetry"
        });
        assert!(validate(&payload));
    }

    #[test]
    fn pre_ga_production_recorder_interruption_is_exact_and_auditable() {
        let mut payload = processor_deployment();
        payload["unit"] = json!("recorder");
        payload["restart_units"] = json!(["recorder"]);
        assert!(!validate(&payload));

        bind_recorder_target(&mut payload, "tokyo-recorder-0");
        payload["current_release_sha256_hex"] = json!("33".repeat(32));
        payload["pre_ga_interruption"] = json!({
            "target_executor_id": "tokyo-recorder-0",
            "target_executor_generation": 1,
            "maximum_gap_seconds": 900,
            "data_loss_accepted": true,
            "gap_evidence_required": true,
            "reason": "Replace the pre-GA recorder kernel and retain the observed gap"
        });
        assert!(validate(&payload));

        let compiled = compile(&payload).expect("pre-GA deployment compiles");
        assert_eq!(compiled.schema, "carrack-release-deployment-plan/v2");
        assert_eq!(compiled.plan_digest_hex().len(), 64);
    }

    #[test]
    fn ga_recorder_remains_frozen_even_with_pre_ga_interruption_fields() {
        let mut payload = processor_deployment();
        payload["availability_stage"] = json!("ga");
        payload["unit"] = json!("recorder");
        payload["restart_units"] = json!(["recorder"]);
        bind_recorder_target(&mut payload, "tokyo-recorder-0");
        payload["current_release_sha256_hex"] = json!("33".repeat(32));
        payload["pre_ga_interruption"] = json!({
            "target_executor_id": "tokyo-recorder-0",
            "target_executor_generation": 1,
            "maximum_gap_seconds": 900,
            "data_loss_accepted": true,
            "gap_evidence_required": true,
            "reason": "This pre-GA declaration must not weaken the GA boundary"
        });
        assert!(!validate(&payload));
    }

    #[test]
    fn pre_ga_interruption_rejects_wrong_target_unbounded_gap_and_missing_evidence() {
        let mut payload = processor_deployment();
        payload["environment"] = json!("test");
        payload["unit"] = json!("recorder");
        payload["restart_units"] = json!(["recorder"]);
        bind_recorder_target(&mut payload, "tokyo-recorder-0");
        payload["current_release_sha256_hex"] = json!("33".repeat(32));
        payload["pre_ga_interruption"] = json!({
            "target_executor_id": "tokyo-recorder-0",
            "target_executor_generation": 1,
            "maximum_gap_seconds": 900,
            "data_loss_accepted": true,
            "gap_evidence_required": true,
            "reason": "Exercise one bounded pre-GA recorder replacement"
        });
        assert!(validate(&payload));

        payload["pre_ga_interruption"]["target_executor_generation"] = json!(2);
        assert!(!validate(&payload));
        payload["pre_ga_interruption"]["target_executor_generation"] = json!(1);
        payload["pre_ga_interruption"]["maximum_gap_seconds"] =
            json!(MIN_PRE_GA_INTERRUPTION_SECONDS - 1);
        assert!(!validate(&payload));
        payload["pre_ga_interruption"]["maximum_gap_seconds"] =
            json!(MAX_PRE_GA_INTERRUPTION_SECONDS + 1);
        assert!(!validate(&payload));
        payload["pre_ga_interruption"]["maximum_gap_seconds"] = json!(900);
        payload["pre_ga_interruption"]["gap_evidence_required"] = json!(false);
        assert!(!validate(&payload));
    }

    #[test]
    fn initial_pre_ga_recorder_install_is_targeted_and_does_not_claim_a_gap() {
        let mut payload = processor_deployment();
        payload["unit"] = json!("recorder");
        payload["restart_units"] = json!(["recorder"]);
        payload["current_release_sha256_hex"] = json!(EMPTY_SHA256_HEX);
        payload["active_recorders"] = json!([]);
        bind_recorder_target(&mut payload, "tokyo-recorder-1");
        assert!(validate(&payload));

        payload["artifacts"]["shard_index"] = json!(2);
        assert!(!validate(&payload));
        payload["artifacts"]["shard_index"] = json!(1);
        assert!(validate(&payload));

        payload["active_recorders"] = json!([{
            "executor_id": "tokyo-recorder-1",
            "executor_generation": 1,
            "release_sha256_hex": "77".repeat(32)
        }]);
        assert!(!validate(&payload));
    }

    #[test]
    fn segment_relay_install_has_its_own_exact_target_and_artifacts() {
        let mut payload = processor_deployment();
        payload["unit"] = json!("segment_relay");
        payload["restart_units"] = json!(["segment_relay"]);
        payload["current_release_sha256_hex"] = json!(EMPTY_SHA256_HEX);
        payload["target_executor"] = json!({
            "executor_id": "tokyo-recorder-0",
            "executor_generation": 1
        });
        payload["artifacts"] = json!({
            "executable_sha256_hex": "22".repeat(32),
            "configuration_sha256_hex": "44".repeat(32),
            "service_unit_sha256_hex": "55".repeat(32),
            "shard_index": 0,
            "shard_count": 2
        });
        assert!(validate(&payload));

        payload["artifacts"]["sysusers_sha256_hex"] = json!("66".repeat(32));
        assert!(!validate(&payload));
        payload["artifacts"]
            .as_object_mut()
            .unwrap()
            .remove("sysusers_sha256_hex");
        payload["active_recorders"] = json!([]);
        assert!(!validate(&payload));
    }

    #[test]
    fn plan_digest_binds_maturity_target_and_gap_bound() {
        let mut payload = processor_deployment();
        let first = compile(&payload)
            .expect("processor deployment compiles")
            .plan_digest_hex()
            .to_owned();
        payload["availability_stage"] = json!("ga");
        let ga = compile(&payload)
            .expect("GA processor deployment compiles")
            .plan_digest_hex()
            .to_owned();
        assert_ne!(first, ga);
    }

    #[test]
    fn plan_digest_canonicalizes_active_recorder_order() {
        let mut payload = processor_deployment();
        payload["active_recorders"] = json!([
            {
                "executor_id": "tokyo-recorder-1",
                "executor_generation": 2,
                "release_sha256_hex": "44".repeat(32)
            },
            {
                "executor_id": "tokyo-recorder-0",
                "executor_generation": 1,
                "release_sha256_hex": "33".repeat(32)
            }
        ]);
        let forward = compile(&payload)
            .expect("deployment compiles")
            .plan_digest_hex()
            .to_owned();
        payload["active_recorders"]
            .as_array_mut()
            .expect("recorders")
            .reverse();
        let reverse = compile(&payload)
            .expect("reordered deployment compiles")
            .plan_digest_hex()
            .to_owned();
        assert_eq!(forward, reverse);
    }
}
