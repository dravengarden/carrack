//! Durable, rebuildable accounting for long-lived transfer workers.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;

const EVENT_SCHEMA: &str = "carrack-lightsail-accounting-event/v1";
const PROJECTION_SCHEMA: &str = "carrack-lightsail-accounting-projection/v1";

/// Identity of one AWS billing allowance pool.
///
/// Lightsail aggregates transfer allowance for instances of the same size in
/// one account and Region. Individual instances remain attribution units, not
/// independent spending pools.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PoolKey {
    /// AWS account identifier.
    pub account_id: String,
    /// AWS Region such as `ap-northeast-1`.
    pub region: String,
    /// Stable allowance group, normally the bundle ID or an explicitly mapped
    /// IPv4/IPv6 size group.
    pub bundle_group: String,
    /// UTC AWS billing month in `YYYY-MM` form.
    pub billing_month: String,
}

impl PoolKey {
    fn validate(&self) -> Result<(), AccountingError> {
        require_nonempty("account_id", &self.account_id)?;
        require_nonempty("region", &self.region)?;
        require_nonempty("bundle_group", &self.bundle_group)?;
        let bytes = self.billing_month.as_bytes();
        if bytes.len() != 7
            || bytes[4] != b'-'
            || !bytes[..4].iter().all(u8::is_ascii_digit)
            || !bytes[5..].iter().all(u8::is_ascii_digit)
            || !("01"..="12").contains(&&self.billing_month[5..])
        {
            return Err(AccountingError::InvalidField {
                field: "billing_month",
                reason: "expected YYYY-MM".to_owned(),
            });
        }
        Ok(())
    }

    fn file_component(&self) -> String {
        format!(
            "{}-{}-{}-{}",
            sanitize(&self.account_id),
            sanitize(&self.region),
            sanitize(&self.bundle_group),
            sanitize(&self.billing_month)
        )
    }
}

/// One instance's cumulative contribution and network use in a billing month.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceMetricTotal {
    /// Immutable Lightsail instance ARN.
    pub instance_arn: String,
    /// Human-readable Lightsail instance name.
    pub instance_name: String,
    /// Cumulative seconds for which this instance contributed allowance in the
    /// billing month.
    pub contributed_instance_seconds: u64,
    /// Cumulative `NetworkIn` bytes observed for the billing month.
    pub network_in_bytes: u64,
    /// Cumulative `NetworkOut` bytes observed for the billing month.
    pub network_out_bytes: u64,
}

impl InstanceMetricTotal {
    fn validate(&self, month_seconds: u64) -> Result<(), AccountingError> {
        require_nonempty("instance_arn", &self.instance_arn)?;
        require_nonempty("instance_name", &self.instance_name)?;
        if self.contributed_instance_seconds > month_seconds {
            return Err(AccountingError::InvalidField {
                field: "contributed_instance_seconds",
                reason: format!("exceeds billing month length {month_seconds}"),
            });
        }
        Ok(())
    }
}

/// Typed payload of one immutable accounting event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "event_type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum EventPayload {
    /// Defines the immutable arithmetic for a billing pool.
    PoolConfigured {
        /// Pool being configured.
        pool: PoolKey,
        /// Decimal bytes included by one full-month instance.
        monthly_allowance_bytes: u64,
        /// Inclusive UTC billing-period start as Unix seconds.
        billing_period_start_unix_seconds: u64,
        /// Exclusive UTC billing-period end as Unix seconds.
        billing_period_end_unix_seconds: u64,
        /// Percentage of earned allowance that may be scheduled.
        safety_percent: u8,
        /// Maximum permitted age of an AWS network observation at dispatch.
        maximum_metric_age_seconds: u64,
    },
    /// Captures cumulative AWS network metrics and instance seconds.
    MetricsObserved {
        /// Observed pool.
        pool: PoolKey,
        /// Observation time as Unix seconds.
        observed_at_unix_seconds: u64,
        /// Period used by `GetInstanceMetricData`.
        metric_period_seconds: u64,
        /// Inclusive start of the completely queried AWS metric range.
        coverage_start_unix_seconds: u64,
        /// Exclusive end of the completely queried AWS metric range.
        coverage_end_unix_seconds: u64,
        /// Must be true only after every paginated/chunked query in the range
        /// completed successfully.
        coverage_complete: bool,
        /// Complete cumulative totals for every live or previously contributing
        /// instance known in this pool.
        instances: Vec<InstanceMetricTotal>,
    },
    /// Reserves pool capacity before a finite shard is dispatched.
    AllowanceReserved {
        /// Pool charged by this shard.
        pool: PoolKey,
        /// Stable idempotency identity for this reservation.
        reservation_id: String,
        /// Transfer campaign identity.
        run_id: String,
        /// Immutable source-manifest SHA-256.
        manifest_sha256: String,
        /// Deterministic shard identity.
        shard_id: String,
        /// Worst-case combined source ingress and destination egress bytes.
        planned_network_bytes: u64,
    },
    /// Releases a reservation only after a later AWS metric observation covers
    /// the completed transfer.
    AllowanceReleased {
        /// Pool charged by this shard.
        pool: PoolKey,
        /// Reservation being released.
        reservation_id: String,
        /// Event ID of the later metric observation used for reconciliation.
        covered_by_metrics_event_id: String,
    },
    /// Records delayed Cost Explorer or final billing usage.
    BillingObserved {
        /// Observed pool.
        pool: PoolKey,
        /// Observation time as Unix seconds.
        observed_at_unix_seconds: u64,
        /// Region-level inbound bytes reported by billing.
        network_in_bytes: u64,
        /// Region-level outbound bytes reported by billing.
        network_out_bytes: u64,
        /// Billable outbound overage bytes.
        overage_out_bytes: u64,
        /// Whether AWS still marks the result as estimated.
        estimated: bool,
    },
    /// Sets an additional operator reserve after metric/billing calibration.
    CalibrationReserveSet {
        /// Calibrated pool.
        pool: PoolKey,
        /// Bytes withheld in addition to the safety percentage.
        reserve_bytes: u64,
        /// Human-readable evidence reference or reason.
        reason: String,
    },
}

impl EventPayload {
    fn pool(&self) -> &PoolKey {
        match self {
            Self::PoolConfigured { pool, .. }
            | Self::MetricsObserved { pool, .. }
            | Self::AllowanceReserved { pool, .. }
            | Self::AllowanceReleased { pool, .. }
            | Self::BillingObserved { pool, .. }
            | Self::CalibrationReserveSet { pool, .. } => pool,
        }
    }
}

/// Input accepted by the append command before sequence and hash-chain fields
/// are assigned by the store.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NewAccountingEvent {
    /// Stable caller-generated idempotency identity.
    pub event_id: String,
    /// Human-readable UTC timestamp retained for audit output.
    pub recorded_at: String,
    /// Machine-comparable timestamp as Unix seconds.
    pub recorded_at_unix_seconds: u64,
    /// Typed event payload.
    pub payload: EventPayload,
}

/// Immutable event stored on disk.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccountingEvent {
    /// Stable schema discriminator.
    pub schema: String,
    /// Strictly increasing store-local sequence.
    pub sequence: u64,
    /// Stable caller-generated idempotency identity.
    pub event_id: String,
    /// Human-readable UTC timestamp retained for audit output.
    pub recorded_at: String,
    /// Machine-comparable timestamp as Unix seconds.
    pub recorded_at_unix_seconds: u64,
    /// SHA-256 of the exact preceding event file, or `None` for genesis.
    pub previous_event_sha256: Option<String>,
    /// Typed event payload.
    pub payload: EventPayload,
}

/// One active reservation in a rebuilt projection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveReservation {
    /// Reservation identity.
    pub reservation_id: String,
    /// Transfer run identity.
    pub run_id: String,
    /// Frozen manifest digest.
    pub manifest_sha256: String,
    /// Deterministic shard identity.
    pub shard_id: String,
    /// Reserved worst-case network bytes.
    pub planned_network_bytes: u64,
    /// Event sequence at which capacity was reserved.
    pub reserved_at_sequence: u64,
}

/// Latest billing observation retained in a projection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BillingProjection {
    /// Source accounting event ID.
    pub event_id: String,
    /// Observation time as Unix seconds.
    pub observed_at_unix_seconds: u64,
    /// Region-level inbound bytes.
    pub network_in_bytes: u64,
    /// Region-level outbound bytes.
    pub network_out_bytes: u64,
    /// Billable outbound overage bytes.
    pub overage_out_bytes: u64,
    /// Whether AWS still marks this observation as estimated.
    pub estimated: bool,
}

/// Rebuildable current state for one allowance pool.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PoolProjection {
    /// Stable schema discriminator.
    pub schema: String,
    /// Pool identity.
    pub pool: PoolKey,
    /// Last event sequence incorporated into this projection.
    pub through_sequence: u64,
    /// Last event-file SHA-256 incorporated into this projection.
    pub through_event_sha256: String,
    /// Decimal bytes included by one full-month instance.
    pub monthly_allowance_bytes: u64,
    /// Exact number of seconds in this UTC calendar month.
    pub billing_month_seconds: u64,
    /// Inclusive UTC billing-period start as Unix seconds.
    pub billing_period_start_unix_seconds: u64,
    /// Exclusive UTC billing-period end as Unix seconds.
    pub billing_period_end_unix_seconds: u64,
    /// Percentage of earned allowance available to scheduling.
    pub safety_percent: u8,
    /// Maximum acceptable AWS metric age at dispatch.
    pub maximum_metric_age_seconds: u64,
    /// Latest cumulative instance observations keyed by ARN.
    pub instances: BTreeMap<String, InstanceMetricTotal>,
    /// Event ID of the latest metrics observation.
    pub latest_metrics_event_id: Option<String>,
    /// Unix time of the latest metrics observation.
    pub latest_metrics_at_unix_seconds: Option<u64>,
    /// Allowance earned from cumulative instance seconds.
    pub earned_allowance_bytes: u64,
    /// Earned allowance after applying the safety percentage.
    pub safe_allowance_bytes: u64,
    /// Cumulative AWS `NetworkIn + NetworkOut` bytes.
    pub observed_network_bytes: u64,
    /// Additional bytes withheld by calibration.
    pub calibration_reserve_bytes: u64,
    /// Reservations not yet covered by a later metrics observation.
    pub active_reservations: BTreeMap<String, ActiveReservation>,
    /// Every reservation ID ever accepted in this pool.
    pub reservation_history: BTreeSet<String>,
    /// Every immutable run/manifest/shard assignment ever accepted.
    pub shard_history: BTreeSet<String>,
    /// Sum of active reservation bytes.
    pub active_reservation_bytes: u64,
    /// Capacity that may be reserved, before metric freshness is considered.
    pub safe_dispatchable_bytes: u64,
    /// Latest delayed billing observation.
    pub latest_billing: Option<BillingProjection>,
    /// True when an overage observation freezes new dispatches.
    pub dispatch_frozen: bool,
}

impl PoolProjection {
    fn new(pool: PoolKey, sequence: u64, event_sha256: String, settings: PoolSettings) -> Self {
        let PoolSettings {
            monthly_allowance_bytes,
            billing_period_start_unix_seconds,
            billing_period_end_unix_seconds,
            safety_percent,
            maximum_metric_age_seconds,
        } = settings;
        let billing_month_seconds =
            billing_period_end_unix_seconds.saturating_sub(billing_period_start_unix_seconds);
        Self {
            schema: PROJECTION_SCHEMA.to_owned(),
            pool,
            through_sequence: sequence,
            through_event_sha256: event_sha256,
            monthly_allowance_bytes,
            billing_month_seconds,
            billing_period_start_unix_seconds,
            billing_period_end_unix_seconds,
            safety_percent,
            maximum_metric_age_seconds,
            instances: BTreeMap::new(),
            latest_metrics_event_id: None,
            latest_metrics_at_unix_seconds: None,
            earned_allowance_bytes: 0,
            safe_allowance_bytes: 0,
            observed_network_bytes: 0,
            calibration_reserve_bytes: 0,
            active_reservations: BTreeMap::new(),
            reservation_history: BTreeSet::new(),
            shard_history: BTreeSet::new(),
            active_reservation_bytes: 0,
            safe_dispatchable_bytes: 0,
            latest_billing: None,
            dispatch_frozen: false,
        }
    }

    fn recalculate(&mut self) -> Result<(), AccountingError> {
        let instance_seconds = self.instances.values().try_fold(0_u64, |sum, instance| {
            sum.checked_add(instance.contributed_instance_seconds)
                .ok_or(AccountingError::ArithmeticOverflow)
        })?;
        self.earned_allowance_bytes = mul_div(
            self.monthly_allowance_bytes,
            instance_seconds,
            self.billing_month_seconds,
        )?;
        self.safe_allowance_bytes = mul_div(
            self.earned_allowance_bytes,
            u64::from(self.safety_percent),
            100,
        )?;
        self.observed_network_bytes =
            self.instances.values().try_fold(0_u64, |sum, instance| {
                sum.checked_add(instance.network_in_bytes)
                    .and_then(|value| value.checked_add(instance.network_out_bytes))
                    .ok_or(AccountingError::ArithmeticOverflow)
            })?;
        self.active_reservation_bytes =
            self.active_reservations
                .values()
                .try_fold(0_u64, |sum, reservation| {
                    sum.checked_add(reservation.planned_network_bytes)
                        .ok_or(AccountingError::ArithmeticOverflow)
                })?;
        let committed = self
            .observed_network_bytes
            .checked_add(self.active_reservation_bytes)
            .and_then(|value| value.checked_add(self.calibration_reserve_bytes))
            .ok_or(AccountingError::ArithmeticOverflow)?;
        self.dispatch_frozen = self
            .latest_billing
            .as_ref()
            .is_some_and(|billing| billing.overage_out_bytes > 0);
        self.safe_dispatchable_bytes = if self.dispatch_frozen {
            0
        } else {
            self.safe_allowance_bytes.saturating_sub(committed)
        };
        Ok(())
    }

    /// Returns whether the latest metrics observation is recent enough for a
    /// dispatch decision at `now_unix_seconds`.
    #[must_use]
    pub fn metrics_are_fresh(&self, now_unix_seconds: u64) -> bool {
        self.latest_metrics_at_unix_seconds.is_some_and(|observed| {
            now_unix_seconds.saturating_sub(observed) <= self.maximum_metric_age_seconds
        })
    }
}

#[derive(Clone, Copy)]
struct PoolSettings {
    monthly_allowance_bytes: u64,
    billing_period_start_unix_seconds: u64,
    billing_period_end_unix_seconds: u64,
    safety_percent: u8,
    maximum_metric_age_seconds: u64,
}

/// Verification output for an accounting store.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoreVerification {
    /// Stable schema discriminator.
    pub schema: String,
    /// Number of verified immutable events.
    pub events: usize,
    /// SHA-256 of the last event, or `None` for an empty store.
    pub last_event_sha256: Option<String>,
    /// Rebuilt projections keyed by allowance pool.
    pub pools: Vec<PoolProjection>,
}

/// Filesystem-backed immutable accounting event store.
pub struct AccountingStore {
    root: PathBuf,
}

impl AccountingStore {
    /// Opens an accounting store rooted outside Git-tracked state.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Appends one event under an exclusive process lock, rebuilds the complete
    /// projection, and atomically updates projection caches.
    ///
    /// # Errors
    ///
    /// Returns an error without dispatch authorization if existing evidence or
    /// the proposed transition is invalid. An event that was durably renamed
    /// remains authoritative even if a later cache write fails.
    pub fn append(&self, new: NewAccountingEvent) -> Result<AccountingEvent, AccountingError> {
        self.prepare_directories()?;
        let lock = open_private(&self.root.join("lock"), true)?;
        lock.lock()?;

        let loaded = self.load_events()?;
        let sequence = u64::try_from(loaded.len())
            .map_err(|_| AccountingError::ArithmeticOverflow)?
            .checked_add(1)
            .ok_or(AccountingError::ArithmeticOverflow)?;
        if loaded
            .iter()
            .any(|record| record.event.event_id == new.event_id)
        {
            return Err(AccountingError::DuplicateEventId(new.event_id));
        }
        let previous_event_sha256 = loaded.last().map(|record| record.sha256.clone());
        let event = AccountingEvent {
            schema: EVENT_SCHEMA.to_owned(),
            sequence,
            event_id: new.event_id,
            recorded_at: new.recorded_at,
            recorded_at_unix_seconds: new.recorded_at_unix_seconds,
            previous_event_sha256,
            payload: new.payload,
        };
        validate_event(&event)?;

        let mut proposed = loaded;
        let bytes = event_bytes(&event)?;
        let sha256 = sha256_hex(&bytes);
        proposed.push(LoadedEvent {
            event: event.clone(),
            sha256: sha256.clone(),
        });
        let verification = rebuild(&proposed)?;

        let file_name = event_file_name(sequence, &sha256);
        atomic_write(&self.root.join("events").join(file_name), &bytes)?;
        self.write_projections(&verification.pools)?;
        Ok(event)
    }

    /// Verifies filenames, hashes, sequence, hash chain, transitions, and all
    /// rebuilt projections without trusting projection cache files.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or inconsistent durable evidence.
    pub fn verify(&self) -> Result<StoreVerification, AccountingError> {
        self.prepare_directories()?;
        let loaded = self.load_events()?;
        rebuild(&loaded)
    }

    fn prepare_directories(&self) -> Result<(), AccountingError> {
        create_private_dir(&self.root)?;
        create_private_dir(&self.root.join("events"))?;
        create_private_dir(&self.root.join("projections"))?;
        create_private_dir(&self.root.join("tmp"))?;
        Ok(())
    }

    fn load_events(&self) -> Result<Vec<LoadedEvent>, AccountingError> {
        let events = self.root.join("events");
        let mut paths = std::fs::read_dir(events)?
            .map(|entry| entry.map(|value| value.path()))
            .collect::<Result<Vec<_>, _>>()?;
        paths.sort();
        let mut loaded = Vec::with_capacity(paths.len());
        for path in paths {
            if !path.is_file() {
                return Err(AccountingError::UnexpectedStoreEntry(path));
            }
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or_else(|| AccountingError::InvalidEventFileName(path.clone()))?;
            let (file_sequence, file_hash) = parse_event_file_name(name)
                .ok_or_else(|| AccountingError::InvalidEventFileName(path.clone()))?;
            let bytes = std::fs::read(&path)?;
            let actual_hash = sha256_hex(&bytes);
            if actual_hash != file_hash {
                return Err(AccountingError::EventHashMismatch {
                    path: path.clone(),
                    expected: file_hash.to_owned(),
                    actual: actual_hash,
                });
            }
            let event: AccountingEvent = serde_json::from_slice(&bytes)?;
            if event.sequence != file_sequence {
                return Err(AccountingError::InvalidSequence {
                    expected: file_sequence,
                    actual: event.sequence,
                });
            }
            loaded.push(LoadedEvent {
                event,
                sha256: actual_hash,
            });
        }
        Ok(loaded)
    }

    fn write_projections(&self, pools: &[PoolProjection]) -> Result<(), AccountingError> {
        let directory = self.root.join("projections");
        for pool in pools {
            let mut bytes = serde_json::to_vec_pretty(pool)?;
            bytes.push(b'\n');
            atomic_write(
                &directory.join(format!("{}.json", pool.pool.file_component())),
                &bytes,
            )?;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct LoadedEvent {
    event: AccountingEvent,
    sha256: String,
}

struct EventIndexEntry {
    sequence: u64,
    pool: PoolKey,
    is_metrics: bool,
}

fn rebuild(events: &[LoadedEvent]) -> Result<StoreVerification, AccountingError> {
    let mut event_ids = BTreeSet::new();
    let mut event_index = BTreeMap::new();
    let mut pools = BTreeMap::<PoolKey, PoolProjection>::new();
    let mut previous_hash = None;

    for (index, loaded) in events.iter().enumerate() {
        let expected_sequence = u64::try_from(index)
            .map_err(|_| AccountingError::ArithmeticOverflow)?
            .checked_add(1)
            .ok_or(AccountingError::ArithmeticOverflow)?;
        if loaded.event.sequence != expected_sequence {
            return Err(AccountingError::InvalidSequence {
                expected: expected_sequence,
                actual: loaded.event.sequence,
            });
        }
        if loaded.event.previous_event_sha256 != previous_hash {
            return Err(AccountingError::BrokenHashChain {
                sequence: loaded.event.sequence,
            });
        }
        validate_event(&loaded.event)?;
        if !event_ids.insert(loaded.event.event_id.clone()) {
            return Err(AccountingError::DuplicateEventId(
                loaded.event.event_id.clone(),
            ));
        }
        event_index.insert(
            loaded.event.event_id.clone(),
            EventIndexEntry {
                sequence: loaded.event.sequence,
                pool: loaded.event.payload.pool().clone(),
                is_metrics: matches!(loaded.event.payload, EventPayload::MetricsObserved { .. }),
            },
        );
        apply_event(&mut pools, &event_index, loaded)?;
        previous_hash = Some(loaded.sha256.clone());
    }

    Ok(StoreVerification {
        schema: "carrack-lightsail-accounting-verification/v1".to_owned(),
        events: events.len(),
        last_event_sha256: events.last().map(|record| record.sha256.clone()),
        pools: pools.into_values().collect(),
    })
}

fn apply_event(
    pools: &mut BTreeMap<PoolKey, PoolProjection>,
    event_index: &BTreeMap<String, EventIndexEntry>,
    loaded: &LoadedEvent,
) -> Result<(), AccountingError> {
    let event = &loaded.event;
    let pool_key = event.payload.pool().clone();
    if configure_pool(pools, loaded)? {
        return Ok(());
    }

    let projection = pools
        .get_mut(&pool_key)
        .ok_or_else(|| AccountingError::PoolNotConfigured(pool_key.clone()))?;
    match &event.payload {
        EventPayload::PoolConfigured { .. } => unreachable!(),
        EventPayload::MetricsObserved {
            observed_at_unix_seconds,
            coverage_start_unix_seconds,
            coverage_end_unix_seconds,
            coverage_complete,
            instances,
            ..
        } => apply_metrics(
            projection,
            event,
            MetricCoverage {
                observed_at_unix_seconds: *observed_at_unix_seconds,
                coverage_start_unix_seconds: *coverage_start_unix_seconds,
                coverage_end_unix_seconds: *coverage_end_unix_seconds,
                coverage_complete: *coverage_complete,
            },
            instances,
        )?,
        EventPayload::AllowanceReserved {
            reservation_id,
            run_id,
            manifest_sha256,
            shard_id,
            planned_network_bytes,
            ..
        } => apply_reservation(
            projection,
            event,
            reservation_id,
            run_id,
            manifest_sha256,
            shard_id,
            *planned_network_bytes,
        )?,
        EventPayload::AllowanceReleased {
            reservation_id,
            covered_by_metrics_event_id,
            ..
        } => apply_release(
            projection,
            event_index,
            event,
            &pool_key,
            reservation_id,
            covered_by_metrics_event_id,
        )?,
        EventPayload::BillingObserved {
            observed_at_unix_seconds,
            network_in_bytes,
            network_out_bytes,
            overage_out_bytes,
            estimated,
            ..
        } => apply_billing(
            projection,
            event,
            *observed_at_unix_seconds,
            *network_in_bytes,
            *network_out_bytes,
            *overage_out_bytes,
            *estimated,
        )?,
        EventPayload::CalibrationReserveSet {
            reserve_bytes,
            reason,
            ..
        } => {
            require_nonempty("reason", reason)?;
            projection.calibration_reserve_bytes = *reserve_bytes;
        }
    }
    projection.through_sequence = event.sequence;
    projection.through_event_sha256.clone_from(&loaded.sha256);
    projection.recalculate()?;
    Ok(())
}

fn configure_pool(
    pools: &mut BTreeMap<PoolKey, PoolProjection>,
    loaded: &LoadedEvent,
) -> Result<bool, AccountingError> {
    let event = &loaded.event;
    if let EventPayload::PoolConfigured {
        pool,
        monthly_allowance_bytes,
        billing_period_start_unix_seconds,
        billing_period_end_unix_seconds,
        safety_percent,
        maximum_metric_age_seconds,
        ..
    } = &event.payload
    {
        if pools.contains_key(pool) {
            return Err(AccountingError::PoolAlreadyConfigured(pool.clone()));
        }
        pools.insert(
            pool.clone(),
            PoolProjection::new(
                pool.clone(),
                event.sequence,
                loaded.sha256.clone(),
                PoolSettings {
                    monthly_allowance_bytes: *monthly_allowance_bytes,
                    billing_period_start_unix_seconds: *billing_period_start_unix_seconds,
                    billing_period_end_unix_seconds: *billing_period_end_unix_seconds,
                    safety_percent: *safety_percent,
                    maximum_metric_age_seconds: *maximum_metric_age_seconds,
                },
            ),
        );
        return Ok(true);
    }
    Ok(false)
}

fn apply_metrics(
    projection: &mut PoolProjection,
    event: &AccountingEvent,
    coverage: MetricCoverage,
    instances: &[InstanceMetricTotal],
) -> Result<(), AccountingError> {
    let MetricCoverage {
        observed_at_unix_seconds,
        coverage_start_unix_seconds,
        coverage_end_unix_seconds,
        coverage_complete,
    } = coverage;
    if !coverage_complete
        || coverage_start_unix_seconds != projection.billing_period_start_unix_seconds
        || coverage_end_unix_seconds > projection.billing_period_end_unix_seconds
        || observed_at_unix_seconds.saturating_sub(coverage_end_unix_seconds)
            > projection.maximum_metric_age_seconds
    {
        return Err(AccountingError::IncompleteMetricCoverage);
    }
    if observed_at_unix_seconds < projection.billing_period_start_unix_seconds
        || observed_at_unix_seconds >= projection.billing_period_end_unix_seconds
    {
        return Err(AccountingError::ObservationOutsideBillingPeriod);
    }
    if projection
        .latest_metrics_at_unix_seconds
        .is_some_and(|current| observed_at_unix_seconds < current)
    {
        return Err(AccountingError::ObservationWentBackwards);
    }
    let mut observed_arns = BTreeSet::new();
    for instance in instances {
        instance.validate(projection.billing_month_seconds)?;
        if !observed_arns.insert(instance.instance_arn.clone()) {
            return Err(AccountingError::DuplicateInstanceArn(
                instance.instance_arn.clone(),
            ));
        }
        if let Some(previous) = projection.instances.get(&instance.instance_arn)
            && (instance.contributed_instance_seconds < previous.contributed_instance_seconds
                || instance.network_in_bytes < previous.network_in_bytes
                || instance.network_out_bytes < previous.network_out_bytes)
        {
            return Err(AccountingError::InstanceCounterRegressed(
                instance.instance_arn.clone(),
            ));
        }
        projection
            .instances
            .insert(instance.instance_arn.clone(), instance.clone());
    }
    projection.latest_metrics_event_id = Some(event.event_id.clone());
    projection.latest_metrics_at_unix_seconds = Some(coverage_end_unix_seconds);
    Ok(())
}

#[derive(Clone, Copy)]
struct MetricCoverage {
    observed_at_unix_seconds: u64,
    coverage_start_unix_seconds: u64,
    coverage_end_unix_seconds: u64,
    coverage_complete: bool,
}

#[allow(clippy::too_many_arguments)]
fn apply_reservation(
    projection: &mut PoolProjection,
    event: &AccountingEvent,
    reservation_id: &str,
    run_id: &str,
    manifest_sha256: &str,
    shard_id: &str,
    planned_network_bytes: u64,
) -> Result<(), AccountingError> {
    if projection.reservation_history.contains(reservation_id) {
        return Err(AccountingError::DuplicateReservation(
            reservation_id.to_owned(),
        ));
    }
    let shard_identity = format!("{run_id}\0{manifest_sha256}\0{shard_id}");
    if projection.shard_history.contains(&shard_identity) {
        return Err(AccountingError::DuplicateShardAssignment {
            run_id: run_id.to_owned(),
            shard_id: shard_id.to_owned(),
        });
    }
    projection.recalculate()?;
    if !projection.metrics_are_fresh(event.recorded_at_unix_seconds) {
        return Err(AccountingError::StaleMetrics);
    }
    if event.recorded_at_unix_seconds < projection.billing_period_start_unix_seconds
        || event.recorded_at_unix_seconds >= projection.billing_period_end_unix_seconds
    {
        return Err(AccountingError::DispatchOutsideBillingPeriod);
    }
    if projection.dispatch_frozen || planned_network_bytes > projection.safe_dispatchable_bytes {
        return Err(AccountingError::InsufficientSafeAllowance {
            requested: planned_network_bytes,
            available: projection.safe_dispatchable_bytes,
        });
    }
    projection.active_reservations.insert(
        reservation_id.to_owned(),
        ActiveReservation {
            reservation_id: reservation_id.to_owned(),
            run_id: run_id.to_owned(),
            manifest_sha256: manifest_sha256.to_owned(),
            shard_id: shard_id.to_owned(),
            planned_network_bytes,
            reserved_at_sequence: event.sequence,
        },
    );
    projection
        .reservation_history
        .insert(reservation_id.to_owned());
    projection.shard_history.insert(shard_identity);
    Ok(())
}

fn apply_release(
    projection: &mut PoolProjection,
    event_index: &BTreeMap<String, EventIndexEntry>,
    event: &AccountingEvent,
    pool_key: &PoolKey,
    reservation_id: &str,
    covered_by_metrics_event_id: &str,
) -> Result<(), AccountingError> {
    let reservation = projection
        .active_reservations
        .get(reservation_id)
        .ok_or_else(|| AccountingError::UnknownReservation(reservation_id.to_owned()))?;
    let metrics = event_index
        .get(covered_by_metrics_event_id)
        .ok_or_else(|| {
            AccountingError::UnknownMetricsEvent(covered_by_metrics_event_id.to_owned())
        })?;
    if !metrics.is_metrics
        || &metrics.pool != pool_key
        || metrics.sequence >= event.sequence
        || metrics.sequence <= reservation.reserved_at_sequence
        || projection.latest_metrics_event_id.as_deref() != Some(covered_by_metrics_event_id)
    {
        return Err(AccountingError::InvalidMetricsCoverage(
            covered_by_metrics_event_id.to_owned(),
        ));
    }
    projection.active_reservations.remove(reservation_id);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_billing(
    projection: &mut PoolProjection,
    event: &AccountingEvent,
    observed_at_unix_seconds: u64,
    network_in_bytes: u64,
    network_out_bytes: u64,
    overage_out_bytes: u64,
    estimated: bool,
) -> Result<(), AccountingError> {
    if projection.latest_billing.as_ref().is_some_and(|current| {
        observed_at_unix_seconds < current.observed_at_unix_seconds
            || network_in_bytes < current.network_in_bytes
            || network_out_bytes < current.network_out_bytes
            || overage_out_bytes < current.overage_out_bytes
    }) {
        return Err(AccountingError::BillingCounterRegressed);
    }
    projection.latest_billing = Some(BillingProjection {
        event_id: event.event_id.clone(),
        observed_at_unix_seconds,
        network_in_bytes,
        network_out_bytes,
        overage_out_bytes,
        estimated,
    });
    Ok(())
}

fn validate_event(event: &AccountingEvent) -> Result<(), AccountingError> {
    if event.schema != EVENT_SCHEMA {
        return Err(AccountingError::UnsupportedSchema(event.schema.clone()));
    }
    if event.sequence == 0 {
        return Err(AccountingError::InvalidSequence {
            expected: 1,
            actual: 0,
        });
    }
    require_nonempty("event_id", &event.event_id)?;
    require_nonempty("recorded_at", &event.recorded_at)?;
    event.payload.pool().validate()?;
    match &event.payload {
        EventPayload::PoolConfigured {
            monthly_allowance_bytes,
            billing_period_start_unix_seconds,
            billing_period_end_unix_seconds,
            safety_percent,
            maximum_metric_age_seconds,
            ..
        } => {
            if *monthly_allowance_bytes == 0
                || billing_period_end_unix_seconds <= billing_period_start_unix_seconds
                || !(1..=75).contains(safety_percent)
                || *maximum_metric_age_seconds == 0
            {
                return Err(AccountingError::InvalidPoolConfiguration);
            }
        }
        EventPayload::MetricsObserved {
            observed_at_unix_seconds,
            metric_period_seconds,
            coverage_start_unix_seconds,
            coverage_end_unix_seconds,
            coverage_complete,
            instances,
            ..
        } => {
            if *observed_at_unix_seconds > event.recorded_at_unix_seconds
                || *metric_period_seconds == 0
                || coverage_end_unix_seconds <= coverage_start_unix_seconds
                || coverage_end_unix_seconds > observed_at_unix_seconds
                || !coverage_complete
                || instances.is_empty()
            {
                return Err(AccountingError::InvalidMetricsObservation);
            }
        }
        EventPayload::AllowanceReserved {
            reservation_id,
            run_id,
            manifest_sha256,
            shard_id,
            planned_network_bytes,
            ..
        } => {
            require_nonempty("reservation_id", reservation_id)?;
            require_nonempty("run_id", run_id)?;
            require_sha256("manifest_sha256", manifest_sha256)?;
            require_nonempty("shard_id", shard_id)?;
            if *planned_network_bytes == 0 {
                return Err(AccountingError::InvalidField {
                    field: "planned_network_bytes",
                    reason: "must be positive".to_owned(),
                });
            }
        }
        EventPayload::AllowanceReleased {
            reservation_id,
            covered_by_metrics_event_id,
            ..
        } => {
            require_nonempty("reservation_id", reservation_id)?;
            require_nonempty("covered_by_metrics_event_id", covered_by_metrics_event_id)?;
        }
        EventPayload::BillingObserved {
            observed_at_unix_seconds,
            ..
        } => {
            if *observed_at_unix_seconds > event.recorded_at_unix_seconds {
                return Err(AccountingError::ObservationInFuture);
            }
        }
        EventPayload::CalibrationReserveSet { reason, .. } => {
            require_nonempty("reason", reason)?;
        }
    }
    Ok(())
}

fn event_bytes(event: &AccountingEvent) -> Result<Vec<u8>, AccountingError> {
    let mut bytes = serde_json::to_vec_pretty(event)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn event_file_name(sequence: u64, sha256: &str) -> String {
    format!("{sequence:020}-{sha256}.json")
}

fn parse_event_file_name(name: &str) -> Option<(u64, &str)> {
    let stem = name.strip_suffix(".json")?;
    let (sequence, sha256) = stem.split_once('-')?;
    if sequence.len() != 20 || !sequence.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((sequence.parse().ok()?, sha256))
}

fn require_nonempty(field: &'static str, value: &str) -> Result<(), AccountingError> {
    if value.is_empty() {
        return Err(AccountingError::InvalidField {
            field,
            reason: "must not be empty".to_owned(),
        });
    }
    Ok(())
}

fn require_sha256(field: &'static str, value: &str) -> Result<(), AccountingError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AccountingError::InvalidField {
            field,
            reason: "expected 64 hexadecimal characters".to_owned(),
        });
    }
    Ok(())
}

fn mul_div(left: u64, right: u64, divisor: u64) -> Result<u64, AccountingError> {
    if divisor == 0 {
        return Err(AccountingError::ArithmeticOverflow);
    }
    let value = u128::from(left)
        .checked_mul(u128::from(right))
        .ok_or(AccountingError::ArithmeticOverflow)?
        / u128::from(divisor);
    u64::try_from(value).map_err(|_| AccountingError::ArithmeticOverflow)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

fn create_private_dir(path: &Path) -> Result<(), AccountingError> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn open_private(path: &Path, create: bool) -> Result<File, AccountingError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), AccountingError> {
    let parent = path.parent().ok_or_else(|| AccountingError::InvalidField {
        field: "path",
        reason: "missing parent directory".to_owned(),
    })?;
    create_private_dir(parent)?;
    let temporary_directory = parent
        .parent()
        .map_or_else(|| parent.join("tmp"), |root| root.join("tmp"));
    create_private_dir(&temporary_directory)?;
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| AccountingError::InvalidField {
            field: "system_time",
            reason: error.to_string(),
        })?
        .as_nanos();
    let temporary = temporary_directory.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("accounting"),
        std::process::id(),
        unique
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary, path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// Accounting store or transition failure.
#[derive(Debug, Error)]
pub enum AccountingError {
    /// Filesystem operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// JSON encoding or decoding failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// An event used an unsupported schema.
    #[error("unsupported accounting schema: {0}")]
    UnsupportedSchema(String),
    /// A typed field failed semantic validation.
    #[error("invalid {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Validation failure.
        reason: String,
    },
    /// A stored sequence was not contiguous.
    #[error("invalid event sequence: expected {expected}, got {actual}")]
    InvalidSequence {
        /// Expected sequence.
        expected: u64,
        /// Actual sequence.
        actual: u64,
    },
    /// A stored event does not reference the preceding event hash.
    #[error("broken accounting hash chain at sequence {sequence}")]
    BrokenHashChain {
        /// Broken sequence.
        sequence: u64,
    },
    /// Event IDs are idempotency keys and must be unique.
    #[error("duplicate accounting event ID: {0}")]
    DuplicateEventId(String),
    /// Event filename is malformed.
    #[error("invalid accounting event filename: {0}")]
    InvalidEventFileName(PathBuf),
    /// An event body does not match the hash in its filename.
    #[error("event hash mismatch for {path:?}: expected {expected}, got {actual}")]
    EventHashMismatch {
        /// Event path.
        path: PathBuf,
        /// Filename hash.
        expected: String,
        /// Body hash.
        actual: String,
    },
    /// Unexpected filesystem entry was found in the event directory.
    #[error("unexpected accounting store entry: {0}")]
    UnexpectedStoreEntry(PathBuf),
    /// Pool configuration is invalid.
    #[error("invalid allowance pool configuration")]
    InvalidPoolConfiguration,
    /// Metrics observation is invalid.
    #[error("invalid metrics observation")]
    InvalidMetricsObservation,
    /// An AWS metric observation does not prove complete billing-period
    /// coverage through a sufficiently recent endpoint.
    #[error("AWS metric coverage is incomplete or stale")]
    IncompleteMetricCoverage,
    /// Observation claims to have occurred after it was recorded.
    #[error("observation time is after record time")]
    ObservationInFuture,
    /// Metrics were attributed outside their configured UTC billing month.
    #[error("metrics observation is outside the configured billing period")]
    ObservationOutsideBillingPeriod,
    /// A reservation attempted to consume an expired or future billing pool.
    #[error("dispatch reservation is outside the configured billing period")]
    DispatchOutsideBillingPeriod,
    /// A pool was configured more than once.
    #[error("allowance pool was configured more than once: {0:?}")]
    PoolAlreadyConfigured(PoolKey),
    /// A non-configuration event referenced an unknown pool.
    #[error("allowance pool is not configured: {0:?}")]
    PoolNotConfigured(PoolKey),
    /// AWS observation time moved backwards.
    #[error("AWS metric observation time moved backwards")]
    ObservationWentBackwards,
    /// An observation repeated one instance ARN.
    #[error("duplicate instance ARN in metrics observation: {0}")]
    DuplicateInstanceArn(String),
    /// An instance's cumulative counter decreased.
    #[error("cumulative instance counter regressed: {0}")]
    InstanceCounterRegressed(String),
    /// Reservation ID is already active.
    #[error("duplicate active allowance reservation: {0}")]
    DuplicateReservation(String),
    /// A run/manifest/shard assignment was already reserved under another ID.
    #[error("duplicate shard assignment for run {run_id}, shard {shard_id}")]
    DuplicateShardAssignment {
        /// Transfer run identity.
        run_id: String,
        /// Deterministic shard identity.
        shard_id: String,
    },
    /// Reservation is unknown or already released.
    #[error("unknown active allowance reservation: {0}")]
    UnknownReservation(String),
    /// Reservation cannot fit inside the conservative pool balance.
    #[error("insufficient safe allowance: requested {requested}, available {available}")]
    InsufficientSafeAllowance {
        /// Requested bytes.
        requested: u64,
        /// Safely dispatchable bytes.
        available: u64,
    },
    /// Dispatch was attempted without a sufficiently recent AWS observation.
    #[error("latest AWS metrics are missing or stale")]
    StaleMetrics,
    /// A release references an unknown event.
    #[error("unknown metrics coverage event: {0}")]
    UnknownMetricsEvent(String),
    /// A release does not reference the latest preceding metrics observation.
    #[error("invalid metrics coverage event: {0}")]
    InvalidMetricsCoverage(String),
    /// Billing counters decreased within one month.
    #[error("cumulative billing counter regressed")]
    BillingCounterRegressed,
    /// Checked integer arithmetic overflowed.
    #[error("accounting arithmetic overflow")]
    ArithmeticOverflow,
}

#[cfg(test)]
mod tests {
    use super::{
        AccountingError, AccountingStore, EventPayload, InstanceMetricTotal, NewAccountingEvent,
        PoolKey,
    };

    const MANIFEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn pool() -> PoolKey {
        PoolKey {
            account_id: "123456789012".to_owned(),
            region: "ap-northeast-1".to_owned(),
            bundle_group: "c_large_1_0".to_owned(),
            billing_month: "2026-07".to_owned(),
        }
    }

    fn event(id: &str, time: u64, payload: EventPayload) -> NewAccountingEvent {
        NewAccountingEvent {
            event_id: id.to_owned(),
            recorded_at: format!("unix:{time}"),
            recorded_at_unix_seconds: time,
            payload,
        }
    }

    fn configure(store: &AccountingStore) {
        store
            .append(event(
                "configure",
                100,
                EventPayload::PoolConfigured {
                    pool: pool(),
                    monthly_allowance_bytes: 5_000,
                    billing_period_start_unix_seconds: 0,
                    billing_period_end_unix_seconds: 1_000,
                    safety_percent: 70,
                    maximum_metric_age_seconds: 300,
                },
            ))
            .expect("configure");
    }

    fn metrics(store: &AccountingStore, id: &str, time: u64, network: u64) {
        store
            .append(event(
                id,
                time,
                EventPayload::MetricsObserved {
                    pool: pool(),
                    observed_at_unix_seconds: time,
                    metric_period_seconds: 300,
                    coverage_start_unix_seconds: 0,
                    coverage_end_unix_seconds: time,
                    coverage_complete: true,
                    instances: vec![InstanceMetricTotal {
                        instance_arn: "arn:worker-1".to_owned(),
                        instance_name: "worker-1".to_owned(),
                        contributed_instance_seconds: 500,
                        network_in_bytes: network / 2,
                        network_out_bytes: network - network / 2,
                    }],
                },
            ))
            .expect("metrics");
    }

    #[test]
    fn rebuilds_pool_and_reserves_atomically() {
        let directory = tempfile::tempdir().expect("temp directory");
        let store = AccountingStore::new(directory.path());
        configure(&store);
        metrics(&store, "metrics-1", 200, 500);
        store
            .append(event(
                "reserve-1",
                201,
                EventPayload::AllowanceReserved {
                    pool: pool(),
                    reservation_id: "reservation-1".to_owned(),
                    run_id: "run".to_owned(),
                    manifest_sha256: MANIFEST.to_owned(),
                    shard_id: "shard-0".to_owned(),
                    planned_network_bytes: 1_000,
                },
            ))
            .expect("reserve");

        let verified = store.verify().expect("verify");
        let projection = &verified.pools[0];
        assert_eq!(projection.earned_allowance_bytes, 2_500);
        assert_eq!(projection.safe_allowance_bytes, 1_750);
        assert_eq!(projection.observed_network_bytes, 500);
        assert_eq!(projection.active_reservation_bytes, 1_000);
        assert_eq!(projection.safe_dispatchable_bytes, 250);
        assert!(projection.metrics_are_fresh(500));
        assert!(!projection.metrics_are_fresh(501));
    }

    #[test]
    fn refuses_oversubscription_without_writing_event() {
        let directory = tempfile::tempdir().expect("temp directory");
        let store = AccountingStore::new(directory.path());
        configure(&store);
        metrics(&store, "metrics-1", 200, 500);
        let result = store.append(event(
            "too-large",
            201,
            EventPayload::AllowanceReserved {
                pool: pool(),
                reservation_id: "reservation-1".to_owned(),
                run_id: "run".to_owned(),
                manifest_sha256: MANIFEST.to_owned(),
                shard_id: "shard-0".to_owned(),
                planned_network_bytes: 1_251,
            },
        ));
        assert!(matches!(
            result,
            Err(AccountingError::InsufficientSafeAllowance { .. })
        ));
        assert_eq!(store.verify().expect("verify").events, 2);
    }

    #[test]
    fn detects_tampering_and_counter_regression() {
        let directory = tempfile::tempdir().expect("temp directory");
        let store = AccountingStore::new(directory.path());
        configure(&store);
        metrics(&store, "metrics-1", 200, 500);
        let regression = store.append(event(
            "metrics-2",
            300,
            EventPayload::MetricsObserved {
                pool: pool(),
                observed_at_unix_seconds: 300,
                metric_period_seconds: 300,
                coverage_start_unix_seconds: 0,
                coverage_end_unix_seconds: 300,
                coverage_complete: true,
                instances: vec![InstanceMetricTotal {
                    instance_arn: "arn:worker-1".to_owned(),
                    instance_name: "worker-1".to_owned(),
                    contributed_instance_seconds: 499,
                    network_in_bytes: 250,
                    network_out_bytes: 250,
                }],
            },
        ));
        assert!(matches!(
            regression,
            Err(AccountingError::InstanceCounterRegressed(_))
        ));

        let event_path = std::fs::read_dir(directory.path().join("events"))
            .expect("read events")
            .next()
            .expect("event")
            .expect("entry")
            .path();
        std::fs::write(event_path, b"{}\n").expect("tamper");
        assert!(matches!(
            store.verify(),
            Err(AccountingError::EventHashMismatch { .. })
        ));
    }

    #[test]
    fn overage_freezes_dispatch() {
        let directory = tempfile::tempdir().expect("temp directory");
        let store = AccountingStore::new(directory.path());
        configure(&store);
        metrics(&store, "metrics-1", 200, 500);
        store
            .append(event(
                "billing-1",
                300,
                EventPayload::BillingObserved {
                    pool: pool(),
                    observed_at_unix_seconds: 299,
                    network_in_bytes: 250,
                    network_out_bytes: 250,
                    overage_out_bytes: 1,
                    estimated: true,
                },
            ))
            .expect("billing");
        let projection = &store.verify().expect("verify").pools[0];
        assert!(projection.dispatch_frozen);
        assert_eq!(projection.safe_dispatchable_bytes, 0);
    }

    #[test]
    fn reservation_requires_fresh_metrics_and_cannot_be_reused() {
        let directory = tempfile::tempdir().expect("temp directory");
        let store = AccountingStore::new(directory.path());
        configure(&store);
        metrics(&store, "metrics-1", 200, 500);
        let reservation = EventPayload::AllowanceReserved {
            pool: pool(),
            reservation_id: "reservation-1".to_owned(),
            run_id: "run".to_owned(),
            manifest_sha256: MANIFEST.to_owned(),
            shard_id: "shard-0".to_owned(),
            planned_network_bytes: 1_000,
        };
        assert!(matches!(
            store.append(event("stale", 501, reservation.clone())),
            Err(AccountingError::StaleMetrics)
        ));
        store
            .append(event("reserve", 201, reservation.clone()))
            .expect("reserve");
        metrics(&store, "metrics-2", 300, 600);
        store
            .append(event(
                "release",
                301,
                EventPayload::AllowanceReleased {
                    pool: pool(),
                    reservation_id: "reservation-1".to_owned(),
                    covered_by_metrics_event_id: "metrics-2".to_owned(),
                },
            ))
            .expect("release");
        assert!(matches!(
            store.append(event("reuse", 302, reservation)),
            Err(AccountingError::DuplicateReservation(_))
        ));
    }

    #[test]
    fn release_requires_metrics_after_reservation() {
        let directory = tempfile::tempdir().expect("temp directory");
        let store = AccountingStore::new(directory.path());
        configure(&store);
        metrics(&store, "metrics-1", 200, 500);
        store
            .append(event(
                "reserve",
                201,
                EventPayload::AllowanceReserved {
                    pool: pool(),
                    reservation_id: "reservation-1".to_owned(),
                    run_id: "run".to_owned(),
                    manifest_sha256: MANIFEST.to_owned(),
                    shard_id: "shard-0".to_owned(),
                    planned_network_bytes: 1_000,
                },
            ))
            .expect("reserve");
        assert!(matches!(
            store.append(event(
                "bad-release",
                202,
                EventPayload::AllowanceReleased {
                    pool: pool(),
                    reservation_id: "reservation-1".to_owned(),
                    covered_by_metrics_event_id: "metrics-1".to_owned(),
                },
            )),
            Err(AccountingError::InvalidMetricsCoverage(_))
        ));
    }

    #[test]
    fn rejects_unknown_payload_fields() {
        let value = serde_json::json!({
            "event_id": "configure",
            "recorded_at": "unix:100",
            "recorded_at_unix_seconds": 100,
            "payload": {
                "event_type": "pool_configured",
                "data": {
                    "pool": pool(),
                    "monthly_allowance_bytes": 5_000,
                    "billing_period_start_unix_seconds": 0,
                    "billing_period_end_unix_seconds": 1_000,
                    "safety_percent": 70,
                    "maximum_metric_age_seconds": 300,
                    "typo_bytes": 1
                }
            }
        });
        assert!(serde_json::from_value::<NewAccountingEvent>(value).is_err());
    }
}
