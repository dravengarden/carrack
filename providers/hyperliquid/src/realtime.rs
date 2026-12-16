//! Hyperliquid realtime selection semantics and recorder compatibility binding.

use std::{collections::BTreeSet, path::Path};

pub use carrack_recorder::{
    MAX_PAYLOAD_BYTES, RawRecord, RecordKind, SegmentContract, SegmentError, SegmentHeader,
    SegmentReceipt, SegmentRecoveryMetadata, SegmentRecoveryOutcome, SegmentWriter, unix_time_ns,
    verify_segment,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Existing Hyperliquid segment and receipt identities.
///
/// The generic recorder receives these identities from the connector so its
/// recovery path stays source-neutral while existing v1 files remain readable.
pub const HYPERLIQUID_SEGMENT_CONTRACT: SegmentContract = SegmentContract::new(
    "carrack-hyperliquid-raw-segment/v1",
    "carrack-hyperliquid-segment-receipt/v1",
);

/// Maximum encoded bytes accepted for one realtime selection manifest.
pub const MAX_REALTIME_SELECTION_MANIFEST_BYTES: usize = 512 * 1024;

/// One exact provider-owned WebSocket subscription in a representative sample.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SampleSubscription {
    /// Hyperliquid market identifier sent as `coin`.
    pub market: String,
    /// Supported opaque feed subscription family.
    pub feed: SampleFeed,
    /// Representative sampling stratum chosen by the provider.
    pub stratum: String,
}

/// Feed families supported by the schema-independent recorder.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SampleFeed {
    /// Trade messages.
    Trades,
    /// L2 order-book messages.
    L2Book,
    /// Active perpetual context messages including funding and open interest.
    ActiveAssetCtx,
}

impl SampleFeed {
    /// Returns the exact Hyperliquid WebSocket subscription type.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Trades => "trades",
            Self::L2Book => "l2Book",
            Self::ActiveAssetCtx => "activeAssetCtx",
        }
    }
}

/// Canonical executable membership for one finite realtime campaign.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RealtimeSelectionManifest {
    /// Contract identity.
    pub schema: String,
    /// Strictly sorted unique subscriptions.
    pub subscriptions: Vec<SampleSubscription>,
}

impl RealtimeSelectionManifest {
    /// Builds a canonical manifest by sorting and deduplicating exact members.
    #[must_use]
    pub fn new(subscriptions: impl IntoIterator<Item = SampleSubscription>) -> Self {
        Self {
            schema: "carrack-hyperliquid-realtime-selection/v1".to_owned(),
            subscriptions: subscriptions
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        }
    }

    /// Returns whether the decoded wire document is canonical and bounded.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.schema == "carrack-hyperliquid-realtime-selection/v1"
            && (2..=1_000).contains(&self.subscriptions.len())
            && self.subscriptions.windows(2).all(|pair| pair[0] < pair[1])
            && self.subscriptions.iter().all(|subscription| {
                safe_subscription_name(&subscription.market)
                    && safe_subscription_name(&subscription.stratum)
            })
            && self
                .subscriptions
                .iter()
                .map(|subscription| &subscription.stratum)
                .collect::<BTreeSet<_>>()
                .len()
                >= 2
            && serde_json::to_vec(self)
                .is_ok_and(|bytes| bytes.len() <= MAX_REALTIME_SELECTION_MANIFEST_BYTES)
    }

    /// SHA-256 over the canonical exact subscription sequence.
    #[must_use]
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.schema.as_bytes());
        hasher.update(b"\n");
        for subscription in &self.subscriptions {
            hasher.update(subscription.market.as_bytes());
            hasher.update(b"\t");
            hasher.update(subscription.feed.wire_name().as_bytes());
            hasher.update(b"\t");
            hasher.update(subscription.stratum.as_bytes());
            hasher.update(b"\n");
        }
        hex::encode(hasher.finalize())
    }
}

/// Builds the exact active-context selection from an `allPerpMetas` response.
///
/// # Errors
///
/// Returns an error when the response shape, market names, membership, or
/// recorder subscription bound is invalid.
pub fn active_context_selection_from_all_perp_metas(
    metadata: &Value,
) -> Result<RealtimeSelectionManifest, SelectionBuildError> {
    let dexes = metadata
        .as_array()
        .ok_or(SelectionBuildError::ResponseShape)?;
    let mut subscriptions = Vec::new();
    for dex in dexes {
        let universe = dex
            .get("universe")
            .and_then(Value::as_array)
            .ok_or(SelectionBuildError::ResponseShape)?;
        for market in universe {
            let name = market
                .get("name")
                .and_then(Value::as_str)
                .ok_or(SelectionBuildError::ResponseShape)?;
            if !safe_subscription_name(name) {
                return Err(SelectionBuildError::MarketName(name.to_owned()));
            }
            subscriptions.push(SampleSubscription {
                market: name.to_owned(),
                feed: SampleFeed::ActiveAssetCtx,
                stratum: if name.contains(':') {
                    "builder_deployed_perp".to_owned()
                } else {
                    "native_perp".to_owned()
                },
            });
        }
    }
    let observed_count = subscriptions.len();
    let selection = RealtimeSelectionManifest::new(subscriptions);
    if selection.subscriptions.len() != observed_count {
        return Err(SelectionBuildError::DuplicateMarket);
    }
    if !selection.valid() {
        return Err(SelectionBuildError::InvalidMembership);
    }
    Ok(selection)
}

/// Failure to build a bounded all-perpetual context selection.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SelectionBuildError {
    /// The provider response does not contain the expected arrays and names.
    #[error("allPerpMetas response has an invalid shape")]
    ResponseShape,
    /// One provider market cannot safely cross the subscription contract.
    #[error("allPerpMetas contains an invalid market name {0:?}")]
    MarketName(String),
    /// The same exact market coordinate appeared more than once.
    #[error("allPerpMetas contains duplicate market coordinates")]
    DuplicateMarket,
    /// The resulting selection violates canonical recorder limits.
    #[error("allPerpMetas selection violates recorder membership limits")]
    InvalidMembership,
}

fn safe_subscription_name(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

/// A complete market catalog and deterministic shard assignment.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MarketCatalog {
    /// Sorted unique market identifiers accepted by WebSocket subscriptions.
    pub markets: Vec<String>,
    /// SHA-256 of the canonical sorted market list.
    pub digest: String,
}

impl MarketCatalog {
    /// Builds a canonical catalog from possibly duplicated market identifiers.
    #[must_use]
    pub fn new(markets: impl IntoIterator<Item = String>) -> Self {
        let markets = markets.into_iter().collect::<BTreeSet<_>>();
        let mut hasher = Sha256::new();
        for market in &markets {
            hasher.update(market.as_bytes());
            hasher.update(b"\n");
        }
        Self {
            markets: markets.into_iter().collect(),
            digest: hex::encode(hasher.finalize()),
        }
    }

    /// Returns the markets assigned to one deterministic shard.
    ///
    /// # Panics
    ///
    /// Panics when `shard_count` is zero or `shard_index` is out of range.
    #[must_use]
    pub fn shard(&self, shard_index: u32, shard_count: u32) -> Vec<String> {
        assert!(shard_count > 0, "shard count must be positive");
        assert!(shard_index < shard_count, "shard index must be in range");
        self.markets
            .iter()
            .filter(|market| stable_shard(market, shard_count) == shard_index)
            .cloned()
            .collect()
    }
}

/// Returns the stable shard for a market identifier.
///
/// # Panics
///
/// Panics when `shard_count` is zero.
#[must_use]
pub fn stable_shard(market: &str, shard_count: u32) -> u32 {
    let digest = Sha256::digest(market.as_bytes());
    let value = u64::from_be_bytes(digest[..8].try_into().expect("digest prefix"));
    u32::try_from(value % u64::from(shard_count)).expect("remainder fits u32")
}

/// Recovers Hyperliquid v1 segments through the source-neutral recorder.
///
/// # Errors
///
/// Returns filesystem transaction errors; malformed segments are quarantined
/// and reported as bounded outcomes.
pub fn recover_segments(
    output_directory: impl AsRef<Path>,
    shard_index: u32,
) -> Result<Vec<SegmentRecoveryOutcome>, SegmentError> {
    carrack_recorder::recover_segments(output_directory, shard_index, HYPERLIQUID_SEGMENT_CONTRACT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_sharding_is_deterministic_and_complete() {
        let catalog = MarketCatalog::new(["BTC", "ETH", "BTC", "@1"].map(str::to_owned));
        let first = catalog.shard(0, 2);
        let second = catalog.shard(1, 2);
        let union = first.into_iter().chain(second).collect::<BTreeSet<_>>();
        assert_eq!(union, catalog.markets.into_iter().collect());
    }

    #[test]
    fn realtime_selection_is_canonical_bounded_and_content_addressed() {
        let manifest = RealtimeSelectionManifest::new([
            SampleSubscription {
                market: "ETH".to_owned(),
                feed: SampleFeed::Trades,
                stratum: "ordinary_rate".to_owned(),
            },
            SampleSubscription {
                market: "BTC".to_owned(),
                feed: SampleFeed::L2Book,
                stratum: "high_rate".to_owned(),
            },
        ]);
        assert!(manifest.valid());
        assert_eq!(manifest.subscriptions[0].market, "BTC");
        assert_eq!(
            manifest.digest(),
            "f1020ce30967217808d2ed550fdb0f9c746f9c6f11941778fd1550bc8cc97671"
        );
        let mut noncanonical = manifest.clone();
        noncanonical.subscriptions.reverse();
        assert!(!noncanonical.valid());
    }

    #[test]
    fn active_asset_context_feed_has_exact_wire_identity() {
        assert_eq!(SampleFeed::ActiveAssetCtx.wire_name(), "activeAssetCtx");
        assert_eq!(
            serde_json::to_string(&SampleFeed::ActiveAssetCtx).expect("serialize feed"),
            "\"activeAssetCtx\""
        );
        assert_eq!(
            serde_json::from_str::<SampleFeed>("\"activeAssetCtx\"").expect("deserialize feed"),
            SampleFeed::ActiveAssetCtx
        );
    }

    #[test]
    fn all_perp_metadata_builds_native_and_builder_context_membership() {
        let metadata = serde_json::json!([
            {"universe":[{"name":"BTC"},{"name":"ETH"}]},
            {"universe":[{"name":"xyz:XYZ100"}]}
        ]);
        let selection =
            active_context_selection_from_all_perp_metas(&metadata).expect("valid selection");
        assert!(selection.valid());
        assert_eq!(selection.subscriptions.len(), 3);
        assert_eq!(selection.subscriptions[0].market, "BTC");
        assert_eq!(selection.subscriptions[0].stratum, "native_perp");
        assert_eq!(selection.subscriptions[2].market, "xyz:XYZ100");
        assert_eq!(selection.subscriptions[2].stratum, "builder_deployed_perp");
        assert!(
            selection
                .subscriptions
                .iter()
                .all(|member| member.feed == SampleFeed::ActiveAssetCtx)
        );
    }

    #[test]
    fn all_perp_metadata_rejects_duplicates_and_invalid_shapes() {
        let duplicate = serde_json::json!([
            {"universe":[{"name":"BTC"}]},
            {"universe":[{"name":"BTC"},{"name":"xyz:XYZ100"}]}
        ]);
        assert_eq!(
            active_context_selection_from_all_perp_metas(&duplicate)
                .expect_err("duplicate must fail"),
            SelectionBuildError::DuplicateMarket
        );
        assert_eq!(
            active_context_selection_from_all_perp_metas(&serde_json::json!({"universe":[]}))
                .expect_err("invalid shape must fail"),
            SelectionBuildError::ResponseShape
        );
    }

    #[test]
    fn maximum_canonical_selection_fits_the_manifest_byte_contract() {
        let selection =
            RealtimeSelectionManifest::new((0..1_000).map(|index| SampleSubscription {
                market: format!("builder-{index:04}-{}", "x".repeat(51)),
                feed: SampleFeed::ActiveAssetCtx,
                stratum: if index % 2 == 0 {
                    "native_perp".to_owned()
                } else {
                    "builder_deployed_perp".to_owned()
                },
            }));
        let bytes = serde_json::to_vec(&selection).expect("serialize selection");
        assert!(selection.valid());
        assert!(bytes.len() <= MAX_REALTIME_SELECTION_MANIFEST_BYTES);
    }
}
