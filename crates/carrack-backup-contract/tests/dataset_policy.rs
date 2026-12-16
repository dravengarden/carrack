//! Integration tests for Carrack V2 Revision 12 First-Class Dataset Policy Model.

use std::collections::{BTreeMap, BTreeSet};

use carrack_backup_contract::dataset_policy::{
    APPLIED_TUNABLE_SCALARS_SCHEMA, AppliedTunableScalars, ArchiveLifecycleMode,
    BackupPlacementPolicy, CandidateSelector, CompactionTargetPolicy, ConsumerLeaseOverflowPolicy,
    ConsumerLeasePolicy, CostGuardrailsPolicy, CostOverBudgetAction, DATASET_POLICY_PRESET_SCHEMA,
    DATASET_SPEC_SCHEMA, DatasetPolicyOverrides, DatasetPolicyPreset, DatasetPolicyTemplate,
    DatasetSpec, DeliverySubscriptionPolicy, DiscardPolicy, DiscardPolicyMode, EncryptionMode,
    FreshnessAlertTier, FreshnessSloPolicy, IngestFlushPolicy, IngestMode, LegDirection,
    MAX_CARRENC1_ENCODED_PACK_BYTES, NullableOverride, PackFormat, PackingPolicy, PinnedPresetRef,
    PolicyChangeClass, PriorityClass, QuotaSharePolicy, RETROSPECTIVE_SCOPE_SCHEMA, Replayability,
    RetrospectiveScope, SchedulingPolicy, ScrubPolicy, SingleSinkBackupRepairMode,
    SingleSinkRecoveryPolicy, SinkAuthorityClass, SinkInventoryEntry, SinkTransportClass,
    SloCostPolicy, StagingRetentionPolicy, TOPOLOGY_SPEC_SCHEMA, TopologyEndpoint,
    TopologyEndpointRole, TopologyLegPolicy, TopologySpec, TopologyTransferStrategy,
    TunableEnvelopeBounds, TunableRangeU16, TunableRangeU32, TunableRangeU64,
    classify_effective_policy_diff, compile_effective_dataset_policy, compile_plan_envelope_v2,
    compile_preset_digest, compile_retrospective_scope_digest, compile_topology_spec_digest,
    resolve_generation_placement, validate_applied_tunables_against_policy,
    validate_topology_legs_against_specs,
};

fn topo_spec() -> TopologySpec {
    TopologySpec {
        schema: TOPOLOGY_SPEC_SCHEMA.to_owned(),
        spec_id: "fleet-topo-v1".to_owned(),
        spec_revision: 1,
        endpoints: vec![
            TopologyEndpoint {
                endpoint_id: "pool-apac".to_owned(),
                role: TopologyEndpointRole::StagingPool,
                failure_domain: "r2:apac".to_owned(),
            },
            TopologyEndpoint {
                endpoint_id: "gdrive-main".to_owned(),
                role: TopologyEndpointRole::CloudArchiveSink,
                failure_domain: "cloud:google".to_owned(),
            },
            TopologyEndpoint {
                endpoint_id: "aliyun-main".to_owned(),
                role: TopologyEndpointRole::CloudArchiveSink,
                failure_domain: "cloud:aliyun".to_owned(),
            },
            TopologyEndpoint {
                endpoint_id: "local-zfs-archive".to_owned(),
                role: TopologyEndpointRole::LocalHawkArchive,
                failure_domain: "local:hawk-zfs".to_owned(),
            },
            TopologyEndpoint {
                endpoint_id: "hawk-posix-research".to_owned(),
                role: TopologyEndpointRole::LocalHawkDelivery,
                failure_domain: "local:hawk-zfs".to_owned(),
            },
        ],
        transfer_strategies: vec![
            TopologyTransferStrategy {
                strategy_ref: "direct-r2-hawk-profile/v1".to_owned(),
                direct_only: true,
                max_chunk_bytes: 64 * 1024 * 1024,
            },
            TopologyTransferStrategy {
                strategy_ref: "proxied-fallback-profile/v1".to_owned(),
                direct_only: false,
                max_chunk_bytes: 16 * 1024 * 1024,
            },
        ],
    }
}

fn topo_rev() -> String {
    compile_topology_spec_digest(&topo_spec()).expect("valid topology spec")
}

fn fleet_inventory() -> Vec<SinkInventoryEntry> {
    vec![
        SinkInventoryEntry {
            sink_id: "gdrive-main".to_owned(),
            account_id: "acct-gdrive-01".to_owned(),
            physical_destination_key: "gdrive:acct-gdrive-01:drive-1:root-a".to_owned(),
            endpoint_generation: "gen-g1".to_owned(),
            capability_revision: "22".repeat(32),
            authority_class: SinkAuthorityClass::AuthoritativeBackup,
            transport_class: SinkTransportClass::CloudApi,
            failure_domain: "cloud:google".to_owned(),
            is_non_deletable_or_local: false,
            uses_managed_third_party_issuer: false,
            carrenc1_supported: true,
            max_encoded_pack_bytes: MAX_CARRENC1_ENCODED_PACK_BYTES,
            active: true,
            tags: BTreeMap::from([("tier".to_owned(), "cloud".to_owned())]),
        },
        SinkInventoryEntry {
            sink_id: "aliyun-main".to_owned(),
            account_id: "acct-aliyun-01".to_owned(),
            physical_destination_key: "aliyun:acct-aliyun-01:drive-1:root-a".to_owned(),
            endpoint_generation: "gen-a1".to_owned(),
            capability_revision: "33".repeat(32),
            authority_class: SinkAuthorityClass::AuthoritativeBackup,
            transport_class: SinkTransportClass::CloudApi,
            failure_domain: "cloud:aliyun".to_owned(),
            is_non_deletable_or_local: false,
            uses_managed_third_party_issuer: true,
            carrenc1_supported: true,
            max_encoded_pack_bytes: MAX_CARRENC1_ENCODED_PACK_BYTES,
            active: true,
            tags: BTreeMap::from([("tier".to_owned(), "cloud".to_owned())]),
        },
        SinkInventoryEntry {
            sink_id: "local-zfs-archive".to_owned(),
            account_id: "hawk-zfs-pool-uuid-01".to_owned(),
            physical_destination_key: "zfs:hawk-zfs-pool-uuid-01:/srv/archive".to_owned(),
            endpoint_generation: "gen-z1".to_owned(),
            capability_revision: "44".repeat(32),
            authority_class: SinkAuthorityClass::AuthoritativeBackup,
            transport_class: SinkTransportClass::LocalArchive,
            failure_domain: "local:hawk-zfs".to_owned(),
            is_non_deletable_or_local: true,
            uses_managed_third_party_issuer: false,
            carrenc1_supported: true,
            max_encoded_pack_bytes: MAX_CARRENC1_ENCODED_PACK_BYTES,
            active: true,
            tags: BTreeMap::from([("tier".to_owned(), "local".to_owned())]),
        },
        SinkInventoryEntry {
            sink_id: "tiny-mirror".to_owned(),
            account_id: "acct-mirror-01".to_owned(),
            physical_destination_key: "s3:acct-mirror-01:bucket-m:root-m".to_owned(),
            endpoint_generation: "gen-m1".to_owned(),
            capability_revision: "55".repeat(32),
            authority_class: SinkAuthorityClass::AuthoritativeBackup,
            transport_class: SinkTransportClass::S3IamOrStatic,
            failure_domain: "cloud:mirror".to_owned(),
            is_non_deletable_or_local: false,
            uses_managed_third_party_issuer: false,
            carrenc1_supported: true,
            max_encoded_pack_bytes: 64 * 1024 * 1024,
            active: true,
            tags: BTreeMap::from([("tier".to_owned(), "cloud".to_owned())]),
        },
    ]
}

fn default_bounds() -> TunableEnvelopeBounds {
    TunableEnvelopeBounds {
        ingest_max_flush_age_ms: TunableRangeU64 {
            min: 60_000,
            max: 900_000,
        },
        ingest_target_bytes: TunableRangeU64 {
            min: 16 * 1024 * 1024,
            max: 128 * 1024 * 1024,
        },
        ingest_max_members: TunableRangeU32 {
            min: 256,
            max: 16_384,
        },
        compaction_min_pack_bytes: TunableRangeU64 {
            min: 64 * 1024 * 1024,
            max: 256 * 1024 * 1024,
        },
        compaction_target_pack_bytes: TunableRangeU64 {
            min: 256 * 1024 * 1024,
            max: 768 * 1024 * 1024,
        },
        compaction_max_flush_age_ms: TunableRangeU64 {
            min: 3_600_000,
            max: 86_400_000,
        },
        compaction_max_members: TunableRangeU32 {
            min: 1_024,
            max: 65_536,
        },
        cf_proxy_max_concurrent_shards: TunableRangeU16 { min: 1, max: 16 },
        allowed_priority_classes: BTreeSet::from([
            PriorityClass::CriticalRealtime,
            PriorityClass::Normal,
            PriorityClass::BackgroundBackfill,
        ]),
        quota_weight: TunableRangeU16 {
            min: 50,
            max: 1_000,
        },
        warm_cache_ttl_ms: TunableRangeU64 {
            min: 3_600_000,
            max: 172_800_000,
        },
        max_staging_bytes: TunableRangeU64 {
            min: 10 * 1024 * 1024 * 1024,
            max: 1_000 * 1024 * 1024 * 1024,
        },
        scrub_inventory_cadence_days: TunableRangeU16 { min: 1, max: 7 },
        scrub_full_cycle_days: TunableRangeU16 { min: 7, max: 30 },
        monthly_staging_budget_cents: TunableRangeU64 {
            min: 1_000,
            max: 50_000,
        },
        monthly_transfer_budget_cents: TunableRangeU64 {
            min: 500,
            max: 20_000,
        },
    }
}

fn base_scheduling() -> SchedulingPolicy {
    SchedulingPolicy {
        topology_legs: vec![
            TopologyLegPolicy::CfProxy {
                leg_id: "r2-to-gdrive".to_owned(),
                source_pool: "pool-apac".to_owned(),
                target_sink: "gdrive-main".to_owned(),
                direction: LegDirection::Upload,
                topology_revision_digest_hex: topo_rev(),
                chunk_alignment_bytes: 8 * 1024 * 1024,
                max_concurrent_shards: 4,
            },
            TopologyLegPolicy::Direct {
                leg_id: "r2-to-hawk".to_owned(),
                source_pool: "pool-apac".to_owned(),
                target_sink: "local-zfs-archive".to_owned(),
                direction: LegDirection::Download,
                topology_revision_digest_hex: topo_rev(),
                transfer_strategy_ref: "direct-r2-hawk-profile/v1".to_owned(),
                direct_only: true,
            },
            TopologyLegPolicy::LocalOnly {
                leg_id: "hawk-local-zfs".to_owned(),
                target_sink: "local-zfs-archive".to_owned(),
                topology_revision_digest_hex: topo_rev(),
                verify_volume_uuid: true,
            },
        ],
        executor_pool_id: "hawk-pool".to_owned(),
        priority_class: PriorityClass::CriticalRealtime,
        quota_share: QuotaSharePolicy {
            weight: 500,
            max_daily_file_creates: Some(200),
            max_daily_upload_bytes: None,
        },
    }
}

fn base_template() -> DatasetPolicyTemplate {
    DatasetPolicyTemplate {
        replayability: Replayability::UnreplayableRealtime,
        ingest_mode: IngestMode::StreamCollector,
        layout_spec_ref: "hyperliquid-node-data/v2".to_owned(),
        packing: PackingPolicy {
            pack_format: PackFormat::Carrpkv2,
            member_zstd_level: None,
            extent_bytes: None,
            compaction_enabled: true,
            ingest_flush: IngestFlushPolicy {
                max_flush_age_ms: 300_000,
                target_ingest_bytes: 64 * 1024 * 1024,
                max_members: 4_096,
            },
            compaction_target: CompactionTargetPolicy {
                min_pack_bytes: 256 * 1024 * 1024,
                target_pack_bytes: 512 * 1024 * 1024,
                max_encoded_pack_bytes: MAX_CARRENC1_ENCODED_PACK_BYTES,
                max_flush_age_ms: 43_200_000,
                max_members: 65_536,
            },
        },
        encryption_mode: EncryptionMode::Carrenc1Required,
        backup: BackupPlacementPolicy {
            required_sinks: vec![
                "aliyun-main".to_owned(),
                "gdrive-main".to_owned(),
                "local-zfs-archive".to_owned(),
            ],
            candidate_selector: None,
            min_authoritative_replicas: 3,
            min_distinct_failure_domains: 3,
            min_non_deletable_or_local_domains: 1,
            allow_managed_third_party_issuer: true,
            drive_checksum_plus_envelope_verify: false,
            discard_policy: None,
            single_sink_recovery: None,
            async_mirrors: vec![],
            read_preference: vec!["aliyun-main".to_owned(), "gdrive-main".to_owned()],
        },
        scheduling: base_scheduling(),
        delivery_subscriptions: vec![DeliverySubscriptionPolicy {
            delivery_sink_id: "hawk-posix-research".to_owned(),
            authority_class: SinkAuthorityClass::ConsumerOnly,
            require_sink_idempotency_ack: true,
            consumer_lease: ConsumerLeasePolicy {
                max_hold_age_ms: 72 * 3_600_000,
                max_hold_bytes: 200 * 1024 * 1024 * 1024,
                overflow_policy: ConsumerLeaseOverflowPolicy::DropLeaseFallbackToBackup,
            },
        }],
        retention: StagingRetentionPolicy {
            safety_delay_ms: 86_400_000,
            warm_cache_ttl_ms: 86_400_000,
            max_staging_bytes: 500 * 1024 * 1024 * 1024,
            archive_lifecycle: ArchiveLifecycleMode::Permanent,
            deletion_protection: false,
        },
        scrub: ScrubPolicy {
            inventory_cadence_days: 7,
            full_scrub_cycle_days: 30,
        },
        slo_cost: SloCostPolicy {
            freshness_alert_tier: FreshnessAlertTier::L3Page,
            freshness_slo: FreshnessSloPolicy {
                max_ingest_lag_ms: 600_000,
                max_backup_rpo_lag_ms: 3_600_000,
                max_consumer_lag_ms: 7_200_000,
            },
            cost_guardrails: CostGuardrailsPolicy {
                monthly_staging_budget_cents: 5_000,
                monthly_transfer_budget_cents: 2_000,
                over_budget_action: CostOverBudgetAction::AlertOnly,
            },
        },
        tunable_bounds: Some(default_bounds()),
    }
}

fn make_preset(id: &str, template: DatasetPolicyTemplate) -> DatasetPolicyPreset {
    DatasetPolicyPreset {
        schema: DATASET_POLICY_PRESET_SCHEMA.to_owned(),
        preset_id: id.to_owned(),
        preset_revision: 1,
        template,
    }
}

fn spec_for(
    dataset_id: &str,
    preset: &DatasetPolicyPreset,
    overrides: DatasetPolicyOverrides,
) -> DatasetSpec {
    let digest = compile_preset_digest(preset).expect("valid preset");
    DatasetSpec {
        schema: DATASET_SPEC_SCHEMA.to_owned(),
        dataset_id: dataset_id.to_owned(),
        archive_id: dataset_id.to_owned(),
        physical_root_slug: dataset_id.to_owned(),
        catalog_ids: vec!["cat-1".to_owned()],
        pinned_preset: PinnedPresetRef {
            preset_id: preset.preset_id.clone(),
            preset_revision: preset.preset_revision,
            preset_digest_hex: digest,
        },
        overrides,
    }
}

#[test]
fn legacy_packing_policy_omits_v4_interface_fields() {
    let policy = base_template().packing;
    let json = serde_json::to_value(&policy).unwrap();
    assert!(json.get("member_zstd_level").is_none());
    assert!(json.get("extent_bytes").is_none());
    assert_eq!(
        serde_json::from_value::<PackingPolicy>(json).unwrap(),
        policy
    );
    assert_eq!(
        serde_json::to_value(PackFormat::Carrpkv2MemberCodecsV4).unwrap(),
        "carrpkv2_member_codecs_v4"
    );
    let mut template = base_template();
    template.packing.pack_format = PackFormat::Carrpkv2MemberCodecsV4;
    template.packing.member_zstd_level = Some(3);
    template.packing.extent_bytes = Some(512 * 1024 * 1024);
    assert!(compile_preset_digest(&make_preset("v4-interface-test", template.clone())).is_ok());
    template.packing.member_zstd_level = Some(5);
    assert!(compile_preset_digest(&make_preset("v4-invalid-level", template.clone())).is_err());
    template.packing.member_zstd_level = Some(1);
    template.packing.extent_bytes = Some(32 * 1024 * 1024);
    assert!(compile_preset_digest(&make_preset("v4-invalid-extent", template)).is_err());
}

#[test]
fn all_four_reference_presets_compile_and_pass_topology_specs() {
    let inv = fleet_inventory();
    let spec = topo_spec();
    let specs_map = BTreeMap::from([(topo_rev(), spec)]);

    // 1. gold-unreplayable
    let gold = make_preset("gold-unreplayable", base_template());
    let gold_eff = compile_effective_dataset_policy(
        &spec_for(
            "hl-mainnet-node-data",
            &gold,
            DatasetPolicyOverrides::default(),
        ),
        &gold,
        &inv,
    )
    .expect("gold preset compiles");
    assert_eq!(gold_eff.selected_placement_sinks.len(), 3);
    assert_eq!(
        gold_eff.effective_max_encoded_pack_bytes,
        MAX_CARRENC1_ENCODED_PACK_BYTES
    );
    validate_topology_legs_against_specs(&gold_eff.policy.scheduling.topology_legs, &specs_map)
        .expect("gold topology valid");

    // 2. silver-replayable-single-sink
    let mut silver_tpl = base_template();
    silver_tpl.replayability = Replayability::ReplayableUpstream;
    silver_tpl.backup.required_sinks = vec!["gdrive-main".to_owned()];
    silver_tpl.backup.min_authoritative_replicas = 1;
    silver_tpl.backup.min_distinct_failure_domains = 1;
    silver_tpl.backup.min_non_deletable_or_local_domains = 0;
    silver_tpl.backup.allow_managed_third_party_issuer = false;
    silver_tpl.backup.single_sink_recovery = Some(SingleSinkRecoveryPolicy {
        checkpoint_anchor: "external_trusted_head".to_owned(),
        backup_repair_mode: SingleSinkBackupRepairMode::VerifiedUpstreamReplay,
        verified_replay_source: Some("sui-mainnet-rpc".to_owned()),
    });
    let silver = make_preset("silver-replayable-single-sink", silver_tpl);
    let silver_eff = compile_effective_dataset_policy(
        &spec_for(
            "sui-checkpoints",
            &silver,
            DatasetPolicyOverrides::default(),
        ),
        &silver,
        &inv,
    )
    .expect("silver compiles");
    assert_eq!(silver_eff.selected_placement_sinks, vec!["gdrive-main"]);

    // 3. bronze-derived-recomputable (0-replica discard)
    let mut bronze_tpl = base_template();
    bronze_tpl.replayability = Replayability::DerivedRecomputable;
    bronze_tpl.backup.required_sinks.clear();
    bronze_tpl.backup.min_authoritative_replicas = 0;
    bronze_tpl.backup.min_distinct_failure_domains = 0;
    bronze_tpl.backup.min_non_deletable_or_local_domains = 0;
    bronze_tpl.backup.discard_policy = Some(DiscardPolicy {
        mode: DiscardPolicyMode::DeliveryAckThenDiscard,
        recompute_spec_digest_hex: Some("aa".repeat(32)),
        required_delivery_ack_sinks: vec!["hawk-posix-research".to_owned()],
    });
    bronze_tpl.delivery_subscriptions[0]
        .consumer_lease
        .overflow_policy = ConsumerLeaseOverflowPolicy::DropLeaseRecomputeFromInputs;
    let bronze = make_preset("bronze-derived-recomputable", bronze_tpl);
    let bronze_eff = compile_effective_dataset_policy(
        &spec_for(
            "derived-features",
            &bronze,
            DatasetPolicyOverrides::default(),
        ),
        &bronze,
        &inv,
    )
    .expect("bronze compiles");
    assert!(bronze_eff.selected_placement_sinks.is_empty());

    // 4. PlanEnvelopeV2 binds hard and envelope digests.
    let env = compile_plan_envelope_v2(
        &gold_eff,
        1,
        "carrack-transfer-binding/v1",
        &"cc".repeat(32),
    )
    .expect("plan_envelope/v2 compiles");
    assert_eq!(env.hard_policy_digest_hex, gold_eff.hard_policy_digest_hex);
    assert_eq!(
        env.allowed_envelope_digest_hex,
        gold_eff.allowed_envelope_digest_hex
    );
}

#[test]
fn lower_bound_placement_and_selected_only_pack_ceiling_behave_exactly() {
    let inv = fleet_inventory();
    // Two required sinks + min_authoritative_replicas=1 is feasible with 2 replicas (#11)!
    let mut tpl = base_template();
    tpl.replayability = Replayability::ReplayableUpstream;
    tpl.backup.required_sinks = vec!["gdrive-main".to_owned(), "local-zfs-archive".to_owned()];
    tpl.backup.candidate_selector = Some(CandidateSelector {
        match_labels: BTreeMap::from([("tier".to_owned(), "cloud".to_owned())]),
        transport_classes: vec![],
        exclude_sinks: BTreeSet::new(),
    });
    tpl.backup.min_authoritative_replicas = 1;
    tpl.backup.min_distinct_failure_domains = 2;
    tpl.backup.min_non_deletable_or_local_domains = 1;
    let preset = make_preset("lower-bound-test", tpl);
    let eff = compile_effective_dataset_policy(
        &spec_for("ds-lb", &preset, DatasetPolicyOverrides::default()),
        &preset,
        &inv,
    )
    .expect("two required sinks with min_replicas=1 must compile cleanly");
    assert_eq!(
        eff.selected_placement_sinks,
        vec!["gdrive-main", "local-zfs-archive"]
    );
    // Unselected tiny-mirror (64 MiB) is in approved_sink_principals, yet MUST NOT
    // shrink effective_max_encoded_pack_bytes below 1 GiB (#12)!
    assert!(
        eff.approved_sink_principals
            .iter()
            .any(|p| p.sink_id == "tiny-mirror")
    );
    assert_eq!(
        eff.effective_max_encoded_pack_bytes,
        MAX_CARRENC1_ENCODED_PACK_BYTES
    );

    // Requiring tiny-mirror (64 MiB) with target_pack_bytes = 512 MiB MUST fail (#12)!
    let bad = compile_effective_dataset_policy(
        &spec_for(
            "ds-too-small",
            &preset,
            DatasetPolicyOverrides {
                required_sinks: Some(vec![
                    "tiny-mirror".to_owned(),
                    "local-zfs-archive".to_owned(),
                ]),
                candidate_selector: NullableOverride::Clear,
                ..Default::default()
            },
        ),
        &preset,
        &inv,
    );
    assert!(bad.is_err());

    // resolve_generation_placement agrees with selected_placement_sinks.
    let resolved = resolve_generation_placement(&eff.policy, &eff.approved_sink_principals)
        .expect("placement resolves");
    assert_eq!(resolved, eff.selected_placement_sinks);
}

#[test]
fn rejects_duplicate_physical_destinations_missing_carrenc1_and_bad_hawk_topology() {
    let preset = make_preset("gold-unreplayable", base_template());

    // Duplicate physical_destination_key across two logical sinks MUST fail (#2).
    let mut dup_inv = fleet_inventory();
    dup_inv[1].physical_destination_key = dup_inv[0].physical_destination_key.clone();
    assert!(
        compile_effective_dataset_policy(
            &spec_for("ds-dup-phys", &preset, DatasetPolicyOverrides::default()),
            &preset,
            &dup_inv,
        )
        .is_err()
    );

    // Missing CARRENC1 support on a required sink MUST fail (#2).
    let mut no_enc_inv = fleet_inventory();
    no_enc_inv[0].carrenc1_supported = false;
    assert!(
        compile_effective_dataset_policy(
            &spec_for("ds-no-enc", &preset, DatasetPolicyOverrides::default()),
            &preset,
            &no_enc_inv,
        )
        .is_err()
    );

    // CfProxy targeting Hawk OR Download direction MUST fail (#8).
    let inv = fleet_inventory();
    let bad_proxy_hawk = DatasetPolicyOverrides {
        topology_legs_upsert: vec![TopologyLegPolicy::CfProxy {
            leg_id: "bad-hawk-proxy".to_owned(),
            source_pool: "pool-apac".to_owned(),
            target_sink: "local-zfs-archive".to_owned(),
            direction: LegDirection::Upload,
            topology_revision_digest_hex: topo_rev(),
            chunk_alignment_bytes: 8 * 1024 * 1024,
            max_concurrent_shards: 2,
        }],
        ..Default::default()
    };
    assert!(
        compile_effective_dataset_policy(
            &spec_for("ds-bad-proxy", &preset, bad_proxy_hawk),
            &preset,
            &inv,
        )
        .is_err()
    );

    // Direct leg targeting Hawk with direct_only=false MUST fail (#8).
    let bad_direct_hawk = DatasetPolicyOverrides {
        topology_legs_upsert: vec![TopologyLegPolicy::Direct {
            leg_id: "r2-to-hawk".to_owned(),
            source_pool: "pool-apac".to_owned(),
            target_sink: "local-zfs-archive".to_owned(),
            direction: LegDirection::Download,
            topology_revision_digest_hex: topo_rev(),
            transfer_strategy_ref: "direct-r2-hawk-profile/v1".to_owned(),
            direct_only: false,
        }],
        ..Default::default()
    };
    assert!(
        compile_effective_dataset_policy(
            &spec_for("ds-bad-direct", &preset, bad_direct_hawk),
            &preset,
            &inv,
        )
        .is_err()
    );

    // Binding a non-direct_only strategy on a Hawk Direct leg MUST fail against TopologySpec (#8).
    let specs_map = BTreeMap::from([(topo_rev(), topo_spec())]);
    let bad_strat_legs = vec![TopologyLegPolicy::Direct {
        leg_id: "r2-to-hawk".to_owned(),
        source_pool: "pool-apac".to_owned(),
        target_sink: "local-zfs-archive".to_owned(),
        direction: LegDirection::Download,
        topology_revision_digest_hex: topo_rev(),
        transfer_strategy_ref: "proxied-fallback-profile/v1".to_owned(),
        direct_only: true,
    }];
    assert!(validate_topology_legs_against_specs(&bad_strat_legs, &specs_map).is_err());
}

#[test]
fn tunable_envelope_invariance_delivery_hard_caps_nullable_override_and_retrospective_scope() {
    let inv = fleet_inventory();
    let preset = make_preset("gold-unreplayable", base_template());
    let eff_a = compile_effective_dataset_policy(
        &spec_for("hl-main", &preset, DatasetPolicyOverrides::default()),
        &preset,
        &inv,
    )
    .expect("eff A");

    // In-envelope scalar tune preserves BOTH hard_policy_digest_hex AND allowed_envelope_digest_hex (#13)!
    let mut ret_tuned = eff_a.policy.retention.clone();
    ret_tuned.warm_cache_ttl_ms = 43_200_000;
    let eff_b = compile_effective_dataset_policy(
        &spec_for(
            "hl-main",
            &preset,
            DatasetPolicyOverrides {
                retention: Some(ret_tuned),
                ..Default::default()
            },
        ),
        &preset,
        &inv,
    )
    .expect("eff B");
    assert_eq!(eff_a.hard_policy_digest_hex, eff_b.hard_policy_digest_hex);
    assert_eq!(
        eff_a.allowed_envelope_digest_hex,
        eff_b.allowed_envelope_digest_hex
    );
    let diff_ab = classify_effective_policy_diff(&eff_a, &eff_b);
    assert_eq!(diff_ab.class, PolicyChangeClass::TunableScalarOnly);
    assert!(!diff_ab.requires_out_of_band_approval);

    // AppliedTunableScalars validation accepts in-bounds & rejects out-of-bounds (#13).
    let ok_tunables = AppliedTunableScalars {
        schema: APPLIED_TUNABLE_SCALARS_SCHEMA.to_owned(),
        ingest_flush: None,
        compaction_min_pack_bytes: None,
        compaction_target_pack_bytes: None,
        compaction_max_flush_age_ms: None,
        compaction_max_members: None,
        cf_proxy_max_concurrent_shards: BTreeMap::from([("r2-to-gdrive".to_owned(), 8)]),
        priority_class: Some(PriorityClass::Normal),
        quota_weight: Some(750),
        warm_cache_ttl_ms: Some(43_200_000),
        max_staging_bytes: None,
        read_preference: Some(vec!["gdrive-main".to_owned()]),
        scrub: None,
        monthly_staging_budget_cents: None,
        monthly_transfer_budget_cents: None,
    };
    validate_applied_tunables_against_policy(&eff_a, &ok_tunables).expect("in-bounds tunables ok");

    let mut bad_tunables = ok_tunables;
    bad_tunables.warm_cache_ttl_ms = Some(1);
    assert!(validate_applied_tunables_against_policy(&eff_a, &bad_tunables).is_err());

    // Reducing DeliverySubscriptionPolicy hard max_hold_age_ms MUST be Privileged (#14)!
    let mut sub_shrunk = eff_a.policy.delivery_subscriptions[0].clone();
    sub_shrunk.consumer_lease.max_hold_age_ms = 3_600_000;
    let eff_shrunk = compile_effective_dataset_policy(
        &spec_for(
            "hl-main",
            &preset,
            DatasetPolicyOverrides {
                delivery_subscriptions_upsert: vec![sub_shrunk],
                ..Default::default()
            },
        ),
        &preset,
        &inv,
    )
    .expect("eff shrunk");
    let diff_shrunk = classify_effective_policy_diff(&eff_a, &eff_shrunk);
    assert_eq!(
        diff_shrunk.class,
        PolicyChangeClass::PrivilegedAuthorizationOrRelaxation
    );
    assert!(diff_shrunk.requires_out_of_band_approval);
}

#[test]
fn nullable_override_json_tristate_and_closed_retrospective_scope() {
    // NullableOverride JSON tri-state roundtrip (#19): omitted -> Keep, {"op":"clear"} -> Clear, {"op":"set",...} -> Set!
    let ov_keep: DatasetPolicyOverrides = serde_json::from_str("{}").unwrap();
    assert_eq!(ov_keep.candidate_selector, NullableOverride::Keep);
    let ov_clear: DatasetPolicyOverrides =
        serde_json::from_str(r#"{"candidate_selector":{"op":"clear"}}"#).unwrap();
    assert_eq!(ov_clear.candidate_selector, NullableOverride::Clear);
    let ov_set: DatasetPolicyOverrides = serde_json::from_str(
        r#"{"candidate_selector":{"op":"set","value":{"match_labels":{"tier":"cloud"}}}}"#,
    )
    .unwrap();
    assert!(matches!(
        ov_set.candidate_selector,
        NullableOverride::Set { .. }
    ));

    // Closed RetrospectiveScope validation (#7).
    assert!(serde_json::from_str::<RetrospectiveScope>(r#"{"max_generation":2}"#).is_err());
    let empty_scope = RetrospectiveScope {
        schema: RETROSPECTIVE_SCOPE_SCHEMA.to_owned(),
        min_generation_number: None,
        max_generation_number: None,
        explicit_generation_ids: vec![],
        max_copy_created_at_ms: None,
    };
    assert!(compile_retrospective_scope_digest(&empty_scope).is_err());
    let inverted_scope = RetrospectiveScope {
        schema: RETROSPECTIVE_SCOPE_SCHEMA.to_owned(),
        min_generation_number: Some(5),
        max_generation_number: Some(2),
        explicit_generation_ids: vec![],
        max_copy_created_at_ms: None,
    };
    assert!(compile_retrospective_scope_digest(&inverted_scope).is_err());
    let valid_scope = RetrospectiveScope {
        schema: RETROSPECTIVE_SCOPE_SCHEMA.to_owned(),
        min_generation_number: Some(1),
        max_generation_number: Some(2),
        explicit_generation_ids: vec![],
        max_copy_created_at_ms: None,
    };
    let (_, scope_digest) =
        compile_retrospective_scope_digest(&valid_scope).expect("valid retrospective scope");
    assert_eq!(scope_digest.len(), 64);
}

fn shadow_spec() -> (
    carrack_backup_contract::dataset_policy::ShadowDatasetPolicySpec,
    Vec<SinkInventoryEntry>,
    BTreeMap<String, TopologySpec>,
) {
    use carrack_backup_contract::dataset_policy::{
        SHADOW_POLICY_SCHEMA, ShadowArchiveIdentity, ShadowDatasetPolicySpec, ShadowPolicyMode,
        ShadowSourceIdentity,
    };

    let mut tpl = base_template();
    tpl.packing.pack_format = PackFormat::Carrpkv2MemberCodecsV4;
    tpl.packing.member_zstd_level = Some(3);
    tpl.packing.extent_bytes = Some(512 << 20);
    tpl.retention.max_staging_bytes = 8 << 30;
    tpl.scheduling
        .topology_legs
        .retain(|leg| !matches!(leg, TopologyLegPolicy::LocalOnly { .. }));
    let identity = ShadowArchiveIdentity {
        dataset_id: "shadow-raw-stream".to_owned(),
        archive_id: "shadow-raw-stream".to_owned(),
        physical_root_slug: "shadow-raw-stream".to_owned(),
    };
    let spec = ShadowDatasetPolicySpec {
        schema: SHADOW_POLICY_SCHEMA.to_owned(),
        mode: ShadowPolicyMode::ShadowOnly,
        identity,
        source: ShadowSourceIdentity {
            identity: ShadowArchiveIdentity {
                dataset_id: "hl-realtime".to_owned(),
                archive_id: "hl-realtime".to_owned(),
                physical_root_slug: "hl-realtime".to_owned(),
            },
            stream_id: "node-stream".to_owned(),
            replayability: Replayability::UnreplayableRealtime,
        },
        sink_id: "gdrive-main".to_owned(),
        layout_spec_ref: tpl.layout_spec_ref,
        packing: tpl.packing,
        encryption_mode: tpl.encryption_mode,
        max_generation_objects: 24,
        max_generation_stored_bytes: 2 << 30,
        scheduling: tpl.scheduling,
        retention: tpl.retention,
        scrub: tpl.scrub,
        slo_cost: tpl.slo_cost,
        tunable_bounds: None,
    };
    let mut inventory = fleet_inventory();
    for (key, val) in [
        ("cf_provider_kind", "google_drive"),
        ("cf_policy_allows_lookup_verify", "true"),
        ("cf_lookup_verify_datasets", "shadow-raw-stream"),
        ("cf_drive_id", "drive-a"),
        ("cf_root_folder_id", "root-shadow"),
        ("cf_object_prefix", "carrack-v2-shadow-raw-stream-"),
        ("cf_upload_grant_id", "grant-shadow"),
    ] {
        inventory[0].tags.insert(key.to_owned(), val.to_owned());
    }
    (spec, inventory, BTreeMap::from([(topo_rev(), topo_spec())]))
}

#[test]
fn unreplayable_shadow_is_not_authoritative_quorum_or_retention() {
    use carrack_backup_contract::dataset_policy::{
        CompiledShadowPolicy, DatasetPolicyError, EffectiveDatasetPolicy,
        compile_shadow_dataset_policy,
    };

    let (spec, inventory, topologies) = shadow_spec();
    let compiled =
        compile_shadow_dataset_policy(&spec, &spec.source, &spec.identity, &inventory, &topologies)
            .expect("independent unreplayable shadow compiles");
    assert_eq!(
        compiled.spec.source.replayability,
        Replayability::UnreplayableRealtime
    );
    assert_eq!(compiled.destination.sink_id, "gdrive-main");
    assert_eq!(compiled.destination.root_folder_id, "root-shadow");
    assert_eq!(compiled.destination.grant_id, "grant-shadow");
    assert_eq!(compiled.authoritative_replica_count(), 0);
    assert!(!compiled.discard_eligible());
    assert!(!compiled.retention_eligible());
    let encoded = serde_json::to_value(&compiled).unwrap();
    assert_eq!(encoded["spec"]["mode"], "shadow_only");
    assert!(encoded["spec"].get("backup").is_none());
    assert!(serde_json::from_value::<EffectiveDatasetPolicy>(encoded.clone()).is_err());
    assert_eq!(
        serde_json::from_value::<CompiledShadowPolicy>(encoded).unwrap(),
        compiled
    );

    // Identical one-Google placement on the authoritative lane still fails
    // the unreplayable floor, not just a missing single-sink recovery policy.
    let mut tpl = base_template();
    tpl.packing = spec.packing.clone();
    tpl.scheduling = spec.scheduling.clone();
    tpl.backup.required_sinks = vec![spec.sink_id.clone()];
    tpl.backup.min_authoritative_replicas = 1;
    tpl.backup.min_distinct_failure_domains = 1;
    tpl.backup.min_non_deletable_or_local_domains = 0;
    tpl.backup.read_preference = vec![spec.sink_id.clone()];
    tpl.backup.single_sink_recovery = Some(SingleSinkRecoveryPolicy {
        checkpoint_anchor: "external_trusted_head".to_owned(),
        backup_repair_mode: SingleSinkBackupRepairMode::UnavailableManualRecovery,
        verified_replay_source: None,
    });
    assert!(matches!(
        compile_preset_digest(&make_preset("shadow-must-not-be-authoritative", tpl)),
        Err(DatasetPolicyError::UnsatisfiableQuorum(_))
    ));

    // The authoritative override path cannot evade the floor either.
    let gold = make_preset("authoritative", base_template());
    let bad_spec = spec_for(
        &spec.identity.dataset_id,
        &gold,
        DatasetPolicyOverrides {
            required_sinks: Some(vec![spec.sink_id.clone()]),
            min_authoritative_replicas: Some(1),
            min_distinct_failure_domains: Some(1),
            min_non_deletable_or_local_domains: Some(0),
            ..Default::default()
        },
    );
    assert!(matches!(
        compile_effective_dataset_policy(&bad_spec, &gold, &inventory),
        Err(DatasetPolicyError::UnsatisfiableQuorum(_))
    ));
}

#[test]
fn shadow_identity_sink_scope_topology_and_geometry_fail_closed() {
    use carrack_backup_contract::dataset_policy::compile_shadow_dataset_policy;

    let (spec, inv, topologies) = shadow_spec();
    let compile = |specification: &_, inventory: &_| {
        compile_shadow_dataset_policy(
            specification,
            &spec.source,
            &spec.identity,
            inventory,
            &topologies,
        )
    };
    let baseline = compile(&spec, &inv).unwrap();
    let mut changed = spec.clone();
    changed.source.replayability = Replayability::ReplayableUpstream;
    assert!(compile(&changed, &inv).is_err());
    changed = spec.clone();
    changed.identity = spec.source.identity.clone();
    assert!(
        compile_shadow_dataset_policy(&changed, &spec.source, &changed.identity, &inv, &topologies)
            .is_err()
    );
    changed = spec.clone();
    changed.packing.member_zstd_level = Some(1);
    assert!(compile(&changed, &inv).is_err());
    changed = spec.clone();
    changed.packing.extent_bytes = Some(64 << 20);
    assert!(compile(&changed, &inv).is_err());
    changed = spec.clone();
    changed.packing.pack_format = PackFormat::Carrpkv2;
    assert!(compile(&changed, &inv).is_err());
    changed = spec.clone();
    changed.max_generation_objects = 25;
    assert!(compile(&changed, &inv).is_err());
    changed = spec.clone();
    changed.max_generation_stored_bytes = (2 << 30) + 1;
    assert!(compile(&changed, &inv).is_err());
    changed = spec.clone();
    changed.packing.compaction_target.max_encoded_pack_bytes = (1 << 30) + 1;
    assert!(compile(&changed, &inv).is_err());
    changed = spec.clone();
    if let TopologyLegPolicy::Direct { direct_only, .. } = &mut changed.scheduling.topology_legs[1]
    {
        *direct_only = false;
    }
    assert!(compile(&changed, &inv).is_err());
    changed = spec.clone();
    if let TopologyLegPolicy::CfProxy { target_sink, .. } = &mut changed.scheduling.topology_legs[0]
    {
        *target_sink = "aliyun-main".to_owned();
    }
    assert!(compile(&changed, &inv).is_err());

    for (key, value) in [
        ("cf_provider_kind", "aliyun_drive"),
        ("cf_lookup_verify_datasets", "not-shadow-raw-stream"),
        ("cf_policy_allows_lookup_verify", "false"),
        ("cf_object_prefix", "carrack-v2-canary-"),
        ("cf_root_folder_id", ""),
    ] {
        let mut bad = inv.clone();
        bad[0].tags.insert(key.to_owned(), value.to_owned());
        assert!(compile(&spec, &bad).is_err(), "{key}");
    }
    let mut bad = inv.clone();
    bad[0].carrenc1_supported = false;
    assert!(compile(&spec, &bad).is_err());
    let mut bad = inv.clone();
    bad[0].authority_class = SinkAuthorityClass::ConsumerOnly;
    assert!(compile(&spec, &bad).is_err());
    let mut bad = inv.clone();
    bad[0].active = false;
    assert!(compile(&spec, &bad).is_err());
    let mut bad = inv.clone();
    bad[1].physical_destination_key = bad[0].physical_destination_key.clone();
    assert!(compile(&spec, &bad).is_err());
    let mut drift = inv.clone();
    drift[0]
        .tags
        .insert("cf_root_folder_id".to_owned(), "other-root".to_owned());
    let different = compile(&spec, &drift).unwrap();
    assert_ne!(
        baseline.approved_destinations_digest_hex,
        different.approved_destinations_digest_hex
    );
    assert_ne!(
        baseline.policy_content_digest_hex,
        different.policy_content_digest_hex
    );
    assert_eq!(
        baseline.allowed_envelope_digest_hex,
        different.allowed_envelope_digest_hex
    );
    assert_eq!(compile(&spec, &inv).unwrap(), baseline);
}

#[test]
fn shadow_generation_geometry_counts_ciphertext_overhead_and_total_stored_bytes() {
    let (spec, inventory, topologies) = shadow_spec();
    let baseline = carrack_backup_contract::dataset_policy::compile_shadow_dataset_policy(
        &spec,
        &spec.source,
        &spec.identity,
        &inventory,
        &topologies,
    )
    .unwrap();
    let max_plaintext =
        carrack_backup_pack::carrenc1_max_plaintext_for_encoded_ceiling(1 << 30).unwrap();
    assert!(
        baseline
            .validate_generation_geometry(&[max_plaintext, 1])
            .is_ok()
    );
    assert!(
        baseline
            .validate_generation_geometry(&[max_plaintext + 1, 1])
            .is_err()
    );
    assert!(baseline.validate_generation_geometry(&[0, 1]).is_err());
    assert!(baseline.validate_generation_geometry(&[1; 25]).is_err());
    assert!(baseline.validate_generation_geometry(&[1]).is_err());
    assert_eq!(
        baseline
            .validate_generation_geometry(&[512 << 20; 4])
            .unwrap(),
        2 << 30
    );
    assert!(
        baseline
            .validate_generation_geometry(&[512 << 20, 512 << 20, 512 << 20, (512 << 20) + 1])
            .is_err()
    );
    assert!(
        baseline
            .validate_generation_geometry(&[u64::MAX, 1])
            .is_err()
    );
}

#[test]
fn shadow_shared_capacity_and_replacement_arithmetic_is_checked() {
    use carrack_backup_contract::dataset_policy::{
        shadow_generation_ceiling, shadow_shared_capacity_fits,
    };
    let gib = 1_u64 << 30;
    assert_eq!(shadow_generation_ceiling(gib, 0), Some(3 * gib));
    assert_eq!(shadow_generation_ceiling(2 * gib, gib), Some(7 * gib));
    assert_eq!(shadow_generation_ceiling(0, 0), None);
    assert_eq!(shadow_generation_ceiling(2 * gib + 1, 0), None);
    assert_eq!(shadow_generation_ceiling(gib, gib + 1), None);
    assert!(shadow_shared_capacity_fits(5 * gib, 3 * gib, 0));
    assert!(!shadow_shared_capacity_fits(5 * gib + 1, 3 * gib, 0));
    assert!(shadow_shared_capacity_fits(8 * gib, 3 * gib, 3 * gib));
    assert!(shadow_shared_capacity_fits(6 * gib, 3 * gib, gib));
    assert!(!shadow_shared_capacity_fits(6 * gib + 1, 3 * gib, gib));
    assert!(!shadow_shared_capacity_fits(2 * gib, 3 * gib, 3 * gib));
    assert!(!shadow_shared_capacity_fits(4 * gib, 3 * gib, 4 * gib));
    assert!(!shadow_shared_capacity_fits(u64::MAX, gib, 0));
}
