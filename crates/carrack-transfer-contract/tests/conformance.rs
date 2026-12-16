//! Cross-language fixtures for the stable transfer composition contract.

use carrack_transfer_contract::{
    ConnectorDescriptor, ContractRegistry, DriverDescriptor, StoragePoolBinding,
    TRANSFER_BINDING_SCHEMA, TransferBinding, TransferComposition, TransferEndpointBinding,
};
use std::{fs, path::PathBuf};

fn fixture(name: &str) -> Vec<u8> {
    fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/transfer")
            .join(name),
    )
    .expect("read shared transfer fixture")
}

#[test]
fn shared_backup_binding_closes_local_source_and_aliyun_sink() {
    let connector: ConnectorDescriptor =
        serde_json::from_slice(&fixture("connector-backup-generation-v1.json"))
            .expect("decode backup connector");
    let endpoints: Vec<TransferEndpointBinding> =
        serde_json::from_slice(&fixture("backup-endpoints-v1.json"))
            .expect("decode backup endpoints");
    let composition: TransferComposition =
        serde_json::from_slice(&fixture("backup-composition-v1.json"))
            .expect("decode backup composition");
    let binding = TransferBinding {
        schema: TRANSFER_BINDING_SCHEMA.to_owned(),
        connector,
        connector_descriptor_sha256:
            "541b450d8c24f77562c0a8a00e9f9efd774db980121793f0f889bf7eb21863b6".to_owned(),
        endpoints,
        composition,
        composition_sha256: "2543d5c2f5556c462f9e33d453b7ddda2581062d6858d2bcc5874bbaaec523e1"
            .to_owned(),
    };
    binding.validate().expect("complete backup binding");
    assert_eq!(
        binding.digest().expect("backup binding digest"),
        "6d5f386d81baa7a805fcf686bcab5ac751ebfa12fcf3846be385d64a135496e4"
    );

    let mut mutated = binding;
    mutated.endpoints[1].pool.namespace_prefix = "Carrack/destinations/another-root".to_owned();
    assert!(mutated.validate().is_err());
}

#[test]
fn shared_driver_and_connector_fixtures_compose() {
    let driver: DriverDescriptor =
        serde_json::from_slice(&fixture("driver-descriptor-v1.json")).expect("decode driver");
    let connector: ConnectorDescriptor =
        serde_json::from_slice(&fixture("connector-descriptor-v1.json")).expect("decode connector");
    driver.validate_active().expect("active direct R2 driver");
    assert_eq!(
        driver.digest().expect("canonical driver digest"),
        "7f889580926c6b75bc8bf523579cc636f522d0ce1313d43bdeae63268fdb4a17"
    );
    connector
        .validate_with_driver(&driver)
        .expect("Synthetic finite-range connector can consume a read driver");

    let mut registry = ContractRegistry::new();
    registry
        .register_driver(driver)
        .expect("register driver fixture");
    registry
        .register_connector(connector)
        .expect("register connector fixture");
    registry
        .resolve(
            "synthetic-finite-range-archive",
            "synthetic-finite-range-archive/v1",
            "cloudflare-r2",
            "carrack-go-s3/v1",
        )
        .expect("resolve exact composition");
}

#[test]
fn shared_multi_leg_composition_binds_every_pool_and_driver() {
    let driver: DriverDescriptor =
        serde_json::from_slice(&fixture("driver-descriptor-v1.json")).expect("decode driver");
    let connector: ConnectorDescriptor =
        serde_json::from_slice(&fixture("connector-descriptor-v1.json")).expect("decode connector");
    let composition: TransferComposition =
        serde_json::from_slice(&fixture("composition-v1.json")).expect("decode composition");
    let pools: Vec<StoragePoolBinding> =
        serde_json::from_slice(&fixture("storage-pool-bindings-v1.json")).expect("decode pools");

    let mut registry = ContractRegistry::new();
    registry
        .register_driver(driver)
        .expect("register driver fixture");
    registry
        .register_connector(connector)
        .expect("register connector fixture");
    composition
        .validate_with_registry(&registry, &pools)
        .expect("composition is fully bound");
    assert_eq!(
        composition.digest().expect("composition digest"),
        "0cb126597eed4fe037acf16e248aafc6ed77e118dd0e30586aa873421cb824e5"
    );

    let mut reordered = composition.clone();
    reordered.legs[0].required_operations.swap(0, 1);
    assert!(reordered.validate().is_err());

    let mut unsafe_pool = pools[0].clone();
    unsafe_pool.namespace_prefix = "unsafe prefix".to_owned();
    let driver = registry
        .resolve_driver("cloudflare-r2", "carrack-go-s3/v1")
        .expect("registered driver");
    assert!(unsafe_pool.validate_with_driver(driver).is_err());
}

#[test]
fn domestic_cloud_drive_candidates_fail_closed_until_canary() {
    for (fixture_name, kind) in [
        (
            "driver-china-mobile-cloud-drive-candidate-v1.json",
            "china-mobile-cloud-drive-open",
        ),
        (
            "driver-tianyi-cloud-drive-candidate-v1.json",
            "tianyi-cloud-drive-open",
        ),
    ] {
        let candidate: DriverDescriptor =
            serde_json::from_slice(&fixture(fixture_name)).expect("decode candidate");
        assert_eq!(candidate.driver_kind, kind);
        candidate.validate().expect("candidate is representable");
        assert!(candidate.validate_active().is_err());
    }
}
