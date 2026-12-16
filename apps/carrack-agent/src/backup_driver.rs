//! Runtime cloud-drive factory registration for backup publication and restore.

use carrack_cloud_drive::{
    CloudDriveDriverFactoryRegistry, CloudDriveDriverRegistry, CloudDriveRuntimeConfig,
};
use carrack_cloud_drive_aliyun::AliyunProductionDriverFactory;
use std::path::Path;

/// Builds the explicit production registry from one strict non-secret config.
///
/// Adding another provider requires only compiling and registering its factory;
/// publication, indexing, restore, VFS, and command arguments remain unchanged.
pub(crate) fn production_driver_registry(
    config_path: &Path,
) -> anyhow::Result<CloudDriveDriverRegistry> {
    let config = CloudDriveRuntimeConfig::load(config_path)?;
    let mut factories = CloudDriveDriverFactoryRegistry::new();
    factories.register(Box::new(AliyunProductionDriverFactory))?;
    Ok(factories.build(&config)?)
}
