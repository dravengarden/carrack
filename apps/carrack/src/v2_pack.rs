//! Bounded local preparation and restore of Hawk V2 packs.

use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek as _, Write as _};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use carrack_backup_pack::{
    CARRENC1_HEADER_BYTES_USIZE, CARRENC1_MAGIC, CARRENC1_TAG_BYTES_USIZE, CarrencFrameDecryptor,
    CarrencHeader, FrozenPackManifest, KeyringExportBundle, MAX_CLOUDFLARE_SEAL_PACK_BYTES,
    MAX_RECOVERY_MEMBERS, PackMemberExtractor, VerifiedSourceSeal, canonical_physical_root_slug,
    carrenc1_frame_count, logical_pack_path_digest, recover_pack,
};
use clap::Args;
use rustix::fs::{CWD, Mode, OFlags, RenameFlags, openat, renameat_with};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use zeroize::Zeroizing;

pub(super) const MIB: u64 = 1024 * 1024;
pub(super) const MAX_STAGING_BYTES: u64 = 8 * 1024 * MIB;
const MAX_INVENTORY_BYTES: u64 = 128 * MIB;
const INVENTORY_SCHEMA: &str = "carrack-hawk-pack-inventory/v1";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InventoryLineage {
    pub(super) dataset_policy_digest_hex: String,
    packing_policy_sha256: String,
    source_manifest_sha256: String,
    packer_revision: String,
    planner_revision: String,
    encoder_revision: String,
}

#[derive(Debug, Args)]
pub(super) struct RestoreOptions {
    /// Local CARRPKV2 or CARRENC1 object.
    #[arg(long)]
    pack: PathBuf,
    /// Trusted ordered logical paths and exact pack identity.
    #[arg(long)]
    inventory: PathBuf,
    /// SHA-256 of the inventory from independent restore authority.
    #[arg(long)]
    inventory_sha256: String,
    /// New destination directory. It appears after all files verify.
    #[arg(long)]
    output: PathBuf,
    /// Offline keyring export for a CARRENC1 object.
    #[arg(long, requires = "keyring_sha256")]
    keyring_file: Option<PathBuf>,
    /// Canonical keyring export SHA-256 from independent restore authority.
    #[arg(long, requires = "keyring_file")]
    keyring_sha256: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PackInventory {
    schema: String,
    pub(super) dataset_id: String,
    pub(super) manifest: FrozenPackManifest,
    logical_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) lineage: Option<InventoryLineage>,
}

impl PackInventory {
    pub(super) fn read(path: &Path, sha256: &str) -> Result<Self> {
        let mut input = Vec::new();
        open_regular(CWD, path)?
            .take(MAX_INVENTORY_BYTES + 1)
            .read_to_end(&mut input)?;
        ensure!(
            input.len() as u64 <= MAX_INVENTORY_BYTES,
            "inventory exceeds its byte ceiling"
        );
        ensure!(
            hex::encode(Sha256::digest(&input)) == sha256,
            "inventory SHA-256 mismatch"
        );
        let inventory: Self = serde_json::from_slice(&input).context("decode pack inventory")?;
        ensure!(
            inventory.schema == INVENTORY_SCHEMA
                && !inventory.logical_paths.is_empty()
                && inventory.logical_paths.len() == inventory.manifest.members.len()
                && inventory.logical_paths.len() <= MAX_RECOVERY_MEMBERS
                && (1..=MAX_CLOUDFLARE_SEAL_PACK_BYTES)
                    .contains(&inventory.manifest.expected_pack_bytes),
            "invalid pack inventory geometry"
        );
        canonical_physical_root_slug(&inventory.dataset_id)?;
        Ok(inventory)
    }
}

pub(super) fn restore(options: &RestoreOptions) -> Result<()> {
    let inventory = PackInventory::read(&options.inventory, &options.inventory_sha256)?;
    let mut pack = open_regular(CWD, &options.pack)?;
    let output = stage_directory(&options.output)?;
    let mut magic = [0_u8; 8];
    pack.read_exact(&mut magic)?;
    pack.rewind()?;
    if &magic == CARRENC1_MAGIC {
        pack = decrypt_pack(pack, options, &inventory, output.path())?;
    } else {
        ensure!(
            options.keyring_file.is_none(),
            "keyring supplied for an unencrypted pack"
        );
    }
    let expected_pack_bytes = inventory.manifest.expected_pack_bytes;
    ensure!(
        pack.metadata()?.len() == expected_pack_bytes,
        "local pack length mismatch"
    );
    let seal = VerifiedSourceSeal::from_reader(
        &mut (&mut pack).take(expected_pack_bytes + 1),
        "local-restore",
    )?;
    ensure!(
        seal.plaintext_sha256_hex() == inventory.manifest.expected_pack_sha256
            && seal.plaintext_total_bytes() == expected_pack_bytes,
        "local pack SHA-256 mismatch"
    );
    let recovered = recover_pack(&mut pack)?;
    ensure!(
        recovered.pack_bytes == inventory.manifest.expected_pack_bytes
            && recovered.footer.members.len() == inventory.logical_paths.len(),
        "pack and trusted inventory disagree"
    );
    let mut extractor = PackMemberExtractor::new(&mut pack, &recovered)?;
    for (index, (member, path)) in inventory
        .manifest
        .members
        .iter()
        .zip(&inventory.logical_paths)
        .enumerate()
    {
        let path = portable_path(path)?;
        let actual = &recovered.footer.members[index];
        ensure!(
            actual.logical_member_id == member.logical_member_id
                && actual.length == member.length
                && actual.sha256 == member.sha256
                && actual.encoding == member.encoding
                && actual.logical_path_digest == member.logical_path_digest
                && logical_pack_path_digest(&inventory.logical_paths[index])?
                    == member.logical_path_digest,
            "recovery member disagrees with trusted path or content at {}",
            path.display()
        );
        let destination = output.path().join(path);
        fs::create_dir_all(destination.parent().context("resolve restore parent")?)?;
        let mut file = BufWriter::new(File::create_new(destination)?);
        extractor.extract(index, &mut file)?;
        file.flush()?;
        file.get_ref().sync_all()?;
    }
    sync_tree(output.path())?;
    publish_directory(&output, &options.output)?;
    println!("{}", options.output.display());
    Ok(())
}

fn decrypt_pack(
    input: File,
    options: &RestoreOptions,
    inventory: &PackInventory,
    scratch: &Path,
) -> Result<File> {
    let keyring_path = options
        .keyring_file
        .as_deref()
        .context("CARRENC1 restore needs a keyring file")?;
    let mut secret = Zeroizing::new(Vec::new());
    open_regular(CWD, keyring_path)?
        .take(8 * MIB + 1)
        .read_to_end(&mut secret)?;
    ensure!(
        secret.len() as u64 <= 8 * MIB,
        "offline keyring exceeds the byte ceiling"
    );
    let keyring = KeyringExportBundle::parse_and_verify(&secret)?;
    ensure!(
        Some(keyring.export_bundle_sha256.as_str()) == options.keyring_sha256.as_deref(),
        "offline keyring SHA-256 mismatch"
    );
    decrypt_car_pack(
        input,
        &keyring.bundle,
        &inventory.manifest.expected_pack_sha256,
        inventory.manifest.expected_pack_bytes,
        None,
        scratch,
    )
}

pub(super) fn decrypt_car_pack(
    mut input: File,
    keyring: &KeyringExportBundle,
    plaintext_sha256: &str,
    plaintext_bytes: u64,
    cipher_binding: Option<(&str, &str)>,
    scratch: &Path,
) -> Result<File> {
    let mut header = [0; CARRENC1_HEADER_BYTES_USIZE];
    input.read_exact(&mut header)?;
    let mut cipher_hash = Sha256::new_with_prefix(header);
    let header = CarrencHeader::decode(&header)?;
    ensure!(
        input.metadata()?.len() == header.encoded_bytes()?,
        "CARRENC1 object length mismatch"
    );
    ensure!(
        cipher_binding.is_none_or(|(key_id, _)| key_id == header.key_id_hex()),
        "CARRENC1 key ID differs from replica authority"
    );
    let key = keyring.resolve_master_key(&header.key_id_hex())?;
    let decryptor = CarrencFrameDecryptor::new(&key, header.clone())?;
    decryptor.verify_header_for(&key, plaintext_sha256, plaintext_bytes)?;
    let mut output = tempfile::tempfile_in(scratch)?;
    let mut frame = Vec::new();
    for index in 0..carrenc1_frame_count(header.plaintext_total_bytes) {
        frame.resize(
            header.expected_frame_plaintext_bytes(index)? + CARRENC1_TAG_BYTES_USIZE,
            0,
        );
        input.read_exact(&mut frame)?;
        if cipher_binding.is_some() {
            cipher_hash.update(&frame);
        }
        output.write_all(&decryptor.decrypt_frame(index, &frame)?)?;
    }
    ensure!(
        input.read(&mut [0])? == 0,
        "trailing bytes after CARRENC1 object"
    );
    ensure!(
        cipher_binding.is_none_or(|(_, expected)| hex::encode(cipher_hash.finalize()) == expected),
        "CARRENC1 ciphertext SHA-256 differs from replica authority"
    );
    output.rewind()?;
    Ok(output)
}

pub(super) fn portable_path(value: &str) -> Result<&Path> {
    let path = Path::new(value);
    ensure!(
        !value.is_empty()
            && value.len() <= 4096
            && !value.contains(['\\', ':'])
            && !value.chars().any(char::is_control)
            && value
                .split('/')
                .all(|segment| !matches!(segment, "" | "." | ".."))
            && path
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "invalid portable logical path"
    );
    Ok(path)
}

pub(super) fn sync_tree(directory: &Path) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_tree(&entry.path())?;
        }
    }
    File::open(directory)?.sync_all()?;
    Ok(())
}

pub(super) fn stage_directory(output: &Path) -> Result<TempDir> {
    ensure!(!output.try_exists()?, "output already exists");
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    tempfile::Builder::new()
        .prefix(".carrack-v2-")
        .tempdir_in(parent)
        .context("create private staging directory")
}

pub(super) fn publish_directory(pending: &TempDir, output: &Path) -> Result<()> {
    File::open(pending.path())?.sync_all()?;
    renameat_with(CWD, pending.path(), CWD, output, RenameFlags::NOREPLACE)
        .context("publish verified directory without overwriting an existing path")?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?
        .sync_all()
        .context("sync published directory parent")
}

pub(super) fn open_regular(root: impl rustix::fd::AsFd, path: &Path) -> Result<File> {
    let (parent, name) = path
        .parent()
        .zip(path.file_name())
        .context("path is missing a file name")?;
    let mut dir = None;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for component in parent.components() {
        let component = match component {
            Component::Normal(component) => component,
            Component::RootDir => std::ffi::OsStr::new("/"),
            Component::CurDir => continue,
            _ => bail!("parent traversal in an input path"),
        };
        let base = dir
            .as_ref()
            .map_or_else(|| root.as_fd(), rustix::fd::AsFd::as_fd);
        dir = Some(openat(
            base,
            component,
            flags | OFlags::DIRECTORY,
            Mode::empty(),
        )?);
    }
    let base = dir
        .as_ref()
        .map_or_else(|| root.as_fd(), rustix::fd::AsFd::as_fd);
    let file = File::from(openat(base, name, flags | OFlags::NONBLOCK, Mode::empty())?);
    ensure!(file.metadata()?.is_file(), "input is not a regular file");
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use carrack_backup_pack::{
        ArchiveKeyStatus, ArchiveMasterKey, ExportedArchiveKey, FrozenPackMember,
        KEYRING_EXPORT_SCHEMA, PackMemberCodec, PackMemberEncoding, PackV3Writer,
        encrypt_carrenc1_bytes,
    };

    #[test]
    fn restores_encrypted_compressed_members_with_an_offline_keyring() {
        let temp = tempfile::tempdir().unwrap();
        let pack_path = temp.path().join("sample.enc");
        let index_path = temp.path().join("sample.json");
        let keyring_path = temp.path().join("keyring.json");
        let output = temp.path().join("restored");
        let plain = b"compressed member".repeat(4096);
        let encoded = zstd::bulk::compress(&plain, 1).unwrap();
        let member = FrozenPackMember {
            logical_member_id: "one".to_owned(),
            logical_path_digest: logical_pack_path_digest("dir/sample").unwrap(),
            length: plain.len() as u64,
            sha256: hex::encode(Sha256::digest(&plain)),
            encoding: Some(PackMemberEncoding {
                codec: PackMemberCodec::Zstd,
                stored_bytes: encoded.len() as u64,
                stored_sha256: None,
            }),
        };
        let mut writer = PackV3Writer::new(Vec::new(), MIB, 1).unwrap();
        assert!(writer.try_append(&member, encoded.as_slice()).unwrap());
        let (pack, manifest) = writer.finish().unwrap();
        let key = ArchiveMasterKey::from_bytes([0xa5; 32]);
        let (_, ciphertext) = encrypt_carrenc1_bytes(&key, &pack).unwrap();
        let inventory = PackInventory {
            schema: INVENTORY_SCHEMA.to_owned(),
            dataset_id: "sample".to_owned(),
            manifest,
            logical_paths: vec!["dir/sample".to_owned()],
            lineage: None,
        };
        let index = serde_json::to_vec(&inventory).unwrap();
        fs::write(&pack_path, &ciphertext).unwrap();
        fs::write(&index_path, &index).unwrap();
        let bundle = KeyringExportBundle {
            schema: KEYRING_EXPORT_SCHEMA.to_owned(),
            archive_id: "sample".to_owned(),
            exported_at_ms: 20,
            ed25519_verify_public_key_b64: STANDARD.encode([0x11; 32]),
            keys: vec![ExportedArchiveKey {
                key_id: key.key_id_hex(),
                key_material_b64: key.to_base64(),
                created_at_ms: 10,
                status: ArchiveKeyStatus::Active,
            }],
        };
        let (bundle, keyring_sha256) = bundle.encode_canonical().unwrap();
        fs::write(&keyring_path, bundle.as_slice()).unwrap();
        let mut options = RestoreOptions {
            pack: pack_path,
            inventory: index_path,
            inventory_sha256: hex::encode(Sha256::digest(index)),
            output,
            keyring_file: Some(keyring_path),
            keyring_sha256: Some(keyring_sha256),
        };
        restore(&options).unwrap();
        assert_eq!(fs::read(options.output.join("dir/sample")).unwrap(), plain);

        let mut corrupt = ciphertext;
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&options.pack, corrupt).unwrap();
        options.output = temp.path().join("must-not-exist");
        assert!(restore(&options).is_err());
        assert!(!options.output.exists());
    }
}
