//! Operator commands for the offsite backup.
//!
//! `key`, `google-login` and `restore` run on the operator's own machine.
//! `upload` runs on Hawk and needs neither the encryption key nor Google.

use crate::v2_operator::shadow::DirectR2Route;
use anyhow::{Context as _, Result, bail, ensure};
use carrack_backup_pack::{
    ArchiveMasterKey, CARRENC1_HEADER_BYTES_USIZE, CarrencHeader, decrypt_carrenc1_bytes,
};
use carrack_offsite::{
    BundleReader, IDENTITY, KeyText, ManifestObject, ZSTD, backfill_object_key, valid_object_name,
    valid_sha256,
};
use carrack_transfer::s3;
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

/// Largest bundle file that is read into memory. Bundles hold at most 32 MiB
/// today; a later writer may use more.
const MAX_BUNDLE_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Largest original file that `upload` reads into memory.
const MAX_UPLOAD_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Subcommand)]
pub(super) enum OffsiteCommand {
    /// Create or check the encryption key. Do not run this on Hawk.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Authorize the Offsite Worker for Google Drive. Do not run this on Hawk.
    GoogleLogin(GoogleLoginOptions),
    /// Decrypt downloaded bundle files. Works offline.
    Restore(RestoreOptions),
    /// Upload objects that are no longer in the raw bucket. Runs on Hawk.
    Upload(UploadOptions),
}

#[derive(Debug, Subcommand)]
pub(super) enum KeyCommand {
    /// Create a key and show it once on this terminal.
    New {
        /// Key number: one higher than the newest existing key.
        #[arg(long, default_value_t = 1)]
        number: u32,
    },
    /// Print the number and fingerprint of a saved key.
    Check,
}

#[derive(Debug, Args)]
pub(super) struct GoogleLoginOptions {
    /// Loopback address registered for the desktop OAuth client.
    #[arg(long, default_value = "http://127.0.0.1:53682/")]
    redirect_uri: Url,
    /// Name of the Google Drive folder to create.
    #[arg(long, default_value = "Carrack offsite backup")]
    folder_name: String,
    /// Keep using this existing folder instead of creating one. Always use it
    /// when the authorization is renewed.
    #[arg(long)]
    folder_id: Option<String>,
}

#[derive(Debug, Args)]
pub(super) struct RestoreOptions {
    /// Folder with the files downloaded from Google Drive.
    files: PathBuf,
    /// New folder for the restored objects and `REPORT.json`.
    output: PathBuf,
}

#[derive(Debug, Args)]
pub(super) struct UploadOptions {
    /// JSON list of objects, as written by `wrangler d1 execute --json`.
    #[arg(long)]
    objects: PathBuf,
    /// Folder that holds `<batch_task_id>/attempt-*/<name>`.
    #[arg(long)]
    materializations: PathBuf,
    /// Backfill bucket.
    #[arg(long)]
    bucket: String,
    /// R2 host name, without a scheme.
    #[arg(long)]
    r2_host: String,
    /// Pinned address of the R2 host.
    #[arg(long)]
    r2_address: Ipv4Addr,
    /// Physical network interface for the direct route.
    #[arg(long)]
    interface: String,
    /// Source address on that interface.
    #[arg(long)]
    source: Ipv4Addr,
    /// Check and compress the files without uploading them.
    #[arg(long)]
    dry_run: bool,
}

pub(super) async fn run(command: &OffsiteCommand) -> Result<()> {
    match command {
        OffsiteCommand::Key {
            command: KeyCommand::New { number },
        } => new_key(*number),
        OffsiteCommand::Key {
            command: KeyCommand::Check,
        } => check_key(),
        OffsiteCommand::GoogleLogin(options) => google_login(options).await,
        OffsiteCommand::Restore(options) => restore_command(options),
        OffsiteCommand::Upload(options) => upload(options).await,
    }
}

/// Switches terminal echo off until dropped.
struct HiddenInput(rustix::termios::Termios);

impl HiddenInput {
    fn start() -> Result<Self> {
        use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
        let original = tcgetattr(io::stdin())?;
        let mut hidden = original.clone();
        hidden.local_modes.remove(LocalModes::ECHO);
        tcsetattr(io::stdin(), OptionalActions::Flush, &hidden)?;
        Ok(Self(original))
    }
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        use rustix::termios::{OptionalActions, tcsetattr};
        let _ = tcsetattr(io::stdin(), OptionalActions::Flush, &self.0);
        eprintln!();
    }
}

/// Reads one secret line. On a terminal the input is not shown.
fn read_secret(prompt: &str) -> Result<Zeroizing<String>> {
    let terminal = io::stdin().is_terminal();
    let hidden = if terminal {
        eprint!("{prompt}");
        Some(HiddenInput::start()?)
    } else {
        None
    };
    // Reserve enough space, so a secret is not copied by a growing buffer.
    let mut line = Zeroizing::new(String::with_capacity(4096));
    let read = io::stdin().lock().read_line(&mut line);
    drop(hidden);
    read.context("read the input")?;
    Ok(Zeroizing::new(line.trim().to_owned()))
}

fn fingerprint(key: &KeyText) -> String {
    ArchiveMasterKey::from_bytes(*key.bytes()).key_id_hex()
}

fn new_key(number: u32) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "a new key is only shown on a terminal"
    );
    let mut bytes = Zeroizing::new([0_u8; 32]);
    getrandom::getrandom(bytes.as_mut())
        .map_err(|_| anyhow::anyhow!("no random data is available"))?;
    let key = KeyText::new(number, bytes).context("key numbers start at 1")?;
    println!("\n{}\n", key.to_text().as_str());
    println!("Save this key in your password manager now. It is not shown again.");
    let copy = read_secret("Then copy it from there and paste it here: ")?;
    let copy = KeyText::parse(&copy)?;
    ensure!(
        copy.number() == number && copy.bytes() == key.bytes(),
        "this is a different key; run the command again and do not use the new key"
    );
    print_fingerprint(&copy);
    Ok(())
}

fn print_fingerprint(key: &KeyText) {
    println!("key number:  {}", key.number());
    println!("fingerprint: {}", fingerprint(key));
}

fn check_key() -> Result<()> {
    print_fingerprint(&KeyText::parse(&read_secret("Key: ")?)?);
    Ok(())
}

async fn google_login(options: &GoogleLoginOptions) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "the authorization is only shown on a terminal"
    );
    let client_id = read_secret("Google OAuth client ID: ")?;
    let client_secret = read_secret("Google OAuth client secret: ")?;
    let client = crate::v2_operator::http_client(Duration::from_secs(30))?;
    let (folder, refresh_token) = crate::v2_sink::offline_folder_grant(
        &client,
        &options.redirect_uri,
        &client_id,
        &client_secret,
        &options.folder_name,
        options.folder_id.as_deref(),
    )
    .await?;
    println!("\nfolder_id for OFFSITE_SINKS: {folder}");
    println!(
        "\nGOOGLE_REFRESH_TOKEN (paste it into `wrangler secret put`, then clear this screen):"
    );
    println!("\n{}\n", refresh_token.as_str());
    Ok(())
}

/// What a restore found. Written to `REPORT.json`.
#[derive(Debug, Default, Serialize)]
struct RestoreReport {
    schema: &'static str,
    /// Datasets, or `dataset@stream` for a dataset with streams.
    datasets: BTreeMap<String, DatasetReport>,
    /// Files that are bundles but did not decrypt or did not match their hashes.
    damaged_files: BTreeMap<String, String>,
    /// Files encrypted with a key that was not given, with its fingerprint.
    unknown_key_files: BTreeMap<String, String>,
    /// Files that are not bundles.
    other_files: Vec<String>,
    /// Valid files with the number of another bundle but different content. The
    /// objects of both are restored.
    conflicts: Vec<String>,
    note: &'static str,
}

#[derive(Debug, Default, Serialize)]
struct DatasetReport {
    restored_objects: u64,
    restored_bytes: u64,
    /// Bundle numbers for each offsite database that wrote this dataset.
    archives: BTreeMap<String, ArchiveReport>,
    /// Names with more than one version. All are in `versions/`.
    names_with_versions: BTreeSet<String>,
    /// Objects whose name does not work on this file system, with their place.
    renamed: BTreeMap<String, String>,
    /// Objects in a format this program cannot decode, with the reason. The
    /// stored bytes are in `stored/`.
    not_decoded: BTreeMap<String, String>,
    /// Objects the operator had confirmed as lost.
    lost_objects: BTreeSet<String>,
    /// Name and SHA-256 of every restored object, with its place.
    #[serde(skip)]
    written: BTreeMap<(String, String), PathBuf>,
}

#[derive(Debug, Default, Serialize)]
struct ArchiveReport {
    /// Highest bundle number that was restored.
    highest_bundle: u64,
    /// Numbers and ranges below the highest one without a valid file.
    missing_bundles: Vec<String>,
    /// Bundle number to plaintext SHA-256.
    #[serde(skip)]
    bundles: BTreeMap<u64, [u8; 32]>,
    /// Numbers whose objects a later bundle took over.
    #[serde(skip)]
    replaced: BTreeSet<u64>,
}

impl ArchiveReport {
    fn finish(&mut self) {
        let mut next = 1;
        for number in self
            .bundles
            .keys()
            .chain(&self.replaced)
            .collect::<BTreeSet<_>>()
        {
            match number - next {
                0 => {}
                1 => self.missing_bundles.push(next.to_string()),
                _ => self.missing_bundles.push(format!("{next}-{}", number - 1)),
            }
            next = number.saturating_add(1);
        }
        self.highest_bundle = self.bundles.keys().last().copied().unwrap_or(0);
    }
}

impl RestoreReport {
    /// Data that is known to be missing from the output.
    fn has_gaps(&self) -> bool {
        self.datasets.values().any(|dataset| {
            !dataset.not_decoded.is_empty()
                || !dataset.lost_objects.is_empty()
                || dataset
                    .archives
                    .values()
                    .any(|archive| !archive.missing_bundles.is_empty())
        })
    }
}

impl RestoreReport {
    fn conclusion(&self) -> &'static str {
        if !self.unknown_key_files.is_empty() {
            "The restore is incomplete: some files need a key that was not given. Restore again with every key."
        } else if self.has_gaps() {
            "Some data is missing. See the report."
        } else if !self.damaged_files.is_empty() {
            "No gap was found in the datasets above. The damaged files may be leftovers of failed uploads, but also newer bundles or a dataset that is not listed."
        } else {
            "No gap was found in the datasets above."
        }
    }
}

fn restore_command(options: &RestoreOptions) -> Result<()> {
    let mut keys = BTreeMap::new();
    loop {
        let prompt = if keys.is_empty() {
            "Key: "
        } else {
            "Another key, or Enter to start: "
        };
        let text = read_secret(prompt)?;
        if text.is_empty() {
            break;
        }
        let key = KeyText::parse(&text)?;
        keys.insert(
            fingerprint(&key),
            ArchiveMasterKey::from_bytes(*key.bytes()),
        );
    }
    ensure!(!keys.is_empty(), "no key was given");
    let report = restore(&options.files, &options.output, &keys)?;
    for (owner, dataset) in &report.datasets {
        println!(
            "{owner}: {} objects, {} bytes, {} lost, {} not decoded, {} names with versions",
            dataset.restored_objects,
            dataset.restored_bytes,
            dataset.lost_objects.len(),
            dataset.not_decoded.len(),
            dataset.names_with_versions.len(),
        );
        for archive in dataset.archives.values() {
            let missing = if archive.missing_bundles.is_empty() {
                "none".to_owned()
            } else {
                archive.missing_bundles.join(", ")
            };
            println!(
                "  bundles up to {}, missing: {missing}",
                archive.highest_bundle
            );
        }
    }
    println!(
        "{} damaged files, {} files with an unknown key, {} conflicts, {} other files",
        report.damaged_files.len(),
        report.unknown_key_files.len(),
        report.conflicts.len(),
        report.other_files.len(),
    );
    println!("{}", report.note);
    println!("Details: {}", options.output.join("REPORT.json").display());
    println!("{}", report.conclusion());
    ensure!(!report.datasets.is_empty(), "no bundle was restored");
    Ok(())
}

/// Restores every valid bundle. A bad file is reported and never stops the rest.
fn restore(
    files: &Path,
    output: &Path,
    keys: &BTreeMap<String, ArchiveMasterKey>,
) -> Result<RestoreReport> {
    fs::create_dir(output)
        .with_context(|| format!("create the new folder {}", output.display()))?;
    let mut report = RestoreReport {
        schema: "carrack-offsite-restore-report/v1",
        note: "Bundles newer than the highest bundle found cannot be known without Cloudflare.",
        ..RestoreReport::default()
    };
    let mut paths = Vec::new();
    find_files(files, &mut paths)?;
    paths.sort();
    for path in paths {
        let name = path
            .strip_prefix(files)
            .unwrap_or(&path)
            .display()
            .to_string();
        restore_file(&path, name, output, keys, &mut report)?;
    }
    // Left over if the last object was damaged.
    let _ = fs::remove_file(output.join(".partial"));
    for dataset in report.datasets.values_mut() {
        for archive in dataset.archives.values_mut() {
            archive.finish();
        }
        // Another bundle may still have had the object.
        let restored: BTreeSet<String> = dataset
            .written
            .keys()
            .map(|(name, sha256)| label(name, sha256))
            .collect();
        dataset
            .lost_objects
            .retain(|label| !restored.contains(label));
        dataset
            .not_decoded
            .retain(|label, _| !restored.contains(label));
    }
    let mut file = File::create_new(output.join("REPORT.json"))?;
    serde_json::to_writer_pretty(&mut file, &report)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(report)
}

/// How the report names one version of an object.
fn label(name: &str, sha256: &str) -> String {
    format!("{name} ({sha256})")
}

fn find_files(folder: &Path, found: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(folder).with_context(|| format!("read {}", folder.display()))? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            find_files(&entry.path(), found)?;
        } else if kind.is_file() {
            found.push(entry.path());
        }
    }
    Ok(())
}

fn restore_file(
    path: &Path,
    name: String,
    output: &Path,
    keys: &BTreeMap<String, ArchiveMasterKey>,
    report: &mut RestoreReport,
) -> Result<()> {
    let mut bytes = Vec::new();
    let read = File::open(path)
        .and_then(|file| file.take(MAX_BUNDLE_FILE_BYTES + 1).read_to_end(&mut bytes));
    if let Err(error) = read {
        report
            .damaged_files
            .insert(name, format!("not readable: {error}"));
        return Ok(());
    }
    // Files are recognised by content: Google may rename them on download.
    if !bytes.starts_with(b"CARRENC1") {
        if name.contains(".carrenc1") {
            report
                .damaged_files
                .insert(name, "not an encrypted bundle".to_owned());
        } else {
            report.other_files.push(name);
        }
        return Ok(());
    }
    if bytes.len() as u64 > MAX_BUNDLE_FILE_BYTES {
        report
            .damaged_files
            .insert(name, "too large for this program".to_owned());
        return Ok(());
    }
    let header = bytes
        .first_chunk::<CARRENC1_HEADER_BYTES_USIZE>()
        .and_then(|header| CarrencHeader::decode(header).ok());
    let Some(header) = header else {
        report
            .damaged_files
            .insert(name, "bad encryption header".to_owned());
        return Ok(());
    };
    let key_id = header.key_id_hex();
    let Some(key) = keys.get(&key_id) else {
        report.unknown_key_files.insert(name, key_id);
        return Ok(());
    };
    let plaintext = match decrypt_carrenc1_bytes(key, &bytes) {
        Ok((_, plaintext)) => plaintext,
        Err(error) => {
            report.damaged_files.insert(name, error.to_string());
            return Ok(());
        }
    };
    drop(bytes);
    let bundle = match BundleReader::parse(&plaintext) {
        Ok(bundle) => bundle,
        Err(error) => {
            report.damaged_files.insert(name, error.to_string());
            return Ok(());
        }
    };
    let manifest = bundle.manifest();
    let owner = match &manifest.stream_id {
        Some(stream) => format!("{}@{stream}", manifest.dataset_id),
        None => manifest.dataset_id.clone(),
    };
    let target = Target {
        output,
        owner: &owner,
    };
    let dataset = report.datasets.entry(owner.clone()).or_default();
    let mut bad = Vec::new();
    for (object, stored) in bundle.objects() {
        if let Err(error) = target.restore_object(dataset, object, stored)? {
            bad.push(format!("{}: {error}", object.name));
        }
    }
    if !bad.is_empty() {
        report.damaged_files.insert(name, bad.join("; "));
        return Ok(());
    }
    dataset.lost_objects.extend(
        manifest
            .objects
            .iter()
            .filter(|object| object.missing)
            .map(|object| label(&object.name, &object.sha256)),
    );
    let archive = dataset
        .archives
        .entry(manifest.archive_id.clone())
        .or_default();
    archive.replaced.extend(manifest.replaces);
    let sha256: [u8; 32] = Sha256::digest(&plaintext).into();
    if *archive.bundles.entry(manifest.sequence).or_insert(sha256) != sha256 {
        report
            .conflicts
            .push(format!("{name}: {owner}/{}", manifest.sequence));
    }
    Ok(())
}

/// Where the objects of one dataset or stream are written.
struct Target<'a> {
    output: &'a Path,
    owner: &'a str,
}

impl Target<'_> {
    fn path(&self, kind: &str, parts: &[&str]) -> PathBuf {
        let mut path = self.output.join(kind);
        path.push(self.owner);
        path.extend(parts);
        path
    }

    /// Writes one object unless the same version is already there. The inner
    /// error is a damaged object; the outer one stops the restore.
    fn restore_object(
        &self,
        dataset: &mut DatasetReport,
        object: &ManifestObject,
        stored: &[u8],
    ) -> Result<std::result::Result<(), String>> {
        let (name, sha256) = (object.name.as_str(), object.sha256.as_str());
        let id = (name.to_owned(), sha256.to_owned());
        if dataset.written.contains_key(&id) {
            return Ok(Ok(()));
        }
        // Nothing unverified ever gets a final name.
        let partial = self.output.join(".partial");
        let mut file = File::create(&partial)?;
        let unsupported = if object.slice.is_some() {
            Some("only a part of the object".to_owned())
        } else if object.encoding == IDENTITY || object.encoding == ZSTD {
            None
        } else {
            Some(format!("unknown encoding {}", object.encoding))
        };
        if let Some(reason) = unsupported {
            file.write_all(stored)?;
            file.sync_all()?;
            let (_, stored_sha256) = object.payload();
            let path = self.path("stored", &[sha256, stored_sha256]);
            if !exists(&path) {
                move_file(&partial, &path)?;
            }
            dataset.not_decoded.insert(label(name, sha256), reason);
            return Ok(Ok(()));
        }
        if let Err(error) = decode(object, stored, &mut file)? {
            return Ok(Err(error));
        }
        file.sync_all()?;

        let path = self.place(dataset, &partial, name, sha256)?;
        dataset.written.insert(id, path);
        dataset.restored_objects += 1;
        dataset.restored_bytes += object.bytes;
        Ok(Ok(()))
    }

    /// Moves a verified file to its name. From the second version of a name on,
    /// every version gets a folder named by its hash.
    fn place(
        &self,
        dataset: &mut DatasetReport,
        partial: &Path,
        name: &str,
        sha256: &str,
    ) -> Result<PathBuf> {
        let plain = self.path("files", &[name]);
        let first = dataset
            .written
            .range((name.to_owned(), String::new())..)
            .next()
            .filter(|((other, _), _)| other == name)
            .map(|((_, sha256), path)| (sha256.clone(), path.clone()));
        let wanted = if let Some((first_sha256, path)) = first {
            dataset.names_with_versions.insert(name.to_owned());
            if path == plain {
                let moved = self.path("versions", &[&first_sha256, name]);
                move_file(&path, &moved)?;
                dataset
                    .written
                    .insert((name.to_owned(), first_sha256), moved);
            }
            self.path("versions", &[sha256, name])
        } else {
            plain
        };
        if !exists(&wanted) && move_file(partial, &wanted).is_ok() {
            return Ok(wanted);
        }
        // For example a name that differs only in case, or one that is too long.
        let other = self.path("versions", &[sha256, &hex::encode(Sha256::digest(name))]);
        move_file(partial, &other)?;
        let shown = other.strip_prefix(self.output).unwrap_or(&other);
        dataset
            .renamed
            .insert(label(name, sha256), shown.display().to_string());
        Ok(other)
    }
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Moves a file inside the output folder. The caller checked the new name.
fn move_file(from: &Path, to: &Path) -> Result<()> {
    if let Some(folder) = to.parent() {
        fs::create_dir_all(folder).with_context(|| format!("create {}", folder.display()))?;
    }
    fs::rename(from, to).with_context(|| format!("write {}", to.display()))
}

/// Decodes a stored object into `file` and checks its original hash. The inner
/// error is a damaged object.
fn decode(
    object: &ManifestObject,
    stored: &[u8],
    file: &mut File,
) -> Result<std::result::Result<(), String>> {
    let mut reader: Box<dyn io::Read + '_> = if object.encoding == ZSTD {
        Box::new(zstd::Decoder::new(stored)?)
    } else {
        Box::new(stored)
    };
    let (mut hash, mut total) = (Sha256::new(), 0_u64);
    let mut buffer = vec![0_u8; 1024 * 1024];
    while total <= object.bytes {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) => return Ok(Err(error.to_string())),
        };
        hash.update(&buffer[..read]);
        file.write_all(&buffer[..read])?;
        total += read as u64;
    }
    if total != object.bytes || hex::encode(hash.finalize()) != object.sha256 {
        return Ok(Err("decoded content does not match its SHA-256".to_owned()));
    }
    Ok(Ok(()))
}

/// One row of the operator's object list.
#[derive(Clone, Debug, Deserialize)]
struct WantedObject {
    name: String,
    batch_task_id: String,
    sha256: String,
    bytes: u64,
}

#[derive(Deserialize)]
struct QueryResult {
    results: Vec<WantedObject>,
}

fn read_wanted(path: &Path) -> Result<Vec<WantedObject>> {
    let text = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let queries: Vec<QueryResult> =
        serde_json::from_slice(&text).context("the list is not `wrangler d1 execute --json`")?;
    let wanted: Vec<_> = queries
        .into_iter()
        .flat_map(|query| query.results)
        .collect();
    ensure!(!wanted.is_empty(), "the list is empty");
    for object in &wanted {
        let batch = &object.batch_task_id;
        ensure!(
            valid_object_name(&object.name)
                && valid_sha256(&object.sha256)
                && (1..=MAX_UPLOAD_BYTES).contains(&object.bytes)
                && !batch.is_empty()
                && !batch.starts_with('.')
                && !batch.contains(['/', '\0']),
            "the list has an invalid row: {}",
            object.name
        );
    }
    Ok(wanted)
}

/// A verified local object, compressed and ready to upload.
struct Prepared {
    key: String,
    sha256: String,
    body: Vec<u8>,
}

/// Finds a local file with the recorded hash. Returns the reason if none exists.
fn prepare(root: &Path, object: &WantedObject) -> Result<std::result::Result<Prepared, String>> {
    let batch = root.join(&object.batch_task_id);
    let attempts = match fs::read_dir(&batch) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Err("missing".to_owned()));
        }
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", batch.display()));
        }
    };
    let mut reason = "missing";
    for attempt in attempts {
        let attempt = attempt?;
        if !attempt
            .file_name()
            .to_string_lossy()
            .starts_with("attempt-")
        {
            continue;
        }
        let path = attempt.path().join(&object.name);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("open {}", path.display()));
            }
        };
        let mut plain = Vec::new();
        file.take(object.bytes + 1)
            .read_to_end(&mut plain)
            .with_context(|| format!("read {}", path.display()))?;
        if plain.len() as u64 != object.bytes
            || hex::encode(Sha256::digest(&plain)) != object.sha256
        {
            reason = "mismatch";
            continue;
        }
        let body = zstd::encode_all(plain.as_slice(), 3)?;
        ensure!(
            zstd::decode_all(body.as_slice())? == plain,
            "compression check failed for {}",
            path.display()
        );
        let sha256 = hex::encode(Sha256::digest(&body));
        return Ok(Ok(Prepared {
            key: backfill_object_key(&object.sha256, &sha256),
            sha256,
            body,
        }));
    }
    Ok(Err(reason.to_owned()))
}

async fn upload(options: &UploadOptions) -> Result<()> {
    let wanted = read_wanted(&options.objects)?;
    let target = if options.dry_run {
        None
    } else {
        let route = DirectR2Route {
            host: options.r2_host.clone(),
            address: options.r2_address,
            interface: options.interface.clone(),
            source: options.source,
        };
        let client =
            tokio::task::spawn_blocking(move || route.client(Duration::from_mins(5))).await??;
        let endpoint = Url::parse(&format!("https://{}", options.r2_host))?;
        Some((client, endpoint, s3::Credentials::from_env()?))
    };
    let (mut uploaded, mut present, mut bytes) = (0_u64, 0_u64, 0_u64);
    let mut failed = Vec::new();
    for (index, object) in wanted.iter().enumerate() {
        let (root, row) = (options.materializations.clone(), object.clone());
        let prepared = tokio::task::spawn_blocking(move || prepare(&root, &row)).await??;
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(reason) => {
                println!("{reason}: {}", object.name);
                failed.push(object.name.clone());
                continue;
            }
        };
        bytes += prepared.body.len() as u64;
        if let Some((client, endpoint, credentials)) = &target {
            let created = s3::put_object_if_absent(
                client,
                credentials,
                endpoint,
                "auto",
                &options.bucket,
                &prepared.key,
                prepared.body,
                &prepared.sha256,
            )
            .await
            .with_context(|| format!("upload {}", object.name))?;
            if created {
                uploaded += 1;
            } else {
                present += 1;
            }
        }
        if (index + 1) % 100 == 0 {
            eprintln!("{} of {} objects done", index + 1, wanted.len());
        }
    }
    println!(
        "{uploaded} uploaded, {present} already there, {} missing or different, {bytes} bytes compressed",
        failed.len()
    );
    if !failed.is_empty() {
        bail!(
            "{} objects were not found with the recorded hash",
            failed.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_backup_pack::encrypt_carrenc1_bytes;
    use carrack_offsite::{BUNDLE_SCHEMA, BundleBuilder, BundleManifest};

    fn key(byte: u8) -> ArchiveMasterKey {
        ArchiveMasterKey::from_bytes([byte; 32])
    }

    fn keys(values: &[u8]) -> BTreeMap<String, ArchiveMasterKey> {
        values
            .iter()
            .map(|byte| (key(*byte).key_id_hex(), key(*byte)))
            .collect()
    }

    const ARCHIVE: &str = "00112233445566778899aabbccddeeff";
    /// Encoding of an object that the operator confirmed as lost.
    const LOST: &str = "lost";

    /// One manifest entry. `None` stands for an object confirmed as lost.
    fn object(
        name: &str,
        encoding: &str,
        original: &str,
        stored: Option<Vec<u8>>,
    ) -> (ManifestObject, Option<Vec<u8>>) {
        let body = stored.as_deref().unwrap_or(original.as_bytes());
        let object = ManifestObject {
            name: name.to_owned(),
            sha256: hex::encode(Sha256::digest(original)),
            bytes: original.len() as u64,
            encoding: encoding.to_owned(),
            stored_sha256: hex::encode(Sha256::digest(body)),
            stored_bytes: body.len() as u64,
            discovered_at_ms: 1,
            source_at_ms: None,
            media_type: None,
            missing: stored.is_none(),
            slice: None,
        };
        (object, stored)
    }

    fn seal(
        key_byte: u8,
        sequence: u64,
        replaces: Option<u64>,
        contents: Vec<(ManifestObject, Option<Vec<u8>>)>,
    ) -> Vec<u8> {
        let (objects, bodies): (Vec<_>, Vec<_>) = contents.into_iter().unzip();
        let mut builder = BundleBuilder::new(BundleManifest {
            schema: BUNDLE_SCHEMA.to_owned(),
            archive_id: ARCHIVE.to_owned(),
            dataset_id: "data".to_owned(),
            stream_id: Some("s".to_owned()),
            sequence,
            replaces,
            objects,
        })
        .expect("builder");
        for body in bodies.into_iter().flatten() {
            builder
                .push(&body, Sha256::digest(&body).into())
                .expect("push");
        }
        encrypt_carrenc1_bytes(&key(key_byte), &builder.finish().expect("finish"))
            .expect("encrypt")
            .1
    }

    /// A bundle with objects given as name, encoding and original text.
    fn bundle(
        key_byte: u8,
        sequence: u64,
        replaces: Option<u64>,
        contents: &[(&str, &str, &str)],
    ) -> Vec<u8> {
        let contents = contents
            .iter()
            .map(|(name, encoding, text)| match *encoding {
                LOST => object(name, IDENTITY, text, None),
                ZSTD => {
                    let stored = zstd::encode_all(text.as_bytes(), 3).expect("zstd");
                    object(name, ZSTD, text, Some(stored))
                }
                other => object(name, other, text, Some(text.as_bytes().to_vec())),
            })
            .collect();
        seal(key_byte, sequence, replaces, contents)
    }

    /// A file from the first version of the format. It must stay restorable, and
    /// the writer must keep making the same bytes. Never replace it.
    #[test]
    fn the_first_encrypted_bundle_stays_readable_and_reproducible() {
        const GOLDEN: &[u8] = include_bytes!("../testdata/offsite-bundle-v1.carrenc1");
        // One uncompressed block, so the bytes do not depend on the zstd version.
        let frame = b"\x28\xb5\x2f\xfd\x20\x05\x29\x00\x00hello".to_vec();
        let written = seal(
            7,
            3,
            Some(2),
            vec![
                object("2026/12/a.txt", ZSTD, "hello", Some(frame)),
                object("empty", IDENTITY, "", Some(Vec::new())),
                object("gone", IDENTITY, "gone", None),
                object("ticks", "acme-tick/v1", "a", Some(b"encoded".to_vec())),
            ],
        );
        assert!(written == GOLDEN, "the writer changed");
        let temporary = tempfile::tempdir().expect("tempdir");
        let files = temporary.path().join("files");
        fs::create_dir(&files).expect("folder");
        fs::write(files.join("bundle"), GOLDEN).expect("write");
        let output = temporary.path().join("out");
        let report = restore(&files, &output, &keys(&[7])).expect("restore");
        let dataset = &report.datasets["data@s"];
        assert_eq!(dataset.restored_objects, 2);
        assert_eq!(dataset.lost_objects.len(), 1);
        assert_eq!(dataset.not_decoded.len(), 1);
        assert_eq!(dataset.archives[ARCHIVE].missing_bundles, ["1"]);
        let restored = fs::read(output.join("files/data@s/2026/12/a.txt")).expect("object");
        assert_eq!(restored, b"hello");
    }

    #[test]
    fn restore_reports_gaps_damage_unknown_keys_and_conflicts() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let files = temporary.path().join("files");
        fs::create_dir_all(files.join("part-2")).expect("folder");
        let write = |name: &str, bytes: &[u8]| fs::write(files.join(name), bytes).expect("write");
        // Two keys, a gap at 2, a damaged first attempt that sorts before the
        // valid one, and a file renamed by the browser.
        let first = bundle(1, 1, None, &[("a", ZSTD, "alpha"), ("b", ZSTD, "beta")]);
        let mut damaged = first.clone();
        *damaged.last_mut().expect("byte") ^= 1;
        write("s-1-a1.tar.carrenc1", &damaged);
        write("s-1-a2.tar.carrenc1", &first);
        let third = [("c", ZSTD, "gamma"), ("d", LOST, "gone")];
        write("part-2/download (3)", &bundle(2, 3, None, &third));
        let unknown = bundle(9, 4, None, &[("e", ZSTD, "epsilon")]);
        write("s-4-a1.tar.carrenc1", &unknown);
        write("s-5-a1.tar.carrenc1", &first[..40]);
        write("s-6-a1.tar.carrenc1", b"<html>quota exceeded</html>");
        write("z.carrenc1", &bundle(1, 1, None, &[("f", ZSTD, "other")]));
        write("notes.txt", b"hello");
        let output = temporary.path().join("out");
        let report = restore(&files, &output, &keys(&[1, 2])).expect("restore");
        let dataset = &report.datasets["data@s"];
        let archive = &dataset.archives[ARCHIVE];
        assert_eq!(
            (dataset.restored_objects, archive.highest_bundle),
            (4, 3),
            "{report:?}"
        );
        assert_eq!(archive.missing_bundles, ["2"]);
        let gone = hex::encode(Sha256::digest("gone"));
        assert_eq!(dataset.lost_objects, BTreeSet::from([label("d", &gone)]));
        assert_eq!(
            report.damaged_files.keys().collect::<Vec<_>>(),
            [
                "s-1-a1.tar.carrenc1",
                "s-5-a1.tar.carrenc1",
                "s-6-a1.tar.carrenc1"
            ]
        );
        assert_eq!(
            report.unknown_key_files["s-4-a1.tar.carrenc1"],
            key(9).key_id_hex()
        );
        // Both contents of number 1 are kept.
        assert_eq!(report.conflicts, ["z.carrenc1: data@s/1"]);
        assert_eq!(report.other_files, ["notes.txt"]);
        assert!(report.has_gaps());
        for (name, text) in [
            ("a", "alpha"),
            ("b", "beta"),
            ("c", "gamma"),
            ("f", "other"),
        ] {
            let path = output.join("files/data@s").join(name);
            assert_eq!(fs::read_to_string(path).expect("object"), text);
        }
        // A damaged leftover next to a valid copy is not a gap.
        for name in ["part-2/download (3)", "z.carrenc1"] {
            fs::remove_file(files.join(name)).expect("remove");
        }
        let report = restore(&files, &temporary.path().join("out-2"), &keys(&[1])).expect("again");
        assert!(!report.has_gaps() && !report.damaged_files.is_empty());
        // A file with an unknown key may belong to a dataset that is not listed.
        assert!(report.conclusion().contains("incomplete"));
        // An existing output folder is never written to.
        assert!(restore(&files, &output, &keys(&[1])).is_err());
    }

    #[test]
    fn restore_keeps_versions_nested_names_and_unknown_encodings() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let files = temporary.path().join("files");
        fs::create_dir(&files).expect("folder");
        let long = "n".repeat(300);
        let first = [
            ("2026/12/a.json", ZSTD, "one"),
            ("empty", IDENTITY, ""),
            ("plain.bin", IDENTITY, "bytes"),
            ("ticks", "acme-tick/v1", "encoded"),
            ("same", LOST, "kept"),
            (long.as_str(), IDENTITY, "long"),
        ];
        // Bundle 4 takes over the retired bundle 2. `2026` is also a folder.
        let fourth = [
            ("2026/12/a.json", ZSTD, "two"),
            ("2026", IDENTITY, "file"),
            ("same", ZSTD, "kept"),
        ];
        let sixth = [("2026/12/a.json", IDENTITY, "three")];
        fs::write(files.join("1"), bundle(1, 1, None, &first)).expect("write");
        fs::write(files.join("2"), bundle(1, 4, Some(2), &fourth)).expect("write");
        fs::write(files.join("3"), bundle(1, 9, None, &sixth)).expect("write");
        let output = temporary.path().join("out");
        let report = restore(&files, &output, &keys(&[1])).expect("restore");
        let dataset = &report.datasets["data@s"];
        assert_eq!(dataset.archives[ARCHIVE].missing_bundles, ["3", "5-8"]);
        assert!(dataset.lost_objects.is_empty());
        assert_eq!(dataset.restored_objects, 8, "{report:?}");
        let read = |path: &Path| fs::read_to_string(path).expect("object");
        let plain = output.join("files/data@s");
        assert_eq!(read(&plain.join("plain.bin")), "bytes");
        assert_eq!(read(&plain.join("empty")), "");
        assert_eq!(read(&plain.join("same")), "kept");
        // No version is preferred over another.
        assert!(!exists(&plain.join("2026/12/a.json")));
        let hash = |text: &str| hex::encode(Sha256::digest(text));
        for text in ["one", "two", "three"] {
            let path = output.join("versions/data@s").join(hash(text));
            assert_eq!(read(&path.join("2026/12/a.json")), text);
        }
        assert_eq!(
            dataset.names_with_versions,
            BTreeSet::from(["2026/12/a.json".to_owned()])
        );
        // Names that do not work here are kept under another one.
        assert_eq!(dataset.renamed.len(), 2);
        for (name, text) in [(long.as_str(), "long"), ("2026", "file")] {
            let place = &dataset.renamed[&label(name, &hash(text))];
            assert_eq!(read(&output.join(place)), text);
        }
        // An unknown encoding is stored, reported and not called restored.
        let encoded = hash("encoded");
        assert_eq!(
            dataset.not_decoded[&label("ticks", &encoded)],
            "unknown encoding acme-tick/v1"
        );
        let stored = output.join("stored/data@s").join(&encoded).join(&encoded);
        assert_eq!(read(&stored), "encoded");
        assert!(report.has_gaps());
        assert!(!exists(&output.join(".partial")));
    }

    #[test]
    fn backfill_accepts_only_the_recorded_bytes() {
        let root = tempfile::tempdir().expect("tempdir");
        let object = WantedObject {
            name: "a.jsonl".to_owned(),
            batch_task_id: "task-1".to_owned(),
            sha256: hex::encode(Sha256::digest("alpha")),
            bytes: 5,
        };
        let reason = |object: &WantedObject| prepare(root.path(), object).expect("read").err();
        assert_eq!(reason(&object).as_deref(), Some("missing"));
        let attempt = |name: &str, text: &str| {
            let folder = root.path().join("task-1").join(name);
            fs::create_dir_all(&folder).expect("folder");
            fs::write(folder.join("a.jsonl"), text).expect("write");
        };
        attempt("attempt-1", "alphX");
        assert_eq!(reason(&object).as_deref(), Some("mismatch"));
        attempt("attempt-2", "alpha");
        let prepared = prepare(root.path(), &object).expect("read").expect("found");
        assert_eq!(zstd::decode_all(&*prepared.body).expect("zstd"), b"alpha");
        assert_eq!(
            carrack_offsite::parse_backfill_object_key(&prepared.key),
            Some((object.sha256.as_str(), prepared.sha256.as_str()))
        );
        // A repeated run produces the same object key.
        let again = prepare(root.path(), &object).expect("read").expect("found");
        assert_eq!(again.key, prepared.key);
    }

    #[test]
    fn the_object_list_is_validated() {
        let root = tempfile::tempdir().expect("tempdir");
        let path = root.path().join("list.json");
        let row = |batch: &str, name: &str| {
            format!(
                r#"[{{"results":[{{"name":"{name}","batch_task_id":"{batch}",
                    "sha256":"{}","bytes":5}}],"success":true}}]"#,
                "a".repeat(64)
            )
        };
        fs::write(&path, row("task-1", "a.jsonl")).expect("write");
        assert_eq!(read_wanted(&path).expect("list").len(), 1);
        for text in [
            row("..", "a"),
            row("a/b", "a"),
            row("a", "../b"),
            "[]".into(),
        ] {
            fs::write(&path, text).expect("write");
            assert!(read_wanted(&path).is_err());
        }
    }
}
