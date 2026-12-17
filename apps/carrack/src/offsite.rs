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
    BundleReader, KeyText, ManifestSegment, backfill_object_key, valid_segment_name, valid_sha256,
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

/// Largest bundle file that is read into memory. Bundles hold at most 32 MiB.
const MAX_BUNDLE_FILE_BYTES: u64 = 40 * 1024 * 1024;
/// Largest decoded segment accepted from a manifest.
const MAX_SEGMENT_BYTES: u64 = 1024 * 1024 * 1024;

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
    /// Upload segments that are no longer in the raw bucket. Runs on Hawk.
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
    /// New folder for the restored segments and `REPORT.json`.
    output: PathBuf,
}

#[derive(Debug, Args)]
pub(super) struct UploadOptions {
    /// JSON list of segments, as written by `wrangler d1 execute --json`.
    #[arg(long)]
    segments: PathBuf,
    /// Folder that holds `<batch_task_id>/attempt-*/<segment_name>`.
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
    println!("\nOFFSITE_GOOGLE_FOLDER_ID: {folder}");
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
    streams: BTreeMap<String, StreamReport>,
    /// Files that are bundles but did not decrypt or did not match their hashes.
    damaged_files: BTreeMap<String, String>,
    /// Files encrypted with a key that was not given, with its fingerprint.
    unknown_key_files: BTreeMap<String, String>,
    /// Files that are not bundles.
    other_files: Vec<String>,
    /// Valid files whose content disagrees with another valid file.
    conflicts: Vec<String>,
    note: &'static str,
}

#[derive(Debug, Default, Serialize)]
struct StreamReport {
    restored_segments: u64,
    restored_bytes: u64,
    /// Highest bundle number that was restored.
    highest_bundle: u64,
    /// Bundle numbers below the highest one without a valid file.
    missing_bundles: Vec<u64>,
    /// Segments the operator had confirmed as lost.
    lost_segments: BTreeSet<String>,
    #[serde(skip)]
    bundles: BTreeSet<u64>,
    /// Segment name to uncompressed SHA-256.
    #[serde(skip)]
    written: BTreeMap<String, String>,
}

impl RestoreReport {
    /// Data that is known to be missing from the output.
    fn has_gaps(&self) -> bool {
        !self.conflicts.is_empty()
            || self.streams.values().any(|stream| {
                !stream.missing_bundles.is_empty() || !stream.lost_segments.is_empty()
            })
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
    for (stream, state) in &report.streams {
        println!(
            "{stream}: {} segments, {} bytes, bundles up to {}, {} bundles missing, {} segments lost",
            state.restored_segments,
            state.restored_bytes,
            state.highest_bundle,
            state.missing_bundles.len(),
            state.lost_segments.len(),
        );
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
    if report.has_gaps() {
        println!("Some data is missing. See the report.");
    } else if !report.damaged_files.is_empty() || !report.unknown_key_files.is_empty() {
        println!(
            "No gap was found. The unusable files are leftovers of failed uploads, or bundles newer than the highest number."
        );
    }
    ensure!(
        report
            .streams
            .values()
            .any(|stream| stream.restored_segments > 0 || !stream.bundles.is_empty()),
        "no bundle was restored"
    );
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
    for stream in report.streams.values_mut() {
        stream.highest_bundle = stream.bundles.last().copied().unwrap_or(0);
        stream.missing_bundles = (1..stream.highest_bundle)
            .filter(|sequence| !stream.bundles.contains(sequence))
            .collect();
        // Another copy of the bundle may still have had the segment.
        let StreamReport {
            lost_segments,
            written,
            ..
        } = stream;
        lost_segments.retain(|name| !written.contains_key(name));
    }
    let mut file = File::create_new(output.join("REPORT.json"))?;
    serde_json::to_writer_pretty(&mut file, &report)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(report)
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
    let folder = output.join(&manifest.stream_id);
    fs::create_dir_all(&folder)?;
    let stream = report
        .streams
        .entry(manifest.stream_id.clone())
        .or_default();
    let mut bad = Vec::new();
    let mut conflict = false;
    for (segment, stored) in bundle.segments() {
        match stream.written.get(&segment.segment_name) {
            Some(sha256) if *sha256 == segment.uncompressed_sha256 => continue,
            Some(_) => {
                conflict = true;
                report
                    .conflicts
                    .push(format!("{name}: {}", segment.segment_name));
                continue;
            }
            None => {}
        }
        match decode(segment, stored) {
            Ok(decoded) => {
                write_new(&folder.join(&segment.segment_name), &decoded)?;
                stream.restored_segments += 1;
                stream.restored_bytes += decoded.len() as u64;
                stream.written.insert(
                    segment.segment_name.clone(),
                    segment.uncompressed_sha256.clone(),
                );
            }
            Err(error) => bad.push(format!("{}: {error}", segment.segment_name)),
        }
    }
    if !bad.is_empty() {
        report.damaged_files.insert(name, bad.join("; "));
    } else if !conflict {
        stream.bundles.insert(manifest.sequence);
        stream.lost_segments.extend(
            manifest
                .segments
                .iter()
                .filter(|segment| segment.missing)
                .map(|segment| segment.segment_name.clone()),
        );
    }
    Ok(())
}

/// Decompresses a stored segment and checks its original hash.
fn decode(segment: &ManifestSegment, stored: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        segment.uncompressed_bytes <= MAX_SEGMENT_BYTES,
        "unreasonable segment size"
    );
    let decoded = if segment.compressed() {
        let mut decoded = Vec::with_capacity(usize::try_from(segment.uncompressed_bytes)?);
        zstd::Decoder::new(stored)?
            .take(segment.uncompressed_bytes + 1)
            .read_to_end(&mut decoded)?;
        decoded
    } else {
        stored.to_vec()
    };
    ensure!(
        decoded.len() as u64 == segment.uncompressed_bytes
            && hex::encode(Sha256::digest(&decoded)) == segment.uncompressed_sha256,
        "decoded content does not match its SHA-256"
    );
    Ok(decoded)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create_new(path).with_context(|| format!("create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// One row of the operator's segment list.
#[derive(Clone, Debug, Deserialize)]
struct WantedSegment {
    segment_name: String,
    batch_task_id: String,
    uncompressed_sha256: String,
    uncompressed_bytes: u64,
}

#[derive(Deserialize)]
struct QueryResult {
    results: Vec<WantedSegment>,
}

fn read_wanted(path: &Path) -> Result<Vec<WantedSegment>> {
    let text = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let queries: Vec<QueryResult> =
        serde_json::from_slice(&text).context("the list is not `wrangler d1 execute --json`")?;
    let wanted: Vec<_> = queries
        .into_iter()
        .flat_map(|query| query.results)
        .collect();
    ensure!(!wanted.is_empty(), "the list is empty");
    for segment in &wanted {
        let batch = &segment.batch_task_id;
        ensure!(
            valid_segment_name(&segment.segment_name)
                && valid_sha256(&segment.uncompressed_sha256)
                && (1..=MAX_SEGMENT_BYTES).contains(&segment.uncompressed_bytes)
                && !batch.is_empty()
                && !batch.starts_with('.')
                && !batch.contains(['/', '\0']),
            "the list has an invalid row: {}",
            segment.segment_name
        );
    }
    Ok(wanted)
}

/// A verified local segment, compressed and ready to upload.
struct Prepared {
    key: String,
    sha256: String,
    body: Vec<u8>,
}

/// Finds a local file with the recorded hash. Returns the reason if none exists.
fn prepare(root: &Path, segment: &WantedSegment) -> Result<std::result::Result<Prepared, String>> {
    let batch = root.join(&segment.batch_task_id);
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
        let path = attempt.path().join(&segment.segment_name);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("open {}", path.display()));
            }
        };
        let mut plain = Vec::new();
        file.take(segment.uncompressed_bytes + 1)
            .read_to_end(&mut plain)
            .with_context(|| format!("read {}", path.display()))?;
        if plain.len() as u64 != segment.uncompressed_bytes
            || hex::encode(Sha256::digest(&plain)) != segment.uncompressed_sha256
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
            key: backfill_object_key(&segment.uncompressed_sha256, &sha256),
            sha256,
            body,
        }));
    }
    Ok(Err(reason.to_owned()))
}

async fn upload(options: &UploadOptions) -> Result<()> {
    let wanted = read_wanted(&options.segments)?;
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
    for (index, segment) in wanted.iter().enumerate() {
        let (root, row) = (options.materializations.clone(), segment.clone());
        let prepared = tokio::task::spawn_blocking(move || prepare(&root, &row)).await??;
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(reason) => {
                println!("{reason}: {}", segment.segment_name);
                failed.push(segment.segment_name.clone());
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
            .with_context(|| format!("upload {}", segment.segment_name))?;
            if created {
                uploaded += 1;
            } else {
                present += 1;
            }
        }
        if (index + 1) % 100 == 0 {
            eprintln!("{} of {} segments done", index + 1, wanted.len());
        }
    }
    println!(
        "{uploaded} uploaded, {present} already there, {} missing or different, {bytes} bytes compressed",
        failed.len()
    );
    if !failed.is_empty() {
        bail!(
            "{} segments were not found with the recorded hash",
            failed.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_backup_pack::encrypt_carrenc1_bytes;
    use carrack_offsite::{BundleBuilder, BundleManifest};

    const STREAM: &str = "stream-a";

    fn key(byte: u8) -> ArchiveMasterKey {
        ArchiveMasterKey::from_bytes([byte; 32])
    }

    fn keys(values: &[u8]) -> BTreeMap<String, ArchiveMasterKey> {
        values
            .iter()
            .map(|byte| (key(*byte).key_id_hex(), key(*byte)))
            .collect()
    }

    fn bundle(key_byte: u8, sequence: u64, contents: &[(&str, Option<&str>)]) -> Vec<u8> {
        let bodies: Vec<_> = contents
            .iter()
            .map(|(_, text)| zstd::encode_all(text.unwrap_or("gone").as_bytes(), 3).expect("zstd"))
            .collect();
        let segments = contents
            .iter()
            .zip(&bodies)
            .map(|((name, text), body)| ManifestSegment {
                receipt_key: format!("receipts/{name}"),
                segment_name: (*name).to_owned(),
                uncompressed_sha256: hex::encode(Sha256::digest(text.unwrap_or("gone"))),
                uncompressed_bytes: text.unwrap_or("gone").len() as u64,
                stored_sha256: hex::encode(Sha256::digest(body)),
                stored_bytes: body.len() as u64,
                missing: text.is_none(),
            })
            .collect();
        let manifest = BundleManifest::new(STREAM.to_owned(), sequence, segments);
        let mut builder = BundleBuilder::new(manifest).expect("builder");
        for ((_, text), body) in contents.iter().zip(&bodies) {
            if text.is_some() {
                builder
                    .push(body, Sha256::digest(body).into())
                    .expect("push");
            }
        }
        encrypt_carrenc1_bytes(&key(key_byte), &builder.finish().expect("finish"))
            .expect("encrypt")
            .1
    }

    #[test]
    fn restore_reports_gaps_damage_unknown_keys_and_conflicts() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let files = temporary.path().join("files");
        fs::create_dir_all(files.join("part-2")).expect("folder");
        let write = |name: &str, bytes: &[u8]| fs::write(files.join(name), bytes).expect("write");
        // Two keys, a gap at 2, a damaged first attempt that sorts before the
        // valid one, and a file renamed by the browser.
        let first = bundle(1, 1, &[("a", Some("alpha")), ("b", Some("beta"))]);
        let mut damaged = first.clone();
        *damaged.last_mut().expect("byte") ^= 1;
        write("s-1-a1.tar.carrenc1", &damaged);
        write("s-1-a2.tar.carrenc1", &first);
        write(
            "part-2/download (3)",
            &bundle(2, 3, &[("c", Some("gamma")), ("d", None)]),
        );
        write(
            "s-4-a1.tar.carrenc1",
            &bundle(9, 4, &[("e", Some("epsilon"))]),
        );
        write("s-5-a1.tar.carrenc1", &first[..40]);
        write("s-6-a1.tar.carrenc1", b"<html>quota exceeded</html>");
        write("z.carrenc1", &bundle(1, 1, &[("a", Some("other"))]));
        write("notes.txt", b"hello");
        let output = temporary.path().join("out");
        let report = restore(&files, &output, &keys(&[1, 2])).expect("restore");
        let stream = &report.streams[STREAM];
        assert_eq!(
            (stream.restored_segments, stream.highest_bundle),
            (3, 3),
            "{report:?}"
        );
        assert_eq!(stream.missing_bundles, [2]);
        assert_eq!(stream.lost_segments, BTreeSet::from(["d".to_owned()]));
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
        assert_eq!(report.conflicts, ["z.carrenc1: a"]);
        assert_eq!(report.other_files, ["notes.txt"]);
        assert!(report.has_gaps());
        for (name, text) in [("a", "alpha"), ("b", "beta"), ("c", "gamma")] {
            let restored = fs::read_to_string(output.join(STREAM).join(name)).expect("segment");
            assert_eq!(restored, text);
        }
        // A damaged leftover next to a valid copy is not a gap.
        for name in ["part-2/download (3)", "z.carrenc1"] {
            fs::remove_file(files.join(name)).expect("remove");
        }
        let report = restore(&files, &temporary.path().join("out-2"), &keys(&[1])).expect("again");
        assert!(!report.has_gaps() && !report.damaged_files.is_empty());
        // An existing output folder is never written to.
        assert!(restore(&files, &output, &keys(&[1])).is_err());
    }

    #[test]
    fn backfill_accepts_only_the_recorded_bytes() {
        let root = tempfile::tempdir().expect("tempdir");
        let segment = WantedSegment {
            segment_name: "a.jsonl".to_owned(),
            batch_task_id: "task-1".to_owned(),
            uncompressed_sha256: hex::encode(Sha256::digest("alpha")),
            uncompressed_bytes: 5,
        };
        let reason = |segment: &WantedSegment| prepare(root.path(), segment).expect("read").err();
        assert_eq!(reason(&segment).as_deref(), Some("missing"));
        let attempt = |name: &str, text: &str| {
            let folder = root.path().join("task-1").join(name);
            fs::create_dir_all(&folder).expect("folder");
            fs::write(folder.join("a.jsonl"), text).expect("write");
        };
        attempt("attempt-1", "alphX");
        assert_eq!(reason(&segment).as_deref(), Some("mismatch"));
        attempt("attempt-2", "alpha");
        let prepared = prepare(root.path(), &segment)
            .expect("read")
            .expect("found");
        assert_eq!(zstd::decode_all(&*prepared.body).expect("zstd"), b"alpha");
        assert_eq!(
            carrack_offsite::parse_backfill_object_key(&prepared.key),
            Some((
                segment.uncompressed_sha256.as_str(),
                prepared.sha256.as_str()
            ))
        );
        // A repeated run produces the same object key.
        let again = prepare(root.path(), &segment)
            .expect("read")
            .expect("found");
        assert_eq!(again.key, prepared.key);
    }

    #[test]
    fn the_segment_list_is_validated() {
        let root = tempfile::tempdir().expect("tempdir");
        let path = root.path().join("list.json");
        let row = |batch: &str, name: &str| {
            format!(
                r#"[{{"results":[{{"segment_name":"{name}","batch_task_id":"{batch}",
                    "uncompressed_sha256":"{}","uncompressed_bytes":5}}],"success":true}}]"#,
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
