//! Zero-D1 incremental shadow discovery. Trusted custody supplies the head
//! and independent signer pins before Google can supply any evidence.
//! P2-08/P2-11 wire these finite interfaces, not an automatic latest-file
//! restore command.

#![allow(
    dead_code,
    reason = "P2-08/P2-11 wire explicit offline discovery and assigned custody work"
)]

use std::{fs, path::Path, time::Duration};

use anyhow::{Context as _, Result, ensure};
use carrack_backup_pack::{
    KeyringExportBundle,
    recovery_v2::{
        KeyringAnchor, canonical_sha256, parse_canonical_json, sha256_bytes,
        shadow::{
            AnchorPin, AnchoredChain, CustodyPin, MAX_MARKER_CIPHER_BYTES, ObjectLocator,
            RecoveryHistory, RecoveryScope, RetainedMarker, SignedCustodyReceipt,
            SignedDisasterSelection, SignedHeadAnchor, VerifiedMetadata, VerifiedWindow,
            validate_custody_pins,
        },
    },
};
use carrack_cf_data_plane::sink_byte_movers::shadow::{
    AuthenticatedMarker, CompleteListing, ListingScan, authenticate_history_marker,
    verify_listed_chain,
};
use reqwest::header::{ACCEPT_ENCODING, AUTHORIZATION, HeaderValue};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{v2_generation::read_bytes, v2_pack::MIB};

const MAX_TRUST_BYTES: u64 = 64 * 1024;
const MAX_RECOVERY_TRUST_BYTES: u64 = 8 * MIB;
const MAX_CUSTODY_METADATA_BYTES: u64 = 256 * MIB;
const MAX_LIST_PAGE_BYTES: u64 = MIB;

/// Pins supplied OUTSIDE the remote sink: scope, complete historical-key
/// escrow, two independent domain signers, and optional operator DR key.
/// Neither a decrypted marker nor Google metadata may select these pins.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryTrust {
    pub(crate) history: RecoveryHistory,
    pub(crate) keyring_anchor: KeyringAnchor,
    pub(crate) custody_pins: [CustodyPin; 2],
    pub(crate) disaster_operator_key: Option<String>,
}

impl RecoveryTrust {
    pub(crate) fn validate(&self) -> Result<()> {
        self.history.validate()?;
        self.keyring_anchor.validate()?;
        let key = self.archive_key();
        validate_custody_pins(&self.custody_pins, key)?;
        ensure!(
            self.keyring_anchor.archive_id == self.history.enrollment.archive_id
                && self.keyring_anchor.key_ids.len() <= 256,
            "independent shadow keyring archive/key-set mismatch"
        );
        if let Some(operator) = self.disaster_operator_key.as_deref() {
            carrack_backup_pack::recovery_v2::checkpoint_signer_key_id(operator)?;
            ensure!(
                operator != key && self.custody_pins.iter().all(|p| p.signer != operator),
                "disaster selection operator must use a separate pinned key"
            );
        }
        Ok(())
    }

    pub(crate) fn archive_key(&self) -> &str {
        &self.keyring_anchor.ed25519_verify_public_key_b64
    }

    /// Load the separate independently pinned (not Google-provided) trust
    /// document, before reading signatures or key material from custody.
    pub(crate) fn load(path: &Path, expected_sha256: &str) -> Result<Self> {
        let bytes = read_bytes(path, MAX_RECOVERY_TRUST_BYTES)?;
        ensure!(
            sha256_bytes(&bytes) == expected_sha256,
            "shadow recovery trust digest mismatch"
        );
        let trust: Self = parse_canonical_json(&bytes)?;
        trust.validate()?;
        Ok(trust)
    }

    /// Validate the exact independently escrowed key export, including all
    /// historical key identities. No signing seed is needed for recovery.
    pub(crate) fn read_keyring(&self, path: &Path) -> Result<KeyringExportBundle> {
        self.validate()?;
        let bytes = Zeroizing::new(read_bytes(path, 2 * MIB)?);
        let verified = KeyringExportBundle::parse_and_verify_for_archive(
            &bytes,
            &self.history.enrollment.archive_id,
            self.archive_key(),
        )
        .map_err(|_| anyhow::anyhow!("invalid offline shadow key export"))?;
        ensure!(
            verified.export_bundle_sha256 == self.keyring_anchor.export_sha256_hex
                && verified.key_id_set_digest == self.keyring_anchor.key_id_set_digest,
            "offline shadow key export is not the pinned escrow"
        );
        Ok(verified.bundle)
    }
}

/// Complete signed metadata bundle from offline custody, never from the
/// provider listing. Each receipt binds the same signed anchor AND retained
/// signed metadata digest. The two trusted latest pins are separate inputs.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CustodyBundle {
    pub(crate) anchor: SignedHeadAnchor,
    /// In the independently enrolled domain order.
    pub(crate) receipts: [SignedCustodyReceipt; 2],
    /// Original signed marker bytes, ordered from genesis.
    pub(crate) retained: Vec<RetainedMarker>,
}

impl CustodyBundle {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        Ok(parse_canonical_json(&read_bytes(
            path,
            MAX_CUSTODY_METADATA_BYTES,
        )?)?)
    }

    fn verify(self, trust: &RecoveryTrust, heads: &[AnchorPin; 2]) -> Result<AnchoredChain> {
        trust.validate()?;
        let metadata =
            VerifiedMetadata::verify(self.retained, &trust.history, trust.archive_key())?;
        ensure!(
            metadata.windows().iter().all(|w| w
                .documents()
                .checkpoint
                .checkpoint
                .key_ids
                .iter()
                .all(|id| trust.keyring_anchor.key_ids.contains(id))),
            "offline escrow does not cover every historical checkpoint key"
        );
        Ok(AnchoredChain::verify(
            metadata,
            self.anchor,
            self.receipts,
            &trust.custody_pins,
            heads,
        )?)
    }
}

/// An independently retrieved current head pin from EACH domain. This is
/// separate from the signed anchor bytes being presented for verification.
/// The normal discovery path cannot accept a frozen drill-only expectation.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LatestCustodyHeads {
    pub(crate) domains: [String; 2],
    pub(crate) pins: [AnchorPin; 2],
}

impl LatestCustodyHeads {
    /// Pin the independently obtained latest heads record itself. It must
    /// be obtained from both trusted offline append logs, not derived from
    /// the recovery bundle or a remote listing.
    pub(crate) fn load(path: &Path, expected_sha256: &str) -> Result<Self> {
        let bytes = read_bytes(path, MAX_TRUST_BYTES)?;
        ensure!(
            sha256_bytes(&bytes) == expected_sha256,
            "independent current custody heads digest mismatch"
        );
        Ok(parse_canonical_json(&bytes)?)
    }

    fn verify(self, trust: &RecoveryTrust, custody: CustodyBundle) -> Result<AnchoredChain> {
        ensure!(
            self.domains
                .iter()
                .zip(&trust.custody_pins)
                .all(|(d, p)| d == &p.domain),
            "independent current custody domains do not match enrollment"
        );
        custody.verify(trust, &self.pins)
    }
}

/// Qualification verifies a separately pinned previously sealed batch
/// snapshot. It makes NO latest-head claim and cannot advance the normal
/// discovery head. Later listed markers are never evidence for this batch.
pub(crate) fn verify_drill_snapshot(
    trust: &RecoveryTrust,
    custody: CustodyBundle,
    batch_anchor: &AnchorPin,
) -> Result<AnchoredChain> {
    custody.verify(trust, &[batch_anchor.clone(), batch_anchor.clone()])
}

/// Selected, whole-metadata-chain authenticated normal recovery. Even an
/// explicit disaster selection must pass complete listing and fork checks.
/// Payloads are resolved as of the selected commit.
pub(crate) struct SelectedChain {
    chain: AnchoredChain,
    verified: VerifiedMetadata,
    active_indices: Vec<usize>,
}

impl SelectedChain {
    pub(crate) fn anchored(&self) -> &AnchoredChain {
        &self.chain
    }
    pub(crate) fn windows(&self) -> Vec<&VerifiedWindow> {
        self.active_indices
            .iter()
            .map(|&index| &self.verified.windows()[index])
            .collect()
    }
}

fn finish_discovery(
    trust: &RecoveryTrust,
    chain: AnchoredChain,
    listing: &CompleteListing,
    markers: &[AuthenticatedMarker],
    selection: Option<&SignedDisasterSelection>,
) -> Result<SelectedChain> {
    let verified = verify_listed_chain(&chain, listing, markers)?;
    ensure!(
        verified.windows().iter().all(|w| w
            .documents()
            .checkpoint
            .checkpoint
            .key_ids
            .iter()
            .all(|id| trust.keyring_anchor.key_ids.contains(id))),
        "discovered extension lacks pinned historical keys"
    );
    let count = match selection {
        None => {
            ensure!(
                verified.windows().len() == chain.metadata().windows().len(),
                "authenticated listed shadow commit beyond anchor"
            );
            chain.anchor().anchor.head.generation_seq
        }
        Some(selection) => selection.verify_extended(
            &chain,
            &verified,
            trust
                .disaster_operator_key
                .as_deref()
                .context("no independently pinned disaster operator")?,
        )?,
    };
    let active_indices = verified.active_window_indices(count)?;
    for &index in &active_indices {
        let window = &verified.windows()[index];
        let sink = &window.retained().signed.marker.authority.sink;
        for entry in &window.documents().manifest.entries {
            ensure!(
                listing.contains_exact(&ObjectLocator::from_entry(entry, sink)),
                "selected shadow window is missing an exact D/R revision"
            );
        }
    }
    Ok(SelectedChain {
        chain,
        verified,
        active_indices,
    })
}

/// Normal Zero-D1 discovery from a bounded complete provider listing and
/// exact revision ciphertext reader (e.g. a locally supplied immutable
/// listing and revision export). Never choose a commit by its filename.
pub(crate) fn discover(
    trust: &RecoveryTrust,
    heads: LatestCustodyHeads,
    custody: CustodyBundle,
    keys: &KeyringExportBundle,
    listing: &CompleteListing,
    mut read_marker: impl FnMut(&ObjectLocator) -> Result<Vec<u8>>,
    selection: Option<&SignedDisasterSelection>,
) -> Result<SelectedChain> {
    let chain = heads.verify(trust, custody)?;
    validate_keys(trust, keys)?;
    let mut markers = Vec::new();
    for locator in listing.marker_candidates() {
        ensure!(
            locator.encoded_bytes <= MAX_MARKER_CIPHER_BYTES,
            "oversized listed shadow marker"
        );
        let bytes = read_marker(locator)?;
        markers.push(authenticate_history_marker(
            &trust.history,
            trust.archive_key(),
            keys,
            locator,
            &bytes,
        )?);
    }
    finish_discovery(trust, chain, listing, &markers, selection)
}

fn validate_keys(trust: &RecoveryTrust, keys: &KeyringExportBundle) -> Result<()> {
    keys.validate_for_archive(&trust.history.enrollment.archive_id, trust.archive_key())?;
    ensure!(
        keys.encode_canonical()?.1 == trust.keyring_anchor.export_sha256_hex
            && keys.key_id_set_digest()? == trust.keyring_anchor.key_id_set_digest,
        "discovery requires the independently pinned full historical key export"
    );
    Ok(())
}

fn google_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(90))
        .no_proxy()
        .build()?)
}

fn bearer(token: &str) -> Result<HeaderValue> {
    ensure!(
        !token.is_empty() && !token.chars().any(char::is_whitespace),
        "invalid Google recovery credential"
    );
    let mut value = HeaderValue::from_str(&Zeroizing::new(format!("Bearer {token}")))
        .map_err(|_| anyhow::anyhow!("invalid Google recovery credential"))?;
    value.set_sensitive(true);
    Ok(value)
}

/// Bounded complete exact HTTP read. No redirect, error body, credential,
/// URL, cursor or bearer is returned in evidence/diagnostics.
async fn bounded_get(
    client: &reqwest::Client,
    auth: &HeaderValue,
    url: reqwest::Url,
    max: u64,
) -> Result<Vec<u8>> {
    ensure!(
        url.scheme() == "https" && url.host_str() == Some("www.googleapis.com"),
        "non-Google recovery origin"
    );
    let mut response = client
        .get(url)
        .header(AUTHORIZATION, auth.clone())
        .header(ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Google recovery read failed"))?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "Google recovery read not successful"
    );
    ensure!(
        response
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .is_none_or(|v| v.as_bytes() == b"identity")
            && response.content_length().is_none_or(|n| n <= max),
        "Google recovery read exceeds exact representation ceiling"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("Google recovery response incomplete"))?
    {
        ensure!(
            bytes.len().saturating_add(chunk.len()) as u64 <= max,
            "Google recovery read exceeds byte ceiling"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn revision_url(locator: &ObjectLocator) -> Result<reqwest::Url> {
    let mut url = reqwest::Url::parse("https://www.googleapis.com/drive/v3/files/")?;
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("invalid Google revision origin"))?
        .pop_if_empty()
        .push(&locator.provider_file_id)
        .push("revisions")
        .push(&locator.head_revision_id);
    url.query_pairs_mut().append_pair("alt", "media");
    Ok(url)
}

/// Complete bounded normal discovery against the fixed Google Drive API.
/// The caller supplies an independently consented *read* credential in
/// memory; this function never logs in, refreshes OAuth or calls Control.
/// Verify independent custody and key export before the first network read.
pub(crate) async fn discover_google(
    trust: &RecoveryTrust,
    heads: LatestCustodyHeads,
    custody: CustodyBundle,
    keys: &KeyringExportBundle,
    token: &str,
    selection: Option<&SignedDisasterSelection>,
) -> Result<SelectedChain> {
    discover_google_with_credentials(
        trust,
        heads,
        custody,
        keys,
        |_| Ok(Zeroizing::new(token.to_owned())),
        selection,
    )
    .await
}

/// Read all independently pinned historical namespaces, with an exact
/// consented in-memory credential supplied separately for each parent.
pub(crate) async fn discover_google_with_credentials(
    trust: &RecoveryTrust,
    heads: LatestCustodyHeads,
    custody: CustodyBundle,
    keys: &KeyringExportBundle,
    mut token_for: impl FnMut(&RecoveryScope) -> Result<Zeroizing<String>>,
    selection: Option<&SignedDisasterSelection>,
) -> Result<SelectedChain> {
    let chain = heads.verify(trust, custody)?;
    validate_keys(trust, keys)?;
    let client = google_client()?;
    let mut listings = Vec::new();
    let mut markers = Vec::new();
    let mut authenticated_ids = std::collections::BTreeSet::new();
    for mut scan in ListingScan::for_history(&trust.history)? {
        let token = token_for(scan.scope())?;
        let auth = bearer(&token)?;
        while let Some(url) = scan.next_url()? {
            let bytes = bounded_get(&client, &auth, url.clone(), MAX_LIST_PAGE_BYTES).await?;
            scan.accept_page(&url, &bytes)?;
        }
        let listing = scan.finish()?;
        for locator in listing.marker_candidates() {
            // Exact duplicate observations are reconciled by the combined
            // listing; authenticate a physical revision only once.
            if !authenticated_ids.insert(locator.provider_file_id.clone()) {
                continue;
            }
            ensure!(
                locator.encoded_bytes <= MAX_MARKER_CIPHER_BYTES,
                "oversized listed shadow marker"
            );
            let ciphertext = bounded_get(
                &client,
                &auth,
                revision_url(locator)?,
                locator.encoded_bytes,
            )
            .await?;
            markers.push(authenticate_history_marker(
                &trust.history,
                trust.archive_key(),
                keys,
                locator,
                &ciphertext,
            )?);
        }
        listings.push(listing);
    }
    let listing = CompleteListing::combine(&trust.history, listings)?;
    finish_discovery(trust, chain, &listing, &markers, selection)
}

/// Persist the exact signed marker/link metadata before a domain can sign
/// a storage receipt. A finite custody task uses its independent durable
/// append log, not Google or a shared mutable HEAD. Both domains get the
/// same anchor and marker bytes.
#[expect(
    clippy::too_many_lines,
    reason = "verify and fsync immutable custody append and replay in strict order"
)]
pub(crate) fn append_custody(
    root: &Path,
    trust: &RecoveryTrust,
    pin: &CustodyPin,
    anchor: &SignedHeadAnchor,
    retained: &[RetainedMarker],
    signer: &carrack_backup_pack::recovery_v2::CheckpointSigningKey,
) -> Result<SignedCustodyReceipt> {
    use crate::{
        v2_generation::write_canonical,
        v2_operator::{now_ms, owner_private_directory},
        v2_pack::{publish_directory, stage_directory, sync_tree},
    };
    use carrack_backup_pack::recovery_v2::shadow::{CustodyAppend, MAX_CHAIN_GENERATIONS};
    trust.validate()?;
    ensure!(
        trust.custody_pins.contains(pin) && signer.verifying_key_b64() == pin.signer,
        "wrong assigned independent custody signer"
    );
    owner_private_directory(root)?;
    ensure!(
        now_ms()? >= anchor.anchor.issued_at_ms,
        "custody cannot append a future anchor"
    );
    let retained_bytes = carrack_backup_pack::recovery_v2::canonical_json_bytes(retained)?;
    ensure!(
        retained_bytes.len() as u64 <= MAX_CUSTODY_METADATA_BYTES,
        "retained metadata exceeds finite custody byte ceiling"
    );
    let metadata =
        VerifiedMetadata::verify(retained.to_vec(), &trust.history, trust.archive_key())?;
    ensure!(
        metadata.windows().iter().all(|w| w
            .documents()
            .checkpoint
            .checkpoint
            .key_ids
            .iter()
            .all(|id| trust.keyring_anchor.key_ids.contains(id))),
        "custody export omits required historical key escrow"
    );
    anchor.verify(&trust.history, trust.archive_key())?;
    anchor.anchor.verify_metadata(&metadata)?;
    let rev = anchor.anchor.anchor_revision;
    // One domain owns this private local append log. Verify its complete
    // prior sequence under the independent archive and domain keys. Bound
    // refresh history as well as generations; never scan arbitrary paths.
    let mut dirs = Vec::new();
    for (index, entry) in fs::read_dir(root)?.enumerate() {
        ensure!(
            index < 8 * MAX_CHAIN_GENERATIONS,
            "custody append log entry bound"
        );
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid custody entry"))?;
        // An interrupted local atomic prepare never counts as an
        // accepted append. Reconcile the same immutable intent; do not
        // remove or promote an unknown partial temporary directory.
        if name.starts_with(".carrack-v2-") && entry.file_type()?.is_dir() {
            continue;
        }
        let n = name
            .strip_prefix("anchor-")
            .and_then(|s| s.parse::<u64>().ok())
            .context("unknown custody append entry")?;
        ensure!(
            name == format!("anchor-{n:020}")
                && entry.file_type()?.is_dir()
                && n > 0
                && dirs.len() < 8 * MAX_CHAIN_GENERATIONS,
            "invalid or oversized custody append log"
        );
        dirs.push((n, entry.path()));
    }
    dirs.sort_by_key(|(n, _)| *n);
    let mut previous: Option<CustodyAppend> = None;
    let mut same_intent = false;
    for (idx, (n, path)) in dirs.iter().enumerate() {
        ensure!(
            *n == idx as u64 + 1 && *n <= rev,
            "custody append gap or rollback"
        );
        let old: SignedHeadAnchor =
            crate::v2_generation::read_canonical(&path.join("anchor.json"), MAX_TRUST_BYTES)?;
        old.verify(&trust.history, trust.archive_key())?;
        ensure!(
            old.anchor.anchor_revision == *n,
            "custody append directory/anchor revision mismatch"
        );
        let old_retained: Vec<RetainedMarker> = crate::v2_generation::read_canonical(
            &path.join("retained.json"),
            MAX_CUSTODY_METADATA_BYTES,
        )?;
        let old_metadata =
            VerifiedMetadata::verify(old_retained, &trust.history, trust.archive_key())?;
        old.anchor
            .verify_metadata_append(previous.as_ref().map(|p| &p.anchor), &old_metadata)?;
        ensure!(
            metadata.prefix_digest(old.anchor.head.generation_seq)? == old_metadata.digest(),
            "custody append rewrites retained historical metadata"
        );
        // Receipt files are create-only, and distinct storage confirmations
        // of the same signed intent can be retained after lost acceptance.
        let mut latest: Option<SignedCustodyReceipt> = None;
        for (index, file) in fs::read_dir(path)?.enumerate() {
            ensure!(index < 256, "custody receipt reconciliation bound");
            let file = file?;
            let name = file
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid custody receipt entry"))?;
            ensure!(file.file_type()?.is_file(), "non-regular custody file");
            if matches!(name.as_str(), "anchor.json" | "retained.json")
                || name.starts_with(".carrack-receipt-")
            {
                continue;
            }
            let receipt: SignedCustodyReceipt =
                crate::v2_generation::read_canonical(&file.path(), MAX_TRUST_BYTES)?;
            receipt.verify(&old, pin)?;
            ensure!(
                name == format!("receipt-{}.json", canonical_sha256(&receipt)?),
                "custody receipt name/digest mismatch"
            );
            if latest
                .as_ref()
                .is_none_or(|r| r.receipt.stored_at_ms < receipt.receipt.stored_at_ms)
            {
                latest = Some(receipt);
            }
        }
        if *n == rev {
            ensure!(
                old == *anchor && old_metadata.digest() == metadata.digest(),
                "changed immutable custody retry"
            );
            same_intent = true;
        } else {
            ensure!(
                latest.is_some(),
                "previous custody append not durably acknowledged"
            );
        }
        if let Some(receipt) = latest {
            previous = Some(CustodyAppend {
                anchor: old,
                receipt,
            });
        }
    }
    if !same_intent {
        anchor
            .anchor
            .verify_metadata_append(previous.as_ref().map(|p| &p.anchor), &metadata)?;
        let destination = root.join(format!("anchor-{rev:020}"));
        let pending = stage_directory(&destination)?;
        write_canonical(&pending.path().join("anchor.json"), anchor)?;
        crate::v2_generation::write_new(&pending.path().join("retained.json"), &retained_bytes)?;
        sync_tree(pending.path())?;
        publish_directory(&pending, &destination)?;
    }
    let path = root.join(format!("anchor-{rev:020}"));
    // Only after durable bytes exist, confirm storage. Crashed writes
    // before any receipt leave the same revision reconcilable.
    fs::File::open(root)?.sync_all()?;
    let receipt = SignedCustodyReceipt::for_durable_append(
        anchor,
        &metadata,
        previous.as_ref(),
        pin,
        signer,
        now_ms()?,
    )?;
    let receipt_path = path.join(format!("receipt-{}.json", canonical_sha256(&receipt)?));
    if receipt_path.exists() {
        let old: SignedCustodyReceipt =
            crate::v2_generation::read_canonical(&receipt_path, MAX_TRUST_BYTES)?;
        ensure!(old == receipt, "changed custody receipt replay");
    } else {
        use std::io::Write as _;
        let mut pending = tempfile::Builder::new()
            .prefix(".carrack-receipt-")
            .tempfile_in(&path)?;
        pending.write_all(&carrack_backup_pack::recovery_v2::canonical_json_bytes(
            &receipt,
        )?)?;
        pending.as_file().sync_all()?;
        pending.persist_noclobber(&receipt_path)?;
    }
    fs::File::open(path)?.sync_all()?;
    Ok(receipt)
}

#[cfg(test)]
#[path = "../../../crates/carrack-backup-pack/src/recovery_v2/shadow/test_support.rs"]
pub(crate) mod shadow_fixture;

#[cfg(test)]
pub(crate) mod tests {
    use super::shadow_fixture::{Fixture, listing_page};
    use super::*;
    use carrack_backup_pack::recovery_v2::shadow::DisasterSelection;
    use std::{collections::BTreeMap, os::unix::fs::PermissionsExt as _};

    pub(crate) fn trust(f: &Fixture) -> RecoveryTrust {
        RecoveryTrust {
            history: f.pins(),
            keyring_anchor: f.keyring_anchor(),
            custody_pins: f.custody_pins.clone(),
            disaster_operator_key: Some(f.operator.verifying_key_b64()),
        }
    }
    pub(crate) fn bundle(f: &Fixture, history: &[RetainedMarker]) -> CustodyBundle {
        let (anchor, receipts) = f.anchored(history);
        CustodyBundle {
            anchor,
            receipts,
            retained: history.to_vec(),
        }
    }
    pub(crate) fn heads(f: &Fixture, c: &CustodyBundle) -> LatestCustodyHeads {
        let pin = AnchorPin {
            revision: c.anchor.anchor.anchor_revision,
            sha256_hex: c.anchor.digest().unwrap(),
        };
        LatestCustodyHeads {
            domains: f.custody_pins.clone().map(|p| p.domain),
            pins: [pin.clone(), pin],
        }
    }

    pub(crate) fn listing(f: &Fixture, locators: &[ObjectLocator]) -> Result<CompleteListing> {
        let pins = f.pins();
        let mut listings = Vec::new();
        for mut scan in ListingScan::for_history(&pins)? {
            let scope = scan.scope();
            let parent = scope.sink.root_folder_id.clone();
            let drive = scope.sink.drive_id.clone();
            let objects: Vec<_> = locators
                .iter()
                .filter(|o| o.parent_id == parent && o.drive_id == drive)
                .cloned()
                .collect();
            // For single-parent negative tests preserve malformed parent
            // observations instead of accidentally filtering them out.
            let objects = if pins
                .activations
                .iter()
                .all(|a| a.sink.root_folder_id == parent && a.sink.drive_id == drive)
            {
                locators
            } else {
                objects.as_slice()
            };
            let url = scan.next_url()?.unwrap();
            scan.accept_page(&url, &listing_page(objects, None, false))?;
            listings.push(scan.finish()?);
        }
        Ok(CompleteListing::combine(&pins, listings)?)
    }
    pub(crate) fn discover_fixture(
        f: &Fixture,
        history: &[RetainedMarker],
        ciphertexts: &BTreeMap<String, Vec<u8>>,
        locators: &[ObjectLocator],
    ) -> Result<SelectedChain> {
        let c = bundle(f, history);
        discover(
            &trust(f),
            heads(f, &c),
            c,
            &f.keys,
            &listing(f, locators)?,
            |o| {
                ciphertexts
                    .get(&o.provider_file_id)
                    .cloned()
                    .context("synthetic marker absent")
            },
            None,
        )
    }

    #[test]
    fn zero_d1_discovery_requires_complete_anchored_metadata_and_all_payload_revisions()
    -> Result<()> {
        let f = Fixture::new();
        let (history, ciphertexts) = f.history(2);
        let locators = f.locators(&history);
        assert_eq!(
            discover_fixture(&f, &history, &ciphertexts, &locators)?
                .windows()
                .len(),
            2
        );
        // A remote historical marker can be lost, with its exact signed
        // metadata independently retained in both custody domains.
        assert_eq!(
            discover_fixture(&f, &history, &ciphertexts, &locators[1..])?
                .windows()
                .len(),
            2
        );
        // A D/R payload loss cannot be inferred recoverable from metadata.
        let without_d0 = locators
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 1)
            .map(|(_, o)| o.clone())
            .collect::<Vec<_>>();
        assert!(discover_fixture(&f, &history, &ciphertexts, &without_d0).is_err());
        let mut changed = locators.clone();
        changed[4].head_revision_id = "wrong-revision".into();
        assert!(discover_fixture(&f, &history, &ciphertexts, &changed).is_err());
        // A known pinned marker observed outside its exact prefix is
        // conflicting scope evidence, not a simply absent remote link.
        let mut renamed = locators.clone();
        renamed[0].object_name = "unrelated-renamed-marker.enc".into();
        assert!(discover_fixture(&f, &history, &ciphertexts, &renamed).is_err());

        let mut c = bundle(&f, &history);
        let h = heads(&f, &c);
        c.retained.remove(0);
        assert!(verify_drill_snapshot(&trust(&f), c, &h.pins[0]).is_err());
        Ok(())
    }

    #[test]
    fn repeated_non_head_repair_uses_retained_links_and_accepts_exact_republication() -> Result<()>
    {
        let f = Fixture::new();
        let (history, mut ciphertexts) = f.repaired_history(&[(0, "loss-k"), (2, "loss-k-again")]);
        let anchored = f.chain(&history);
        let metadata = anchored.metadata();
        let mut locators = [1, 3]
            .into_iter()
            .flat_map(|i| metadata.windows()[i].protected_locators())
            .collect::<Vec<_>>();
        let discover_selected = |objects: &[ObjectLocator], bodies: &BTreeMap<String, Vec<u8>>| {
            discover_fixture(&f, &history, bodies, objects)
        };
        let result = discover_selected(&locators, &ciphertexts)?;
        assert_eq!(result.anchored().metadata().windows().len(), 4);
        assert_eq!(result.windows()[0].retained(), &history[3]);
        assert_eq!(result.windows()[1].retained(), &history[1]);

        let old = &history[2].commitment.locator;
        assert!(
            anchored
                .historical_marker_publication(3, "copy-1", &f.keys)
                .is_err()
        );
        assert!(
            anchored
                .historical_marker_publication(5, "republication", &f.keys)
                .is_err()
        );
        let published = anchored.historical_marker_publication(3, "republication", &f.keys)?;
        assert_eq!(published.scope, f.scope);
        assert_eq!(published.ciphertext, ciphertexts[&old.provider_file_id]);
        let mut replacement = old.clone();
        replacement.provider_file_id = "republished-historical-file".into();
        replacement.head_revision_id = "republished-historical-revision".into();
        replacement.object_name = published.object_name;
        ciphertexts.insert(replacement.provider_file_id.clone(), published.ciphertext);
        locators.push(replacement);
        assert_eq!(
            discover_selected(&locators, &ciphertexts)?.windows()[0].retained(),
            &history[3]
        );

        // Missing an active payload still fails, even though both the
        // older physical copies and their signed metadata are known.
        let active_payload = metadata.windows()[3].protected_locators().nth(1).unwrap();
        locators.retain(|o| o != &active_payload);
        assert!(discover_selected(&locators, &ciphertexts).is_err());
        let mut without_link = bundle(&f, &history);
        let pin = heads(&f, &without_link).pins[0].clone();
        without_link.retained.remove(2);
        assert!(verify_drill_snapshot(&trust(&f), without_link, &pin).is_err());
        Ok(())
    }

    #[test]
    fn unanchored_repair_requires_explicit_selection_and_cannot_repair_an_older_snapshot()
    -> Result<()> {
        let f = Fixture::new();
        let (history, ciphertexts) = f.repaired_history(&[(0, "loss-k")]);
        let c = bundle(&f, &history[..2]);
        let verified = f.verify_metadata(&history);
        let locators = verified.windows()[1..]
            .iter()
            .flat_map(VerifiedWindow::protected_locators)
            .collect::<Vec<_>>();
        let list = listing(&f, &locators)?;
        let read = |o: &ObjectLocator| Ok(ciphertexts[&o.provider_file_id].clone());
        assert!(
            discover(
                &trust(&f),
                heads(&f, &c),
                c.clone(),
                &f.keys,
                &list,
                read,
                None
            )
            .is_err()
        );
        let repaired = explicit_selection(&f, &c, &history, 3)?;
        let selected = discover(
            &trust(&f),
            heads(&f, &c),
            c.clone(),
            &f.keys,
            &list,
            read,
            Some(&repaired),
        )?;
        assert_eq!(selected.windows()[0].retained(), &history[2]);
        let older = explicit_selection(&f, &c, &history, 2)?;
        assert!(
            discover(
                &trust(&f),
                heads(&f, &c),
                c,
                &f.keys,
                &list,
                read,
                Some(&older)
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_rollback_disagreement_forks_and_authenticated_beyond_anchor() {
        let f = Fixture::new();
        let (history, ciphertexts) = f.history(3);
        let current = bundle(&f, &history);
        let latest = heads(&f, &current);
        // Independent current pins cannot be supplied by Google or
        // overwritten by an older yet correctly signed anchor.
        assert!(
            latest
                .verify(&trust(&f), bundle(&f, &history[..2]))
                .is_err()
        );
        let mut disagree = heads(&f, &current);
        disagree.pins[1].revision -= 1;
        assert!(disagree.verify(&trust(&f), current).is_err());

        let locators = f.locators(&history);
        assert!(discover_fixture(&f, &history[..2], &ciphertexts, &locators).is_err());
        // A second validly signed root for sequence 2 is not a duplicate.
        let mut fork = history[1].signed.marker.authority.clone();
        fork.source_pin_sha256_hex = super::shadow_fixture::hash("conflicting source pin");
        let (branch, body) = f.retain(fork, "fork");
        let mut with_fork = f.locators(&history[..2]);
        with_fork.push(branch.commitment.locator.clone());
        let mut bodies = ciphertexts;
        bodies.insert(branch.commitment.locator.provider_file_id.clone(), body);
        assert!(discover_fixture(&f, &history[..2], &bodies, &with_fork).is_err());
        let mut scoped = with_fork;
        scoped[0].parent_id = "unapproved-folder".into();
        assert!(listing(&f, &scoped).is_err());
    }

    fn explicit_selection(
        f: &Fixture,
        c: &CustodyBundle,
        history: &[RetainedMarker],
        seq: usize,
    ) -> Result<SignedDisasterSelection> {
        let a = &history[seq - 1].signed.marker.authority;
        Ok(SignedDisasterSelection::sign(
            DisasterSelection {
                schema: "carrack-v2-shadow-disaster-selection/v1".into(),
                archive_id: f.scope.archive_id.clone(),
                scope_sha256_hex: f.scope.enrollment().digest()?,
                anchor_sha256_hex: c.anchor.digest()?,
                generation_seq: seq as u64,
                checkpoint_sha256_hex: a.reserved_checkpoint_sha256.clone(),
                reason: "Explicit synthetic interrupted publication recovery".into(),
            },
            &f.operator,
        )?)
    }

    #[test]
    fn interrupted_publication_different_head_requires_explicit_signed_selection() -> Result<()> {
        let root = tempfile::tempdir()?;
        let fixture = crate::v2_restore::shadow_tests::cross_activation_history(root.path())?;
        let f = &fixture.f;
        let history = &fixture.history;
        let c = bundle(f, &history[..1]);
        let h = heads(f, &c);
        let listing = listing(f, &f.locators(history))?;
        let read = |o: &ObjectLocator| {
            fixture
                .markers
                .get(&o.provider_file_id)
                .cloned()
                .context("marker")
        };
        assert!(
            discover(
                &trust(f),
                h.clone(),
                c.clone(),
                &f.keys,
                &listing,
                read,
                None
            )
            .is_err()
        );
        for seq in [1, 2] {
            let selection = explicit_selection(f, &c, history, seq)?;
            let selected = discover(
                &trust(f),
                h.clone(),
                c.clone(),
                &f.keys,
                &listing,
                read,
                Some(&selection),
            )?;
            assert_eq!(selected.windows().len(), seq);
            assert_eq!(selected.anchored().anchor().anchor.head.generation_seq, 1);
            let out = root.path().join(format!("interrupted-{seq}"));
            assert_eq!(
                crate::v2_restore::shadow::restore_chain(
                    &selected,
                    &f.keys,
                    &fixture.objects,
                    &out
                )?
                .len(),
                seq
            );
        }
        let mut without_old_activation = trust(f);
        without_old_activation.history.activations.remove(0);
        let selection = explicit_selection(f, &c, history, 2)?;
        assert!(
            discover(
                &without_old_activation,
                h.clone(),
                c.clone(),
                &f.keys,
                &listing,
                read,
                Some(&selection)
            )
            .is_err()
        );
        let wrong = SignedDisasterSelection::sign(selection.selection, &f.signer)?;
        assert!(discover(&trust(f), h, c, &f.keys, &listing, read, Some(&wrong)).is_err());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one pinned interrupted publication fixture exercises every integrity failure"
    )]
    fn explicit_disaster_selection_never_waives_gap_fork_or_revision_integrity() -> Result<()> {
        let f = Fixture::new();
        let (history, mut ciphertexts) = f.history(4);
        let c = bundle(&f, &history[..2]);
        let h = heads(&f, &c);
        let selection = explicit_selection(&f, &c, &history, 2)?;
        let valid = f.locators(&history[..3]);
        let read = |o: &ObjectLocator| {
            ciphertexts
                .get(&o.provider_file_id)
                .cloned()
                .context("marker")
        };
        assert_eq!(
            discover(
                &trust(&f),
                h.clone(),
                c.clone(),
                &f.keys,
                &listing(&f, &valid)?,
                read,
                Some(&selection)
            )?
            .windows()
            .len(),
            2
        );
        // The complete metadata graph can be valid even when a later
        // payload is missing. Only a selection that ends before that
        // unavailable payload may recover.
        let without_extension_d0 = valid
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 7)
            .map(|(_, o)| o.clone())
            .collect::<Vec<_>>();
        let missing_listing = listing(&f, &without_extension_d0)?;
        assert_eq!(
            discover(
                &trust(&f),
                h.clone(),
                c.clone(),
                &f.keys,
                &missing_listing,
                read,
                Some(&selection)
            )?
            .windows()
            .len(),
            2
        );
        let select_extension = explicit_selection(&f, &c, &history, 3)?;
        assert!(
            discover(
                &trust(&f),
                h.clone(),
                c.clone(),
                &f.keys,
                &missing_listing,
                read,
                Some(&select_extension)
            )
            .is_err()
        );
        let metadata = f.verify_metadata(&history);
        let gap: Vec<_> = metadata
            .windows()
            .iter()
            .filter(|w| {
                w.retained()
                    .signed
                    .marker
                    .authority
                    .reservation
                    .generation_seq
                    != 3
            })
            .flat_map(VerifiedWindow::protected_locators)
            .collect();
        assert!(
            discover(
                &trust(&f),
                h.clone(),
                c.clone(),
                &f.keys,
                &listing(&f, &gap)?,
                read,
                Some(&selection)
            )
            .is_err()
        );

        let mut changed = valid.clone();
        changed[1].head_revision_id = "changed-revision".into();
        assert!(
            discover(
                &trust(&f),
                h.clone(),
                c.clone(),
                &f.keys,
                &listing(&f, &changed)?,
                read,
                Some(&selection)
            )
            .is_err()
        );
        let bad_id = &history[2].commitment.locator.provider_file_id;
        let corrupt = |o: &ObjectLocator| {
            if &o.provider_file_id == bad_id {
                Ok(vec![0; usize::try_from(o.encoded_bytes)?])
            } else {
                read(o)
            }
        };
        assert!(
            discover(
                &trust(&f),
                h.clone(),
                c.clone(),
                &f.keys,
                &listing(&f, &valid)?,
                corrupt,
                Some(&selection)
            )
            .is_err()
        );

        let mut fork = history[2].signed.marker.authority.clone();
        fork.source_pin_sha256_hex = super::shadow_fixture::hash("different signed extension");
        let (branch, bytes) = f.retain(fork, "fork");
        let mut forked = valid;
        forked.push(branch.commitment.locator.clone());
        ciphertexts.insert(branch.commitment.locator.provider_file_id.clone(), bytes);
        assert!(
            discover(
                &trust(&f),
                h,
                c,
                &f.keys,
                &listing(&f, &forked)?,
                |o| ciphertexts
                    .get(&o.provider_file_id)
                    .cloned()
                    .context("marker"),
                Some(&selection)
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn normal_discovery_restores_full_chain_across_layout_encoder_and_destination_changes()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let fixture = crate::v2_restore::shadow_tests::cross_activation_history(root.path())?;
        let f = &fixture.f;
        let history = &fixture.history;
        assert_eq!(history[0].signed.marker.authority.activation_seq, 1);
        assert_eq!(history[1].signed.marker.authority.activation_seq, 2);
        for (link, layout, encoder) in [
            (&history[0], "layout-v1", super::shadow_fixture::ENCODER_V1),
            (&history[1], "layout-v2", super::shadow_fixture::ENCODER_V2),
        ] {
            assert_eq!(link.signed.marker.authority.layout_spec_ref, layout);
            assert_eq!(link.signed.marker.authority.encoder_revision, encoder);
        }
        let c = bundle(f, history);
        let heads = heads(f, &c);
        let locators = f.locators(history);
        let listing = listing(f, &locators)?;
        let read = |o: &ObjectLocator| {
            fixture
                .markers
                .get(&o.provider_file_id)
                .cloned()
                .context("marker")
        };
        let selected = discover(
            &trust(f),
            heads.clone(),
            c.clone(),
            &f.keys,
            &listing,
            read,
            None,
        )?;
        assert_eq!(selected.windows().len(), 2);
        assert_eq!(selected.anchored().anchor().anchor.activation_seq, 2);
        let output = root.path().join("restored");
        let results = crate::v2_restore::shadow::restore_chain(
            &selected,
            &f.keys,
            &fixture.objects,
            &output,
        )?;
        assert_eq!(results.len(), 2);
        let path=output.join("hyperliquid/raw/realtime/raw-feed/hyperliquid/realtime/v1/recorder/generation-1/shard-0");
        assert_eq!(fs::read(path.join("shard-0-100.sealed"))?, vec![b'A'; 8192]);
        assert_eq!(fs::read(path.join("shard-0-110.sealed"))?, vec![b'B'; 8192]);
        let mut mismatch = trust(f);
        mismatch.history.activations[0].policy_content_digest_hex =
            super::shadow_fixture::hash("changed historical approval");
        assert!(
            discover(
                &mismatch,
                heads.clone(),
                c.clone(),
                &f.keys,
                &listing,
                read,
                None
            )
            .is_err()
        );
        let mut mismatch = trust(f);
        mismatch.history.activations[0].layout_spec_ref = "layout-v2".into();
        assert!(
            discover(
                &mismatch,
                heads.clone(),
                c.clone(),
                &f.keys,
                &listing,
                read,
                None
            )
            .is_err()
        );
        let mut unknown = trust(f);
        unknown.history.activations.pop();
        assert!(discover(&unknown, heads, c, &f.keys, &listing, read, None).is_err());
        Ok(())
    }

    #[test]
    fn historical_restore_rejects_signed_source_records_under_a_different_layout() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut fixture = crate::v2_restore::shadow_tests::cross_activation_history(root.path())?;
        let f = &mut fixture.f;
        // Simulate internally signed but inconsistent metadata: the anchor,
        // trust and marker agree on the policy layout, but R0's authenticated
        // source manifest still records the earlier layout reference.
        let mut authority = fixture.history[1].signed.marker.authority.clone();
        authority.layout_spec_ref = "different-layout".into();
        f.scope.layout_spec_ref = authority.layout_spec_ref.clone();
        f.activations[1].layout_spec_ref = authority.layout_spec_ref.clone();
        let (link, bytes) = f.retain(authority, "bad-layout");
        fixture
            .markers
            .insert(link.commitment.locator.provider_file_id.clone(), bytes);
        fixture.history[1] = link;
        let selected = discover_fixture(
            f,
            &fixture.history,
            &fixture.markers,
            &f.locators(&fixture.history),
        )?;
        let output = root.path().join("must-not-publish");
        let error =
            crate::v2_restore::shadow::restore_chain(&selected, &f.keys, &fixture.objects, &output)
                .unwrap_err();
        assert!(error.to_string().contains("frozen provider scope"));
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn discovery_rejects_signed_unpinned_layout_even_with_explicit_selection() -> Result<()> {
        let f = Fixture::new();
        let (links, mut ciphertexts) = f.history(2);
        let c = bundle(&f, &links[..1]);
        let h = heads(&f, &c);
        let selection = explicit_selection(&f, &c, &links, 1)?;
        let mut locators = f.locators(&links);
        // A valid extension is allowed for this explicit selection.
        assert_eq!(
            discover(
                &trust(&f),
                h.clone(),
                c.clone(),
                &f.keys,
                &listing(&f, &locators)?,
                |o| Ok(ciphertexts[&o.provider_file_id].clone()),
                Some(&selection)
            )?
            .windows()
            .len(),
            1
        );
        // Authentication of a correctly signed marker against its own
        // self-declared scope is not sufficient. The exact activation
        // layout must be independently pinned.
        let mut authority = links[1].signed.marker.authority.clone();
        authority.layout_spec_ref = "layout-v2".into();
        let (link, bytes) = f.retain(authority, "different-layout");
        locators.retain(|o| o != &links[1].commitment.locator);
        locators.push(link.commitment.locator.clone());
        ciphertexts.insert(link.commitment.locator.provider_file_id.clone(), bytes);
        let error = discover(
            &trust(&f),
            h,
            c,
            &f.keys,
            &listing(&f, &locators)?,
            |o| Ok(ciphertexts[&o.provider_file_id].clone()),
            Some(&selection),
        )
        .err()
        .context("invalid signed window was accepted")?;
        assert!(
            format!("{error:#}").contains("marker schema/scope mismatch"),
            "unexpected rejection: {error:#}"
        );
        Ok(())
    }

    #[test]
    fn disaster_extension_rejects_signed_activation_rollback() -> Result<()> {
        let mut f = Fixture::new();
        let (mut links, mut bodies) = f.history(1);
        let prev = links[0].signed.marker.authority.head();
        f.reactivate(false);
        let cp = f.checkpoint(2, &prev);
        let (link, bytes) = f.retain(f.authority(prev, &cp, &f.manifest(2)), "second");
        bodies.insert(link.commitment.locator.provider_file_id.clone(), bytes);
        links.push(link);
        let c = bundle(&f, &links);
        let h = heads(&f, &c);
        let selection = explicit_selection(&f, &c, &links, 2)?;
        let mut locators = f.locators(&links);
        let prev = links[1].signed.marker.authority.head();
        f.scope = f.pins().scope_for(1)?;
        let cp = f.checkpoint(3, &prev);
        let (rollback, bytes) = f.retain(f.authority(prev, &cp, &f.manifest(3)), "rollback");
        locators.push(rollback.commitment.locator.clone());
        bodies.insert(rollback.commitment.locator.provider_file_id.clone(), bytes);
        assert!(
            discover(
                &trust(&f),
                h,
                c,
                &f.keys,
                &listing(&f, &locators)?,
                |o| bodies.get(&o.provider_file_id).cloned().context("marker"),
                Some(&selection)
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn durable_independent_custody_append_replays_same_bytes_and_rejects_rollback() -> Result<()> {
        let f = Fixture::new();
        let (history, _) = f.history(2);
        let root = tempfile::tempdir()?;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))?;
        let a0 = f.anchor(&history[..1], None, super::shadow_fixture::NOW + 1011);
        let t = trust(&f);
        let first = append_custody(
            root.path(),
            &t,
            &f.custody_pins[0],
            &a0,
            &history[..1],
            &f.custodians[0],
        )?;
        let again = append_custody(
            root.path(),
            &t,
            &f.custody_pins[0],
            &a0,
            &history[..1],
            &f.custodians[0],
        )?;
        assert_eq!(
            first.receipt.anchor_sha256_hex,
            again.receipt.anchor_sha256_hex
        );
        let a1 = f.anchor(&history, Some(&a0), super::shadow_fixture::NOW + 2011);
        append_custody(
            root.path(),
            &t,
            &f.custody_pins[0],
            &a1,
            &history,
            &f.custodians[0],
        )?;
        assert!(
            append_custody(
                root.path(),
                &t,
                &f.custody_pins[0],
                &a0,
                &history[..1],
                &f.custodians[0]
            )
            .is_err()
        );
        assert!(
            append_custody(
                root.path(),
                &t,
                &f.custody_pins[1],
                &a1,
                &history,
                &f.custodians[1]
            )
            .is_err()
        );
        Ok(())
    }
}
