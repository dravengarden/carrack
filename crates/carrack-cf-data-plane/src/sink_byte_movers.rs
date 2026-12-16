//! Stateless Cloudflare cloud-drive byte-mover contracts, shared-drive
//! root/prefix isolation, and `SinkAccountDO` refresh-interlock helpers
//! (`D2`, `D4.6`, `V1`, `V2`, `V6`, `G5`, `K3`, `K4`).
//!
//! Enforces canary-proven platform constraints:
//! - Aliyun byte-mover Workers pin Tokyo placement (`aws:ap-northeast-1`, `D2`),
//!   upload parts strictly sequentially per file (`PartNotSequential`), bind
//!   locators to `(drive_id, file_id, revision_id, content_hash)` (`V1`),
//!   read back via 4 MiB BYOB `readAtLeast`, journal `(drive, parent, name)`
//!   before create, and forbid permanent `openFile/delete` (`G5`).
//! - Google Drive byte-mover Workers use 64 MiB resumable chunks (`K-Drive`)
//!   and allow lookup+envelope verification (`sha256Checksum` + 64 KiB header &
//!   trailer Range on `revisions/{headRevisionId}`) ONLY where V2 policy
//!   accepts it (`V2`); full 4 MiB BYOB read-back otherwise.
//! - Both sinks pin one dedicated root folder and explicit object-name prefix
//!   on shared drives (`D4.6`, `V6`).

use serde::{Deserialize, Serialize};

/// Explicit Workers Smart Placement region pinned for Aliyun Drive byte-mover
/// Workers (`D2`, `docs/experiments/aliyun-worker-canary-20261201.md`).
pub const ALIYUN_WORKER_PLACEMENT_REGION: &str = "aws:ap-northeast-1";

/// Recommended BYOB `readAtLeast` chunk size for Worker SHA-256 read-back
/// verification (`4 MiB`: 1.69–1.74 ms CPU/MiB vs 11.87 ms/MiB for `pipeTo`).
pub const BYOB_READBACK_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Proven Google Drive resumable upload chunk size (`64 MiB`, exact 256 KiB multiple).
pub const GOOGLE_DRIVE_RESUMABLE_CHUNK_BYTES: u64 = 64 * 1024 * 1024;

/// Bounded Range length (`64 KiB`) fetched from `revisions/{headRevisionId}`
/// for Google Drive V2 header+trailer envelope verification (`V2`).
pub const GOOGLE_DRIVE_ENVELOPE_RANGE_BYTES: u64 = 64 * 1024;

/// Maximum per-part stall timeout for Tokyo->Aliyun OSS uploads before
/// abandoning the attempt (`D4.3`, `K-Aliyun`).
pub const ALIYUN_PART_STALL_TIMEOUT_MS: u64 = 45_000;

const COMMIT_ATTESTATION_SUFFIX: &str = ".committed.enc";
const PREPARED_ARTIFACT_SUFFIX: &str = ".prepared.enc";

/// Cloud-drive sink provider kind operated by stateless Cloudflare byte movers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkProviderKind {
    /// Aliyun Drive (`OpenList` / `OpenAPI`).
    AliyunDrive,
    /// Google Drive (`drive.file` scope).
    GoogleDrive,
}

impl SinkProviderKind {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GoogleDrive => "google_drive",
            Self::AliyunDrive => "aliyun_drive",
        }
    }
}

/// Dedicated root folder and explicit object-name prefix pinned for one sink
/// on a shared personal cloud drive (`D4.6`, `V6`).
///
/// Writers, verifiers, Zero-D1 discovery, and GC MUST reject any operation
/// targeting drive root or any object outside `(root_folder_id, object_prefix)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedSinkRootScope {
    /// Sink identifier in `v2_archive_sink_inventory`.
    pub sink_id: String,
    /// Cloud-drive provider kind.
    pub provider_kind: SinkProviderKind,
    /// Provider drive identifier (`drive_id` on Aliyun; `"my_drive"` or shared drive ID on Google).
    pub drive_id: String,
    /// Dedicated non-root Carrack folder ID on the provider drive.
    pub root_folder_id: String,
    /// Explicit mandatory filename prefix (e.g. `"carrack-v2-"`).
    pub object_prefix: String,
}

impl PinnedSinkRootScope {
    /// Constructs and strictly validates a [`PinnedSinkRootScope`], rejecting
    /// drive root aliases (`""`, `"root"`, `"/"`, `"."`, `".."`) and invalid
    /// prefixes (`D4.6`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if any scope field violates `D4.6`.
    pub fn new(
        sink_id: &str,
        provider_kind: SinkProviderKind,
        drive_id: &str,
        root_folder_id: &str,
        object_prefix: &str,
    ) -> Result<Self, &'static str> {
        if !valid_safe_token(sink_id, 128) || !valid_safe_token(drive_id, 128) {
            return Err("invalid sink_id or drive_id for pinned sink scope");
        }
        carrack_gdrive_resumable::PinnedRootScope::new(drive_id, root_folder_id, object_prefix)?;
        Ok(Self {
            sink_id: sink_id.to_owned(),
            provider_kind,
            drive_id: drive_id.to_owned(),
            root_folder_id: root_folder_id.to_owned(),
            object_prefix: object_prefix.to_owned(),
        })
    }

    /// Required Workers Smart Placement hint for byte-mover Workers serving
    /// this sink (`Some("aws:ap-northeast-1")` for Aliyun Drive per `D2`).
    #[must_use]
    pub const fn required_placement_region(&self) -> Option<&'static str> {
        match self.provider_kind {
            SinkProviderKind::AliyunDrive => Some(ALIYUN_WORKER_PLACEMENT_REGION),
            SinkProviderKind::GoogleDrive => None,
        }
    }

    /// Formats an attempt-qualified immutable ciphertext object name strictly
    /// prefixed with `self.object_prefix` (`D4.1`, `D4.6`, `V6`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if `logical_stem` or `attempt_id` is invalid.
    pub fn format_attempt_qualified_object_name(
        &self,
        logical_stem: &str,
        attempt_id: &str,
    ) -> Result<String, &'static str> {
        if !valid_safe_token(logical_stem, 128) || !valid_safe_token(attempt_id, 64) {
            return Err("invalid logical_stem or attempt_id for sink object name");
        }
        Ok(format!(
            "{}{logical_stem}-att-{attempt_id}.enc",
            self.object_prefix
        ))
    }

    /// Fail-closed check asserting that `(drive_id, parent_folder_id, file_name)`
    /// lies strictly inside this sink's dedicated root folder and explicit prefix (`D4.6`).
    #[must_use]
    pub fn is_within_scope(&self, drive_id: &str, parent_folder_id: &str, file_name: &str) -> bool {
        carrack_gdrive_resumable::PinnedRootScope::new(
            &self.drive_id,
            &self.root_folder_id,
            &self.object_prefix,
        )
        .is_ok_and(|scope| scope.contains(drive_id, parent_folder_id, file_name))
    }
}

/// One listed remote entry observed during Zero-D1 discovery (`V6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedSinkObject {
    /// Provider drive ID.
    pub drive_id: String,
    /// Immediate parent folder ID.
    pub parent_folder_id: String,
    /// Provider file ID.
    pub file_id: String,
    /// Remote filename.
    pub name: String,
    /// Generation sequence parsed from a verified signed `commit_attestation`
    /// (`Some(seq)` ONLY after signature verification succeeds; `None` for
    /// unverified/non-commit files).
    pub verified_commit_generation_seq: Option<u64>,
}

/// Filters listed remote entries strictly to verified discoverable signed
/// commit roots inside `scope` (`V6`), ignoring out-of-scope personal files and
/// uncommitted `.prepared.enc` artifacts, and returns the `file_id`s of commit
/// roots that MUST remain protected (every highest verified generation root,
/// keeping any commit root protected until an equivalent or newer verified root
/// is discoverable on that sink).
#[must_use]
pub fn discover_protected_commit_root_ids(
    scope: &PinnedSinkRootScope,
    entries: &[ListedSinkObject],
) -> Vec<String> {
    let mut verified_roots: Vec<(u64, &str)> = Vec::new();
    for entry in entries {
        if !scope.is_within_scope(&entry.drive_id, &entry.parent_folder_id, &entry.name) {
            continue;
        }
        if entry.name.ends_with(PREPARED_ARTIFACT_SUFFIX)
            || !entry.name.ends_with(COMMIT_ATTESTATION_SUFFIX)
        {
            continue;
        }
        if let Some(seq) = entry.verified_commit_generation_seq {
            verified_roots.push((seq, entry.file_id.as_str()));
        }
    }
    let Some(max_seq) = verified_roots.iter().map(|(seq, _)| *seq).max() else {
        return Vec::new();
    };
    let mut protected: Vec<String> = verified_roots
        .into_iter()
        .filter(|(seq, _)| *seq == max_seq)
        .map(|(_, file_id)| file_id.to_owned())
        .collect();
    protected.sort();
    protected.dedup();
    protected
}

/// Incremental shadow protection and bounded, exact Google listing.
/// No value in this lane can be passed as a verified cumulative
/// `ListedSinkObject::verified_commit_generation_seq`.
pub mod shadow {
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::{Arc, Mutex},
    };

    use carrack_backup_pack::{
        KeyringExportBundle, PackError,
        recovery_v2::{
            canonical_sha256, sha256_bytes,
            shadow::{
                AnchoredChain, MAX_CHAIN_GENERATIONS, MarkerCommitment, ObjectLocator,
                RecoveryHistory, RecoveryScope, RetainedMarker, SignedCommitMarker,
                VerifiedMetadata, VerifiedWindow, safe_id,
            },
        },
    };

    /// Maximum physical entries, including unrelated siblings in the pinned
    /// parent. The ceiling includes two attempts per pilot object plus
    /// bounded metadata/reconciliation residue; hitting it holds the scope.
    pub const MAX_LISTED_OBJECTS: usize = 2 * 25 * MAX_CHAIN_GENERATIONS;
    const MAX_PAGES: usize = 1024;
    const MAX_LISTING_METADATA_BYTES: usize = 32 * 1024 * 1024;
    const PAGE_SIZE: u16 = 1000;

    fn invalid(message: &str) -> PackError {
        PackError::InvalidInput(message.to_owned())
    }

    #[derive(Default)]
    struct ScanBudget {
        bytes: usize,
        objects: usize,
        pages: usize,
    }

    impl ScanBudget {
        fn account(&mut self, bytes: usize, objects: usize) -> Result<(), PackError> {
            self.bytes = self
                .bytes
                .checked_add(bytes)
                .filter(|n| *n <= MAX_LISTING_METADATA_BYTES)
                .ok_or_else(|| invalid("aggregate shadow listing metadata ceiling"))?;
            self.objects = self
                .objects
                .checked_add(objects)
                .filter(|n| *n <= MAX_LISTED_OBJECTS)
                .ok_or_else(|| invalid("aggregate shadow listing object ceiling"))?;
            self.pages = self
                .pages
                .checked_add(1)
                .filter(|n| *n <= MAX_PAGES)
                .ok_or_else(|| invalid("aggregate shadow listing page ceiling"))?;
            Ok(())
        }
    }

    /// A bounded provider listing that cannot be finished at an intermediate
    /// page. Page tokens are opaque; never expose them in evidence or logs.
    pub struct ListingScan {
        scopes: Vec<RecoveryScope>,
        match_scopes: Arc<[RecoveryScope]>,
        aggregate: Arc<Mutex<ScanBudget>>,
        next: Option<String>,
        seen_tokens: BTreeSet<String>,
        objects: BTreeMap<String, ObjectLocator>,
        other_file_ids: BTreeSet<String>,
        pages: usize,
        observed: usize,
        observed_bytes: usize,
        failed: bool,
    }

    impl ListingScan {
        /// Begin at the independently pinned Google root, not a mutable HEAD.
        ///
        /// # Errors
        /// Invalid/non-shadow scope.
        pub fn new(scope: &RecoveryScope) -> Result<Self, PackError> {
            scope.validate()?;
            Ok(Self {
                scopes: vec![scope.clone()],
                match_scopes: Arc::from([scope.clone()]),
                aggregate: Arc::new(Mutex::new(ScanBudget::default())),
                next: None,
                seen_tokens: BTreeSet::new(),
                objects: BTreeMap::new(),
                other_file_ids: BTreeSet::new(),
                pages: 0,
                observed: 0,
                observed_bytes: 0,
                failed: false,
            })
        }

        /// One bounded complete scan for each approved account and physical
        /// parent. Scan every pinned prefix in that parent together; different
        /// principals may see different subsets of the same physical files.
        ///
        /// # Errors
        /// Invalid or incomplete independent activation history.
        pub fn for_history(history: &RecoveryHistory) -> Result<Vec<Self>, PackError> {
            history.validate()?;
            let mut groups: BTreeMap<_, Self> = BTreeMap::new();
            let mut physical_prefixes: BTreeMap<_, Vec<RecoveryScope>> = BTreeMap::new();
            for activation in &history.activations {
                let scope = history.scope_for(activation.activation_seq)?;
                let physical = (
                    scope.sink.drive_id.clone(),
                    scope.sink.root_folder_id.clone(),
                );
                let prefixes = physical_prefixes.entry(physical).or_default();
                if !prefixes
                    .iter()
                    .any(|s| s.sink.object_prefix == scope.sink.object_prefix)
                {
                    prefixes.push(scope.clone());
                }
                let group = physical_scope(&scope);
                if let Some(scan) = groups.get_mut(&group) {
                    if !scan
                        .scopes
                        .iter()
                        .any(|s| s.sink.object_prefix == scope.sink.object_prefix)
                    {
                        scan.scopes.push(scope);
                    }
                } else {
                    groups.insert(group, Self::new(&scope)?);
                }
            }
            let physical_prefixes: BTreeMap<_, Arc<[RecoveryScope]>> = physical_prefixes
                .into_iter()
                .map(|(k, v)| (k, Arc::from(v)))
                .collect();
            if groups.len() > MAX_PAGES {
                return Err(invalid("too many pinned shadow account/parent scans"));
            }
            let aggregate = Arc::new(Mutex::new(ScanBudget::default()));
            for scan in groups.values_mut() {
                scan.aggregate = aggregate.clone();
                let key = (
                    scan.scope().sink.drive_id.clone(),
                    scan.scope().sink.root_folder_id.clone(),
                );
                scan.match_scopes = physical_prefixes[&key].clone();
            }
            Ok(groups.into_values().collect())
        }

        /// The representative pinned scope for this physical parent/credential.
        #[must_use]
        pub fn scope(&self) -> &RecoveryScope {
            &self.scopes[0]
        }

        /// Construct the exact next read-only Drive list URL; no arbitrary
        /// origin, parent, query or caller-selected cursor.
        ///
        /// # Errors
        /// Invalid/expired scan or pagination request.
        pub fn next_url(&self) -> Result<Option<url::Url>, PackError> {
            if self.failed {
                return Err(invalid("shadow listing previously failed"));
            }
            if self.pages > 0 && self.next.is_none() {
                return Ok(None);
            }
            if self.pages >= MAX_PAGES {
                return Err(invalid("shadow listing exceeds finite page ceiling"));
            }
            let request = carrack_gdrive_resumable::parent_list_request(
                &self.scope().sink.root_folder_id,
                PAGE_SIZE,
                self.next.as_deref(),
            )
            .map_err(|_| invalid("invalid shadow Drive listing request"))?;
            let mut url =
                url::Url::parse(&request.url).map_err(|_| invalid("invalid Drive list URL"))?;
            if self.scope().sink.drive_id == "my_drive" {
                url.query_pairs_mut().append_pair("corpora", "user");
            } else {
                url.query_pairs_mut()
                    .append_pair("corpora", "drive")
                    .append_pair("driveId", &self.scope().sink.drive_id)
                    .append_pair("supportsAllDrives", "true")
                    .append_pair("includeItemsFromAllDrives", "true");
            }
            Ok(Some(url))
        }

        /// Accept the response to the exact current request. Reject
        /// incompleteSearch, cursor cycles, truncated/oversized pages,
        /// conflicting duplicate identities, and any scoped object whose
        /// exact immutable revision/checksum is unknown.
        ///
        /// # Errors
        /// Invalid, incomplete or ambiguous listing.
        pub fn accept_page(&mut self, requested: &url::Url, bytes: &[u8]) -> Result<(), PackError> {
            let result = self.accept_page_inner(requested, bytes);
            self.failed |= result.is_err();
            result
        }

        fn accept_page_inner(
            &mut self,
            requested: &url::Url,
            bytes: &[u8],
        ) -> Result<(), PackError> {
            if self.next_url()?.as_ref() != Some(requested) {
                return Err(invalid(
                    "shadow listing page does not match exact requested cursor",
                ));
            }
            self.observed_bytes = self
                .observed_bytes
                .checked_add(bytes.len())
                .filter(|n| *n <= MAX_LISTING_METADATA_BYTES)
                .ok_or_else(|| invalid("shadow listing exceeds aggregate metadata ceiling"))?;
            let page = carrack_gdrive_resumable::parse_file_list_page(bytes)
                .map_err(|_| invalid("incomplete or invalid shadow listing page"))?;
            self.aggregate
                .lock()
                .map_err(|_| invalid("shadow listing aggregate budget unavailable"))?
                .account(bytes.len(), page.files.len())?;
            self.observed = self
                .observed
                .checked_add(page.files.len())
                .filter(|n| *n <= MAX_LISTED_OBJECTS)
                .ok_or_else(|| invalid("shadow listing exceeds finite object ceiling"))?;
            self.pages += 1;
            if let Some(next) = &page.next_page_token
                && !self.seen_tokens.insert(next.clone())
            {
                return Err(invalid("shadow listing cursor cycle"));
            }
            for file in page.files {
                let matched = self
                    .match_scopes
                    .iter()
                    .find(|s| file.name.starts_with(&s.sink.object_prefix));
                let Some(scope) = matched else {
                    // Ignore personal/non-shadow objects as protection
                    // candidates, but remember their physical IDs. A
                    // pinned marker observed under a changed prefix is
                    // scope drift, NOT a missing remote marker eligible
                    // for the retained-metadata fallback.
                    if self.objects.contains_key(&file.id) {
                        return Err(invalid("conflicting scoped and non-scoped file identity"));
                    }
                    self.other_file_ids.insert(file.id);
                    continue;
                };
                if self.other_file_ids.contains(&file.id) {
                    return Err(invalid("conflicting scoped and non-scoped file identity"));
                }
                let drive_id = file.drive_id.unwrap_or_else(|| "my_drive".into());
                if file.trashed
                    || file.parents.as_slice() != [self.scope().sink.root_folder_id.as_str()]
                    || file.mime_type != carrack_gdrive_resumable::BINARY_MIME_TYPE
                {
                    return Err(invalid("unknown or moved shadow listing object"));
                }
                let locator = ObjectLocator {
                    drive_id,
                    parent_id: self.scope().sink.root_folder_id.clone(),
                    provider_file_id: file.id,
                    head_revision_id: file
                        .head_revision_id
                        .ok_or_else(|| invalid("missing shadow listing revision"))?,
                    object_name: file.name,
                    encoded_bytes: file
                        .size
                        .ok_or_else(|| invalid("missing shadow listing size"))?,
                    cipher_sha256_hex: hex::encode(
                        file.sha256_checksum
                            .ok_or_else(|| invalid("missing shadow listing SHA-256"))?,
                    ),
                };
                locator.validate(scope)?;
                if let Some(old) = self.objects.get(&locator.provider_file_id) {
                    if old != &locator {
                        return Err(invalid("conflicting listed shadow file/revision"));
                    }
                } else {
                    self.objects
                        .insert(locator.provider_file_id.clone(), locator);
                }
            }
            self.next = page.next_page_token;
            Ok(())
        }

        /// Seal only a consumed, complete, bounded listing.
        ///
        /// # Errors
        /// No complete terminal page.
        pub fn finish(self) -> Result<CompleteListing, PackError> {
            if self.failed || self.pages == 0 || self.next.is_some() {
                return Err(invalid("truncated shadow listing"));
            }
            Ok(CompleteListing {
                scopes: self.scopes,
                objects: self.objects,
                other_file_ids: self.other_file_ids,
                observed_bytes: self.observed_bytes,
                observed: self.observed,
                pages: self.pages,
            })
        }
    }

    /// Complete scoped listing; construction requires consuming all pages.
    pub struct CompleteListing {
        scopes: Vec<RecoveryScope>,
        objects: BTreeMap<String, ObjectLocator>,
        other_file_ids: BTreeSet<String>,
        observed_bytes: usize,
        observed: usize,
        pages: usize,
    }

    fn physical_scope(scope: &RecoveryScope) -> (String, String, String) {
        (
            scope.sink.account_id.clone(),
            scope.sink.drive_id.clone(),
            scope.sink.root_folder_id.clone(),
        )
    }

    impl CompleteListing {
        /// Combine exactly one complete scan per independently pinned
        /// account and physical parent, preserving every candidate and conflicting
        /// identity observation. A single activation-independent listing
        /// may cover multiple policy versions of the same namespace.
        ///
        /// # Errors
        /// Missing scope, repeated parent, conflicting identity or aggregate bound.
        pub fn combine(history: &RecoveryHistory, listings: Vec<Self>) -> Result<Self, PackError> {
            let mut combined = Self {
                scopes: Vec::new(),
                objects: BTreeMap::new(),
                other_file_ids: BTreeSet::new(),
                observed_bytes: 0,
                observed: 0,
                pages: 0,
            };
            let mut parents = BTreeSet::new();
            for listing in listings {
                if !parents.insert(physical_scope(&listing.scopes[0])) {
                    return Err(invalid(
                        "duplicate shadow account/parent scan; scan all pinned prefixes together",
                    ));
                }
                combined.observed_bytes = combined
                    .observed_bytes
                    .checked_add(listing.observed_bytes)
                    .ok_or_else(|| invalid("listing byte overflow"))?;
                combined.observed = combined
                    .observed
                    .checked_add(listing.observed)
                    .ok_or_else(|| invalid("listing count overflow"))?;
                combined.pages = combined
                    .pages
                    .checked_add(listing.pages)
                    .ok_or_else(|| invalid("listing page overflow"))?;
                if combined.observed_bytes > MAX_LISTING_METADATA_BYTES
                    || combined.observed > MAX_LISTED_OBJECTS
                    || combined.pages > MAX_PAGES
                {
                    return Err(invalid("combined shadow listing exceeds finite ceiling"));
                }
                combined.scopes.extend(listing.scopes);
                for (id, locator) in listing.objects {
                    if let Some(old) = combined.objects.get(&id) {
                        if old != &locator {
                            return Err(invalid(
                                "conflicting exact revision across shadow account/parent scans",
                            ));
                        }
                    } else {
                        combined.objects.insert(id, locator);
                    }
                }
                combined.other_file_ids.extend(listing.other_file_ids);
            }
            if combined
                .objects
                .keys()
                .any(|id| combined.other_file_ids.contains(id))
            {
                return Err(invalid(
                    "shadow file moved between scoped and non-scoped parents",
                ));
            }
            combined.verify_coverage(history)?;
            Ok(combined)
        }

        fn verify_coverage(&self, history: &RecoveryHistory) -> Result<(), PackError> {
            history.validate()?;
            if self.scopes.is_empty()
                || self
                    .scopes
                    .iter()
                    .any(|s| history.scope_for(s.activation_seq).ok().as_ref() != Some(s))
            {
                return Err(invalid("shadow listing scope drift"));
            }
            // Account/drive/parent/prefix determine listing coverage;
            // the exact historical account/sink ID/endpoint/policy binds every
            // signed marker independently.
            for activation in &history.activations {
                if !self.scopes.iter().any(|s| {
                    s.sink.account_id == activation.sink.account_id
                        && s.sink.drive_id == activation.sink.drive_id
                        && s.sink.root_folder_id == activation.sink.root_folder_id
                        && s.sink.object_prefix == activation.sink.object_prefix
                }) {
                    return Err(invalid(
                        "missing complete listing of pinned shadow activation namespace",
                    ));
                }
            }
            Ok(())
        }

        /// All scoped marker candidates. Filename is solely a filter for
        /// bounded reads; authentication determines their actual identity.
        pub fn marker_candidates(&self) -> impl Iterator<Item = &ObjectLocator> {
            self.objects
                .values()
                .filter(|o| o.object_name.ends_with(super::COMMIT_ATTESTATION_SUFFIX))
        }

        /// Exact current listing match for a known immutable object.
        #[must_use]
        pub fn contains_exact(&self, locator: &ObjectLocator) -> bool {
            self.objects.get(&locator.provider_file_id) == Some(locator)
        }

        /// Whether the listing contained this physical file under a changed
        /// or exact revision. Missing historical markers may have independent
        /// retained metadata; changed locators are never assumed equivalent.
        #[must_use]
        pub fn observed_file(&self, file_id: &str) -> Option<&ObjectLocator> {
            self.objects.get(file_id)
        }
    }

    /// A marker authenticated from exact listed revision ciphertext, not
    /// merely a caller-supplied remote locator plus retained offline plaintext.
    pub struct AuthenticatedMarker(VerifiedWindow);

    /// Authenticate a listed marker against the actual CARRENC1 ciphertext,
    /// pinned keyring and signature. A filename cannot assert commit status.
    ///
    /// # Errors
    /// Wrong revision/size/hash, scope, marker schema or signature.
    pub fn authenticate_marker(
        scope: &RecoveryScope,
        key: &str,
        keys: &KeyringExportBundle,
        locator: &ObjectLocator,
        ciphertext: &[u8],
    ) -> Result<AuthenticatedMarker, PackError> {
        locator.validate(scope)?;
        if locator.encoded_bytes != ciphertext.len() as u64
            || locator.cipher_sha256_hex != sha256_bytes(ciphertext)
        {
            return Err(invalid(
                "shadow marker ciphertext differs from exact listed revision",
            ));
        }
        let signed = SignedCommitMarker::decrypt(ciphertext, keys, scope, key)?;
        authenticate_signed_marker(scope, key, locator, signed)
    }

    /// Authenticate a listed marker under its exact independently pinned
    /// historical activation, not the current policy or filename.
    ///
    /// # Errors
    /// Invalid ciphertext, signature, locator or unpinned activation.
    pub fn authenticate_history_marker(
        history: &RecoveryHistory,
        key: &str,
        keys: &KeyringExportBundle,
        locator: &ObjectLocator,
        ciphertext: &[u8],
    ) -> Result<AuthenticatedMarker, PackError> {
        if locator.encoded_bytes != ciphertext.len() as u64
            || locator.cipher_sha256_hex != sha256_bytes(ciphertext)
        {
            return Err(invalid(
                "shadow marker ciphertext differs from exact listed revision",
            ));
        }
        let signed = SignedCommitMarker::decrypt_for_history(ciphertext, keys, history, key)?;
        let scope = history.scope_for(signed.marker.authority.activation_seq)?;
        authenticate_signed_marker(&scope, key, locator, signed)
    }

    fn authenticate_signed_marker(
        scope: &RecoveryScope,
        key: &str,
        locator: &ObjectLocator,
        signed: SignedCommitMarker,
    ) -> Result<AuthenticatedMarker, PackError> {
        locator.validate(scope)?;
        let head = signed.marker.authority.head();
        let prefix = format!(
            "{}gen-{}-{}-att-",
            scope.sink.object_prefix, head.generation_seq, head.checkpoint_sha256
        );
        let attempt_id = locator
            .object_name
            .strip_prefix(&prefix)
            .and_then(|n| n.strip_suffix(super::COMMIT_ATTESTATION_SUFFIX))
            .filter(|id| safe_id(id, 128))
            .ok_or_else(|| {
                invalid("shadow marker name differs from authenticated commit and attempt")
            })?;
        let commitment = MarkerCommitment {
            attempt_id: attempt_id.to_owned(),
            marker_sha256_hex: sha256_bytes(&signed.canonical_bytes()?),
            locator: locator.clone(),
        };
        VerifiedWindow::verify(RetainedMarker { signed, commitment }, scope, key)
            .map(AuthenticatedMarker)
    }

    /// Exact missing or beyond-anchor revision with its committed window.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct WindowRevision {
        /// Committed generation.
        pub generation_seq: u64,
        /// Exact reservation identity.
        pub reservation_id: String,
        /// Exact counted proof of the affected window.
        pub proof_id: String,
        /// Exact pinned remote revision.
        pub locator: ObjectLocator,
    }

    impl WindowRevision {
        fn new(window: &VerifiedWindow, locator: ObjectLocator) -> Self {
            let a = &window.retained().signed.marker.authority;
            Self {
                generation_seq: a.reservation.generation_seq,
                reservation_id: a.reservation.reservation_id.clone(),
                proof_id: a.proof_id.clone(),
                locator,
            }
        }
    }

    /// Read-only reconciliation evidence, never Google deletion authority.
    /// Missing or residual objects do not themselves hold unrelated healthy
    /// target proofs; only irreconcilable listing/chain integrity is an error.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ShadowProtectionClassification {
        /// All present exact revisions reachable from any verified window/marker.
        pub protected_revisions: BTreeSet<ObjectLocator>,
        /// Missing anchored references, for exact incident cross-checks.
        pub missing_anchored_revisions: BTreeSet<WindowRevision>,
        /// Missing references of a valid but not yet anchored extension.
        pub missing_extension_revisions: BTreeSet<WindowRevision>,
        /// Routine non-marker residue for D1 reconciliation (not deletable).
        pub unreferenced_revisions: BTreeSet<ObjectLocator>,
        /// All authenticated marker attempts beyond the custody anchor.
        pub beyond_anchor_markers: BTreeSet<WindowRevision>,
    }

    /// All-window protection, including an authenticated contiguous
    /// unanchored extension. Missing earlier data and ordinary residue
    /// are explicit scoped evidence, not permanent all-window holds.
    ///
    /// # Errors
    /// Incomplete listing, unverified marker, gap, fork or changed revision.
    pub fn discover_protected_shadow_revisions(
        chain: &AnchoredChain,
        listing: &CompleteListing,
        listed_markers: &[AuthenticatedMarker],
    ) -> Result<ShadowProtectionClassification, PackError> {
        let verified = verify_listed_chain(chain, listing, listed_markers)?;
        let anchored_count = chain.metadata().windows().len();
        let mut classified = ShadowProtectionClassification {
            protected_revisions: BTreeSet::new(),
            missing_anchored_revisions: BTreeSet::new(),
            missing_extension_revisions: BTreeSet::new(),
            unreferenced_revisions: BTreeSet::new(),
            beyond_anchor_markers: BTreeSet::new(),
        };
        for (index, window) in verified.windows().iter().enumerate() {
            for locator in window.protected_locators() {
                if listing.contains_exact(&locator) {
                    classified.protected_revisions.insert(locator);
                } else if index < anchored_count {
                    classified
                        .missing_anchored_revisions
                        .insert(WindowRevision::new(window, locator));
                } else {
                    classified
                        .missing_extension_revisions
                        .insert(WindowRevision::new(window, locator));
                }
            }
        }
        for marker in listed_markers {
            let window = &marker.0;
            if window
                .retained()
                .signed
                .marker
                .authority
                .reservation
                .generation_seq
                > anchored_count as u64
            {
                classified.beyond_anchor_markers.insert(WindowRevision::new(
                    window,
                    window.retained().commitment.locator.clone(),
                ));
            }
            // Every equivalent marker attempt, not just the chosen canonical
            // representative used to check the predecessor graph.
            classified.protected_revisions.extend(
                window
                    .protected_locators()
                    .filter(|o| listing.contains_exact(o)),
            );
        }
        classified.unreferenced_revisions = listing
            .objects
            .values()
            .filter(|o| !classified.protected_revisions.contains(*o))
            .cloned()
            .collect();
        Ok(classified)
    }

    fn check_pinned_locator(
        listing: &CompleteListing,
        locator: &ObjectLocator,
        superseded_payload: bool,
    ) -> Result<(), PackError> {
        if listing.other_file_ids.contains(&locator.provider_file_id)
            || listing
                .observed_file(&locator.provider_file_id)
                .is_some_and(|o| {
                    // A confirmed historical loss can leave damaged bytes
                    // at the old name. Only the new, exact signed replacement
                    // can supply payload; the original revision stays missing.
                    o != locator
                        && !(superseded_payload
                            && o.drive_id == locator.drive_id
                            && o.parent_id == locator.parent_id
                            && o.object_name == locator.object_name)
                })
        {
            return Err(invalid("changed pinned shadow revision or scope"));
        }
        Ok(())
    }

    /// Validate ALL candidates and extend the exact anchored prefix only by
    /// a contiguous authenticated signed predecessor chain. Identical
    /// signed marker hashes deduplicate; no conflicting root is selected.
    /// This metadata verification does not itself authorize recovery past
    /// the anchor or establish a new independently anchored head.
    ///
    /// # Errors
    /// Incomplete listing, unverified candidate, gap, fork, scope or revision drift.
    pub fn verify_listed_chain(
        chain: &AnchoredChain,
        listing: &CompleteListing,
        listed_markers: &[AuthenticatedMarker],
    ) -> Result<VerifiedMetadata, PackError> {
        let metadata = chain.metadata();
        listing.verify_coverage(metadata.history())?;
        if listing.marker_candidates().count() != listed_markers.len() {
            return Err(invalid("incomplete listed shadow marker authentication"));
        }
        let mut seen = BTreeSet::new();
        let mut extension: BTreeMap<u64, &RetainedMarker> = BTreeMap::new();
        let anchored_count = metadata.windows().len();
        for listed in listed_markers {
            let retained = listed.0.retained();
            let locator = &retained.commitment.locator;
            if !locator
                .object_name
                .ends_with(super::COMMIT_ATTESTATION_SUFFIX)
                || !listing.contains_exact(locator)
                || !seen.insert(&locator.provider_file_id)
            {
                return Err(invalid("missing or duplicate exact listed marker evidence"));
            }
            let a = &retained.signed.marker.authority;
            let scope = metadata.history().scope_for(a.activation_seq)?;
            retained.signed.verify(&scope, metadata.verifying_key())?;
            retained.commitment.verify(&retained.signed, &scope)?;
            let seq = a.reservation.generation_seq;
            let index = seq
                .checked_sub(1)
                .and_then(|i| usize::try_from(i).ok())
                .ok_or_else(|| invalid("invalid listed shadow sequence"))?;
            let hash = canonical_sha256(&retained.signed)?;
            if let Some(expected) = metadata.windows().get(index) {
                if hash != expected.retained().commitment.marker_sha256_hex {
                    return Err(invalid("conflicting authenticated shadow commit root"));
                }
            } else if let Some(prior) = extension.get(&seq) {
                if hash != prior.commitment.marker_sha256_hex {
                    return Err(invalid("conflicting authenticated extension commit root"));
                }
                // Deterministic choice of identical signed bytes only.
                if locator < &prior.commitment.locator {
                    extension.insert(seq, retained);
                }
            } else {
                extension.insert(seq, retained);
            }
        }
        if anchored_count.saturating_add(extension.len()) > MAX_CHAIN_GENERATIONS {
            return Err(invalid("extended shadow chain exceeds finite bound"));
        }
        let retained = metadata
            .windows()
            .iter()
            .map(|w| w.retained().clone())
            .chain(extension.into_values().cloned())
            .collect();
        // This independently rechecks genesis, exact predecessor sequence
        // and reservation/checkpoint, activation monotonicity, signatures,
        // uniqueness and supersessions even beyond the custody-pinned prefix.
        let verified =
            VerifiedMetadata::verify(retained, metadata.history(), metadata.verifying_key())?;
        for window in verified.windows() {
            let retained = window.retained();
            let superseded = verified
                .superseding_window(retained.signed.marker.authority.reservation.generation_seq)
                .is_some();
            for locator in window.protected_locators() {
                check_pinned_locator(
                    listing,
                    &locator,
                    superseded && locator != retained.commitment.locator,
                )?;
            }
        }
        Ok(verified)
    }

    /// Strict normal discovery: even a valid contiguous extension requires
    /// a separately signed explicit disaster selection.
    ///
    /// # Errors
    /// Incomplete/invalid chain or any beyond-anchor marker.
    pub fn verify_listed_markers(
        chain: &AnchoredChain,
        listing: &CompleteListing,
        listed_markers: &[AuthenticatedMarker],
    ) -> Result<(), PackError> {
        if verify_listed_chain(chain, listing, listed_markers)?
            .windows()
            .len()
            != chain.metadata().windows().len()
        {
            return Err(invalid("authenticated listed shadow commit beyond anchor"));
        }
        Ok(())
    }
}

pub use carrack_aliyun_drive_protocol::{
    AliyunDownloadUrl, AliyunPreCreateJournalEntry, AliyunRemoteIdentity,
    AliyunSequentialPartTracker, AliyunUploadPartUrl, validate_aliyun_endpoint_allowed,
};

pub use carrack_gdrive_resumable::{
    DriveDownloadUrl, DriveVerificationDecision, GoogleDriveRemoteIdentity,
    evaluate_google_drive_verification, validate_google_drive_operation_allowed,
    validate_upload_uri_with_loopback,
};

fn valid_safe_token(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Durable 6-phase `K3`/`K4` OAuth refresh interlock phase shared between
/// `SinkAccountDO` (Byte-Mover Worker) and `carrack-control-worker` (`v2_sink_refresh_interlocks`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshInterlockPhase {
    /// Phase 1: durable operation ID recorded in `SinkAccountDO` & Control D1 (`intent`).
    Intent,
    /// Phase 2: retention authority hold/interlock armed in Control D1 (`interlock_armed`).
    InterlockArmed,
    /// Phase 3: provider OAuth refresh request dispatched (`dispatched`).
    Dispatched,
    /// Phase 4: candidate refreshed token staged durably in `SinkAccountDO` (`staged`).
    Staged,
    /// Phase 5: candidate promoted atomically in `SinkAccountDO` and Control D1 (`promoted`).
    Promoted,
    /// Phase 6: interlock hold cleared atomically alongside `credential_health` (`cleared`).
    Cleared,
    /// Terminal fenced/aborted phase when superseded by newer reauthorization/handoff (`fenced_aborted`).
    FencedAborted,
}

impl RefreshInterlockPhase {
    /// Canonical `SQLite` / HTTP wire string matching Migration `0118`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::InterlockArmed => "interlock_armed",
            Self::Dispatched => "dispatched",
            Self::Staged => "staged",
            Self::Promoted => "promoted",
            Self::Cleared => "cleared",
            Self::FencedAborted => "fenced_aborted",
        }
    }

    /// Parses a persisted phase string, failing closed on unknown values.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "intent" => Some(Self::Intent),
            "interlock_armed" => Some(Self::InterlockArmed),
            "dispatched" => Some(Self::Dispatched),
            "staged" => Some(Self::Staged),
            "promoted" => Some(Self::Promoted),
            "cleared" => Some(Self::Cleared),
            "fenced_aborted" => Some(Self::FencedAborted),
            _ => None,
        }
    }
}

/// Managed OAuth refresh issuer protocol for a cloud-drive sink account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AliyunRefreshIssuerKind {
    /// Official Aliyun consumer Open API JSON POST (`openapi.alipan.com/oauth/access_token`).
    #[default]
    #[serde(rename = "native_oauth")]
    NativeOAuth,
    /// `OpenList` online renewal GET service (`https://api.oplist.org/alicloud/renewapi`,
    /// issuer `openlist-online/v1`) with JWT identity and expiry validation.
    #[serde(rename = "openlist_online")]
    OpenListOnline,
}

impl AliyunRefreshIssuerKind {
    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeOAuth => "native_oauth",
            Self::OpenListOnline => "openlist_online",
        }
    }

    /// Parses canonical wire string representation.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "native_oauth" => Some(Self::NativeOAuth),
            "openlist_online" | "openlist-online/v1" => Some(Self::OpenListOnline),
            _ => None,
        }
    }
}

/// Unverified-signature structural JWT identity claims parsed from `OpenList` tokens
/// to reject cross-account substitution and expired grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenListJwtClaims {
    /// Subject (`sub`) identifying the Aliyun Drive account.
    pub sub: String,
    /// Audience (`aud`) identifying the OAuth client.
    pub aud: String,
    /// Expiry Unix timestamp in seconds (`exp`).
    pub exp_seconds: u64,
}

/// Parses `sub`, `aud`, and `exp` from an `OpenList` JWT (`header.payload.signature`).
///
/// # Errors
///
/// Returns a static error message if the token is not a 3-segment base64url JWT with
/// non-empty `sub`, `aud`, and positive integer `exp`.
pub fn parse_openlist_jwt_claims(token: &str) -> Result<OpenListJwtClaims, &'static str> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};

    let mut parts = token.trim().split('.');
    let Some(header) = parts.next() else {
        return Err("OpenList token missing JWT header");
    };
    let Some(payload) = parts.next() else {
        return Err("OpenList token missing JWT payload");
    };
    let Some(sig) = parts.next() else {
        return Err("OpenList token missing JWT signature");
    };
    if parts.next().is_some() || header.is_empty() || payload.is_empty() || sig.is_empty() {
        return Err("OpenList token must have exactly 3 non-empty JWT segments");
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| URL_SAFE.decode(payload))
        .map_err(|_| "OpenList JWT payload base64url decode failed")?;
    let val: serde_json::Value =
        serde_json::from_slice(&decoded).map_err(|_| "OpenList JWT payload is not JSON")?;
    let sub = val
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("OpenList JWT missing sub claim")?
        .to_owned();
    let aud = val
        .get("aud")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("OpenList JWT missing aud claim")?
        .to_owned();
    let exp_seconds = val
        .get("exp")
        .and_then(serde_json::Value::as_u64)
        .filter(|&e| e > 0)
        .ok_or("OpenList JWT missing positive exp claim")?;
    Ok(OpenListJwtClaims {
        sub,
        aud,
        exp_seconds,
    })
}

fn check_no_userinfo(parsed: &url::Url) -> Result<(), &'static str> {
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("provider URL must not contain embedded credentials");
    }
    Ok(())
}

fn is_allowed_local_http(parsed: &url::Url, allow_local_test_endpoints: bool) -> bool {
    let Some(host) = parsed.host_str() else {
        return false;
    };
    allow_local_test_endpoints
        && parsed.scheme() == "http"
        && matches!(
            host.to_ascii_lowercase().as_str(),
            "127.0.0.1" | "localhost"
        )
}

/// Validates a provider **API base origin** URL (strictly NO query, NO fragment,
/// NO userinfo, and NO path beyond `/`). Never accepts third-party renewal services
/// (`api.oplist.org`) or data-only download domains so account bearer tokens can
/// never be diverted away from the official provider API origin.
///
/// # Errors
///
/// Returns a static error message if the URL has disallowed scheme, host, path,
/// query, fragment, or userinfo.
pub fn validate_provider_api_base_url(
    raw_url: &str,
    provider_kind: SinkProviderKind,
    allow_local_test_endpoints: bool,
) -> Result<url::Url, &'static str> {
    if provider_kind == SinkProviderKind::AliyunDrive {
        return carrack_aliyun_drive_protocol::validate_aliyun_api_origin(
            raw_url,
            allow_local_test_endpoints,
        )
        .map_err(|_| "provider API host is outside the strict Carrack API origin allowlist");
    }
    let parsed = url::Url::parse(raw_url).map_err(|_| "invalid provider API base URL")?;
    check_no_userinfo(&parsed)?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("provider API base URL must not contain query or fragment");
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err("provider API base URL must be an origin without a path");
    }
    if is_allowed_local_http(&parsed, allow_local_test_endpoints) {
        return Ok(parsed);
    }
    if parsed.scheme() != "https" {
        return Err("provider API base URL must use https");
    }
    let host = parsed
        .host_str()
        .ok_or("provider API base URL missing host")?
        .to_ascii_lowercase();
    let allowed = match provider_kind {
        SinkProviderKind::GoogleDrive => host == "www.googleapis.com",
        SinkProviderKind::AliyunDrive => host == "openapi.alipan.com",
    };
    if !allowed {
        return Err("provider API host is outside the strict Carrack API origin allowlist");
    }
    Ok(parsed)
}

/// Validates an **OAuth token renewal** endpoint URL strictly pinned to the
/// configured provider and issuer kind (`NativeOAuth` vs `OpenListOnline`).
///
/// # Errors
///
/// Returns a static error message if the URL has disallowed scheme, host, fragment,
/// userinfo, or mismatched issuer host.
pub fn validate_oauth_token_url(
    raw_url: &str,
    provider_kind: SinkProviderKind,
    aliyun_issuer: AliyunRefreshIssuerKind,
    allow_local_test_endpoints: bool,
) -> Result<url::Url, &'static str> {
    let parsed = url::Url::parse(raw_url).map_err(|_| "invalid OAuth token endpoint URL")?;
    check_no_userinfo(&parsed)?;
    if parsed.fragment().is_some() {
        return Err("OAuth token endpoint URL must not contain a fragment");
    }
    if is_allowed_local_http(&parsed, allow_local_test_endpoints) {
        return Ok(parsed);
    }
    if parsed.scheme() != "https" {
        return Err("OAuth token endpoint URL must use https");
    }
    let host = parsed
        .host_str()
        .ok_or("OAuth token endpoint URL missing host")?
        .to_ascii_lowercase();
    let allowed = match (provider_kind, aliyun_issuer) {
        (SinkProviderKind::GoogleDrive, _) => {
            matches!(
                host.as_str(),
                "oauth2.googleapis.com" | "accounts.google.com"
            )
        }
        (SinkProviderKind::AliyunDrive, AliyunRefreshIssuerKind::NativeOAuth) => {
            host == "openapi.alipan.com"
        }
        (SinkProviderKind::AliyunDrive, AliyunRefreshIssuerKind::OpenListOnline) => {
            host == "api.oplist.org"
        }
    };
    if !allowed {
        return Err("OAuth token host is outside the pinned issuer allowlist");
    }
    Ok(parsed)
}

#[cfg(test)]
mod url_and_openlist_tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    #[test]
    fn url_allowlists_separate_oauth_api_and_data_origins() {
        // API base rejects renewal host api.oplist.org and query/path/fragment smuggling.
        assert!(
            validate_provider_api_base_url(
                "https://openapi.alipan.com",
                SinkProviderKind::AliyunDrive,
                false
            )
            .is_ok()
        );
        assert!(
            validate_provider_api_base_url(
                "https://api.oplist.org",
                SinkProviderKind::AliyunDrive,
                false
            )
            .is_err()
        );
        assert!(
            validate_provider_api_base_url(
                "https://openapi.alipan.com/foo",
                SinkProviderKind::AliyunDrive,
                false
            )
            .is_err()
        );
        assert!(
            validate_provider_api_base_url(
                "https://www.googleapis.com?foo=1",
                SinkProviderKind::GoogleDrive,
                false
            )
            .is_err()
        );
        assert!(
            validate_provider_api_base_url(
                "https://www.googleapis.com#frag",
                SinkProviderKind::GoogleDrive,
                false
            )
            .is_err()
        );

        // OAuth token allowlist pins issuer kind strictly.
        assert!(
            validate_oauth_token_url(
                "https://api.oplist.org/alicloud/renewapi",
                SinkProviderKind::AliyunDrive,
                AliyunRefreshIssuerKind::OpenListOnline,
                false
            )
            .is_ok()
        );
        assert!(
            validate_oauth_token_url(
                "https://api.oplist.org/alicloud/renewapi",
                SinkProviderKind::AliyunDrive,
                AliyunRefreshIssuerKind::NativeOAuth,
                false
            )
            .is_err()
        );
        assert!(
            validate_oauth_token_url(
                "https://openapi.alipan.com/oauth/access_token",
                SinkProviderKind::AliyunDrive,
                AliyunRefreshIssuerKind::NativeOAuth,
                false
            )
            .is_ok()
        );
        assert!(
            validate_oauth_token_url(
                "https://oauth2.googleapis.com/token",
                SinkProviderKind::GoogleDrive,
                AliyunRefreshIssuerKind::NativeOAuth,
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn url_allowlists_separate_upload_and_download_capabilities() {
        // Upload and download capabilities have distinct typed allowlists.
        assert!(
            AliyunUploadPartUrl::parse("https://cn-beijing-data.aliyundrive.net/part", false)
                .is_ok()
        );
        assert!(
            AliyunDownloadUrl::parse("https://cn-beijing-data.aliyundrive.net/part", false)
                .is_err()
        );
        assert!(
            AliyunDownloadUrl::parse("https://cn-beijing-data.aliyundrive.cloud/download", false)
                .is_ok()
        );
        assert!(AliyunUploadPartUrl::parse("https://api.oplist.org/part", false).is_err());
        assert!(
            validate_upload_uri_with_loopback("https://oauth2.googleapis.com/upload", false)
                .is_err()
        );
        assert!(
            DriveDownloadUrl::parse(
                "https://www.googleapis.com/drive/v3/files/file-1/revisions/rev-1?alt=media",
                false
            )
            .is_ok()
        );
        assert!(DriveDownloadUrl::parse("https://oauth2.googleapis.com/upload", false).is_err());
    }

    #[test]
    fn openlist_jwt_parser_extracts_sub_aud_exp() {
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let pay = URL_SAFE_NO_PAD.encode(br#"{"sub":"acct-1","aud":"client-1","exp":1900000000}"#);
        let tok = format!("{hdr}.{pay}.sig");
        let claims = parse_openlist_jwt_claims(&tok).expect("claims");
        assert_eq!(claims.sub, "acct-1");
        assert_eq!(claims.aud, "client-1");
        assert_eq!(claims.exp_seconds, 1_900_000_000);
        assert!(parse_openlist_jwt_claims("not-a-jwt").is_err());
    }

    #[test]
    fn aliyun_refresh_issuer_kind_serde_matches_as_str() {
        for kind in [
            AliyunRefreshIssuerKind::NativeOAuth,
            AliyunRefreshIssuerKind::OpenListOnline,
        ] {
            let wire = serde_json::to_string(&kind).expect("serialize");
            assert_eq!(wire, format!(r#""{}""#, kind.as_str()));
            let back: AliyunRefreshIssuerKind = serde_json::from_str(&wire).expect("deserialize");
            assert_eq!(back, kind);
        }
    }
}

#[cfg(test)]
#[path = "../../carrack-backup-pack/src/recovery_v2/shadow/test_support.rs"]
mod shadow_fixture;

#[cfg(test)]
mod shadow_tests {
    use super::shadow::*;
    use super::shadow_fixture::{Fixture, listing_page};

    #[test]
    fn protects_every_window_object_and_equivalent_verified_marker_attempt() {
        let f = Fixture::new();
        let (history, mut ciphertexts) = f.history(2);
        let chain = f.chain(&history);
        let mut locators = f.locators(&history);
        let (retry, bytes) = f.retain(history[0].signed.marker.authority.clone(), "retry-2");
        ciphertexts.insert(retry.commitment.locator.provider_file_id.clone(), bytes);
        locators.push(retry.commitment.locator.clone());
        let mut scan = ListingScan::new(&f.scope).unwrap();
        let url = scan.next_url().unwrap().unwrap();
        scan.accept_page(
            &url,
            &listing_page(&locators[..3], Some("next-page"), false),
        )
        .unwrap();
        let url = scan.next_url().unwrap().unwrap();
        scan.accept_page(&url, &listing_page(&locators[3..], None, false))
            .unwrap();
        let listing = scan.finish().unwrap();
        let markers = listing
            .marker_candidates()
            .map(|locator| {
                authenticate_marker(
                    &f.scope,
                    &f.signer.verifying_key_b64(),
                    &f.keys,
                    locator,
                    &ciphertexts[&locator.provider_file_id],
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let protected = discover_protected_shadow_revisions(&chain, &listing, &markers).unwrap();
        assert_eq!(
            protected.protected_revisions,
            locators.into_iter().collect()
        );
        assert_eq!(protected.protected_revisions.len(), 7);
        assert!(protected.missing_anchored_revisions.is_empty());
        assert!(protected.unreferenced_revisions.is_empty());
        assert!(discover_protected_shadow_revisions(&chain, &listing, &markers[..1]).is_err());
    }

    #[test]
    fn incomplete_and_conflicting_listing_can_never_yield_protection() {
        let f = Fixture::new();
        let (history, _) = f.history(2);
        let locators = f.locators(&history);
        let mut scan = ListingScan::new(&f.scope).unwrap();
        let url = scan.next_url().unwrap().unwrap();
        scan.accept_page(&url, &listing_page(&locators[..3], Some("next"), false))
            .unwrap();
        assert!(scan.finish().is_err());
        let mut scan = ListingScan::new(&f.scope).unwrap();
        let url = scan.next_url().unwrap().unwrap();
        assert!(
            scan.accept_page(&url, &listing_page(&locators, None, true))
                .is_err()
        );
        assert!(scan.finish().is_err());

        let mut scan = ListingScan::new(&f.scope).unwrap();
        let url = scan.next_url().unwrap().unwrap();
        scan.accept_page(&url, &listing_page(&locators[..3], Some("next"), false))
            .unwrap();
        let mut conflicting = locators[0].clone();
        conflicting.head_revision_id = "changed-revision".into();
        let url = scan.next_url().unwrap().unwrap();
        assert!(
            scan.accept_page(&url, &listing_page(&[conflicting], None, false))
                .is_err()
        );
        assert!(scan.finish().is_err());
    }

    #[test]
    fn shadow_marker_schema_not_filename_selects_commit_evidence() {
        let f = Fixture::new();
        let (history, ciphertexts) = f.history(1);
        let locator = &history[0].commitment.locator;
        let mut false_name = locator.clone();
        false_name.object_name = false_name.object_name.replace("gen-1-", "gen-9-");
        assert!(
            authenticate_marker(
                &f.scope,
                &f.signer.verifying_key_b64(),
                &f.keys,
                &false_name,
                &ciphertexts[&locator.provider_file_id]
            )
            .is_err()
        );
        let mut wrong = locator.clone();
        wrong.parent_id = "other-root".into();
        assert!(
            authenticate_marker(
                &f.scope,
                &f.signer.verifying_key_b64(),
                &f.keys,
                &wrong,
                &ciphertexts[&locator.provider_file_id]
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod shadow_reconciliation_tests {
    use super::shadow::*;
    use super::shadow_fixture::{Fixture, hash, listing_page};
    use carrack_backup_pack::{
        PackError,
        recovery_v2::shadow::{AnchoredChain, ObjectLocator, VerifiedWindow},
    };
    use std::collections::BTreeMap;

    fn classify(
        f: &Fixture,
        chain: &AnchoredChain,
        locators: &[ObjectLocator],
        ciphertexts: &BTreeMap<String, Vec<u8>>,
    ) -> Result<ShadowProtectionClassification, PackError> {
        let mut scan = ListingScan::new(&f.scope)?;
        let url = scan.next_url()?.unwrap();
        scan.accept_page(&url, &listing_page(locators, None, false))?;
        let listing = scan.finish()?;
        let markers = listing
            .marker_candidates()
            .map(|locator| {
                let ciphertext = ciphertexts.get(&locator.provider_file_id).ok_or_else(|| {
                    PackError::InvalidInput("missing marker test evidence".into())
                })?;
                authenticate_history_marker(
                    &f.pins(),
                    &f.signer.verifying_key_b64(),
                    &f.keys,
                    locator,
                    ciphertext,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        discover_protected_shadow_revisions(chain, &listing, &markers)
    }

    #[test]
    fn present_old_and_new_revisions_protected_despite_loss_residue_and_extension() {
        let f = Fixture::new();
        let (history, mut ciphertexts) = f.history(3);
        let chain = f.chain(&history[..2]);
        let all = f.locators(&history);
        let missing = all[1].clone();
        let mut listed = all
            .iter()
            .filter(|o| **o != missing)
            .cloned()
            .collect::<Vec<_>>();
        let mut residues = Vec::new();
        for label in ["precommit", "abandoned", "ambiguous-duplicate"] {
            let mut residue = all[4].clone();
            residue.provider_file_id = format!("residue-{label}");
            residue.object_name = format!("{}{label}.enc", f.scope.sink.object_prefix);
            residues.push(residue.clone());
            listed.push(residue);
        }
        let (duplicate, bytes) = f.retain(history[2].signed.marker.authority.clone(), "duplicate");
        listed.push(duplicate.commitment.locator.clone());
        ciphertexts.insert(duplicate.commitment.locator.provider_file_id.clone(), bytes);
        let c = classify(&f, &chain, &listed, &ciphertexts).unwrap();
        assert_eq!(c.protected_revisions.len(), 9);
        assert_eq!(c.unreferenced_revisions, residues.into_iter().collect());
        assert_eq!(c.missing_anchored_revisions.len(), 1);
        let lost = c.missing_anchored_revisions.first().unwrap();
        assert_eq!(lost.generation_seq, 1);
        assert_eq!(lost.reservation_id, "reservation-1");
        assert_eq!(lost.proof_id, "proof-1");
        assert_eq!(lost.locator, missing);
        assert_eq!(c.beyond_anchor_markers.len(), 2);
        assert!(
            c.beyond_anchor_markers
                .iter()
                .all(|r| r.generation_seq == 3 && c.protected_revisions.contains(&r.locator))
        );
        assert!(c.protected_revisions.contains(&all[0]));
        assert!(c.protected_revisions.contains(&all[2]));
        for locator in &all[3..] {
            assert!(c.protected_revisions.contains(locator));
        }
        assert!(c.missing_extension_revisions.is_empty());
    }

    #[test]
    fn repaired_window_keeps_exact_historical_revisions_protected() {
        let f = Fixture::new();
        let (history, ciphertexts) = f.repaired_history(&[(0, "loss-k")]);
        let chain = f.chain(&history);
        let mut listed = f.locators(&history);
        let intact = classify(&f, &chain, &listed, &ciphertexts).unwrap();
        assert_eq!(intact.protected_revisions, listed.iter().cloned().collect());

        let lost = listed[1].clone();
        listed[1].head_revision_id = "damaged-revision".into();
        let repaired = classify(&f, &chain, &listed, &ciphertexts).unwrap();
        assert_eq!(
            repaired.missing_anchored_revisions.first().unwrap().locator,
            lost
        );
        assert_eq!(repaired.unreferenced_revisions.first(), Some(&listed[1]));
        assert!(repaired.protected_revisions.contains(&listed[2]));
        assert!(repaired.protected_revisions.contains(&listed[6]));
        let unanchored = classify(&f, &f.chain(&history[..2]), &listed, &ciphertexts).unwrap();
        assert_eq!(
            unanchored
                .beyond_anchor_markers
                .first()
                .unwrap()
                .generation_seq,
            3
        );

        listed[1].object_name = format!("{}renamed.enc", f.scope.sink.object_prefix);
        assert!(classify(&f, &chain, &listed, &ciphertexts).is_err());
    }

    #[test]
    fn protection_hard_holds_corrupt_markers_forks_gaps_and_changed_pinned_revisions() {
        let f = Fixture::new();
        let (history, mut ciphertexts) = f.history(4);
        let chain = f.chain(&history[..2]);
        let valid = f.locators(&history[..3]);
        assert!(classify(&f, &chain, &valid, &ciphertexts).is_ok());
        let mut changed = valid.clone();
        changed[1].head_revision_id = "changed-revision".into();
        assert!(classify(&f, &chain, &changed, &ciphertexts).is_err());
        let meta = f.verify_metadata(&history);
        let gap: Vec<_> = meta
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
        assert!(classify(&f, &chain, &gap, &ciphertexts).is_err());
        let mut fork = history[2].signed.marker.authority.clone();
        fork.source_pin_sha256_hex = hash("forked source pin");
        let (branch, bytes) = f.retain(fork, "fork");
        let mut forked = valid.clone();
        forked.push(branch.commitment.locator.clone());
        ciphertexts.insert(branch.commitment.locator.provider_file_id.clone(), bytes);
        assert!(classify(&f, &chain, &forked, &ciphertexts).is_err());
        ciphertexts
            .get_mut(&history[2].commitment.locator.provider_file_id)
            .unwrap()[0] ^= 1;
        assert!(classify(&f, &chain, &valid, &ciphertexts).is_err());
        let mut scan = ListingScan::new(&f.scope).unwrap();
        let url = scan.next_url().unwrap().unwrap();
        scan.accept_page(&url, &listing_page(&valid, Some("unfinished"), false))
            .unwrap();
        assert!(scan.finish().is_err());
    }

    #[test]
    fn exact_prefix_forms_authenticate_in_data_plane_reader() {
        for prefix in ["carrack-v2-shadow-hl-raw", "carrack-v2-shadow-HL.raw-"] {
            let mut f = Fixture::new();
            f.scope.sink.object_prefix = prefix.into();
            let (history, bodies) = f.history(1);
            let chain = f.chain(&history);
            let c = classify(&f, &chain, &f.locators(&history), &bodies).unwrap();
            assert_eq!(c.protected_revisions.len(), 3);
        }
    }
    #[test]
    fn reactivation_across_principals_in_same_parent_requires_all_account_scans() {
        let mut f = Fixture::new();
        let (mut links, mut bodies) = f.history(1);
        let prev = links[0].signed.marker.authority.head();
        f.reactivate(false);
        f.scope.sink.account_id = "other-approved-account".into();
        f.scope.sink.object_prefix = "carrack-v2-shadow-Other.raw".into();
        *f.activations.last_mut().unwrap() = f.scope.activation();
        let cp = f.checkpoint(2, &prev);
        let (link, bytes) = f.retain(f.authority(prev, &cp, &f.manifest(2)), "second");
        bodies.insert(link.commitment.locator.provider_file_id.clone(), bytes);
        links.push(link);
        let pins = f.pins();
        let chain = f.chain(&links);
        let locators = f.locators(&links);
        let mut scans = ListingScan::for_history(&pins).unwrap();
        assert_eq!(scans.len(), 2);
        // Each principal can see only its own window's exact revisions,
        // or both if the folder is shared. A single scan is not complete.
        let mut listings = Vec::new();
        for scan in &mut scans {
            let account = &scan.scope().sink.account_id;
            let window = if account == "google-shadow" {
                &locators[..3]
            } else {
                &locators[3..]
            };
            let url = scan.next_url().unwrap().unwrap();
            scan.accept_page(&url, &listing_page(window, None, false))
                .unwrap();
        }
        for scan in scans {
            listings.push(scan.finish().unwrap());
        }
        let mut single = ListingScan::new(&f.scope).unwrap();
        let url = single.next_url().unwrap().unwrap();
        single
            .accept_page(&url, &listing_page(&locators[3..], None, false))
            .unwrap();
        assert!(CompleteListing::combine(&pins, vec![single.finish().unwrap()]).is_err());
        let combined = CompleteListing::combine(&pins, listings).unwrap();
        let markers = combined
            .marker_candidates()
            .map(|locator| {
                authenticate_history_marker(
                    &pins,
                    &f.signer.verifying_key_b64(),
                    &f.keys,
                    locator,
                    &bodies[&locator.provider_file_id],
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            discover_protected_shadow_revisions(&chain, &combined, &markers)
                .unwrap()
                .protected_revisions
                .len(),
            6
        );

        // Shared-folder duplicate observations deduplicate exact physical
        // revisions; changed checksum/revision in the second scan is a hold.
        let scan_all = |changed: bool| {
            ListingScan::for_history(&pins)
                .unwrap()
                .into_iter()
                .enumerate()
                .map(|(i, mut scan)| {
                    let mut entries = locators.clone();
                    if changed && i == 1 {
                        entries[0].head_revision_id = "different-revision".into();
                    }
                    let url = scan.next_url().unwrap().unwrap();
                    scan.accept_page(&url, &listing_page(&entries, None, false))
                        .unwrap();
                    scan.finish().unwrap()
                })
                .collect::<Vec<_>>()
        };
        assert!(CompleteListing::combine(&pins, scan_all(false)).is_ok());
        assert!(CompleteListing::combine(&pins, scan_all(true)).is_err());
    }
}
