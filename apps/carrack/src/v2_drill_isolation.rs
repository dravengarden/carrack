//! Runtime proof of the drill's private root and explicit input mounts.
//! ProtectHome/ProtectSystem alone are not a filesystem isolation boundary.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use rustix::fs::{StatVfsMountFlags, statfs, statvfs};

use crate::v2_drill_evidence::valid_drill_id;
use crate::v2_operator::owner_private_directory;

pub(super) const INPUT_ROOT: &str = "/run/carrack-drill";
pub(super) const ONLINE_CREDENTIAL: &str = "google-online-restore-credential";
pub(super) const TRANSFER_CONFIG_NAME: &str = "transfer-config.jsonc";
const TMPFS_MAGIC: i64 = 0x0102_1994;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DrillMode {
    Fetch,
    OfflineApi,
    OfflineLocal,
    ShadowFetch,
    ShadowOfflineApi,
    ShadowOfflineLocal,
}

impl DrillMode {
    const fn suffix(self) -> &'static str {
        match self {
            Self::Fetch => "-fetch",
            Self::OfflineApi => "-offline-api",
            Self::OfflineLocal => "-offline-local",
            Self::ShadowFetch => "-shadow-fetch",
            Self::ShadowOfflineApi => "-shadow-offline-api",
            Self::ShadowOfflineLocal => "-shadow-offline-local",
        }
    }

    const fn offline(self) -> bool {
        !matches!(self, Self::Fetch | Self::ShadowFetch)
    }

    const fn shadow(self) -> bool {
        matches!(
            self,
            Self::ShadowFetch | Self::ShadowOfflineApi | Self::ShadowOfflineLocal
        )
    }

    fn input_names(self) -> BTreeSet<&'static str> {
        if self.shadow() {
            let mut names = BTreeSet::from([
                "carrack",
                "age",
                "env",
                "custody.age",
                "trust.json",
                "assignment.json",
            ]);
            if self.offline() {
                names.insert("keyring.age");
                names.insert(if self == Self::ShadowOfflineApi {
                    "fetch"
                } else {
                    "objects"
                });
            }
            return names;
        }
        let mut names = BTreeSet::from(["carrack", "age", "env", "authority.age"]);
        if self.offline() {
            names.extend(["keyring.age", "custody-evidence.json"]);
            names.insert(if self == Self::OfflineApi {
                "fetch"
            } else {
                "objects"
            });
        }
        names
    }

    fn optional_input_names(self) -> BTreeSet<&'static str> {
        if self.offline() {
            BTreeSet::new()
        } else {
            BTreeSet::from([TRANSFER_CONFIG_NAME])
        }
    }

    fn credential_names(self) -> BTreeSet<&'static str> {
        let mut names = BTreeSet::from(["drill-age-identity"]);
        if !self.offline() {
            names.insert(ONLINE_CREDENTIAL);
        } else if self.shadow() {
            names.insert("custody-signing-seed");
        }
        names
    }
}

pub(super) struct DrillEnvironment {
    pub(super) state: PathBuf,
    pub(super) runtime: PathBuf,
    pub(super) credentials: PathBuf,
    pub(super) drill_id: String,
}

fn read_only(path: &Path) -> Result<()> {
    ensure!(
        statvfs(path)?.f_flag.contains(StatVfsMountFlags::RDONLY),
        "drill input/runtime bind is not actually read-only: {}",
        path.display()
    );
    Ok(())
}

fn exact_names(root: &Path, names: &BTreeSet<&str>) -> Result<()> {
    let actual: BTreeSet<String> = fs::read_dir(root)?
        .map(|entry| {
            let entry = entry?;
            ensure!(
                !entry.file_type()?.is_symlink(),
                "drill input contains a symlink"
            );
            entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 drill input"))
        })
        .collect::<Result<_>>()?;
    ensure!(
        actual.iter().map(String::as_str).collect::<BTreeSet<_>>() == *names,
        "private drill view contains missing or unexpected input/credential names"
    );
    Ok(())
}

fn exact_names_with_optional(
    root: &Path,
    required: &BTreeSet<&str>,
    optional: &BTreeSet<&str>,
) -> Result<BTreeSet<String>> {
    let actual: BTreeSet<String> = fs::read_dir(root)?
        .map(|entry| {
            let entry = entry?;
            ensure!(
                !entry.file_type()?.is_symlink(),
                "drill input contains a symlink"
            );
            entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 drill input"))
        })
        .collect::<Result<_>>()?;
    let actual_refs: BTreeSet<&str> = actual.iter().map(String::as_str).collect();
    ensure!(
        required.is_subset(&actual_refs)
            && actual_refs
                .iter()
                .all(|name| required.contains(name) || optional.contains(name)),
        "private drill view contains missing or unexpected input/credential names"
    );
    Ok(actual)
}

fn check_inputs(mode: DrillMode, root: &Path, credentials: &Path) -> Result<()> {
    let required = mode.input_names();
    let optional = mode.optional_input_names();
    let present = exact_names_with_optional(root, &required, &optional)?;
    for name in &present {
        let path = root.join(name);
        let metadata = fs::symlink_metadata(&path)?;
        ensure!(
            if matches!(name.as_str(), "fetch" | "objects") {
                metadata.is_dir()
            } else {
                metadata.is_file()
            },
            "drill input has wrong file type"
        );
        read_only(&path)?;
    }
    if mode == DrillMode::OfflineApi {
        let fetch = root.join("fetch");
        exact_names(
            &fetch,
            &BTreeSet::from(["objects", "fetch-evidence.json", "fetch-provenance.json"]),
        )?;
        ensure!(
            fs::symlink_metadata(fetch.join("objects"))?.is_dir()
                && fs::symlink_metadata(fetch.join("fetch-evidence.json"))?.is_file()
                && fs::symlink_metadata(fetch.join("fetch-provenance.json"))?.is_file(),
            "API drill must bind the immutable fetch bundle, not arbitrary ciphertext inputs"
        );
        read_only(&fetch.join("fetch-evidence.json"))?;
        read_only(&fetch.join("fetch-provenance.json"))?;
        read_only(&fetch.join("objects"))?;
    }
    if mode == DrillMode::ShadowOfflineApi {
        let fetch = root.join("fetch");
        exact_names(&fetch, &BTreeSet::from(["objects", "fetch-evidence.json"]))?;
        ensure!(
            fs::symlink_metadata(fetch.join("objects"))?.is_dir()
                && fs::symlink_metadata(fetch.join("fetch-evidence.json"))?.is_file(),
            "shadow API drill requires the exact immutable clean fetch handoff"
        );
        read_only(&fetch.join("objects"))?;
        read_only(&fetch.join("fetch-evidence.json"))?;
    }
    let credentials_expected = mode.credential_names();
    exact_names(credentials, &credentials_expected)?;
    for name in credentials_expected {
        let path = credentials.join(name);
        ensure!(
            fs::symlink_metadata(&path)?.is_file(),
            "drill credential must be a regular systemd binding"
        );
        read_only(&path)?;
    }
    Ok(())
}

/// Inspect all visible paths outside the deliberately allowed subtrees.
/// Empty mountpoint placeholders are harmless; unexpected readable data,
/// symlinks or sockets in any other part of the root are not.
fn inspect_view(root: &Path, relative: &Path, allowed: &[PathBuf]) -> Result<()> {
    let directory = root.join(relative.strip_prefix("/").unwrap_or(relative));
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        let candidate = relative.join(entry.file_name());
        if allowed.contains(&candidate) {
            continue;
        }
        let kind = entry.file_type()?;
        if allowed.iter().any(|path| path.starts_with(&candidate)) {
            ensure!(
                kind.is_dir(),
                "unexpected non-directory ancestor in drill root: {}",
                candidate.display()
            );
            inspect_view(root, &candidate, allowed)?;
        } else if kind.is_dir() {
            // Explicit shield mounts can be unreadable; their contents
            // cannot be used as input. Other mounted paths are separately
            // rejected by the mountinfo check.
            let empty = match fs::read_dir(entry.path()) {
                Ok(mut entries) => entries.next().is_none(),
                Err(error)
                    if error.kind() == std::io::ErrorKind::PermissionDenied
                        && shield_path(&candidate) =>
                {
                    true
                }
                Err(error) => return Err(error.into()),
            };
            ensure!(
                empty,
                "unexpected visible host data in private drill root: {}",
                candidate.display()
            );
        } else {
            anyhow::bail!(
                "unexpected file, symlink or socket in private drill root: {}",
                candidate.display()
            );
        }
    }
    Ok(())
}

fn shield_path(path: &Path) -> bool {
    ["/home", "/root", "/run/user"]
        .iter()
        .any(|value| path == Path::new(value))
}

fn is_read_only_mount(options: &str) -> bool {
    options.split(',').any(|option| option == "ro")
}

fn check_private_tmpfs(path: &Path, must_be_read_only: bool) -> Result<()> {
    ensure!(
        statfs(path)?.f_type == TMPFS_MAGIC && fs::read_dir(path)?.next().is_none(),
        "drill scratch or mask is not an empty private tmpfs: {}",
        path.display()
    );
    if must_be_read_only {
        read_only(path)?;
    }
    Ok(())
}

fn check_private_devices() -> Result<()> {
    // PrivateDevices alone can still mount host shared memory, huge pages
    // and journal sockets. Check the actual empty, read-only tmpfs masks and
    // the finite generated device view; never trust the unit flag alone.
    for name in ["shm", "hugepages", "mqueue", "pts"] {
        check_private_tmpfs(&Path::new("/dev").join(name), true)?;
    }
    for entry in fs::read_dir("/dev")? {
        let entry = entry?;
        let name = entry.file_name();
        let kind = entry.file_type()?;
        match name.to_str() {
            Some("shm" | "hugepages" | "mqueue" | "pts" | "char") => {
                ensure!(kind.is_dir(), "unexpected private device directory");
            }
            Some("null" | "zero" | "full" | "random" | "urandom" | "tty" | "ptmx") => {
                ensure!(kind.is_char_device(), "unexpected private device node");
            }
            Some("stdin" | "stdout" | "stderr" | "fd" | "core") => {
                let expected = match name.to_str().unwrap_or_default() {
                    "stdin" => "/proc/self/fd/0",
                    "stdout" => "/proc/self/fd/1",
                    "stderr" => "/proc/self/fd/2",
                    "fd" => "/proc/self/fd",
                    _ => "/proc/kcore",
                };
                ensure!(
                    kind.is_symlink() && fs::read_link(entry.path())? == Path::new(expected),
                    "private device link escapes the kernel API"
                );
            }
            _ => anyhow::bail!(
                "unexpected entry in private /dev: {}",
                name.to_string_lossy()
            ),
        }
    }
    // systemd's /dev/char directory contains only links back to the seven
    // generated character devices, not arbitrary subtrees or sockets.
    for entry in fs::read_dir("/dev/char")? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_symlink()
                && [
                    "../null",
                    "../zero",
                    "../full",
                    "../random",
                    "../urandom",
                    "../tty",
                    "../ptmx"
                ]
                .iter()
                .any(|target| fs::read_link(entry.path()).is_ok_and(|p| p == Path::new(target))),
            "unexpected private /dev/char entry"
        );
    }
    Ok(())
}

fn kernel_api_mount(path: &Path, fstype: &str, options: &str) -> bool {
    // The minimal systemd root has a private proc view and read-only kernel
    // API filesystems. No ordinary data filesystem is permitted beneath them.
    if path == Path::new("/proc") {
        return fstype == "proc";
    }
    if path == Path::new("/sys") || path.starts_with("/sys/") {
        return is_read_only_mount(options)
            && matches!(
                fstype,
                "sysfs"
                    | "cgroup"
                    | "cgroup2"
                    | "securityfs"
                    | "pstore"
                    | "efivarfs"
                    | "bpf"
                    | "tracefs"
                    | "debugfs"
                    | "configfs"
                    | "fusectl"
                    | "tmpfs"
            );
    }
    false
}

fn validate_mounts(mountinfo: &str, allowed: &[PathBuf], mode: DrillMode) -> Result<()> {
    let mut root_seen = false;
    let names = mode.input_names();
    let optional = mode.optional_input_names();
    for line in mountinfo.lines() {
        let (fields, tail) = line.split_once(" - ").context("invalid drill mountinfo")?;
        let parts: Vec<_> = fields.split_ascii_whitespace().collect();
        let mut tail = tail.split_ascii_whitespace();
        let fstype = tail.next().context("missing drill filesystem type")?;
        ensure!(parts.len() >= 6, "invalid drill mountinfo fields");
        let path = parts[4];
        ensure!(
            !path.contains('\\'),
            "unexpected escaped mount path in private drill root"
        );
        let path = Path::new(path);
        let options = parts[5];
        if path == Path::new("/") {
            root_seen = true;
            ensure!(
                fstype == "tmpfs" && is_read_only_mount(options),
                "drill root is not an isolated read-only tmpfs-backed root"
            );
        } else if path == Path::new("/proc") {
            let _source = tail.next();
            let super_options = tail.next().context("missing proc isolation options")?;
            ensure!(
                kernel_api_mount(path, fstype, options)
                    && super_options
                        .split(',')
                        .any(|v| v == "hidepid=invisible" || v == "hidepid=2")
                    && super_options.split(',').any(|v| v == "subset=pid"),
                "drill proc exposes host processes or non-process kernel files"
            );
        } else if kernel_api_mount(path, fstype, options) {
            // Read-only kernel APIs only; checked above.
        } else if shield_path(path)
            || [
                "/dev",
                "/dev/shm",
                "/dev/mqueue",
                "/dev/hugepages",
                "/dev/pts",
                "/run/credentials",
            ]
            .iter()
            .any(|v| path == Path::new(v))
        {
            ensure!(
                fstype == "tmpfs" && is_read_only_mount(options),
                "private device/home/credential mount is not read-only tmpfs"
            );
        } else if ["/tmp", "/var/tmp", "/run"]
            .iter()
            .any(|v| path == Path::new(v))
        {
            ensure!(
                fstype == "tmpfs",
                "drill temporary mount is not private tmpfs"
            );
        } else if let Ok(relative) = path.strip_prefix(INPUT_ROOT) {
            ensure!(
                relative
                    .to_str()
                    .is_some_and(|name| names.contains(name) || optional.contains(name))
                    && is_read_only_mount(options),
                "unexpected nested or writable mount in the explicit drill inputs"
            );
        } else {
            // Only exact mountpoints, not arbitrary mounts underneath an
            // otherwise approved filesystem (including /nix/store).
            ensure!(
                allowed.iter().any(|expected| path == expected),
                "unexpected host mount in private drill root: {}",
                path.display()
            );
        }
    }
    ensure!(
        root_seen,
        "private drill mount namespace has no observable root"
    );
    Ok(())
}

fn check_network_isolation() -> Result<()> {
    // Do not send a probe to any external endpoint. The private namespace
    // must have only its loopback device, and the address-family restriction
    // must prevent even creation of IPv4/IPv6 TCP listeners.
    let interfaces = fs::read_to_string("/proc/self/net/dev")?;
    let names: Vec<_> = interfaces
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect();
    ensure!(
        names == ["lo"],
        "offline drill sees a non-loopback network interface"
    );
    for address in ["127.0.0.1:0", "[::1]:0"] {
        ensure!(
            std::net::TcpListener::bind(address).is_err(),
            "offline drill can open an Internet socket"
        );
    }
    Ok(())
}

fn check_os_release() -> Result<()> {
    // The only manager-provided metadata is public OS release identity.
    let os_release = Path::new("/run/host/os-release");
    let os_stage = Path::new("/run/host/.os-release-stage");
    if os_stage.exists() {
        exact_names(os_stage, &BTreeSet::from(["os-release"]))?;
        ensure!(
            os_stage.join("os-release").is_file(),
            "invalid OS release metadata"
        );
        read_only(&os_stage.join("os-release"))?;
    }
    if os_release.is_symlink() {
        ensure!(
            fs::read_link(os_release)? == Path::new(".os-release-stage/os-release"),
            "systemd OS metadata symlink escaped its staged file"
        );
        ensure!(os_stage.is_dir(), "missing staged OS release metadata");
    }
    if os_release.exists() {
        ensure!(os_release.is_file(), "invalid staged OS release metadata");
        read_only(os_release)?;
    }
    Ok(())
}

fn check_filesystem_view(
    mode: DrillMode,
    state_path: &Path,
    state: &Path,
    runtime: &Path,
    credentials: &Path,
) -> Result<()> {
    let mut allowed: Vec<_> = [
        "/nix/store",
        "/proc",
        "/sys",
        "/dev",
        "/tmp",
        "/var/tmp",
        "/run/host/os-release",
        "/run/host/.os-release-stage",
        INPUT_ROOT,
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    allowed.extend([
        state_path.to_owned(),
        state.to_owned(),
        runtime.to_owned(),
        credentials.to_owned(),
    ]);
    if !mode.offline() {
        // Only the public resolver configuration required for the
        // separate fetch unit. No host credential or runtime socket.
        for resolver in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"] {
            let path = Path::new(resolver);
            if path.try_exists()? {
                ensure!(
                    fs::symlink_metadata(path)?.is_file(),
                    "invalid bound resolver metadata"
                );
                read_only(path)?;
            }
            allowed.push(path.to_owned());
        }
    }
    inspect_view(Path::new("/"), Path::new("/"), &allowed)?;
    validate_mounts(&fs::read_to_string("/proc/self/mountinfo")?, &allowed, mode)?;
    check_os_release()?;
    check_private_devices()?;
    check_private_tmpfs(Path::new("/tmp"), false)?;
    check_private_tmpfs(Path::new("/var/tmp"), false)?;
    check_inputs(mode, Path::new(INPUT_ROOT), credentials)?;
    for socket in [
        "/dev/log",
        "/run/dbus/system_bus_socket",
        "/run/systemd/journal/socket",
        "/run/systemd/notify",
        "/var/run/docker.sock",
    ] {
        ensure!(
            !Path::new(socket).exists(),
            "drill can see a host control socket"
        );
    }
    Ok(())
}

fn check_mode_network(mode: DrillMode) -> Result<()> {
    if mode.offline() {
        check_network_isolation()?;
    } else {
        // Fetch needs only Internet families. Unlike the offline unit,
        // it uses the host network namespace, so an AF_UNIX abstract
        // socket would otherwise escape filesystem isolation.
        let probe = Path::new("/tmp/.carrack-fetch-unix-probe");
        match std::os::unix::net::UnixListener::bind(probe) {
            Ok(listener) => {
                drop(listener);
                fs::remove_file(probe)?;
                anyhow::bail!("online drill can open a host Unix socket");
            }
            Err(error) => ensure!(
                error.raw_os_error() == Some(rustix::io::Errno::AFNOSUPPORT.raw_os_error())
                    || error.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error()),
                "could not prove online drill address-family restriction"
            ),
        }
    }
    Ok(())
}

impl DrillEnvironment {
    pub(super) fn check(mode: DrillMode) -> Result<Self> {
        let environment_names: BTreeSet<_> = std::env::vars_os().map(|(name, _)| name).collect();
        let expected_names: BTreeSet<std::ffi::OsString> = [
            "STATE_DIRECTORY",
            "RUNTIME_DIRECTORY",
            "CREDENTIALS_DIRECTORY",
            "PATH",
        ]
        .into_iter()
        .map(Into::into)
        .collect();
        ensure!(
            environment_names == expected_names
                && std::env::var_os("PATH").as_deref() == Some(std::ffi::OsStr::new(INPUT_ROOT)),
            "drill inherited an environment outside its exact unit directory bindings"
        );
        let state_path = PathBuf::from(
            std::env::var_os("STATE_DIRECTORY")
                .context("missing dedicated drill StateDirectory")?,
        );
        let runtime_path = PathBuf::from(
            std::env::var_os("RUNTIME_DIRECTORY")
                .context("missing dedicated drill RuntimeDirectory")?,
        );
        let credentials = PathBuf::from(
            std::env::var_os("CREDENTIALS_DIRECTORY")
                .context("missing exact drill LoadCredential directory")?,
        );
        let unit = state_path
            .file_name()
            .and_then(|name| name.to_str())
            .context("invalid drill state identity")?;
        let drill_id = unit
            .strip_prefix("carrack-drill-")
            .and_then(|name| name.strip_suffix(mode.suffix()))
            .context("unexpected drill phase StateDirectory")?;
        ensure!(
            valid_drill_id(drill_id)
                && state_path == Path::new("/var/lib").join(unit)
                && runtime_path == Path::new("/run").join(unit)
                && credentials == Path::new("/run/credentials").join(format!("{unit}.service")),
            "drill directories are not the exact dedicated system-unit identities"
        );
        let state = state_path.canonicalize()?;
        let runtime = runtime_path.canonicalize()?;
        ensure!(
            state == state_path || state == Path::new("/var/lib/private").join(unit),
            "StateDirectory escapes its exact systemd private location"
        );
        ensure!(
            runtime == runtime_path,
            "RuntimeDirectory escapes its exact systemd location"
        );
        owner_private_directory(&state)?;
        owner_private_directory(&runtime)?;
        ensure!(
            statfs("/")?.f_type == TMPFS_MAGIC && statfs(&runtime)?.f_type == TMPFS_MAGIC,
            "drill root and secret scratch must be isolated tmpfs"
        );
        read_only(Path::new("/"))?;
        read_only(Path::new("/nix/store"))?;

        check_filesystem_view(mode, &state_path, &state, &runtime, &credentials)?;
        check_mode_network(mode)?;
        Ok(Self {
            state,
            runtime,
            credentials,
            drill_id: drill_id.to_owned(),
        })
    }
}

pub(super) fn check_offline() -> Result<()> {
    let mode = if Path::new(INPUT_ROOT).join("fetch").is_dir() {
        DrillMode::OfflineApi
    } else {
        DrillMode::OfflineLocal
    };
    DrillEnvironment::check(mode)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visible_host_data_socket_or_mount_outside_exact_inputs_is_rejected() -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::create_dir_all(root.path().join("run/carrack-drill"))?;
        fs::create_dir_all(root.path().join("nix/store"))?;
        fs::create_dir_all(root.path().join("home"))?;
        let allowed = vec![PathBuf::from(INPUT_ROOT), PathBuf::from("/nix/store")];
        inspect_view(root.path(), Path::new("/"), &allowed)?;
        fs::create_dir_all(root.path().join("srv/storage"))?;
        fs::write(
            root.path().join("srv/storage/original"),
            b"synthetic original data",
        )?;
        assert!(inspect_view(root.path(), Path::new("/"), &allowed).is_err());
        fs::remove_dir_all(root.path().join("srv"))?;
        fs::create_dir_all(root.path().join("run/dbus"))?;
        let _socket =
            std::os::unix::net::UnixListener::bind(root.path().join("run/dbus/system_bus_socket"))?;
        assert!(inspect_view(root.path(), Path::new("/"), &allowed).is_err());
        let mounts = "1 0 0:1 / / ro - tmpfs tmpfs ro\n2 1 0:2 / /nix/store ro - ext4 fixture ro\n";
        validate_mounts(mounts, &allowed, DrillMode::OfflineLocal)?;
        assert!(
            validate_mounts(
                &format!("{mounts}3 1 0:3 / /srv/storage ro - ext4 fixture ro\n"),
                &allowed,
                DrillMode::OfflineLocal,
            )
            .is_err()
        );
        assert!(
            validate_mounts(
                &format!(
                    "{mounts}3 1 0:3 / /run/carrack-drill/objects/extra ro - ext4 fixture ro\n"
                ),
                &allowed,
                DrillMode::OfflineLocal,
            )
            .is_err()
        );
        assert!(
            validate_mounts(
                &format!("{mounts}3 1 0:3 / /dev/shm rw - tmpfs host-shared rw\n"),
                &allowed,
                DrillMode::OfflineLocal,
            )
            .is_err()
        );
        assert!(
            validate_mounts(
                &mounts.replace("tmpfs tmpfs", "ext4 fixture"),
                &allowed,
                DrillMode::OfflineLocal
            )
            .is_err()
        );
        // Optional read-only transfer-config.jsonc is allowed ONLY in DrillMode::Fetch.
        let readonly_cfg = format!(
            "{mounts}3 1 0:3 / /run/carrack-drill/{TRANSFER_CONFIG_NAME} ro - ext4 fixture ro\n"
        );
        let writable_cfg = format!(
            "{mounts}3 1 0:3 / /run/carrack-drill/{TRANSFER_CONFIG_NAME} rw - ext4 fixture rw\n"
        );
        validate_mounts(&readonly_cfg, &allowed, DrillMode::Fetch)?;
        assert!(validate_mounts(&writable_cfg, &allowed, DrillMode::Fetch).is_err());
        assert!(validate_mounts(&readonly_cfg, &allowed, DrillMode::OfflineApi).is_err());
        assert!(validate_mounts(&readonly_cfg, &allowed, DrillMode::OfflineLocal).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "explicit local synthetic DynamicUser/RootDirectory isolation acceptance"]
    fn real_private_unit_has_no_unbound_host_paths_or_internet_sockets() -> Result<()> {
        let mode = if Path::new(INPUT_ROOT).join("fetch").is_dir() {
            DrillMode::OfflineApi
        } else {
            DrillMode::OfflineLocal
        };
        let environment = DrillEnvironment::check(mode)?;
        assert!(environment.state.is_dir());
        assert!(environment.credentials.is_dir());
        assert!(!Path::new("/srv/storage").exists());
        assert!(!Path::new("/etc/credstore.encrypted").exists());
        assert!(!Path::new("/run/dbus/system_bus_socket").exists());
        Ok(())
    }

    #[test]
    #[ignore = "explicit local synthetic online-fetch namespace acceptance; no network request"]
    fn real_fetch_unit_has_only_named_inputs_and_no_host_unix_sockets() -> Result<()> {
        let environment = DrillEnvironment::check(DrillMode::Fetch)?;
        assert!(environment.credentials.join(ONLINE_CREDENTIAL).is_file());
        assert!(!Path::new("/srv/storage").exists());
        assert!(!Path::new("/run/systemd/journal/socket").exists());
        Ok(())
    }
}

#[cfg(test)]
mod shadow_tests {
    use super::*;

    #[test]
    fn shadow_drill_modes_have_disjoint_secret_and_payload_inputs() {
        let fetch = DrillMode::ShadowFetch;
        let api = DrillMode::ShadowOfflineApi;
        let local = DrillMode::ShadowOfflineLocal;
        assert!(!fetch.offline() && api.offline() && local.offline());
        assert!(fetch.credential_names().contains(ONLINE_CREDENTIAL));
        assert!(!fetch.credential_names().contains("custody-signing-seed"));
        assert!(!fetch.input_names().contains("keyring.age"));
        for offline in [api, local] {
            assert!(!offline.credential_names().contains(ONLINE_CREDENTIAL));
            assert!(offline.credential_names().contains("custody-signing-seed"));
            assert!(offline.input_names().contains("keyring.age"));
            assert!(offline.optional_input_names().is_empty());
        }
        assert!(api.input_names().contains("fetch") && !api.input_names().contains("objects"));
        assert!(local.input_names().contains("objects") && !local.input_names().contains("fetch"));
        assert!(
            !DrillMode::OfflineLocal
                .credential_names()
                .contains("custody-signing-seed")
        );
    }
}
