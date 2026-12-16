//! Hawk-local cloud-drive credential bootstrap and redacted inspection.

use anyhow::{Context as _, Result, bail};
use carrack_cloud_drive_aliyun::{
    ADAPTER_KIND, AliyunAuthorizeConfig, aliyun_refresh_credential, generate_authorization_state,
};
use carrack_cloud_drive_credentials::{
    CredentialIdentity, CredentialMetadata, CredentialVault, SecretMaterial, VaultKey,
};
use clap::{Args, Subcommand};
use std::io::{IsTerminal as _, Read};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize as _, Zeroizing};

const MAXIMUM_STDIN_BYTES: u64 = 64 * 1024 + 2;
const MAXIMUM_CALLBACK_REQUEST_BYTES: usize = 64 * 1024;
const MAXIMUM_CALLBACK_CODE_BYTES: usize = 4096;
const DEFAULT_REDIRECT_URI: &str = "http://127.0.0.1:17341/callback";
const DEFAULT_SCOPE: &str = "user:base,file:all:read,file:all:write";

/// Cloud-drive CLI surface.
#[derive(Debug, Subcommand)]
pub(crate) enum CloudDriveCommand {
    /// Operate local credential state.
    Credential {
        /// Credential operation.
        #[command(subcommand)]
        command: CredentialCommand,
    },
    /// Run the interactive native-application authorization flow.
    Authorize {
        /// Authorization operation.
        #[command(subcommand)]
        command: AuthorizeCommand,
    },
}

/// Provider-specific credential operation.
#[derive(Debug, Subcommand)]
pub(crate) enum CredentialCommand {
    /// Initialize or inspect Aliyun Drive Open API credentials.
    Aliyun {
        /// Aliyun credential operation.
        #[command(subcommand)]
        command: AliyunCredentialCommand,
    },
}

/// Aliyun credential lifecycle operation.
#[derive(Debug, Subcommand)]
pub(crate) enum AliyunCredentialCommand {
    /// Initialize an absent vault from a refresh token read only from a pipe.
    Initialize {
        /// Non-secret vault binding and paths.
        #[command(flatten)]
        vault: VaultOptions,
    },
    /// Authenticate and print only redacted vault metadata.
    Inspect {
        /// Non-secret vault binding and paths.
        #[command(flatten)]
        vault: VaultOptions,
    },
    /// Re-encrypt one active credential for a new immutable destination generation.
    RebindGeneration {
        /// Source and target vault identities and paths.
        #[command(flatten)]
        vault: RebindVaultOptions,
    },
}

/// Interactive authorization operation.
#[derive(Debug, Subcommand)]
pub(crate) enum AuthorizeCommand {
    /// Authorize the Aliyun Drive Open API native application.
    Aliyun {
        /// Non-secret vault binding and paths.
        #[command(flatten)]
        vault: VaultOptions,
        /// Registered native application client ID.
        #[arg(long)]
        client_id: String,
        /// Local loopback redirect URI. Defaults to 127.0.0.1:17341/callback.
        #[arg(long)]
        redirect_uri: Option<String>,
        /// Comma-separated requested scope list.
        #[arg(long)]
        scope: Option<String>,
        /// Seconds to wait for the browser callback.
        #[arg(long, default_value_t = 600)]
        timeout_seconds: u64,
    },
}

/// Non-secret vault binding shared by initialization and inspection.
#[derive(Clone, Debug, Args)]
pub(crate) struct VaultOptions {
    /// Encrypted state file inside a private service state directory.
    #[arg(long)]
    state: PathBuf,
    /// 32-byte binary systemd credential containing the vault master key.
    #[arg(long)]
    key_file: PathBuf,
    /// Registered logical backup destination.
    #[arg(long)]
    destination_id: String,
    /// Immutable destination authorization and capability generation.
    #[arg(long)]
    destination_generation: String,
}

/// Explicit local credential rollover between immutable destination generations.
#[derive(Clone, Debug, Args)]
pub(crate) struct RebindVaultOptions {
    /// Existing encrypted state bound to the source generation.
    #[arg(long)]
    source_state: PathBuf,
    /// New encrypted state path; it must not already exist.
    #[arg(long)]
    target_state: PathBuf,
    /// 32-byte binary systemd credential shared by both vaults.
    #[arg(long)]
    key_file: PathBuf,
    /// Registered logical backup destination retained across the rollover.
    #[arg(long)]
    destination_id: String,
    /// Existing immutable destination generation.
    #[arg(long)]
    source_generation: String,
    /// New immutable destination generation.
    #[arg(long)]
    target_generation: String,
}

pub(crate) async fn run(command: CloudDriveCommand) -> Result<()> {
    match command {
        CloudDriveCommand::Credential {
            command: CredentialCommand::Aliyun { command },
        } => match command {
            AliyunCredentialCommand::Initialize { vault } => {
                if std::io::stdin().is_terminal() {
                    bail!(
                        "refusing to echo a refresh token in a terminal; pipe it on stdin from a private credential source"
                    );
                }
                let metadata = initialize_aliyun(&vault, std::io::stdin(), now_unix_ms()?)?;
                println!("{}", serde_json::to_string_pretty(&metadata)?);
            }
            AliyunCredentialCommand::Inspect { vault } => {
                let metadata = open_vault(&vault)?.load()?.metadata();
                println!("{}", serde_json::to_string_pretty(&metadata)?);
            }
            AliyunCredentialCommand::RebindGeneration { vault } => {
                let metadata = rebind_aliyun_generation(&vault, now_unix_ms()?)?;
                println!("{}", serde_json::to_string_pretty(&metadata)?);
            }
        },
        CloudDriveCommand::Authorize {
            command:
                AuthorizeCommand::Aliyun {
                    vault,
                    client_id,
                    redirect_uri,
                    scope,
                    timeout_seconds,
                },
        } => {
            authorize_aliyun(&vault, &client_id, redirect_uri, scope, timeout_seconds).await?;
        }
    }
    Ok(())
}

/// Runs the interactive native-application OAuth flow and stores the returned
/// refresh credential in the local encrypted vault.
async fn authorize_aliyun(
    options: &VaultOptions,
    client_id: &str,
    redirect_uri: Option<String>,
    scope: Option<String>,
    timeout_seconds: u64,
) -> Result<()> {
    let redirect_uri = redirect_uri.unwrap_or_else(|| DEFAULT_REDIRECT_URI.to_owned());
    let scope_list: Vec<String> = scope
        .unwrap_or_else(|| DEFAULT_SCOPE.to_owned())
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();
    let config = AliyunAuthorizeConfig {
        client_id: client_id.to_owned(),
        redirect_uri: redirect_uri.clone(),
        scope: scope_list,
    };
    if timeout_seconds == 0 || timeout_seconds > 3600 {
        bail!("callback timeout must be between 1 and 3600 seconds");
    }
    let mut state = generate_authorization_state()
        .map_err(|_| anyhow::anyhow!("failed to generate authorization state"))?;
    let url = config
        .authorization_url(&state)
        .map_err(|_| anyhow::anyhow!("Aliyun authorization configuration is invalid"))?;
    let port = parse_callback_port(&redirect_uri)?;
    println!(
        "Open this URL in a browser and authorize the application (state {}):",
        *state
    );
    println!("{url}");
    let mut code = wait_for_callback(port, &state, Duration::from_secs(timeout_seconds))
        .await
        .context("wait for Aliyun authorization callback")?;
    state.zeroize();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .context("build authorization HTTP client")?;
    let credential = config
        .exchange_authorization_code(&code, &client)
        .await
        .map_err(|_| anyhow::anyhow!("Aliyun rejected the authorization code"))?;
    code.zeroize();
    let metadata = initialize_aliyun_material(options, credential, now_unix_ms()?)
        .context("initialize encrypted Aliyun credential vault")?;
    println!("{}", serde_json::to_string_pretty(&metadata)?);
    Ok(())
}

/// Listens on the loopback callback port until the provider redirects the
/// browser with the authorization code and the matching CSRF state.
async fn wait_for_callback(
    port: u16,
    expected_state: &str,
    timeout: Duration,
) -> Result<Zeroizing<String>> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .context("bind loopback authorization callback listener")?;
    let outcome = tokio::time::timeout(timeout, async {
        loop {
            let (mut socket, _) = listener
                .accept()
                .await
                .context("accept authorization callback connection")?;
            let request = read_http_head(&mut socket).await?;
            match parse_callback_request(&request, expected_state) {
                Ok(code) => {
                    write_http_response(&mut socket, 200, "Authorization complete").await?;
                    return Ok::<Zeroizing<String>, anyhow::Error>(code);
                }
                Err(()) => {
                    write_http_response(&mut socket, 400, "Invalid authorization callback").await?;
                }
            }
        }
    })
    .await
    .context("authorization callback timed out")??;
    Ok(outcome)
}

/// Reads one bounded HTTP request head (request line and headers) from the
/// callback socket.
async fn read_http_head(socket: &mut tokio::net::TcpStream) -> Result<Zeroizing<Vec<u8>>> {
    use tokio::io::AsyncReadExt as _;
    let mut buffer = Zeroizing::new(Vec::with_capacity(4096));
    let mut chunk = [0u8; 1024];
    loop {
        let read = socket
            .read(&mut chunk)
            .await
            .context("read authorization callback request")?;
        if read == 0 {
            bail!("authorization callback connection closed early");
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAXIMUM_CALLBACK_REQUEST_BYTES {
            bail!("authorization callback request is too large");
        }
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(buffer);
        }
    }
}

/// Extracts the authorization code from a `GET /callback?code=...&state=...`
/// request and verifies the CSRF state.
fn parse_callback_request(request: &[u8], expected_state: &str) -> Result<Zeroizing<String>, ()> {
    let head = std::str::from_utf8(request).map_err(|_| ())?;
    let request_line = head.lines().next().ok_or(())?;
    let mut parts = request_line.split_whitespace();
    if parts.next() != Some("GET") {
        return Err(());
    }
    let target = parts.next().ok_or(())?;
    let (path, query) = target.split_once('?').ok_or(())?;
    if path != "/callback" {
        return Err(());
    }
    let mut code: Option<Zeroizing<String>> = None;
    let mut state: Option<String> = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(())?;
        match key {
            "code" => {
                let decoded = percent_decode(value)?;
                if decoded.is_empty() || decoded.len() > MAXIMUM_CALLBACK_CODE_BYTES {
                    return Err(());
                }
                code = Some(Zeroizing::new(decoded));
            }
            "state" => state = Some(percent_decode(value)?),
            _ => {}
        }
    }
    let state = state.ok_or(())?;
    if state != expected_state {
        return Err(());
    }
    code.ok_or(())
}

fn percent_decode(value: &str) -> Result<String, ()> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = bytes
                .get(index + 1..index + 3)
                .ok_or(())?
                .iter()
                .map(|byte| char::from(*byte))
                .collect::<String>();
            let byte = u8::from_str_radix(&hex, 16).map_err(|_| ())?;
            decoded.push(byte);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| ())
}

async fn write_http_response(
    socket: &mut tokio::net::TcpStream,
    status: u16,
    message: &str,
) -> Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let reason = if status == 200 { "OK" } else { "Bad Request" };
    let body = format!(
        "<!doctype html><html><body><h1>{}</h1></body></html>",
        html_escape(message)
    );
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    socket
        .write_all(response.as_bytes())
        .await
        .context("write authorization callback response")?;
    socket
        .shutdown()
        .await
        .context("close authorization callback")
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn parse_callback_port(redirect_uri: &str) -> Result<u16> {
    let parsed = url::Url::parse(redirect_uri).context("parse redirect URI")?;
    parsed
        .port()
        .or_else(|| {
            if parsed.scheme() == "https" {
                Some(443)
            } else {
                None
            }
        })
        .filter(|port| *port > 0)
        .context("redirect URI must declare an explicit port")
}

fn initialize_aliyun(
    options: &VaultOptions,
    input: impl Read,
    now_unix_ms: i64,
) -> Result<CredentialMetadata> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .take(MAXIMUM_STDIN_BYTES)
        .read_to_end(&mut bytes)
        .context("read Aliyun refresh credential from stdin")?;
    strip_single_line_ending(&mut bytes);
    let credential = aliyun_refresh_credential(std::mem::take(&mut *bytes))
        .map_err(|_| anyhow::anyhow!("Aliyun refresh credential is invalid"))?;
    bytes.zeroize();
    initialize_aliyun_material(options, credential, now_unix_ms)
}

fn initialize_aliyun_material(
    options: &VaultOptions,
    credential: SecretMaterial,
    now_unix_ms: i64,
) -> Result<CredentialMetadata> {
    open_vault(options)?
        .initialize(credential, now_unix_ms)
        .context("initialize encrypted Aliyun credential vault")
}

fn rebind_aliyun_generation(
    options: &RebindVaultOptions,
    now_unix_ms: i64,
) -> Result<CredentialMetadata> {
    if options.source_state == options.target_state {
        bail!("source and target credential state paths must differ");
    }
    if options.source_generation == options.target_generation {
        bail!("source and target credential generations must differ");
    }
    let source = VaultOptions {
        state: options.source_state.clone(),
        key_file: options.key_file.clone(),
        destination_id: options.destination_id.clone(),
        destination_generation: options.source_generation.clone(),
    };
    let source_snapshot = open_vault(&source)?
        .load()
        .context("load source Aliyun credential generation")?;
    if source_snapshot.candidate().is_some() {
        bail!("source credential has a pending rotation candidate");
    }
    let active = SecretMaterial::new(source_snapshot.active().expose().to_vec())
        .context("copy active Aliyun credential in memory")?;
    let target = VaultOptions {
        state: options.target_state.clone(),
        key_file: options.key_file.clone(),
        destination_id: options.destination_id.clone(),
        destination_generation: options.target_generation.clone(),
    };
    initialize_aliyun_material(&target, active, now_unix_ms)
        .context("rebind encrypted Aliyun credential generation")
}

fn open_vault(options: &VaultOptions) -> Result<CredentialVault> {
    let identity = CredentialIdentity::new(
        ADAPTER_KIND,
        &options.destination_id,
        &options.destination_generation,
    )
    .context("validate Aliyun credential identity")?;
    let key = VaultKey::read_systemd_credential(&options.key_file)
        .context("read Aliyun vault systemd credential")?;
    CredentialVault::new(&options.state, key, identity)
        .context("open encrypted Aliyun credential vault")
}

fn strip_single_line_ending(bytes: &mut Vec<u8>) {
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(bytes.len() - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(bytes.len() - 1);
    }
}

fn now_unix_ms() -> Result<i64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?;
    i64::try_from(duration.as_millis()).context("system time does not fit i64 milliseconds")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt as _;
    use tempfile::TempDir;

    const NOW: i64 = 1_785_700_000_000;

    fn fixture() -> (TempDir, VaultOptions) {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("private directory");
        let key_file = directory.path().join("vault.key");
        fs::write(&key_file, [83_u8; 32]).expect("key file");
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o400)).expect("private key");
        let options = VaultOptions {
            state: directory.path().join("aliyun.credential.json"),
            key_file,
            destination_id: "aliyun-primary".to_owned(),
            destination_generation: "canary-v1".to_owned(),
        };
        (directory, options)
    }

    #[test]
    fn initialization_reads_secret_from_stream_and_printable_state_is_redacted() {
        let (_directory, options) = fixture();
        let metadata = initialize_aliyun(&options, Cursor::new(b"refresh-secret-value\n"), NOW)
            .expect("initialize");
        assert_eq!(metadata.revision, 1);
        let serialized = serde_json::to_string(&metadata).expect("metadata");
        assert!(!serialized.contains("refresh-secret-value"));
        let disk = fs::read_to_string(&options.state).expect("encrypted state");
        assert!(!disk.contains("refresh-secret-value"));
        let snapshot = open_vault(&options).expect("vault").load().expect("state");
        assert_eq!(snapshot.active().expose(), b"refresh-secret-value");
    }

    #[test]
    fn multiline_or_empty_refresh_material_is_rejected_without_state() {
        let (_directory, options) = fixture();
        assert!(initialize_aliyun(&options, Cursor::new(b"first\nsecond\n"), NOW).is_err());
        assert!(!options.state.exists());
        assert!(initialize_aliyun(&options, Cursor::new(b"\n"), NOW).is_err());
        assert!(!options.state.exists());
    }

    #[test]
    fn initialize_never_overwrites_existing_vault() {
        let (_directory, options) = fixture();
        initialize_aliyun(&options, Cursor::new(b"first"), NOW).expect("initialize");
        assert!(initialize_aliyun(&options, Cursor::new(b"second"), NOW + 1).is_err());
        let snapshot = open_vault(&options).expect("vault").load().expect("state");
        assert_eq!(snapshot.active().expose(), b"first");
    }

    #[test]
    fn generation_rebind_is_secret_free_and_never_overwrites_target() {
        let (_directory, source) = fixture();
        initialize_aliyun(&source, Cursor::new(b"refresh-secret-value"), NOW)
            .expect("initialize source");
        let target_state = source.state.with_file_name("aliyun.canary-v2.json");
        let rebind = RebindVaultOptions {
            source_state: source.state.clone(),
            target_state: target_state.clone(),
            key_file: source.key_file.clone(),
            destination_id: source.destination_id.clone(),
            source_generation: source.destination_generation.clone(),
            target_generation: "canary-v2".to_owned(),
        };
        let metadata = rebind_aliyun_generation(&rebind, NOW + 1).expect("rebind");
        assert_eq!(metadata.identity.destination_generation, "canary-v2");
        let serialized = serde_json::to_string(&metadata).expect("metadata");
        assert!(!serialized.contains("refresh-secret-value"));
        let target = VaultOptions {
            state: target_state,
            key_file: source.key_file.clone(),
            destination_id: source.destination_id.clone(),
            destination_generation: "canary-v2".to_owned(),
        };
        let snapshot = open_vault(&target)
            .expect("target vault")
            .load()
            .expect("target state");
        assert_eq!(snapshot.active().expose(), b"refresh-secret-value");
        assert!(rebind_aliyun_generation(&rebind, NOW + 2).is_err());
    }
}

#[cfg(test)]
mod authorization_callback_tests {
    use super::*;

    fn callback_request(code: &str, state: &str) -> Vec<u8> {
        format!("GET /callback?code={code}&state={state} HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n")
            .into_bytes()
    }

    #[test]
    fn callback_parses_code_and_verifies_state() {
        let request = callback_request("code-alpha", "ab".repeat(16).as_str());
        let code = parse_callback_request(&request, &"ab".repeat(16)).expect("callback");
        assert_eq!(*code, "code-alpha");
    }

    #[test]
    fn callback_rejects_mismatched_state() {
        let request = callback_request("code-alpha", "ab".repeat(16).as_str());
        assert!(parse_callback_request(&request, &"cd".repeat(16)).is_err());
    }

    #[test]
    fn callback_rejects_missing_code_or_wrong_path() {
        let missing = b"GET /callback?state=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\n\r\n";
        assert!(parse_callback_request(missing, &"a".repeat(32)).is_err());
        let wrong_path =
            b"GET /other?code=x&state=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\n\r\n";
        assert!(parse_callback_request(wrong_path, &"a".repeat(32)).is_err());
        let not_get =
            b"POST /callback?code=x&state=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\n\r\n";
        assert!(parse_callback_request(not_get, &"a".repeat(32)).is_err());
    }

    #[test]
    fn callback_percent_decodes_code_and_state() {
        let state = "ab".repeat(16);
        // The provider redirect percent-encodes the code.
        let request =
            format!("GET /callback?code=code%2Dalpha&state={state} HTTP/1.1\r\n\r\n").into_bytes();
        let code = parse_callback_request(&request, &state).expect("callback");
        assert_eq!(*code, "code-alpha");
    }

    #[test]
    fn callback_port_requires_an_explicit_port() {
        assert_eq!(
            parse_callback_port("http://127.0.0.1:17341/callback").expect("port"),
            17_341
        );
        assert!(parse_callback_port("http://127.0.0.1/callback").is_err());
        assert!(parse_callback_port("not a url").is_err());
    }

    #[tokio::test]
    async fn loopback_callback_round_trip_delivers_the_code() {
        use tokio::io::AsyncWriteExt as _;
        // Reserve a free port, then release it so the callback listener can
        // bind it deterministically.
        let probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("probe bind");
        let port = probe.local_addr().expect("addr").port();
        drop(probe);
        let expected_state = "ab".repeat(16);
        let expected = expected_state.clone();
        let server = tokio::spawn(async move {
            wait_for_callback(port, &expected, Duration::from_secs(5))
                .await
                .expect("callback")
        });
        // Give the server a moment to bind, then send a forged redirect.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        socket
            .write_all(
                format!(
                    "GET /callback?code=code-loopback&state={expected_state} HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("write");
        socket.flush().await.expect("flush");
        let code = server.await.expect("server task");
        assert_eq!(*code, "code-loopback");
    }
}
