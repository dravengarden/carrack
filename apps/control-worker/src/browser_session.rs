//! Carrack-owned revocable browser-session admission.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use worker::{D1Database, Env, Request, Response, Result, wasm_bindgen::JsValue};

use crate::http;

const COOKIE_NAME: &str = "__Host-carrack_session";
const CSRF_COOKIE_NAME: &str = "__Host-carrack_csrf";
const KEY_BINDING: &str = "BROWSER_SESSION_HMAC_KEY";
const SESSION_VERIFIER_DOMAIN: &[u8] = b"carrack.browser-session.v1\0";
const CSRF_VERIFIER_DOMAIN: &[u8] = b"carrack.browser-csrf.v1\0";
const SESSION_ID_HEX_LENGTH: usize = 32;
const CREDENTIAL_LENGTH: usize = 43;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Deserialize)]
struct SessionRow {
    credential_verifier_hex: String,
    csrf_verifier_hex: String,
    subject: String,
    email: Option<String>,
    role: String,
}

#[derive(Debug, Serialize)]
struct SessionStatus {
    authenticated: bool,
}

#[derive(Debug, Eq, PartialEq)]
struct SessionToken {
    id: String,
    credential: String,
}

#[derive(Debug)]
pub(crate) struct AuthenticatedSession {
    pub(crate) id: String,
    csrf_verifier_hex: String,
    pub(crate) identity: SessionIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionIdentity {
    pub(crate) subject: String,
    pub(crate) email: Option<String>,
    pub(crate) role: String,
}

pub(crate) enum MutationAdmission {
    NotPresented,
    Authenticated(SessionIdentity),
    Rejected {
        code: &'static str,
        message: &'static str,
        status: u16,
    },
}

fn valid_credential(value: &str) -> bool {
    value.len() == CREDENTIAL_LENGTH
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32)
}

fn parse_token(value: &str) -> Option<SessionToken> {
    let (id, credential) = value.split_once('.')?;
    (id.len() == SESSION_ID_HEX_LENGTH
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        && valid_credential(credential))
    .then(|| SessionToken {
        id: id.to_owned(),
        credential: credential.to_owned(),
    })
}

fn exact_cookie(request: &Request, name: &str) -> Result<Option<String>> {
    let Some(cookie) = request.headers().get("Cookie")? else {
        return Ok(None);
    };
    let mut values = cookie.split(';').filter_map(|part| {
        part.trim()
            .strip_prefix(name)
            .and_then(|value| value.strip_prefix('='))
    });
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Ok(None);
    }
    Ok(Some(value.to_owned()))
}

fn session_token(request: &Request) -> Result<Option<SessionToken>> {
    Ok(exact_cookie(request, COOKIE_NAME)?.and_then(|value| parse_token(&value)))
}

fn cookie_is_present(request: &Request, name: &str) -> Result<bool> {
    Ok(request.headers().get("Cookie")?.is_some_and(|cookie| {
        cookie.split(';').any(|part| {
            part.trim()
                .strip_prefix(name)
                .is_some_and(|value| value.starts_with('='))
        })
    }))
}

pub(crate) fn is_presented(request: &Request) -> Result<bool> {
    cookie_is_present(request, COOKIE_NAME)
}

fn verifier(key: &str, domain: &[u8], session_id: &str, credential: &str) -> Option<[u8; 32]> {
    let key = URL_SAFE_NO_PAD.decode(key).ok()?;
    if key.len() != 32 {
        return None;
    }
    let mut mac = HmacSha256::new_from_slice(&key).ok()?;
    mac.update(domain);
    mac.update(session_id.as_bytes());
    mac.update(b"\0");
    mac.update(credential.as_bytes());
    Some(mac.finalize().into_bytes().into())
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut value = [0_u8; N];
    getrandom::getrandom(&mut value)
        .map_err(|_| worker::Error::RustError("secure randomness unavailable".to_owned()))?;
    Ok(value)
}

fn random_credential() -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes::<32>()?))
}

fn valid_subject(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.bytes().any(|byte| byte.is_ascii_control())
}

/// Issue Carrack session and CSRF cookies for an externally authenticated identity.
///
/// The authentication provider must verify the identity and determine its
/// permitted Carrack role before calling this function. Carrack stores only
/// session credential verifiers, and enforces its own revocation and expiry.
///
/// # Errors
///
/// Returns an error if the session policy is invalid, secure randomness or
/// the session key is unavailable, or the D1 insert fails.
pub async fn issue_oidc_session(
    database: &D1Database,
    env: &Env,
    subject: &str,
    role: &str,
    created_at_ms: u64,
    lifetime_seconds: u64,
) -> Result<(String, String)> {
    if !valid_subject(subject)
        || !matches!(role, "viewer" | "operator")
        || !(5 * 60..=30 * 24 * 60 * 60).contains(&lifetime_seconds)
    {
        return Err(worker::Error::RustError(
            "browser session policy invalid".to_owned(),
        ));
    }
    let expires_at_ms = created_at_ms
        .checked_add(lifetime_seconds.checked_mul(1_000).ok_or_else(|| {
            worker::Error::RustError("browser session lifetime overflow".to_owned())
        })?)
        .ok_or_else(|| worker::Error::RustError("browser session expiry overflow".to_owned()))?;
    let session_id = hex::encode(random_bytes::<16>()?);
    let credential = random_credential()?;
    let csrf = random_credential()?;
    let key = env.secret(KEY_BINDING)?.to_string();
    let credential_verifier = verifier(&key, SESSION_VERIFIER_DOMAIN, &session_id, &credential)
        .ok_or_else(|| worker::Error::RustError("browser session HMAC key invalid".to_owned()))?;
    let csrf_verifier = verifier(&key, CSRF_VERIFIER_DOMAIN, &session_id, &csrf)
        .ok_or_else(|| worker::Error::RustError("browser session HMAC key invalid".to_owned()))?;
    database
        .prepare(
            "INSERT INTO browser_sessions (session_id, credential_verifier_hex, \
             csrf_verifier_hex, subject, email, role, created_at_ms, expires_at_ms) \
             VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7)",
        )
        .bind(&[
            JsValue::from_str(&session_id),
            JsValue::from_str(&hex::encode(credential_verifier)),
            JsValue::from_str(&hex::encode(csrf_verifier)),
            JsValue::from_str(subject),
            JsValue::from_str(role),
            value_u64(created_at_ms)?,
            value_u64(expires_at_ms)?,
        ])?
        .run()
        .await?;
    Ok((
        format!(
            "{COOKIE_NAME}={session_id}.{credential}; Path=/; Max-Age={lifetime_seconds}; \
             Secure; HttpOnly; SameSite=Lax"
        ),
        format!(
            "{CSRF_COOKIE_NAME}={csrf}; Path=/; Max-Age={lifetime_seconds}; \
             Secure; SameSite=Strict"
        ),
    ))
}

fn verifier_matches(
    key: &str,
    domain: &[u8],
    session_id: &str,
    credential: &str,
    expected_hex: &str,
) -> bool {
    if !valid_credential(credential) {
        return false;
    }
    let Ok(key) = URL_SAFE_NO_PAD.decode(key) else {
        return false;
    };
    if key.len() != 32 {
        return false;
    }
    let Ok(expected) = hex::decode(expected_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(&key) else {
        return false;
    };
    mac.update(domain);
    mac.update(session_id.as_bytes());
    mac.update(b"\0");
    mac.update(credential.as_bytes());
    mac.verify_slice(&expected).is_ok()
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(format!(
            "integer {value} exceeds the D1 JavaScript safe-integer range"
        )));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

async fn authenticate(
    request: &Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Option<AuthenticatedSession>> {
    let Some(token) = session_token(request)? else {
        return Ok(None);
    };
    let Ok(key) = env.secret(KEY_BINDING) else {
        return Ok(None);
    };
    let row = database
        .prepare(
            "SELECT credential_verifier_hex, csrf_verifier_hex, subject, email, role \
             FROM browser_sessions \
             WHERE session_id = ?1 AND expires_at_ms > ?2 AND revoked_at_ms IS NULL",
        )
        .bind(&[JsValue::from_str(&token.id), value_u64(now_ms)?])?
        .first::<SessionRow>(None)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(verifier_matches(
        &key.to_string(),
        SESSION_VERIFIER_DOMAIN,
        &token.id,
        &token.credential,
        &row.credential_verifier_hex,
    )
    .then_some(AuthenticatedSession {
        id: token.id,
        csrf_verifier_hex: row.csrf_verifier_hex,
        identity: SessionIdentity {
            subject: row.subject,
            email: row.email,
            role: row.role,
        },
    }))
}

pub(crate) async fn identity(
    request: &Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Option<AuthenticatedSession>> {
    authenticate(request, env, database, now_ms).await
}

pub(crate) async fn session_is_active(
    database: &D1Database,
    session_id: &str,
    now_ms: u64,
) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT session_id FROM browser_sessions
              WHERE session_id = ?1 AND expires_at_ms > ?2 AND revoked_at_ms IS NULL",
        )
        .bind(&[JsValue::from_str(session_id), value_u64(now_ms)?])?
        .first::<Value>(None)
        .await?
        .is_some())
}

fn same_origin_browser_headers(
    origin: Option<&str>,
    fetch_site: Option<&str>,
    browser_action: Option<&str>,
    expected_origin: &str,
) -> bool {
    if browser_action != Some("1") {
        return false;
    }
    match origin {
        Some(value) if value == expected_origin => {
            matches!(fetch_site, None | Some("same-origin" | "none"))
        }
        None | Some("null") => fetch_site == Some("same-origin"),
        Some(_) => false,
    }
}

fn logout_headers_are_safe(request: &Request) -> Result<bool> {
    let origin = request.headers().get("origin")?;
    let fetch_site = request.headers().get("sec-fetch-site")?;
    let browser_action = request.headers().get("x-carrack-browser-action")?;
    let expected_origin = request.url()?.origin().ascii_serialization();
    Ok(same_origin_browser_headers(
        origin.as_deref(),
        fetch_site.as_deref(),
        browser_action.as_deref(),
        &expected_origin,
    ))
}

fn mutation_headers_are_safe(request: &Request) -> Result<bool> {
    Ok(logout_headers_are_safe(request)?
        && request
            .headers()
            .get("content-type")?
            .and_then(|value| value.split(';').next().map(str::trim).map(str::to_owned))
            .as_deref()
            == Some("application/json"))
}

pub(crate) async fn authenticate_mutation(
    request: &Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<MutationAdmission> {
    if !cookie_is_present(request, COOKIE_NAME)? {
        return Ok(MutationAdmission::NotPresented);
    }
    if !mutation_headers_are_safe(request)? {
        return Ok(MutationAdmission::Rejected {
            code: "browser_mutation_authentication_required",
            message: "Same-origin browser session authentication is required",
            status: 401,
        });
    }
    let Some(session) = authenticate(request, env, database, now_ms).await? else {
        return Ok(MutationAdmission::Rejected {
            code: "browser_mutation_authentication_required",
            message: "Valid browser session authentication is required",
            status: 401,
        });
    };
    if session.identity.role != "operator" {
        return Ok(MutationAdmission::Rejected {
            code: "browser_mutation_forbidden",
            message: "Carrack session is read-only",
            status: 403,
        });
    }
    let csrf_cookie = exact_cookie(request, CSRF_COOKIE_NAME)?;
    let csrf_header = request.headers().get("x-carrack-csrf")?;
    let Ok(key) = env.secret(KEY_BINDING) else {
        return Ok(MutationAdmission::Rejected {
            code: "browser_csrf_required",
            message: "CSRF validation failed",
            status: 403,
        });
    };
    let csrf_matches = csrf_cookie
        .zip(csrf_header)
        .is_some_and(|(cookie, header)| {
            verifier_matches(
                &key.to_string(),
                CSRF_VERIFIER_DOMAIN,
                &session.id,
                &cookie,
                &session.csrf_verifier_hex,
            ) && verifier_matches(
                &key.to_string(),
                CSRF_VERIFIER_DOMAIN,
                &session.id,
                &header,
                &session.csrf_verifier_hex,
            )
        });
    if !csrf_matches {
        return Ok(MutationAdmission::Rejected {
            code: "browser_csrf_required",
            message: "CSRF validation failed",
            status: 403,
        });
    }
    Ok(MutationAdmission::Authenticated(session.identity))
}

fn clear_cookie(name: &str) -> String {
    format!("{name}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax")
}

fn clear_csrf_cookie() -> String {
    format!("{CSRF_COOKIE_NAME}=; Path=/; Max-Age=0; Secure; SameSite=Strict")
}

/// Return the bounded Carrack browser-session status.
///
/// # Errors
///
/// Returns a Workers runtime error when request headers, D1, or response
/// serialization fail.
pub async fn status(
    request: &Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let authenticated = authenticate(request, env, database, now_ms)
        .await?
        .is_some();
    Ok(Response::from_json(&SessionStatus { authenticated })?
        .with_headers(http::no_store_headers()?))
}

/// Revoke one valid Carrack browser session and clear browser credentials.
///
/// # Errors
///
/// Returns a Workers runtime error when headers, D1, or response serialization
/// fail.
pub async fn logout(
    request: &Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    if !logout_headers_are_safe(request)? {
        return http::error_response(
            "browser_origin_required",
            "Same-origin browser action headers are required",
            403,
        );
    }
    let session = authenticate(request, env, database, now_ms).await?;
    if let Some(session) = session {
        let Some(csrf_cookie) = exact_cookie(request, CSRF_COOKIE_NAME)? else {
            return http::error_response("browser_csrf_required", "CSRF validation failed", 403);
        };
        let Some(csrf_header) = request.headers().get("x-carrack-csrf")? else {
            return http::error_response("browser_csrf_required", "CSRF validation failed", 403);
        };
        let Ok(key) = env.secret(KEY_BINDING) else {
            return http::error_response("browser_csrf_required", "CSRF validation failed", 403);
        };
        let key = key.to_string();
        if !verifier_matches(
            &key,
            CSRF_VERIFIER_DOMAIN,
            &session.id,
            &csrf_cookie,
            &session.csrf_verifier_hex,
        ) || !verifier_matches(
            &key,
            CSRF_VERIFIER_DOMAIN,
            &session.id,
            &csrf_header,
            &session.csrf_verifier_hex,
        ) {
            return http::error_response("browser_csrf_required", "CSRF validation failed", 403);
        }
        database
            .prepare(
                "UPDATE browser_sessions SET revoked_at_ms = ?2 \
                 WHERE session_id = ?1 AND revoked_at_ms IS NULL",
            )
            .bind(&[JsValue::from_str(&session.id), value_u64(now_ms)?])?
            .run()
            .await?;
    }
    let headers = http::no_store_headers()?;
    headers.append("set-cookie", &clear_cookie(COOKIE_NAME))?;
    headers.append("set-cookie", &clear_csrf_cookie())?;
    Ok(Response::from_json(&SessionStatus {
        authenticated: false,
    })?
    .with_headers(headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const SESSION_ID: &str = "0123456789abcdef0123456789abcdef";
    const CREDENTIAL: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

    #[test]
    fn token_shape_is_exact_and_canonical() {
        let value = format!("{SESSION_ID}.{CREDENTIAL}");
        assert_eq!(
            parse_token(&value),
            Some(SessionToken {
                id: SESSION_ID.to_owned(),
                credential: CREDENTIAL.to_owned()
            })
        );
        assert!(parse_token(&value.to_ascii_uppercase()).is_none());
        assert!(parse_token(&format!("{value}.extra")).is_none());
        assert!(parse_token("short.invalid").is_none());
    }

    #[test]
    fn verifier_is_domain_and_session_bound() {
        let token_value = format!("{SESSION_ID}.{CREDENTIAL}");
        let token = parse_token(&token_value).unwrap();
        let expected =
            verifier(KEY, SESSION_VERIFIER_DOMAIN, &token.id, &token.credential).unwrap();
        assert!(verifier_matches(
            KEY,
            SESSION_VERIFIER_DOMAIN,
            &token.id,
            &token.credential,
            &hex::encode(expected)
        ));

        let other_value = format!("1123456789abcdef0123456789abcdef.{CREDENTIAL}");
        let other = parse_token(&other_value).unwrap();
        assert!(!verifier_matches(
            KEY,
            SESSION_VERIFIER_DOMAIN,
            &other.id,
            &other.credential,
            &hex::encode(expected)
        ));
        assert!(!verifier_matches(
            KEY,
            CSRF_VERIFIER_DOMAIN,
            &token.id,
            &token.credential,
            &hex::encode(expected)
        ));
        assert!(!verifier_matches(
            "invalid",
            SESSION_VERIFIER_DOMAIN,
            &token.id,
            &token.credential,
            &hex::encode(expected)
        ));
    }

    #[test]
    fn d1_timestamp_conversion_rejects_overflow_before_wasm() {
        assert!(value_u64(MAX_D1_SAFE_INTEGER + 1).is_err());
    }

    #[test]
    fn session_subject_is_bounded_and_control_free() {
        assert!(valid_subject("operator"));
        assert!(!valid_subject(""));
        assert!(!valid_subject("operator\nviewer"));
        assert!(!valid_subject(&"x".repeat(257)));
    }

    #[test]
    fn same_origin_browser_headers_allow_pwa_webkit_and_reject_cross_site() {
        let expected = "https://carrack.example.com";
        assert!(same_origin_browser_headers(
            Some(expected),
            Some("same-origin"),
            Some("1"),
            expected,
        ));
        assert!(same_origin_browser_headers(
            Some(expected),
            Some("none"),
            Some("1"),
            expected,
        ));
        assert!(same_origin_browser_headers(
            Some(expected),
            None,
            Some("1"),
            expected,
        ));
        assert!(same_origin_browser_headers(
            None,
            Some("same-origin"),
            Some("1"),
            expected,
        ));
        assert!(same_origin_browser_headers(
            Some("null"),
            Some("same-origin"),
            Some("1"),
            expected,
        ));
        assert!(!same_origin_browser_headers(
            Some(expected),
            Some("same-origin"),
            None,
            expected,
        ));
        assert!(!same_origin_browser_headers(
            Some(expected),
            Some("cross-site"),
            Some("1"),
            expected,
        ));
        assert!(!same_origin_browser_headers(
            Some(expected),
            Some("same-site"),
            Some("1"),
            expected,
        ));
        assert!(!same_origin_browser_headers(
            Some("https://evil.example"),
            Some("same-origin"),
            Some("1"),
            expected,
        ));
        assert!(!same_origin_browser_headers(
            None,
            None,
            Some("1"),
            expected
        ));
        assert!(!same_origin_browser_headers(
            Some("null"),
            Some("none"),
            Some("1"),
            expected,
        ));
    }
}
