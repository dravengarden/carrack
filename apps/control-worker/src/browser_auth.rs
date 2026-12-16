//! Cloudflare Access authentication for browser control-plane routes.

use std::cell::RefCell;
use std::collections::HashMap;

use base64::Engine;
use js_sys::{Array, JSON, Object, Reflect, Uint8Array};
use serde::{Deserialize, Serialize};
use web_sys::{CryptoKey, WorkerGlobalScope};
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::JsFuture;
use worker::{Env, Fetch, Request, Result, Url};

const MAX_ASSERTION_BYTES: usize = 16 * 1024;
const MAX_JWKS_BYTES: usize = 64 * 1024;

thread_local! {
    static KEY_SETS: RefCell<HashMap<String, KeySet>> = RefCell::new(HashMap::new());
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AccessConfig {
    issuer: String,
    audience: String,
    certs_url: Url,
}

/// Verified human identity from a Cloudflare Access application token.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BrowserIdentity {
    /// Stable Cloudflare Access subject.
    pub subject: String,
    /// Display-only authenticated email claim.
    pub email: String,
}

#[derive(Clone, Debug, Deserialize)]
struct KeySet {
    keys: Vec<RsaJwk>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct RsaJwk {
    kty: String,
    kid: String,
    alg: String,
    #[serde(rename = "use")]
    key_use: String,
    n: String,
    e: String,
}

#[derive(Debug, Deserialize)]
struct AccessHeader {
    alg: String,
    kid: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct AccessClaims {
    #[serde(rename = "type")]
    identity_type: String,
    sub: String,
    email: String,
    iss: String,
    aud: Audience,
    exp: u64,
}

struct ParsedAssertion {
    header: AccessHeader,
    claims: AccessClaims,
    signed: String,
    signature: Vec<u8>,
}

fn access_config_values(team_domain: &str, audience: &str) -> Option<AccessConfig> {
    if audience.is_empty()
        || audience.len() > 512
        || audience.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return None;
    }
    let parsed = Url::parse(team_domain).ok()?;
    let hostname = parsed.host_str()?;
    if parsed.scheme() != "https"
        || !hostname.ends_with(".cloudflareaccess.com")
        || hostname == ".cloudflareaccess.com"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let issuer = parsed.origin().ascii_serialization();
    let certs_url = Url::parse(&format!("{issuer}/cdn-cgi/access/certs")).ok()?;
    Some(AccessConfig {
        issuer,
        audience: audience.to_owned(),
        certs_url,
    })
}

fn access_config(env: &Env) -> Option<AccessConfig> {
    let team_domain = env.var("ACCESS_TEAM_DOMAIN").ok()?.to_string();
    let audience = env.var("ACCESS_POLICY_AUD").ok()?.to_string();
    access_config_values(&team_domain, &audience)
}

fn valid_jwk(key: &RsaJwk) -> bool {
    key.kty == "RSA"
        && key.alg == "RS256"
        && key.key_use == "sig"
        && !key.kid.is_empty()
        && key.kid.len() <= 512
        && !key.n.is_empty()
        && key.n.len() <= 2048
        && !key.e.is_empty()
        && key.e.len() <= 32
}

async fn fetch_key_set(config: &AccessConfig) -> Option<KeySet> {
    let mut response = Fetch::Url(config.certs_url.clone()).send().await.ok()?;
    if response.status_code() != 200 {
        return None;
    }
    let body = response.text().await.ok()?;
    if body.len() > MAX_JWKS_BYTES {
        return None;
    }
    let key_set = serde_json::from_str::<KeySet>(&body).ok()?;
    (!key_set.keys.is_empty() && key_set.keys.len() <= 32 && key_set.keys.iter().all(valid_jwk))
        .then_some(key_set)
}

async fn key_set(config: &AccessConfig, key_id: &str) -> Option<KeySet> {
    if let Some(cached) = KEY_SETS.with(|sets| sets.borrow().get(&config.issuer).cloned())
        && cached.keys.iter().any(|key| key.kid == key_id)
    {
        return Some(cached);
    }
    let fetched = fetch_key_set(config).await?;
    KEY_SETS.with(|sets| {
        sets.borrow_mut()
            .insert(config.issuer.clone(), fetched.clone());
    });
    Some(fetched)
}

fn decode_json_segment<T: for<'de> Deserialize<'de>>(segment: &str) -> Option<T> {
    if segment.is_empty() || segment.len() > MAX_ASSERTION_BYTES {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn parse_assertion(token: &str) -> Option<ParsedAssertion> {
    let mut segments = token.split('.');
    let header_segment = segments.next()?;
    let claims_segment = segments.next()?;
    let signature_segment = segments.next()?;
    if segments.next().is_some() {
        return None;
    }
    let header = decode_json_segment::<AccessHeader>(header_segment)?;
    let claims = decode_json_segment::<AccessClaims>(claims_segment)?;
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature_segment)
        .ok()?;
    if signature.is_empty() || signature.len() > 1024 {
        return None;
    }
    Some(ParsedAssertion {
        header,
        claims,
        signed: format!("{header_segment}.{claims_segment}"),
        signature,
    })
}

fn claims_identity(
    assertion: &ParsedAssertion,
    config: &AccessConfig,
    now_seconds: u64,
) -> Option<BrowserIdentity> {
    let claims = &assertion.claims;
    let audience_matches = match &claims.aud {
        Audience::One(value) => value == &config.audience,
        Audience::Many(values) => values.iter().any(|value| value == &config.audience),
    };
    if assertion.header.alg != "RS256"
        || assertion.header.kid.is_empty()
        || assertion.header.kid.len() > 512
        || claims.identity_type != "app"
        || claims.iss != config.issuer
        || !audience_matches
        || claims.exp <= now_seconds
        || claims.exp > now_seconds.saturating_add(86_400)
        || claims.sub.is_empty()
        || claims.sub.len() > 256
        || claims.sub.bytes().any(|byte| byte.is_ascii_whitespace())
        || claims.email.len() < 3
        || claims.email.len() > 320
        || claims.email.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return None;
    }
    Some(BrowserIdentity {
        subject: claims.sub.clone(),
        email: claims.email.clone(),
    })
}

fn object_property(object: &Object, name: &str, value: &JsValue) -> Option<()> {
    Reflect::set(object, &JsValue::from_str(name), value)
        .ok()
        .filter(|written| *written)
        .map(|_| ())
}

fn verification_algorithm() -> Option<Object> {
    let algorithm = Object::new();
    object_property(&algorithm, "name", &JsValue::from_str("RSASSA-PKCS1-v1_5"))?;
    object_property(&algorithm, "hash", &JsValue::from_str("SHA-256"))?;
    Some(algorithm)
}

async fn verify_signature(assertion: &ParsedAssertion, key: &RsaJwk) -> bool {
    let Ok(jwk_json) = serde_json::to_string(key) else {
        return false;
    };
    let Ok(jwk_value) = JSON::parse(&jwk_json) else {
        return false;
    };
    let Some(jwk) = jwk_value.dyn_ref::<Object>() else {
        return false;
    };
    let Some(algorithm) = verification_algorithm() else {
        return false;
    };
    let usages = Array::new();
    usages.push(&JsValue::from_str("verify"));
    let global: WorkerGlobalScope = js_sys::global().unchecked_into();
    let Ok(crypto) = global.crypto() else {
        return false;
    };
    let subtle = crypto.subtle();
    let Ok(import) = subtle.import_key_with_object("jwk", jwk, &algorithm, false, usages.as_ref())
    else {
        return false;
    };
    let Ok(imported) = JsFuture::from(import).await else {
        return false;
    };
    let Ok(key) = imported.dyn_into::<CryptoKey>() else {
        return false;
    };
    let signature = Uint8Array::from(assertion.signature.as_slice());
    let signed = Uint8Array::from(assertion.signed.as_bytes());
    let Ok(verification) = subtle
        .verify_with_object_and_js_u8_array_and_js_u8_array(&algorithm, &key, &signature, &signed)
    else {
        return false;
    };
    JsFuture::from(verification)
        .await
        .ok()
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

/// Authenticate a browser request using an exact Cloudflare Access app token.
///
/// # Errors
///
/// Returns a Workers runtime error only when request headers cannot be read.
pub async fn authenticate(request: &Request, env: &Env) -> Result<Option<BrowserIdentity>> {
    let Some(config) = access_config(env) else {
        return Ok(None);
    };
    let Some(token) = request.headers().get("cf-access-jwt-assertion")? else {
        return Ok(None);
    };
    if token.is_empty() || token.len() > MAX_ASSERTION_BYTES {
        return Ok(None);
    }
    let Some(assertion) = parse_assertion(&token) else {
        return Ok(None);
    };
    let now_seconds = worker::Date::now().as_millis() / 1000;
    let Some(identity) = claims_identity(&assertion, &config, now_seconds) else {
        return Ok(None);
    };
    let Some(keys) = key_set(&config, &assertion.header.kid).await else {
        return Ok(None);
    };
    let Some(key) = keys.keys.iter().find(|key| key.kid == assertion.header.kid) else {
        return Ok(None);
    };
    Ok(verify_signature(&assertion, key).await.then_some(identity))
}

fn mutation_headers_are_safe(request: &Request) -> Result<bool> {
    let Some(origin) = request.headers().get("origin")? else {
        return Ok(false);
    };
    if origin != request.url()?.origin().ascii_serialization() {
        return Ok(false);
    }
    if request
        .headers()
        .get("sec-fetch-site")?
        .is_some_and(|value| value != "same-origin")
        || request
            .headers()
            .get("x-carrack-browser-action")?
            .as_deref()
            != Some("1")
        || request
            .headers()
            .get("content-type")?
            .and_then(|value| value.split(';').next().map(str::trim).map(str::to_owned))
            .as_deref()
            != Some("application/json")
    {
        return Ok(false);
    }
    Ok(true)
}

/// Authenticate a same-origin JSON browser mutation.
///
/// # Errors
///
/// Returns a Workers runtime error only when URL or request headers cannot be read.
pub async fn authenticate_mutation(
    request: &Request,
    env: &Env,
) -> Result<Option<BrowserIdentity>> {
    if !mutation_headers_are_safe(request)? {
        return Ok(None);
    }
    authenticate(request, env).await
}

fn valid_operator_subject(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.contains(',')
        && !value.bytes().any(|byte| byte.is_ascii_whitespace())
}

/// Check the exact fail-closed browser mutation allowlist.
#[must_use]
pub fn can_mutate(identity: &BrowserIdentity, env: &Env) -> bool {
    let Ok(value) = env.var("ACCESS_OPERATOR_SUBJECTS") else {
        return false;
    };
    let subjects = value.to_string();
    let subjects = subjects.split(',').collect::<Vec<_>>();
    !subjects.is_empty()
        && subjects.len() <= 64
        && subjects
            .iter()
            .all(|subject| valid_operator_subject(subject))
        && subjects.contains(&identity.subject.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assertion(issuer: &str, audience: &str, expiry: u64) -> String {
        let encoder = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = encoder.encode(br#"{"alg":"RS256","kid":"test-key"}"#);
        let claims = encoder.encode(
            serde_json::to_vec(&serde_json::json!({
                "type": "app",
                "sub": "subject-1",
                "email": "operator@example.com",
                "iss": issuer,
                "aud": audience,
                "exp": expiry
            }))
            .expect("claims"),
        );
        format!("{header}.{claims}.AQ")
    }

    #[test]
    fn access_origin_is_exact_and_cloudflare_owned() {
        let config = access_config_values("https://team-valid.cloudflareaccess.com", "audience-1")
            .expect("valid Access origin");
        assert_eq!(config.issuer, "https://team-valid.cloudflareaccess.com");
        assert_eq!(
            config.certs_url.as_str(),
            "https://team-valid.cloudflareaccess.com/cdn-cgi/access/certs"
        );
        assert!(access_config_values("http://team.cloudflareaccess.com", "audience-1").is_none());
        assert!(access_config_values("https://identity.example.com", "audience-1").is_none());
        assert!(
            access_config_values("https://team.cloudflareaccess.com/path", "audience-1").is_none()
        );
        assert!(
            access_config_values("https://team.cloudflareaccess.com", "bad audience").is_none()
        );
    }

    #[test]
    fn claims_require_exact_issuer_audience_type_and_expiry() {
        let config = access_config_values("https://team-valid.cloudflareaccess.com", "audience-1")
            .expect("valid Access configuration");
        let parsed = parse_assertion(&assertion(&config.issuer, &config.audience, 1_300))
            .expect("parse assertion");
        assert_eq!(
            claims_identity(&parsed, &config, 1_000),
            Some(BrowserIdentity {
                subject: "subject-1".to_owned(),
                email: "operator@example.com".to_owned()
            })
        );
        let wrong_audience =
            access_config_values("https://team-valid.cloudflareaccess.com", "audience-2")
                .expect("valid drifted configuration");
        assert!(claims_identity(&parsed, &wrong_audience, 1_000).is_none());
        assert!(claims_identity(&parsed, &config, 1_300).is_none());
    }

    #[test]
    fn operator_subject_shape_is_closed() {
        assert!(valid_operator_subject("subject-1"));
        assert!(!valid_operator_subject(""));
        assert!(!valid_operator_subject("subject-1,subject-2"));
        assert!(!valid_operator_subject(" subject-1"));
    }
}
