//! Narrow Lightsail lifecycle calls used by the finite worker safety guard.

use chrono::{DateTime, Datelike as _, Timelike as _, Utc};
use hmac::{Hmac, Mac as _};
use regex::Regex;
use reqwest::{Client, StatusCode, Url};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

const DELETE_TARGET: &str = "Lightsail_20161128.DeleteInstance";
const CONTENT_TYPE: &str = "application/x-amz-json-1.1";

/// Temporary AWS session credentials scoped to one exact self-delete action.
#[derive(Clone, Debug)]
pub struct SessionCredentials {
    /// AWS access-key identifier.
    pub access_key_id: String,
    /// AWS secret access key.
    pub secret_access_key: String,
    /// Required temporary session token.
    pub session_token: String,
}

/// Fully signed request data, exposed to make compatibility deterministic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedDeleteRequest {
    /// Exact regional Lightsail endpoint.
    pub url: Url,
    /// JSON protocol request body.
    pub body: Vec<u8>,
    /// AWS timestamp header.
    pub amz_date: String,
    /// Authorization header.
    pub authorization: String,
}

/// Lightsail self-delete failure.
#[derive(Debug, Error)]
pub enum Error {
    /// An identity or credential field violated the narrow contract.
    #[error("invalid Lightsail self-delete input: {0}")]
    InvalidInput(&'static str),
    /// URL construction failed.
    #[error("build Lightsail endpoint: {0}")]
    Url(#[from] url::ParseError),
    /// HTTP transport failed.
    #[error("call Lightsail DeleteInstance: {0}")]
    Http(#[from] reqwest::Error),
    /// Lightsail rejected the exact request.
    #[error("Lightsail DeleteInstance returned HTTP {status}: {body}")]
    Rejected {
        /// HTTP status.
        status: StatusCode,
        /// Bounded response body.
        body: String,
    },
    /// JSON serialization failed.
    #[error("encode Lightsail request: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeleteBody<'a> {
    instance_name: &'a str,
}

/// Build the exact `SigV4` request used for one Lightsail instance deletion.
///
/// # Errors
///
/// Returns an error when the exact target or temporary credential contract is
/// invalid, the JSON body cannot be encoded, or the regional URL is invalid.
pub fn sign_delete_instance(
    region: &str,
    instance_name: &str,
    credentials: &SessionCredentials,
    now: DateTime<Utc>,
) -> Result<SignedDeleteRequest, Error> {
    validate(region, instance_name, credentials)?;
    let host = format!("lightsail.{region}.amazonaws.com");
    let url = format!("https://{host}/").parse::<Url>()?;
    let body = serde_json::to_vec(&DeleteBody { instance_name })?;
    let payload_hash = hex::encode(Sha256::digest(&body));
    let amz_date = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        now.month(),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let date = &amz_date[..8];
    let canonical_headers = format!(
        "content-type:{CONTENT_TYPE}\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-security-token:{}\nx-amz-target:{DELETE_TARGET}\n",
        credentials.session_token
    );
    let signed_headers = "content-type;host;x-amz-date;x-amz-security-token;x-amz-target";
    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date}/{region}/lightsail/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let date_key = hmac(
        format!("AWS4{}", credentials.secret_access_key).as_bytes(),
        date,
    );
    let region_key = hmac(&date_key, region);
    let service_key = hmac(&region_key, "lightsail");
    let signing_key = hmac(&service_key, "aws4_request");
    let signature = hex::encode(hmac(&signing_key, &string_to_sign));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id
    );
    Ok(SignedDeleteRequest {
        url,
        body,
        amz_date,
        authorization,
    })
}

/// Request deletion of one exact Lightsail instance with no SDK retry layer.
///
/// # Errors
///
/// Returns an error for invalid input, transport failure, or a non-successful
/// Lightsail response.
pub async fn delete_instance(
    client: &Client,
    region: &str,
    instance_name: &str,
    credentials: &SessionCredentials,
    now: DateTime<Utc>,
) -> Result<(), Error> {
    let request = sign_delete_instance(region, instance_name, credentials, now)?;
    let response = client
        .post(request.url)
        .header("content-type", CONTENT_TYPE)
        .header("x-amz-date", request.amz_date)
        .header("x-amz-security-token", &credentials.session_token)
        .header("x-amz-target", DELETE_TARGET)
        .header("authorization", request.authorization)
        .body(request.body)
        .send()
        .await?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let bytes = response.bytes().await?;
    let bounded = &bytes[..bytes.len().min(4096)];
    Err(Error::Rejected {
        status,
        body: String::from_utf8_lossy(bounded).into_owned(),
    })
}

fn validate(
    region: &str,
    instance_name: &str,
    credentials: &SessionCredentials,
) -> Result<(), Error> {
    let region_pattern = Regex::new(r"^[a-z]{2}(?:-gov)?-[a-z]+-\d$").expect("valid regex");
    let name_pattern = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$").expect("valid regex");
    if !region_pattern.is_match(region) {
        return Err(Error::InvalidInput("invalid region"));
    }
    if !name_pattern.is_match(instance_name) {
        return Err(Error::InvalidInput("invalid instance name"));
    }
    if credentials.access_key_id.is_empty()
        || credentials.secret_access_key.is_empty()
        || credentials.session_token.is_empty()
    {
        return Err(Error::InvalidInput("temporary credentials are incomplete"));
    }
    Ok(())
}

fn hmac(key: &[u8], value: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts arbitrary key lengths");
    mac.update(value.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::{SessionCredentials, sign_delete_instance};
    use chrono::{TimeZone as _, Utc};

    fn credentials() -> SessionCredentials {
        SessionCredentials {
            access_key_id: "ASIATEST".to_owned(),
            secret_access_key: "test-secret".to_owned(),
            session_token: "test-session-token".to_owned(),
        }
    }

    #[test]
    fn signs_one_exact_lightsail_json_request() {
        let signed = sign_delete_instance(
            "ap-northeast-1",
            "carrack-recorder-1",
            &credentials(),
            Utc.with_ymd_and_hms(2026, 7, 23, 1, 2, 3)
                .single()
                .expect("timestamp"),
        )
        .expect("signed request");
        assert_eq!(
            signed.url.as_str(),
            "https://lightsail.ap-northeast-1.amazonaws.com/"
        );
        assert_eq!(signed.body, br#"{"instanceName":"carrack-recorder-1"}"#);
        assert_eq!(signed.amz_date, "20260723T010203Z");
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=ASIATEST/20260723/ap-northeast-1/lightsail/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=7eada4f03dac76586c57e64cdc2a5ca92c8852bf33c79cb8cb841ff248424776"
        );
    }

    #[test]
    fn rejects_broad_or_ambiguous_targets() {
        assert!(
            sign_delete_instance(
                "not-a-region",
                "carrack-recorder-1",
                &credentials(),
                Utc::now()
            )
            .is_err()
        );
        assert!(
            sign_delete_instance("ap-northeast-1", "../other", &credentials(), Utc::now()).is_err()
        );
    }
}
