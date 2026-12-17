//! Google Drive access with the Worker's own authorization.
//!
//! The client can create files, read them and read the storage quota. It has no
//! call that changes or deletes an existing file.

use crate::run::Deadline;
use crate::sink::{SinkError, SinkResult};
use carrack_gdrive_resumable::{
    DriveRequest, ExpectedFile, FieldExpectation, ResumableStatus, UploadSessionUri,
    create_session_request, generate_id_request, metadata_request, parse_file_metadata,
    parse_generated_id, parse_resumable_response, plan_chunk_from_confirmed_offset,
    validate_file_identity, validate_upload_uri_with_loopback,
};
use js_sys::Uint8Array;
use serde::Deserialize;
use worker::{Env, Fetch, Headers, Method, Request, RequestInit, RequestRedirect, Response};
use zeroize::Zeroizing;

const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const API_ORIGIN: &str = "https://www.googleapis.com";
const MAX_JSON_BYTES: usize = 64 * 1024;
/// Room for one more encrypted frame, so the upload buffer never grows.
const BUFFER_RESERVE: usize = 2 * 1024 * 1024;
/// Upload chunk size. Google requires a multiple of 256 KiB.
const CHUNK_BYTES: usize = 8 * 1024 * 1024;

fn transient(code: &str) -> SinkError {
    SinkError::Transient(code.to_owned())
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
}

#[derive(Deserialize)]
struct AboutReply {
    #[serde(rename = "storageQuota")]
    storage_quota: StorageQuota,
}

#[derive(Deserialize)]
struct StorageQuota {
    usage: String,
    limit: Option<String>,
}

/// An authorized client for one run.
pub struct Google {
    token: Zeroizing<String>,
    folder_id: String,
    test_origin: Option<String>,
}

/// Create-only upload of one file.
pub struct Upload<'a> {
    google: &'a Google,
    session: UploadSessionUri,
    file_id: String,
    name: String,
    total: u64,
    sent: u64,
    buffer: Vec<u8>,
}

async fn json_body(response: &mut Response, deadline: Deadline, code: &str) -> SinkResult<Vec<u8>> {
    let bytes = deadline
        .wait(response.bytes())
        .await
        .map_err(|_| transient(code))?;
    if bytes.len() > MAX_JSON_BYTES {
        return Err(transient(code));
    }
    Ok(bytes)
}

impl Google {
    /// Exchanges the refresh token for an access token kept only in memory.
    pub async fn connect(
        env: &Env,
        folder_id: &str,
        test_origin: Option<&str>,
        deadline: Deadline,
    ) -> SinkResult<Self> {
        let secret = |name: &str| {
            env.secret(name)
                .map(|value| Zeroizing::new(value.to_string()))
                .map_err(|_| SinkError::Authorization(format!("secret_missing:{name}")))
        };
        let body = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "refresh_token")
                .append_pair("client_id", &secret("GOOGLE_CLIENT_ID")?)
                .append_pair("client_secret", &secret("GOOGLE_CLIENT_SECRET")?)
                .append_pair("refresh_token", &secret("GOOGLE_REFRESH_TOKEN")?)
                .finish(),
        );
        let headers = Headers::new();
        headers
            .set("content-type", "application/x-www-form-urlencoded")
            .map_err(|_| transient("google_token_request"))?;
        let url = test_origin.map_or_else(
            || TOKEN_ENDPOINT.to_owned(),
            |origin| format!("{origin}/token"),
        );
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual)
            .with_body(Some(body.as_str().into()));
        let request =
            Request::new_with_init(&url, &init).map_err(|_| transient("google_token_request"))?;
        let mut response = deadline
            .wait(Fetch::Request(request).send())
            .await
            .map_err(|_| transient("google_token_unreachable"))?;
        match response.status_code() {
            200 => {}
            400 | 401 => {
                return Err(SinkError::Authorization("google_token_refused".into()));
            }
            status => return Err(transient(&format!("google_token_status_{status}"))),
        }
        let bytes = Zeroizing::new(json_body(&mut response, deadline, "google_token_body").await?);
        let reply: TokenReply =
            serde_json::from_slice(&bytes).map_err(|_| transient("google_token_body"))?;
        Ok(Self {
            token: Zeroizing::new(reply.access_token),
            folder_id: folder_id.to_owned(),
            test_origin: test_origin.map(str::to_owned),
        })
    }

    async fn send(
        &self,
        request: &DriveRequest,
        body: Option<&[u8]>,
        deadline: Deadline,
    ) -> SinkResult<Response> {
        const CODE: &str = "google_request_failed";
        let headers = Headers::new();
        for (name, value) in &request.headers {
            headers.set(name, value).map_err(|_| transient(CODE))?;
        }
        headers
            .set("authorization", &format!("Bearer {}", self.token.as_str()))
            .map_err(|_| transient(CODE))?;
        let mut init = RequestInit::new();
        init.with_method(match request.method {
            "GET" => Method::Get,
            "POST" => Method::Post,
            "PUT" => Method::Put,
            _ => return Err(transient(CODE)),
        })
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual);
        if let Some(body) = body {
            init.with_body(Some(Uint8Array::from(body).into()));
        } else if let Some(body) = &request.body {
            init.with_body(Some(body.as_str().into()));
        }
        let url = match (&self.test_origin, request.url.strip_prefix(API_ORIGIN)) {
            (Some(origin), Some(path)) => format!("{origin}{path}"),
            _ => request.url.clone(),
        };
        let request = Request::new_with_init(&url, &init).map_err(|_| transient(CODE))?;
        let response = deadline
            .wait(Fetch::Request(request).send())
            .await
            .map_err(|_| transient(CODE))?;
        if response.status_code() == 401 {
            return Err(SinkError::Authorization("google_unauthorized".into()));
        }
        Ok(response)
    }

    /// Bytes used and the account limit, if the account has one.
    pub async fn quota(&self, deadline: Deadline) -> SinkResult<(u64, Option<u64>)> {
        const CODE: &str = "google_quota";
        let request = DriveRequest {
            method: "GET",
            url: format!("{API_ORIGIN}/drive/v3/about?fields=storageQuota"),
            headers: Vec::new(),
            body: None,
        };
        let mut response = self.send(&request, None, deadline).await?;
        if response.status_code() != 200 {
            return Err(transient(CODE));
        }
        let reply: AboutReply =
            serde_json::from_slice(&json_body(&mut response, deadline, CODE).await?)
                .map_err(|_| transient(CODE))?;
        let usage = reply
            .storage_quota
            .usage
            .parse()
            .map_err(|_| transient(CODE))?;
        let limit = reply
            .storage_quota
            .limit
            .map(|limit| limit.parse())
            .transpose()
            .map_err(|_| transient(CODE))?;
        Ok((usage, limit))
    }

    /// Opens a create-only upload with a file ID that has never been used.
    pub async fn upload(
        &self,
        name: String,
        total: u64,
        deadline: Deadline,
    ) -> SinkResult<Upload<'_>> {
        let mut response = self.send(&generate_id_request(), None, deadline).await?;
        if response.status_code() != 200 {
            return Err(transient("google_file_id"));
        }
        let file_id =
            parse_generated_id(&json_body(&mut response, deadline, "google_file_id").await?)
                .map_err(|_| transient("google_file_id"))?;
        let request = create_session_request(&file_id, &self.folder_id, &name, total)
            .map_err(|_| transient("google_session"))?;
        let response = self.send(&request, None, deadline).await?;
        if response.status_code() != 200 {
            return Err(transient(&format!(
                "google_session_status_{}",
                response.status_code()
            )));
        }
        let location = response
            .headers()
            .get("location")
            .ok()
            .flatten()
            .ok_or_else(|| transient("google_session"))?;
        let session = validate_upload_uri_with_loopback(&location, self.test_origin.is_some())
            .map_err(|_| transient("google_session"))?;
        Ok(Upload {
            google: self,
            session,
            file_id,
            name,
            total,
            sent: 0,
            buffer: Vec::with_capacity(CHUNK_BYTES + BUFFER_RESERVE),
        })
    }

    /// Checks that the file still exists at its place with the expected size.
    pub async fn inspect(
        &self,
        file_id: &str,
        name: &str,
        size: u64,
        sha256: [u8; 32],
        deadline: Deadline,
    ) -> SinkResult<()> {
        const CODE: &str = "google_metadata";
        let request = metadata_request(file_id).map_err(|_| transient(CODE))?;
        let mut response = self.send(&request, None, deadline).await?;
        match response.status_code() {
            200 => {}
            404 => return Err(SinkError::Damaged("google_file_missing".into())),
            status => return Err(transient(&format!("google_metadata_status_{status}"))),
        }
        let metadata = parse_file_metadata(&json_body(&mut response, deadline, CODE).await?)
            .map_err(|_| transient(CODE))?;
        validate_file_identity(&metadata, self.expected(file_id, name, size, sha256))
            .map_err(|_| SinkError::Damaged("google_file_changed_or_trashed".into()))
    }

    fn expected<'a>(
        &'a self,
        file_id: &'a str,
        name: &'a str,
        size: u64,
        sha256: [u8; 32],
    ) -> ExpectedFile<'a> {
        ExpectedFile {
            sha256_checksum: FieldExpectation::Optional { expected: sha256 },
            ..ExpectedFile::location(file_id, &self.folder_id, name, size)
        }
    }

    /// Starts a download of the whole file.
    pub async fn download(&self, file_id: &str, deadline: Deadline) -> SinkResult<Response> {
        let request = metadata_request(file_id).map_err(|_| transient("google_download"))?;
        let path = request
            .url
            .split_once('?')
            .map_or(request.url.as_str(), |(path, _)| path);
        let request = DriveRequest {
            method: "GET",
            url: format!("{path}?alt=media"),
            headers: Vec::new(),
            body: None,
        };
        let response = self.send(&request, None, deadline).await?;
        match response.status_code() {
            200 => Ok(response),
            404 => Err(SinkError::Damaged("google_file_missing".into())),
            status => Err(transient(&format!("google_download_status_{status}"))),
        }
    }
}

impl Upload<'_> {
    /// Adds bytes to the file.
    pub async fn write(&mut self, bytes: &[u8], deadline: Deadline) -> SinkResult<()> {
        self.buffer.extend_from_slice(bytes);
        // Keep the last bytes for the final request.
        while self.buffer.len() > CHUNK_BYTES {
            let mut buffer = std::mem::take(&mut self.buffer);
            self.send(&buffer[..CHUNK_BYTES], None, deadline).await?;
            buffer.drain(..CHUNK_BYTES);
            self.buffer = buffer;
        }
        Ok(())
    }

    /// Completes the file and returns its ID.
    pub async fn finish(mut self, sha256: [u8; 32], deadline: Deadline) -> SinkResult<String> {
        let buffer = std::mem::take(&mut self.buffer);
        if self.send(&buffer, Some(sha256), deadline).await? {
            Ok(self.file_id)
        } else {
            Err(transient("google_upload_incomplete"))
        }
    }

    /// Sends the next chunk. Every chunk except the last is [`CHUNK_BYTES`].
    ///
    /// A chunk that Google did not take completely fails the attempt. Starting
    /// again with a new file is simpler than resuming and rarely needed.
    async fn send(
        &mut self,
        bytes: &[u8],
        sha256: Option<[u8; 32]>,
        deadline: Deadline,
    ) -> SinkResult<bool> {
        const CODE: &str = "google_chunk";
        let chunk =
            plan_chunk_from_confirmed_offset(self.total, self.sent, CHUNK_BYTES as u64, self.total)
                .ok()
                .flatten()
                .filter(|chunk| chunk.length() == bytes.len() as u64)
                .ok_or_else(|| transient(CODE))?;
        let request = self.session.chunk_request(chunk);
        let mut response = self.google.send(&request, Some(bytes), deadline).await?;
        let status = response.status_code();
        let range = response.headers().get("range").ok().flatten();
        let body = json_body(&mut response, deadline, CODE).await?;
        let mut expected = ExpectedFile::location(
            &self.file_id,
            &self.google.folder_id,
            &self.name,
            self.total,
        );
        if let Some(sha256) = sha256 {
            expected.sha256_checksum = FieldExpectation::Optional { expected: sha256 };
        }
        let end = chunk.end_exclusive();
        match parse_resumable_response(status, range.as_deref(), &body, expected, self.sent, end) {
            Ok(ResumableStatus::Complete(_)) if end == self.total => {
                self.sent = end;
                Ok(true)
            }
            Ok(ResumableStatus::Incomplete { confirmed_offset })
                if confirmed_offset == end && end < self.total =>
            {
                self.sent = end;
                Ok(false)
            }
            _ => Err(transient(&format!("google_chunk_status_{status}"))),
        }
    }
}
