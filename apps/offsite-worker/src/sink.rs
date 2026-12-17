//! The boundary between the backup and the places that store it.
//!
//! A sink can create a file, read it back, inspect it and report its storage. It
//! has no call that changes or deletes a file. Encryption and verification are
//! not its business. Add a sink as a new variant with its own module.

use crate::config::{Config, SinkConfig};
use crate::google::{self, Google};
use crate::run::Deadline;
use worker::{ByteStream, Env};

/// Why a call to a sink failed. The text is a short code without secrets.
#[derive(Debug)]
pub enum SinkError {
    /// The authorization was refused and needs the operator.
    Authorization(String),
    /// The file is gone, trashed, moved or different.
    Damaged(String),
    /// Anything that a later attempt may solve.
    Transient(String),
}

impl SinkError {
    pub fn code(&self) -> &str {
        match self {
            Self::Authorization(code) | Self::Damaged(code) | Self::Transient(code) => code,
        }
    }
}

pub type SinkResult<T> = std::result::Result<T, SinkError>;

/// A stored file as it was verified.
pub struct RemoteFile<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

/// Used bytes and the limit, if there is one.
pub struct Usage {
    pub used: u64,
    pub limit: Option<u64>,
}

/// An authorized connection for one run.
pub enum Sink {
    Google(Google),
}

/// A file that is being created.
pub enum Upload<'a> {
    Google(google::Upload<'a>),
}

impl Sink {
    pub async fn connect(
        env: &Env,
        config: &Config,
        sink_id: &str,
        deadline: Deadline,
    ) -> SinkResult<Self> {
        match config.sinks.get(sink_id) {
            Some(SinkConfig::Google { folder_id }) => Google::connect(
                env,
                folder_id,
                config.google_test_origin.as_deref(),
                deadline,
            )
            .await
            .map(Self::Google),
            None => Err(SinkError::Transient("sink_not_configured".to_owned())),
        }
    }

    /// Starts a new file that replaces nothing.
    pub async fn create(
        &self,
        name: &str,
        bytes: u64,
        deadline: Deadline,
    ) -> SinkResult<Upload<'_>> {
        match self {
            Self::Google(google) => google
                .upload(name.to_owned(), bytes, deadline)
                .await
                .map(Upload::Google),
        }
    }

    /// Reads a whole file.
    pub async fn read(&self, id: &str, deadline: Deadline) -> SinkResult<ByteStream> {
        match self {
            Self::Google(google) => google.download(id, deadline).await,
        }
        .and_then(|mut response| {
            response
                .stream()
                .map_err(|error| SinkError::Transient(error.to_string()))
        })
    }

    /// Checks that a file is still at its place with the same size.
    pub async fn inspect(&self, file: &RemoteFile<'_>, deadline: Deadline) -> SinkResult<()> {
        match self {
            Self::Google(google) => {
                google
                    .inspect(file.id, file.name, file.bytes, file.sha256, deadline)
                    .await
            }
        }
    }

    /// Storage use, or `None` if the sink does not report it.
    pub async fn usage(&self, deadline: Deadline) -> SinkResult<Option<Usage>> {
        match self {
            Self::Google(google) => {
                let (used, limit) = google.quota(deadline).await?;
                Ok(Some(Usage { used, limit }))
            }
        }
    }
}

impl Upload<'_> {
    pub async fn write(&mut self, bytes: &[u8], deadline: Deadline) -> SinkResult<()> {
        match self {
            Self::Google(upload) => upload.write(bytes, deadline).await,
        }
    }

    /// Completes the file and returns the ID that finds it again.
    pub async fn finish(self, sha256: [u8; 32], deadline: Deadline) -> SinkResult<String> {
        match self {
            Self::Google(upload) => upload.finish(sha256, deadline).await,
        }
    }
}
