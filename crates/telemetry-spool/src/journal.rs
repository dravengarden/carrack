//! Bounded, cursor-based journald collection through the system interface.

use std::{
    fs,
    io::{BufRead as _, BufReader, Write as _},
    path::PathBuf,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::Value;

use crate::{LogPoint, ResourceAttribute, Severity};

/// Configuration for a scoped journal read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalConfig {
    /// Exact systemd units allowed into telemetry.
    pub units: Vec<String>,
    /// Durable cursor file advanced only after batch sealing.
    pub cursor_path: PathBuf,
    /// Maximum accepted message bytes.
    pub maximum_message_bytes: usize,
    /// Maximum approximate uncompressed bytes returned in one call.
    pub maximum_batch_bytes: usize,
}

/// Records plus the last journal cursor included.
pub struct JournalBatch {
    /// Bounded log records.
    pub records: Vec<LogPoint>,
    /// Last included cursor, if any.
    pub cursor: Option<String>,
}

/// Stateless journal reader with explicit unit allowlist.
pub struct JournalCollector {
    config: JournalConfig,
}

impl JournalCollector {
    /// Validates and creates a collector.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe units or zero bounds.
    pub fn new(config: JournalConfig) -> Result<Self, Error> {
        if config.maximum_message_bytes == 0
            || config.maximum_batch_bytes == 0
            || config.units.iter().any(|unit| {
                unit.is_empty()
                    || unit.len() > 256
                    || !unit.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@')
                    })
            })
        {
            return Err(Error::InvalidConfig);
        }
        Ok(Self { config })
    }

    /// Reads records after the durable cursor, bounded by configured bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when journalctl cannot start or emits malformed data.
    pub fn collect(&self, observed_at: SystemTime) -> Result<JournalBatch, Error> {
        if self.config.units.is_empty() {
            return Ok(JournalBatch {
                records: Vec::new(),
                cursor: None,
            });
        }
        let mut command = Command::new("journalctl");
        command.args(["--no-pager", "--output=json"]);
        for unit in &self.config.units {
            command.args(["--unit", unit]);
        }
        match fs::read_to_string(&self.config.cursor_path) {
            Ok(cursor) if !cursor.trim().is_empty() => {
                command.arg(format!("--after-cursor={}", cursor.trim()));
            }
            _ => {
                command.args(["--since", "-5 minutes"]);
            }
        }
        let mut child = command.stdout(Stdio::piped()).spawn()?;
        let stdout = child.stdout.take().ok_or(Error::MissingStdout)?;
        let observed_time_unix_nano = unix_nanos(observed_at)?;
        let mut records = Vec::new();
        let mut cursor = None;
        let mut accepted_bytes = 0usize;
        for line in BufReader::new(stdout).lines() {
            let line = line?;
            if line.len() > self.config.maximum_message_bytes.saturating_mul(2) {
                continue;
            }
            let value: Value = serde_json::from_str(&line)?;
            let message = field(&value, "MESSAGE").unwrap_or_default();
            let bounded = truncate_utf8(message, self.config.maximum_message_bytes);
            let projected = accepted_bytes
                .saturating_add(bounded.len())
                .saturating_add(256);
            if projected > self.config.maximum_batch_bytes {
                break;
            }
            accepted_bytes = projected;
            let priority = field(&value, "PRIORITY")
                .and_then(|raw| raw.parse::<u8>().ok())
                .unwrap_or(6);
            let (severity, severity_text) = severity(priority);
            let time_unix_nano = field(&value, "__REALTIME_TIMESTAMP")
                .and_then(|raw| raw.parse::<u64>().ok())
                .and_then(|micros| micros.checked_mul(1_000))
                .unwrap_or(observed_time_unix_nano);
            let mut attributes = Vec::new();
            for (source, target) in [
                ("_SYSTEMD_UNIT", "systemd.unit"),
                ("_PID", "process.pid"),
                ("SYSLOG_IDENTIFIER", "log.logger"),
                ("__CURSOR", "event.id"),
            ] {
                if let Some(raw) = field(&value, source) {
                    attributes.push(ResourceAttribute {
                        key: target.to_owned(),
                        value: truncate_utf8(raw, 1024),
                    });
                }
            }
            cursor = field(&value, "__CURSOR").map(ToOwned::to_owned);
            records.push(LogPoint {
                time_unix_nano,
                observed_time_unix_nano,
                severity,
                severity_text: severity_text.to_owned(),
                body: bounded,
                attributes,
            });
        }
        let _ = child.kill();
        let _ = child.wait();
        Ok(JournalBatch { records, cursor })
    }

    /// Atomically persists a cursor after the corresponding batch is sealed.
    ///
    /// # Errors
    ///
    /// Returns an error when the cursor cannot be written durably.
    pub fn commit_cursor(&self, cursor: &str) -> Result<(), Error> {
        let parent = self
            .config
            .cursor_path
            .parent()
            .ok_or(Error::InvalidConfig)?;
        fs::create_dir_all(parent)?;
        let temporary = self.config.cursor_path.with_extension("cursor.partial");
        let mut file = fs::File::create(&temporary)?;
        file.write_all(cursor.as_bytes())?;
        file.sync_all()?;
        fs::rename(temporary, &self.config.cursor_path)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    }
}

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn truncate_utf8(value: &str, maximum: usize) -> String {
    if value.len() <= maximum {
        return value.to_owned();
    }
    let mut end = maximum;
    while !value.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    value[..end].to_owned()
}

const fn severity(priority: u8) -> (Severity, &'static str) {
    match priority {
        0..=2 => (Severity::Fatal, "fatal"),
        3 => (Severity::Error, "error"),
        4 => (Severity::Warn, "warning"),
        _ => (Severity::Info, "info"),
    }
}

fn unix_nanos(time: SystemTime) -> Result<u64, Error> {
    time.duration_since(UNIX_EPOCH)
        .map_err(|_| Error::ClockBeforeEpoch)?
        .as_nanos()
        .try_into()
        .map_err(|_| Error::TimestampOverflow)
}

/// Journal collection failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Configuration is unsafe or unbounded.
    #[error("invalid journal configuration")]
    InvalidConfig,
    /// Spawned journalctl did not expose stdout.
    #[error("journalctl stdout is unavailable")]
    MissingStdout,
    /// Host clock predates the Unix epoch.
    #[error("host clock predates Unix epoch")]
    ClockBeforeEpoch,
    /// Timestamp cannot fit OTLP nanoseconds.
    #[error("journal timestamp overflows OTLP nanoseconds")]
    TimestampOverflow,
    /// Filesystem or process I/O failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Journal JSON is malformed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_preserves_utf8_boundaries() {
        assert_eq!(truncate_utf8("ab太阳", 5), "ab太");
    }

    #[test]
    fn unsafe_units_fail_closed() {
        assert!(matches!(
            JournalCollector::new(JournalConfig {
                units: vec!["../secret".to_owned()],
                cursor_path: PathBuf::from("cursor"),
                maximum_message_bytes: 16,
                maximum_batch_bytes: 32,
            }),
            Err(Error::InvalidConfig)
        ));
    }
}
