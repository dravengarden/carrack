//! Minimal standard OTLP log construction without a logging SDK pipeline.

use opentelemetry_proto::tonic::{
    collector::logs::v1::ExportLogsServiceRequest,
    common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value},
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber},
    resource::v1::Resource,
};
use prost::Message as _;

use crate::ResourceAttribute;

/// Normalized OTLP log severity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Severity {
    /// Informational record.
    Info,
    /// Warning record.
    Warn,
    /// Error record.
    Error,
    /// Fatal record.
    Fatal,
}

impl Severity {
    const fn otlp(self) -> SeverityNumber {
        match self {
            Self::Info => SeverityNumber::Info,
            Self::Warn => SeverityNumber::Warn,
            Self::Error => SeverityNumber::Error,
            Self::Fatal => SeverityNumber::Fatal,
        }
    }
}

/// One bounded log observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogPoint {
    /// Source event time in Unix nanoseconds.
    pub time_unix_nano: u64,
    /// Observer time in Unix nanoseconds.
    pub observed_time_unix_nano: u64,
    /// Normalized severity.
    pub severity: Severity,
    /// Original severity string.
    pub severity_text: String,
    /// Bounded message body.
    pub body: String,
    /// Bounded event fields.
    pub attributes: Vec<ResourceAttribute>,
}

/// One standards-compatible OTLP logs export request.
#[derive(Clone, Debug, Default)]
pub struct OtlpLogsBatch {
    resources: Vec<ResourceAttribute>,
    records: Vec<LogPoint>,
}

impl OtlpLogsBatch {
    /// Creates a batch with fixed resource identity.
    #[must_use]
    pub fn new(resources: Vec<ResourceAttribute>) -> Self {
        Self {
            resources,
            records: Vec::new(),
        }
    }

    /// Adds one already-bounded log record.
    pub fn push(&mut self, record: LogPoint) {
        self.records.push(record);
    }

    /// Returns the number of records.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns true when no records are present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Encodes one OTLP `ExportLogsServiceRequest` protobuf body.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: self.resources.iter().map(key_value).collect(),
                    dropped_attributes_count: 0,
                    entity_refs: Vec::new(),
                }),
                scope_logs: vec![ScopeLogs {
                    scope: Some(InstrumentationScope {
                        name: "telemetry-spool".to_owned(),
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                        attributes: Vec::new(),
                        dropped_attributes_count: 0,
                    }),
                    log_records: self.records.iter().map(log_record).collect(),
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        }
        .encode_to_vec()
    }
}

fn log_record(point: &LogPoint) -> LogRecord {
    LogRecord {
        time_unix_nano: point.time_unix_nano,
        observed_time_unix_nano: point.observed_time_unix_nano,
        severity_number: point.severity.otlp() as i32,
        severity_text: point.severity_text.clone(),
        body: Some(AnyValue {
            value: Some(any_value::Value::StringValue(point.body.clone())),
        }),
        attributes: point.attributes.iter().map(key_value).collect(),
        dropped_attributes_count: 0,
        flags: 0,
        trace_id: Vec::new(),
        span_id: Vec::new(),
        event_name: String::new(),
    }
}

fn key_value(attribute: &ResourceAttribute) -> KeyValue {
    KeyValue {
        key: attribute.key.clone(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(attribute.value.clone())),
        }),
        key_strindex: 0,
    }
}

#[cfg(test)]
mod tests {
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use prost::Message as _;

    use super::*;

    #[test]
    fn produces_a_decodable_standard_otlp_request() {
        let mut batch = OtlpLogsBatch::new(vec![ResourceAttribute {
            key: "host.id".to_owned(),
            value: "test".to_owned(),
        }]);
        batch.push(LogPoint {
            time_unix_nano: 1,
            observed_time_unix_nano: 2,
            severity: Severity::Info,
            severity_text: "info".to_owned(),
            body: "hello".to_owned(),
            attributes: Vec::new(),
        });
        let decoded = ExportLogsServiceRequest::decode(batch.encode().as_slice()).unwrap();
        assert_eq!(decoded.resource_logs[0].scope_logs[0].log_records.len(), 1);
    }
}
