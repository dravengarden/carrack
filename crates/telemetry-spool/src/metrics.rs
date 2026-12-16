//! Minimal OTLP metrics construction without an OpenTelemetry SDK pipeline.

use opentelemetry_proto::tonic::{
    collector::metrics::v1::ExportMetricsServiceRequest,
    common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value},
    metrics::v1::{
        Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum, metric,
        number_data_point,
    },
    resource::v1::Resource,
};
use prost::Message as _;

/// A bounded resource attribute attached to every metric in a batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceAttribute {
    /// Attribute name.
    pub key: String,
    /// String attribute value.
    pub value: String,
}

/// OTLP aggregation behavior for a point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricKind {
    /// Current scalar value.
    Gauge,
    /// Monotonic cumulative counter.
    MonotonicSum,
}

/// Scalar OTLP number representation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MetricValue {
    /// Exact signed integer.
    Integer(i64),
    /// Floating-point measurement.
    Double(f64),
}

/// One scalar metric observation.
#[derive(Clone, Debug, PartialEq)]
pub struct MetricPoint {
    /// Stable metric name.
    pub name: String,
    /// UCUM unit.
    pub unit: String,
    /// Metric behavior.
    pub kind: MetricKind,
    /// Scalar value.
    pub value: MetricValue,
    /// Unix timestamp in nanoseconds.
    pub time_unix_nano: u64,
    /// Bounded point attributes.
    pub attributes: Vec<ResourceAttribute>,
}

/// A standards-compatible OTLP metrics export request.
#[derive(Clone, Debug, Default)]
pub struct OtlpMetricsBatch {
    resources: Vec<ResourceAttribute>,
    points: Vec<MetricPoint>,
}

impl OtlpMetricsBatch {
    /// Creates a batch with fixed resource identity.
    #[must_use]
    pub fn new(resources: Vec<ResourceAttribute>) -> Self {
        Self {
            resources,
            points: Vec::new(),
        }
    }

    /// Adds a point to the batch.
    pub fn push(&mut self, point: MetricPoint) {
        self.points.push(point);
    }

    /// Returns the number of points.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.points.len()
    }

    /// Returns true when the batch contains no points.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    /// Encodes one OTLP `ExportMetricsServiceRequest` protobuf body.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let metrics = self.points.iter().map(to_metric).collect();
        ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: self.resources.iter().map(to_key_value).collect(),
                    dropped_attributes_count: 0,
                    entity_refs: Vec::new(),
                }),
                scope_metrics: vec![ScopeMetrics {
                    scope: Some(InstrumentationScope {
                        name: "telemetry-spool".to_owned(),
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                        attributes: Vec::new(),
                        dropped_attributes_count: 0,
                    }),
                    metrics,
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        }
        .encode_to_vec()
    }
}

fn to_metric(point: &MetricPoint) -> Metric {
    let data_point = NumberDataPoint {
        attributes: point.attributes.iter().map(to_key_value).collect(),
        start_time_unix_nano: 0,
        time_unix_nano: point.time_unix_nano,
        exemplars: Vec::new(),
        flags: 0,
        value: Some(match point.value {
            MetricValue::Integer(value) => number_data_point::Value::AsInt(value),
            MetricValue::Double(value) => number_data_point::Value::AsDouble(value),
        }),
    };
    let data = match point.kind {
        MetricKind::Gauge => metric::Data::Gauge(Gauge {
            data_points: vec![data_point],
        }),
        MetricKind::MonotonicSum => metric::Data::Sum(Sum {
            data_points: vec![data_point],
            aggregation_temporality: 2,
            is_monotonic: true,
        }),
    };
    Metric {
        name: point.name.clone(),
        description: String::new(),
        unit: point.unit.clone(),
        metadata: Vec::new(),
        data: Some(data),
    }
}

fn to_key_value(attribute: &ResourceAttribute) -> KeyValue {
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
    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
    use prost::Message as _;

    use super::*;

    #[test]
    fn produces_a_decodable_standard_otlp_request() {
        let mut batch = OtlpMetricsBatch::new(vec![ResourceAttribute {
            key: "host.id".to_owned(),
            value: "test-host".to_owned(),
        }]);
        batch.push(MetricPoint {
            name: "system.memory.usage".to_owned(),
            unit: "By".to_owned(),
            kind: MetricKind::Gauge,
            value: MetricValue::Integer(42),
            time_unix_nano: 123,
            attributes: Vec::new(),
        });
        let decoded = ExportMetricsServiceRequest::decode(batch.encode().as_slice()).unwrap();
        assert_eq!(decoded.resource_metrics.len(), 1);
        assert_eq!(
            decoded.resource_metrics[0].scope_metrics[0].metrics.len(),
            1
        );
    }
}
