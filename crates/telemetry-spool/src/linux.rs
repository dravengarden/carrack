//! Low-allocation Linux procfs and cgroup v2 sampling.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use crate::{
    config::LinuxMetricSet,
    metrics::{MetricKind, MetricPoint, MetricValue, ResourceAttribute},
};

/// One named cgroup v2 directory to observe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CgroupTarget {
    /// Stable bounded target name used as an OTLP attribute.
    pub name: String,
    /// Absolute cgroup v2 directory.
    pub path: PathBuf,
}

/// Linux sampler paths and targets.
#[derive(Clone, Debug)]
pub struct LinuxSamplerConfig {
    /// Procfs root, configurable for tests.
    pub procfs: PathBuf,
    /// Cgroups to observe.
    pub cgroups: Vec<CgroupTarget>,
    /// Enabled metric groups.
    pub metrics: LinuxMetricSet,
}

/// Stateless Linux host and cgroup sampler.
pub struct LinuxSampler {
    config: LinuxSamplerConfig,
}

impl LinuxSampler {
    /// Creates a sampler after validating target names and paths.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe target identity or relative paths.
    pub fn new(config: LinuxSamplerConfig) -> Result<Self, Error> {
        if config.cgroups.iter().any(|target| {
            !target.path.is_absolute()
                || target.name.is_empty()
                || target.name.len() > 128
                || !target
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        }) {
            return Err(Error::InvalidTarget);
        }
        Ok(Self { config })
    }

    /// Captures one bounded set of machine and cgroup points.
    ///
    /// # Errors
    ///
    /// Returns an error when required host files are absent or malformed.
    pub fn sample(&self, time: SystemTime) -> Result<Vec<MetricPoint>, Error> {
        let timestamp = time
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| Error::ClockBeforeEpoch)?
            .as_nanos()
            .try_into()
            .map_err(|_| Error::TimestampOverflow)?;
        let mut points = Vec::new();
        if self.config.metrics.memory {
            sample_meminfo(&self.config.procfs, timestamp, &mut points)?;
        }
        if self.config.metrics.load {
            sample_load(&self.config.procfs, timestamp, &mut points)?;
        }
        if self.config.metrics.network {
            sample_network(&self.config.procfs, timestamp, &mut points)?;
        }
        if self.config.metrics.disk {
            sample_disk(&self.config.procfs, timestamp, &mut points)?;
        }
        if self.config.metrics.pressure {
            sample_pressure(&self.config.procfs, timestamp, &mut points)?;
        }
        for target in &self.config.cgroups {
            sample_cgroup(target, &self.config.metrics, timestamp, &mut points)?;
        }
        Ok(points)
    }
}

fn sample_network(
    procfs: &Path,
    timestamp: u64,
    points: &mut Vec<MetricPoint>,
) -> Result<(), Error> {
    let text = fs::read_to_string(procfs.join("net/dev"))?;
    for line in text.lines().skip(2).take(64) {
        let Some((raw_name, raw_values)) = line.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        if name == "lo" || !safe_device(name) {
            continue;
        }
        let values = raw_values
            .split_whitespace()
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::Malformed("net/dev".to_owned()))?;
        if values.len() < 16 {
            return Err(Error::Malformed("net/dev".to_owned()));
        }
        for (metric, unit, value, direction) in [
            ("system.network.io", "By", values[0], "receive"),
            ("system.network.packets", "{packet}", values[1], "receive"),
            ("system.network.io", "By", values[8], "transmit"),
            ("system.network.packets", "{packet}", values[9], "transmit"),
        ] {
            points.push(sum(
                metric,
                unit,
                exact_integer(value)?,
                timestamp,
                vec![
                    attribute("network.interface.name", name),
                    attribute("network.io.direction", direction),
                ],
            ));
        }
    }
    Ok(())
}

fn sample_disk(procfs: &Path, timestamp: u64, points: &mut Vec<MetricPoint>) -> Result<(), Error> {
    let text = fs::read_to_string(procfs.join("diskstats"))?;
    for line in text.lines().take(64) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 14 {
            continue;
        }
        let device = fields[2];
        if device.starts_with("loop") || device.starts_with("ram") || !safe_device(device) {
            continue;
        }
        let parse = |index: usize| {
            fields[index]
                .parse::<u64>()
                .map_err(|_| Error::Malformed("diskstats".to_owned()))
        };
        for (metric, unit, value, direction) in [
            ("system.disk.operations", "{operation}", parse(3)?, "read"),
            (
                "system.disk.io",
                "By",
                parse(5)?.saturating_mul(512),
                "read",
            ),
            ("system.disk.operation_time", "ms", parse(6)?, "read"),
            ("system.disk.operations", "{operation}", parse(7)?, "write"),
            (
                "system.disk.io",
                "By",
                parse(9)?.saturating_mul(512),
                "write",
            ),
            ("system.disk.operation_time", "ms", parse(10)?, "write"),
        ] {
            points.push(sum(
                metric,
                unit,
                exact_integer(value)?,
                timestamp,
                vec![
                    attribute("device", device),
                    attribute("disk.io.direction", direction),
                ],
            ));
        }
    }
    Ok(())
}

fn sample_pressure(
    procfs: &Path,
    timestamp: u64,
    points: &mut Vec<MetricPoint>,
) -> Result<(), Error> {
    for resource in ["cpu", "memory", "io"] {
        let path = procfs.join("pressure").join(resource);
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        for line in text.lines().take(2) {
            let mut fields = line.split_whitespace();
            let Some(scope) = fields.next() else { continue };
            let Some(total) = fields.find_map(|field| field.strip_prefix("total=")) else {
                continue;
            };
            let micros = total
                .parse::<u64>()
                .map_err(|_| Error::Malformed("pressure".to_owned()))?;
            points.push(sum(
                "system.pressure.stall_time",
                "s",
                MetricValue::Double(Duration::from_micros(micros).as_secs_f64()),
                timestamp,
                vec![attribute("resource", resource), attribute("scope", scope)],
            ));
        }
    }
    Ok(())
}

fn safe_device(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn sample_meminfo(
    procfs: &Path,
    timestamp: u64,
    points: &mut Vec<MetricPoint>,
) -> Result<(), Error> {
    let values = parse_key_values(&fs::read_to_string(procfs.join("meminfo"))?)?;
    for (source, state) in [
        ("MemTotal", "total"),
        ("MemAvailable", "available"),
        ("Cached", "cached"),
        ("SwapTotal", "swap_total"),
        ("SwapFree", "swap_free"),
    ] {
        let kib = values
            .get(source)
            .ok_or_else(|| Error::MissingField(source.to_owned()))?;
        points.push(gauge(
            "system.memory.usage",
            "By",
            exact_integer(kib.saturating_mul(1024))?,
            timestamp,
            vec![attribute("state", state)],
        ));
    }
    Ok(())
}

fn sample_load(procfs: &Path, timestamp: u64, points: &mut Vec<MetricPoint>) -> Result<(), Error> {
    let text = fs::read_to_string(procfs.join("loadavg"))?;
    let mut fields = text.split_whitespace();
    for period in ["1m", "5m", "15m"] {
        let value = fields
            .next()
            .ok_or_else(|| Error::Malformed("loadavg".to_owned()))?
            .parse::<f64>()
            .map_err(|_| Error::Malformed("loadavg".to_owned()))?;
        points.push(gauge(
            "system.cpu.load_average.15m",
            "1",
            MetricValue::Double(value),
            timestamp,
            vec![attribute("period", period)],
        ));
    }
    Ok(())
}

fn sample_cgroup(
    target: &CgroupTarget,
    metrics: &LinuxMetricSet,
    timestamp: u64,
    points: &mut Vec<MetricPoint>,
) -> Result<(), Error> {
    let target_attribute = vec![attribute("cgroup.name", &target.name)];
    let mut scalar_metrics = Vec::new();
    if metrics.cgroup_memory {
        scalar_metrics.extend([
            ("memory.current", "process.memory.usage"),
            ("memory.peak", "process.memory.peak"),
        ]);
    }
    if metrics.cgroup_tasks {
        scalar_metrics.push(("pids.current", "process.thread.count"));
    }
    for (file, name) in scalar_metrics {
        if let Some(value) = read_optional_u64(target.path.join(file))? {
            points.push(gauge(
                name,
                if file.starts_with("memory") {
                    "By"
                } else {
                    "{thread}"
                },
                exact_integer(value)?,
                timestamp,
                target_attribute.clone(),
            ));
        }
    }
    if metrics.cgroup_cpu
        && let Ok(cpu_stat) = fs::read_to_string(target.path.join("cpu.stat"))
    {
        for (field, metric) in [
            ("usage_usec", "process.cpu.time"),
            ("throttled_usec", "cgroup.cpu.throttled.time"),
            ("nr_throttled", "cgroup.cpu.throttled.count"),
        ] {
            if let Some(value) = parse_key_values(&cpu_stat)?.get(field) {
                let (unit, scaled) = if field.ends_with("_usec") {
                    (
                        "s",
                        MetricValue::Double(Duration::from_micros(*value).as_secs_f64()),
                    )
                } else {
                    ("{event}", exact_integer(*value)?)
                };
                points.push(sum(
                    metric,
                    unit,
                    scaled,
                    timestamp,
                    target_attribute.clone(),
                ));
            }
        }
    }
    Ok(())
}

fn parse_key_values(text: &str) -> Result<BTreeMap<String, u64>, Error> {
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(key) = fields.next() else { continue };
        let Some(raw) = fields.next() else { continue };
        let raw = raw.trim_end_matches(':');
        let key = key.trim_end_matches(':');
        let value = raw
            .parse::<u64>()
            .map_err(|_| Error::Malformed(key.to_owned()))?;
        values.insert(key.to_owned(), value);
    }
    Ok(values)
}

fn read_optional_u64(path: PathBuf) -> Result<Option<u64>, Error> {
    match fs::read_to_string(path) {
        Ok(value) => value
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| Error::Malformed("cgroup scalar".to_owned())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn attribute(key: &str, value: &str) -> ResourceAttribute {
    ResourceAttribute {
        key: key.to_owned(),
        value: value.to_owned(),
    }
}

fn gauge(
    name: &str,
    unit: &str,
    value: MetricValue,
    time_unix_nano: u64,
    attributes: Vec<ResourceAttribute>,
) -> MetricPoint {
    MetricPoint {
        name: name.to_owned(),
        unit: unit.to_owned(),
        kind: MetricKind::Gauge,
        value,
        time_unix_nano,
        attributes,
    }
}

fn sum(
    name: &str,
    unit: &str,
    value: MetricValue,
    time_unix_nano: u64,
    attributes: Vec<ResourceAttribute>,
) -> MetricPoint {
    MetricPoint {
        name: name.to_owned(),
        unit: unit.to_owned(),
        kind: MetricKind::MonotonicSum,
        value,
        time_unix_nano,
        attributes,
    }
}

fn exact_integer(value: u64) -> Result<MetricValue, Error> {
    i64::try_from(value)
        .map(MetricValue::Integer)
        .map_err(|_| Error::IntegerOverflow)
}

/// Linux sampling failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Target name or path is unsafe.
    #[error("invalid cgroup target")]
    InvalidTarget,
    /// Host clock predates the Unix epoch.
    #[error("host clock predates Unix epoch")]
    ClockBeforeEpoch,
    /// Timestamp cannot be represented by OTLP.
    #[error("timestamp overflows OTLP nanoseconds")]
    TimestampOverflow,
    /// An exact OTLP signed integer cannot represent the source counter.
    #[error("Linux counter overflows OTLP signed integer")]
    IntegerOverflow,
    /// Required field is absent.
    #[error("missing field {0}")]
    MissingField(String),
    /// A procfs or cgroup file was malformed.
    #[error("malformed Linux metric source: {0}")]
    Malformed(String),
    /// Filesystem read failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
