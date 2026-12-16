//! Human-readable rendering of immutable alert events for email delivery.
//!
//! The outbox payload stays the machine contract; this module only derives a
//! subject, a plain-text part, and a small inline-styled HTML part from it.

use std::fmt::Write as _;

use serde_json::{Map, Value};

const MIN_DISPLAY_OFFSET_MINUTES: i32 = -720;
const MAX_DISPLAY_OFFSET_MINUTES: i32 = 840;
const MAX_DETAIL_ROWS: usize = 24;
const MAX_VALUE_CHARS: usize = 160;

/// One rendered alert email.
#[derive(Debug, Eq, PartialEq)]
pub struct AlertEmail {
    /// Stable per-alert subject so mail clients thread transitions together.
    pub subject: String,
    /// Plain-text alternative, including the raw event for tooling.
    pub text: String,
    /// Inline-styled HTML body.
    pub html: String,
}

struct Status {
    label: &'static str,
    color: &'static str,
    background: &'static str,
}

fn status(event_kind: &str, severity: &str) -> Status {
    match (event_kind, severity) {
        ("resolved", _) => Status {
            label: "Resolved",
            color: "#166534",
            background: "#dcfce7",
        },
        (_, "critical") => Status {
            label: "Critical",
            color: "#991b1b",
            background: "#fee2e2",
        },
        (_, "warning") => Status {
            label: "Warning",
            color: "#92400e",
            background: "#fef3c7",
        },
        _ => Status {
            label: "Notice",
            color: "#1e40af",
            background: "#dbeafe",
        },
    }
}

fn event_phrase(event_kind: &str) -> &'static str {
    match event_kind {
        "opened" => "opened",
        "reopened" => "reopened",
        "severity_changed" => "changed severity",
        "resolved" => "resolved",
        _ => "changed",
    }
}

/// Turn `executor_telemetry_stale_critical` into `Executor telemetry stale`.
fn alert_title(alert_kind: &str) -> String {
    let trimmed = alert_kind
        .strip_suffix("_critical")
        .or_else(|| alert_kind.strip_suffix("_warning"))
        .unwrap_or(alert_kind);
    sentence(trimmed)
}

fn sentence(identifier: &str) -> String {
    let words = identifier.replace('_', " ");
    let mut characters = words.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    })
}

fn escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            _ => output.push(character),
        }
    }
    output
}

fn bounded(value: &str) -> String {
    if value.chars().count() <= MAX_VALUE_CHARS {
        return value.to_owned();
    }
    let mut output: String = value.chars().take(MAX_VALUE_CHARS - 1).collect();
    output.push('…');
    output
}

/// Days-from-civil inverse (Howard Hinnant), valid for the Unix era.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = u32::try_from(day_of_year - (153 * month_index + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    })
    .unwrap_or(1);
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn offset_label(offset_minutes: i32) -> String {
    if offset_minutes == 0 {
        return "UTC".to_owned();
    }
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let minutes = offset_minutes.unsigned_abs();
    if minutes.is_multiple_of(60) {
        format!("UTC{sign}{}", minutes / 60)
    } else {
        format!("UTC{sign}{}:{:02}", minutes / 60, minutes % 60)
    }
}

fn timestamp(epoch_ms: u64, offset_minutes: i32) -> String {
    let seconds =
        i64::try_from(epoch_ms / 1_000).unwrap_or(i64::MAX / 2) + i64::from(offset_minutes) * 60;
    let offset_label = offset_label(offset_minutes);
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let second_of_day = seconds.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} {offset_label}",
        second_of_day / 3_600,
        second_of_day % 3_600 / 60,
        second_of_day % 60
    )
}

fn duration(milliseconds: u64) -> String {
    let seconds = milliseconds / 1_000;
    let (days, hours, minutes) = (
        seconds / 86_400,
        seconds % 86_400 / 3_600,
        seconds % 3_600 / 60,
    );
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds}s"),
        (0, 0, _) => format!("{minutes}m {}s", seconds % 60),
        (0, _, _) => format!("{hours}h {minutes}m"),
        _ => format!("{days}d {hours}h"),
    }
}

fn bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut scaled = value;
    let mut remainder = 0;
    let mut unit = 0;
    while scaled >= 1_024 && unit + 1 < UNITS.len() {
        remainder = scaled % 1_024;
        scaled /= 1_024;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{scaled}.{} {}", remainder * 10 / 1_024, UNITS[unit])
    }
}

/// Render one detail entry as a human label and value.
fn detail_entry(key: &str, value: &Value, offset_minutes: i32) -> (String, String) {
    let number = value.as_u64();
    if let Some(stem) = key.strip_suffix("_at_ms")
        && let Some(number) = number
    {
        return (sentence(stem), timestamp(number, offset_minutes));
    }
    if let Some(stem) = key.strip_suffix("_ms")
        && let Some(number) = number
    {
        return (sentence(stem), duration(number));
    }
    if key.ends_with("_bytes")
        && let Some(number) = number
    {
        return (sentence(key.trim_end_matches("_bytes")), bytes(number));
    }
    if let Some(stem) = key.strip_suffix("_percent")
        && let Some(number) = value.as_f64()
    {
        return (sentence(stem), format!("{number}%"));
    }
    let rendered = match value {
        Value::String(text) if key == "next_action" => sentence(text),
        Value::String(text) => text.clone(),
        Value::Bool(true) => "yes".to_owned(),
        Value::Bool(false) => "no".to_owned(),
        Value::Null => "—".to_owned(),
        other => other.to_string(),
    };
    (sentence(key), bounded(&rendered))
}

fn text_field<'a>(event: &'a Map<String, Value>, key: &str) -> &'a str {
    event.get(key).and_then(Value::as_str).unwrap_or("unknown")
}

fn render_details_html(details: &[(String, String)]) -> String {
    let mut rows = String::new();
    for (label, value) in details {
        let _ = write!(
            rows,
            "<tr><td style=\"padding:6px 12px 6px 0;color:#6b7280;vertical-align:top;white-space:nowrap\">{}</td>\
             <td style=\"padding:6px 0;color:#111827;word-break:break-word\">{}</td></tr>",
            escape(label),
            escape(value)
        );
    }
    if rows.is_empty() {
        String::new()
    } else {
        format!(
            "<table role=\"presentation\" style=\"width:100%;border-collapse:collapse;font-size:14px;margin-top:16px;border-top:1px solid #e5e7eb\">{rows}</table>"
        )
    }
}

/// Render an alert in UTC without a console link.
pub fn render(delivery_id: &str, payload_json: &str) -> AlertEmail {
    render_with_options(delivery_id, payload_json, None, 0)
}

/// Render a subject, text, and HTML body from one outbox payload.
///
/// The optional console URL should be a trusted deployment URL. The fixed
/// display offset is clamped to UTC-12 through UTC+14 and applied to both
/// event and detail timestamps; the raw event remains unchanged. Unknown or
/// malformed payloads still produce a readable message.
pub fn render_with_options(
    delivery_id: &str,
    payload_json: &str,
    console_url: Option<&str>,
    offset_minutes: i32,
) -> AlertEmail {
    let offset_minutes =
        offset_minutes.clamp(MIN_DISPLAY_OFFSET_MINUTES, MAX_DISPLAY_OFFSET_MINUTES);
    let parsed: Option<Map<String, Value>> = serde_json::from_str(payload_json).ok();
    let empty = Map::new();
    let event = parsed.as_ref().unwrap_or(&empty);
    let event_kind = text_field(event, "event_kind");
    let severity = text_field(event, "severity");
    let alert_kind = text_field(event, "alert_kind");
    let resource_kind = text_field(event, "resource_kind");
    let resource_id = text_field(event, "resource_id");
    let generation = event.get("resource_generation").and_then(Value::as_u64);
    let observed = event.get("observed_at_ms").and_then(Value::as_u64);
    let state = status(event_kind, severity);
    let title = alert_title(alert_kind);
    let resource = generation.map_or_else(
        || resource_id.to_owned(),
        |generation| format!("{resource_id} (generation {generation})"),
    );
    let headline = format!("{} alert {}", sentence(severity), event_phrase(event_kind));
    let when = observed.map_or_else(
        || "unknown time".to_owned(),
        |epoch_ms| timestamp(epoch_ms, offset_minutes),
    );
    let details: Vec<(String, String)> = event
        .get("detail")
        .and_then(Value::as_object)
        .map(|detail| {
            detail
                .iter()
                .take(MAX_DETAIL_ROWS)
                .map(|(key, value)| detail_entry(key, value, offset_minutes))
                .collect()
        })
        .unwrap_or_default();

    let subject = format!("[Carrack] {title} · {resource_id}");

    let mut text = format!(
        "{label}: {title}\n{headline} at {when}\n\nResource: {resource_kind_text} {resource}\n",
        label = state.label,
        resource_kind_text = sentence(resource_kind),
    );
    if !details.is_empty() {
        text.push_str("\nDetails\n");
        for (label, value) in &details {
            let _ = writeln!(text, "  {label}: {value}");
        }
    }
    if let Some(url) = console_url {
        let _ = writeln!(text, "\nOpen the console: {url}");
    }
    let _ = write!(
        text,
        "\nAlert {alert_id}\nDelivery {delivery_id}\n\nRaw event:\n{payload_json}\n",
        alert_id = text_field(event, "alert_id"),
    );

    let details_html = render_details_html(&details);
    let console_html = console_url.map_or_else(String::new, |url| {
        format!(
            "<p style=\"margin:20px 0 4px\"><a href=\"{}\" style=\"display:inline-block;padding:9px 16px;border-radius:8px;background:#111827;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600\">Open Carrack console</a></p>",
            escape(url)
        )
    });
    let html = format!(
        "<!doctype html><html><body style=\"margin:0;padding:0;background:#f3f4f6\">\
<div style=\"display:none;max-height:0;overflow:hidden\">{preheader}</div>\
<div style=\"max-width:560px;margin:0 auto;padding:24px 16px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif\">\
<div style=\"background:#ffffff;border-radius:12px;padding:20px 20px 16px;border:1px solid #e5e7eb\">\
<span style=\"display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;color:{color};background:{background}\">{label}</span>\
<h1 style=\"margin:12px 0 4px;font-size:20px;line-height:1.3;color:#111827\">{title}</h1>\
<p style=\"margin:0;font-size:14px;color:#4b5563\">{headline} · {when}</p>\
<p style=\"margin:16px 0 0;font-size:14px;color:#111827\"><span style=\"color:#6b7280\">{resource_kind_html}</span><br>\
<code style=\"font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;word-break:break-all\">{resource_html}</code></p>\
{details_html}\
{console_html}\
</div>\
<p style=\"margin:12px 4px 0;font-size:11px;line-height:1.5;color:#9ca3af;word-break:break-all\">Alert {alert_id}<br>Delivery {delivery_html}</p>\
</div></body></html>",
        preheader = escape(&format!("{}: {headline} · {resource_id}", state.label)),
        color = state.color,
        background = state.background,
        label = state.label,
        title = escape(&title),
        headline = escape(&headline),
        when = escape(&when),
        resource_kind_html = escape(&sentence(resource_kind)),
        resource_html = escape(&resource),
        alert_id = escape(text_field(event, "alert_id")),
        delivery_html = escape(delivery_id),
    );

    AlertEmail {
        subject,
        text,
        html,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESOLVED: &str = r#"{"schema":"carrack-alert-event/v1","event_kind":"resolved","alert_id":"alert_3b1c","alert_kind":"executor_telemetry_stale_critical","severity":"critical","resource_kind":"executor_telemetry","resource_id":"executor-9559dfd48ba8-1","resource_generation":1,"resource_revision":1,"detail":{"logs_age_ms":26930815,"next_action":"deploy_or_repair_executor_telemetry","release_present":true,"telemetry_pool_id":"virginia-telemetry"},"observed_at_ms":1791213629640}"#;

    #[test]
    fn resolved_alert_is_readable() {
        let email = render("alert_3b1c:resolved:1791213629640", RESOLVED);
        assert_eq!(
            email.subject,
            "[Carrack] Executor telemetry stale · executor-9559dfd48ba8-1"
        );
        assert!(
            email
                .text
                .starts_with("Resolved: Executor telemetry stale\n")
        );
        assert!(
            email
                .text
                .contains("Critical alert resolved at 2026-10-05 15:20:29 UTC")
        );
        assert!(email.text.contains("  Logs age: 7h 28m\n"));
        assert!(
            email
                .text
                .contains("  Next action: Deploy or repair executor telemetry\n")
        );
        assert!(email.text.contains("  Release present: yes\n"));
        assert!(email.text.contains(RESOLVED));
        assert!(email.html.contains(">Resolved</span>"));
        assert!(email.html.contains("#dcfce7"));
        assert!(email.html.contains("2026-10-05 15:20:29 UTC"));
        assert!(!email.text.contains("Open the console:"));
        assert!(!email.html.contains("Open Carrack console"));
    }

    #[test]
    fn deployment_options_apply_to_event_and_detail_timestamps() {
        let payload = r#"{"event_kind":"opened","severity":"warning","alert_kind":"x","observed_at_ms":0,"detail":{"last_seen_at_ms":60000}}"#;
        let url = "https://control.example.com/";
        let email = render_with_options("d", payload, Some(url), 480);
        assert!(email.text.contains("1970-01-01 08:00:00 UTC+8"));
        assert!(email.text.contains("Last seen: 1970-01-01 08:01:00 UTC+8"));
        assert!(
            email
                .text
                .contains("Open the console: https://control.example.com/")
        );
        assert!(email.html.contains("1970-01-01 08:00:00 UTC+8"));
        assert!(email.html.contains("1970-01-01 08:01:00 UTC+8"));
        assert!(email.html.contains("href=\"https://control.example.com/\""));
        assert!(email.text.contains(payload));

        let west = render_with_options("d", payload, None, -210);
        assert!(west.text.contains("1969-12-31 20:30:00 UTC-3:30"));
        let low = render_with_options("d", payload, None, i32::MIN);
        assert!(low.text.contains("1969-12-31 12:00:00 UTC-12"));
        let high = render_with_options("d", payload, None, i32::MAX);
        assert!(high.text.contains("1970-01-01 14:00:00 UTC+14"));
    }

    #[test]
    fn html_escapes_untrusted_values() {
        let payload = r#"{"event_kind":"opened","severity":"warning","alert_kind":"x","resource_id":"<b>&","detail":{"note":"<script>"}}"#;
        let email = render_with_options("d", payload, Some("https://example.com/?a=1&b=2"), 0);
        assert!(
            email
                .html
                .contains("href=\"https://example.com/?a=1&amp;b=2\"")
        );
        assert!(!email.html.contains("<script>"));
        assert!(email.html.contains("&lt;script&gt;"));
        assert!(email.html.contains("&lt;b&gt;&amp;"));
    }

    #[test]
    fn malformed_payload_still_renders() {
        let email = render("d", "not json");
        assert_eq!(email.subject, "[Carrack] Unknown · unknown");
        assert!(email.text.contains("not json"));
    }

    #[test]
    fn units_are_humanized() {
        assert_eq!(duration(59_000), "59s");
        assert_eq!(duration(3_661_000), "1h 1m");
        assert_eq!(duration(90_000_000), "1d 1h");
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(268_435_456), "256.0 MiB");
        assert_eq!(timestamp(0, 0), "1970-01-01 00:00:00 UTC");
    }
}
