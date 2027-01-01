//! Shared parser for Proxmox VE (`kind = "proxmox"`) and Proxmox Backup Server
//! (`kind = "pbs"`) native webhook notification targets. Both products use the
//! `proxmox-notify` Handlebars engine and send `{ title, message, severity,
//! timestamp, fields }`.

use std::collections::BTreeMap;

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::SourceError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Product {
    Pve,
    Pbs,
}

impl Product {
    fn kind(self) -> &'static str {
        match self {
            Self::Pve => "proxmox",
            Self::Pbs => "pbs",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Pve => "pve",
            Self::Pbs => "pbs",
        }
    }

    fn display(self) -> &'static str {
        match self {
            Self::Pve => "Proxmox VE",
            Self::Pbs => "Proxmox Backup Server",
        }
    }
}

#[derive(Deserialize)]
struct Payload {
    #[serde(default)]
    title: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    severity: String,
    timestamp: i64,
    #[serde(default)]
    fields: BTreeMap<String, Value>,
}

pub fn parse_pve(
    body: &[u8],
    default: Option<Nature>,
    success_notices: bool,
) -> Result<Vec<Event>, SourceError> {
    parse(Product::Pve, body, default, success_notices)
}

pub fn parse_pbs(
    body: &[u8],
    default: Option<Nature>,
    success_notices: bool,
) -> Result<Vec<Event>, SourceError> {
    parse(Product::Pbs, body, default, success_notices)
}

fn parse(
    product: Product,
    body: &[u8],
    default: Option<Nature>,
    success_notices: bool,
) -> Result<Vec<Event>, SourceError> {
    let payload: Payload = serde_json::from_slice(body).map_err(|error| {
        SourceError::Malformed(format!(
            "{error}: does the webhook body use {{{{ json ... }}}} and unquoted {{{{ timestamp }}}}?"
        ))
    })?;
    let at = Timestamp::from_second(payload.timestamp)
        .map_err(|error| SourceError::Malformed(format!("invalid timestamp: {error}")))?;
    let day = at.strftime("%Y-%m-%d").to_string();
    let minute = at.strftime("%Y-%m-%dT%H:%M").to_string();

    let title = payload.title.trim();
    let message = payload.message.trim();
    let is_info = payload.severity.trim().eq_ignore_ascii_case("info");
    let is_notice = payload.severity.trim().eq_ignore_ascii_case("notice");
    let severity = map_severity(&payload.severity);
    let hostname = field_str(&payload.fields, "hostname");
    let host_key = hostname.map_or_else(|| "unknown".to_owned(), str::to_ascii_lowercase);
    let event_type = field_str(&payload.fields, "type").map(str::to_ascii_lowercase);
    let job_id = field_str(&payload.fields, "job-id");
    let datastore = field_str(&payload.fields, "datastore");
    let hash = short_hash(title, message);

    let ctx = Context {
        product,
        title,
        message,
        hostname,
        event_type: event_type.as_deref(),
        job_id,
        datastore,
    };

    // Proxmox's GUI "Test" button sends empty `fields`. Emit a harmless notice
    // instead of returning HTTP 422.
    if payload.fields.is_empty() {
        let key = format!("{}/test/{}", product.kind(), payload.timestamp);
        let fallback = format!("Test notification from {}", product.display());
        let details = ctx.details(
            key,
            default.unwrap_or(Nature::Task),
            Severity::Info,
            if title.is_empty() { &fallback } else { title },
        );
        return Ok(vec![Event::Notice(details)]);
    }

    let kind_name = event_type.as_deref().unwrap_or("unknown");
    if is_recurring_job(product, kind_name) {
        let identifier = match product {
            Product::Pve => job_id,
            Product::Pbs => job_id.or(datastore),
        };
        return Ok(recurring_job(
            &ctx,
            kind_name,
            identifier,
            &host_key,
            payload.timestamp,
            &minute,
            &hash,
            severity,
            is_info,
            is_notice,
            default,
            success_notices,
        ));
    }

    let (nature, mapped_severity, key) = match (product, kind_name) {
        (Product::Pve, "fencing") => (
            Nature::Outage,
            Severity::Critical,
            format!("{host_key}/fencing/{minute}-{hash}"),
        ),
        (Product::Pve, "replication") => (
            Nature::Degradation,
            severity.unwrap_or(Severity::Warning),
            format!("{host_key}/replication/{minute}-{hash}"),
        ),
        (Product::Pbs, "tape-load") => (
            Nature::Task,
            match severity {
                Some(Severity::Critical) => Severity::Critical,
                _ => Severity::Warning,
            },
            format!("{host_key}/tape-load/{minute}-{hash}"),
        ),
        (_, "package-updates") => (
            Nature::Update,
            severity.unwrap_or(Severity::Info),
            format!("{host_key}/package-updates/{day}"),
        ),
        (_, "system-mail") => {
            let (nature, mail_severity) = classify_system_mail(title, message, severity);
            (
                nature,
                mail_severity,
                format!("{host_key}/system-mail/{minute}-{hash}"),
            )
        }
        _ => (
            Nature::Task,
            severity.unwrap_or(Severity::Info),
            format!("{host_key}/{kind_name}/{minute}-{hash}"),
        ),
    };

    let fallback = format!("{} notification: {kind_name}", product.display());
    let details = ctx.details(
        key,
        default.unwrap_or(nature),
        mapped_severity,
        if title.is_empty() { &fallback } else { title },
    );
    Ok(vec![Event::Notice(details)])
}

struct Context<'a> {
    product: Product,
    title: &'a str,
    message: &'a str,
    hostname: Option<&'a str>,
    event_type: Option<&'a str>,
    job_id: Option<&'a str>,
    datastore: Option<&'a str>,
}

impl Context<'_> {
    fn details(&self, key: String, nature: Nature, severity: Severity, title: &str) -> Details {
        let mut details = Details::new(key, nature, severity, title)
            .summary(self.message)
            .label("product", self.product.label());
        if let Some(event_type) = self.event_type {
            details = details.label("type", event_type);
        }
        if let Some(hostname) = self.hostname {
            details = details
                .service(hostname)
                .label("hostname", hostname)
                .about(SubjectKind::Server, hostname);
        }
        if let Some(job_id) = self.job_id {
            details = details.label("job_id", job_id);
        }
        if let Some(datastore) = self.datastore {
            details = details.label("datastore", datastore);
        }
        details.clamp()
    }
}

#[allow(clippy::too_many_arguments)]
fn recurring_job(
    ctx: &Context<'_>,
    kind_name: &str,
    identifier: Option<&str>,
    host_key: &str,
    timestamp: i64,
    minute: &str,
    hash: &str,
    severity: Option<Severity>,
    is_info: bool,
    is_notice: bool,
    default: Option<Nature>,
    success_notices: bool,
) -> Vec<Event> {
    let fallback = format!("{} {kind_name} job", ctx.product.display());
    let title = if ctx.title.is_empty() {
        &fallback
    } else {
        ctx.title
    };
    let nature = default.unwrap_or(Nature::Task);
    let is_ok = is_info;

    if let Some(id) = identifier {
        let key = format!("{host_key}/{kind_name}/{id}");
        if is_ok {
            let mut events = vec![Event::resolved(key.clone())];
            if success_notices {
                let ok_key = format!("{key}/ok/{timestamp}");
                events.push(Event::Notice(ctx.details(
                    ok_key,
                    nature,
                    Severity::Info,
                    title,
                )));
            }
            return events;
        }
        if is_notice {
            let notice_key = format!("{key}/notice/{minute}-{hash}");
            return vec![Event::Notice(ctx.details(
                notice_key,
                nature,
                Severity::Info,
                title,
            ))];
        }
        return vec![Event::Firing(ctx.details(
            key,
            nature,
            severity.unwrap_or(Severity::Warning),
            title,
        ))];
    }

    // Manual runs often omit `job-id`. Emit a notice so unrelated manual runs
    // never cross-resolve each other.
    let key = format!("{host_key}/{kind_name}/{minute}-{hash}");
    if is_ok {
        return if success_notices {
            vec![Event::Notice(ctx.details(
                key,
                nature,
                Severity::Info,
                title,
            ))]
        } else {
            Vec::new()
        };
    }
    vec![Event::Notice(ctx.details(
        key,
        nature,
        severity.unwrap_or(Severity::Warning),
        title,
    ))]
}

fn is_recurring_job(product: Product, kind_name: &str) -> bool {
    match product {
        Product::Pve => kind_name == "vzdump",
        Product::Pbs => matches!(
            kind_name,
            "backup" | "prune" | "gc" | "sync" | "verification" | "tape-backup"
        ),
    }
}

fn map_severity(value: &str) -> Option<Severity> {
    match value.trim().to_ascii_lowercase().as_str() {
        "error" => Some(Severity::Critical),
        "warning" => Some(Severity::Warning),
        "info" | "notice" => Some(Severity::Info),
        _ => None,
    }
}

fn field_str<'a>(fields: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a str> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn short_hash(title: &str, message: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(title.as_bytes());
    hasher.update([0]);
    hasher.update(message.as_bytes());
    let digest = hasher.finalize();
    digest.iter().take(4).fold(String::new(), |mut out, byte| {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Conservatively detect SMART, ZFS (`zed`), and `mdadm` disk/pool alerts
/// sent via `system-mail`, which Proxmox always tags with `severity = "unknown"`.
fn classify_system_mail(
    title: &str,
    message: &str,
    severity: Option<Severity>,
) -> (Nature, Severity) {
    let title_lower = title.to_ascii_lowercase();
    let body_lower = message.to_ascii_lowercase();
    let combined = format!("{title_lower}\n{body_lower}");

    let is_storage = ["smartd", "smart", "zfs", "zpool", "zed", "mdadm"]
        .iter()
        .any(|word| contains_word(&combined, word))
        || combined.contains("storage pool");

    if is_storage {
        let critical = [
            "faulted",
            "unavail",
            "suspended",
            "smart error",
            "self-test failed",
            "fail event",
            "failevent",
            "uncorrectable",
            "unreadable",
            "offline",
            "corrupt",
        ]
        .iter()
        .any(|needle| combined.contains(needle));
        if critical {
            return (Nature::Degradation, Severity::Critical);
        }

        if looks_clean_scrub(&combined) {
            return (Nature::Task, Severity::Info);
        }

        let warning = [
            "degraded",
            "failure",
            "failed",
            "error",
            "warning",
            "prefail",
            "pending",
            "reallocated",
            "checksum",
            "resilver",
            "spare",
        ]
        .iter()
        .any(|needle| combined.contains(needle));
        if warning {
            return (Nature::Degradation, Severity::Warning);
        }
    }

    (Nature::Task, severity.unwrap_or(Severity::Warning))
}

fn contains_word(text: &str, word: &str) -> bool {
    let bytes = text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    text.match_indices(word).any(|(start, _)| {
        let end = start + word.len();
        let before_ok = start == 0 || !is_word(bytes[start - 1]);
        let after_ok = end == bytes.len() || !is_word(bytes[end]);
        before_ok && after_ok
    })
}

fn looks_clean_scrub(text: &str) -> bool {
    text.contains("scrub repaired 0")
        && text.contains("with 0 errors")
        && !text.contains("degraded")
        && !text.contains("warning")
        && !text.contains("failed")
        && !text.contains("failure")
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn pve(payload: Value, success_notices: bool) -> Vec<Event> {
        parse_pve(payload.to_string().as_bytes(), None, success_notices).unwrap()
    }

    fn pbs(payload: Value, success_notices: bool) -> Vec<Event> {
        parse_pbs(payload.to_string().as_bytes(), None, success_notices).unwrap()
    }

    #[test]
    fn pve_scheduled_vzdump_fails_and_resolves_with_optional_notice() {
        let fail = json!({
            "title": "Backup failed (pve-1)",
            "message": "VM 100 failed: storage offline",
            "severity": "error",
            "timestamp": 1_767_225_600,
            "fields": { "type": "vzdump", "hostname": "pve-1", "job-id": "backup-nightly" }
        });
        let Event::Firing(details) = pve(fail, false).remove(0) else {
            panic!("expected firing");
        };
        assert_eq!(details.key, "pve-1/vzdump/backup-nightly");
        assert_eq!(details.nature, Nature::Task);
        assert_eq!(details.severity, Severity::Critical);
        assert_eq!(details.labels["product"], "pve");
        assert_eq!(details.labels["job_id"], "backup-nightly");

        let ok = json!({
            "title": "Backup finished (pve-1)",
            "message": "All guests backed up",
            "severity": "info",
            "timestamp": 1_767_312_000,
            "fields": { "type": "vzdump", "hostname": "pve-1", "job-id": "backup-nightly" }
        });
        assert_eq!(
            pve(ok.clone(), false),
            vec![Event::resolved("pve-1/vzdump/backup-nightly")]
        );

        let with_notice = pve(ok, true);
        assert_eq!(with_notice.len(), 2);
        assert_eq!(
            with_notice[0],
            Event::resolved("pve-1/vzdump/backup-nightly")
        );
        let Event::Notice(notice) = &with_notice[1] else {
            panic!("expected notice");
        };
        assert_eq!(notice.key, "pve-1/vzdump/backup-nightly/ok/1767312000");
        assert_eq!(notice.nature, Nature::Task);
        assert_eq!(notice.severity, Severity::Info);
    }

    #[test]
    fn manual_vzdump_without_job_id_never_cross_resolves() {
        let vm100_fail = json!({
            "title": "vzdump backup status (pve-1): backup failed",
            "message": "VM 100 failed",
            "severity": "error",
            "timestamp": 1_767_225_600,
            "fields": { "type": "vzdump", "hostname": "pve-1" }
        });
        let Event::Notice(details) = pve(vm100_fail, false).remove(0) else {
            panic!("manual backup failure must be a notice");
        };
        assert_eq!(details.severity, Severity::Critical);
        assert!(details.key.starts_with("pve-1/vzdump/2026-01-01T00:00-"));

        let vm101_ok = json!({
            "title": "vzdump backup status (pve-1): backup successful",
            "message": "VM 101 ok",
            "severity": "info",
            "timestamp": 1_767_225_660,
            "fields": { "type": "vzdump", "hostname": "pve-1" }
        });
        assert!(pve(vm101_ok.clone(), false).is_empty());
        assert!(matches!(
            pve(vm101_ok, true).as_slice(),
            [Event::Notice(notice)] if notice.severity == Severity::Info
        ));
    }

    #[test]
    fn pve_fencing_replication_and_package_updates() {
        let fencing = json!({
            "title": "Node pve-2 was fenced",
            "message": "Cluster lost quorum contact",
            "severity": "error",
            "timestamp": 1_767_225_600,
            "fields": { "type": "fencing", "hostname": "pve-2" }
        });
        let Event::Notice(fenced) = pve(fencing, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!(fenced.nature, Nature::Outage);
        assert_eq!(fenced.severity, Severity::Critical);

        let replication = json!({
            "title": "Replication job 100-0 failed",
            "message": "zfs send failed",
            "severity": "error",
            "timestamp": 1_767_225_600,
            "fields": { "type": "replication", "hostname": "pve-1" }
        });
        let Event::Notice(repl) = pve(replication, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!(repl.nature, Nature::Degradation);
        assert_eq!(repl.severity, Severity::Critical);

        let updates = json!({
            "title": "New software packages available (pve-1)",
            "message": "pve-manager 8.3.2 -> 8.3.3",
            "severity": "info",
            "timestamp": 1_767_225_600,
            "fields": { "type": "package-updates", "hostname": "pve-1" }
        });
        let Event::Notice(upd) = pve(updates, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!(upd.nature, Nature::Update);
        assert_eq!(upd.severity, Severity::Info);
        assert_eq!(upd.key, "pve-1/package-updates/2026-01-01");
    }

    #[test]
    fn system_mail_detects_storage_and_keeps_same_minute_distinct() {
        let sda = json!({
            "title": "SMART error (FailedHealthCheck) detected on host: pve-1",
            "message": "Device: /dev/sda, failed SMART health check",
            "severity": "unknown",
            "timestamp": 1_767_225_600,
            "fields": { "type": "system-mail", "hostname": "pve-1" }
        });
        let sdb = json!({
            "title": "SMART error (FailedHealthCheck) detected on host: pve-1",
            "message": "Device: /dev/sdb, failed SMART health check",
            "severity": "unknown",
            "timestamp": 1_767_225_610,
            "fields": { "type": "system-mail", "hostname": "pve-1" }
        });
        let Event::Notice(d1) = pve(sda.clone(), false).remove(0) else {
            panic!("expected notice");
        };
        let Event::Notice(d2) = pve(sdb, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!(
            (d1.nature, d1.severity),
            (Nature::Degradation, Severity::Critical)
        );
        assert_ne!(d1.key, d2.key);
        // Same message retried within the same minute deduplicates.
        let Event::Notice(retry) = pve(sda, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!(d1.key, retry.key);

        let zfs = json!({
            "title": "ZFS pool tank is DEGRADED",
            "message": "state: DEGRADED",
            "severity": "unknown",
            "timestamp": 1_767_225_600,
            "fields": { "type": "system-mail", "hostname": "pve-1" }
        });
        let Event::Notice(z) = pve(zfs, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!(
            (z.nature, z.severity),
            (Nature::Degradation, Severity::Warning)
        );

        let cron = json!({
            "title": "Cron <root@pve-1> /usr/local/bin/check",
            "message": "command exited with error",
            "severity": "unknown",
            "timestamp": 1_767_225_600,
            "fields": { "type": "system-mail", "hostname": "pve-1" }
        });
        let Event::Notice(c) = pve(cron, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!((c.nature, c.severity), (Nature::Task, Severity::Warning));

        // Substrings like "authorized" must not match the word "zed".
        let auth_mail = json!({
            "title": "Cron <root@pve-1> sync",
            "message": "user authorized, error log rotated",
            "severity": "unknown",
            "timestamp": 1_767_225_600,
            "fields": { "type": "system-mail", "hostname": "pve-1" }
        });
        let Event::Notice(a) = pve(auth_mail, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!((a.nature, a.severity), (Nature::Task, Severity::Warning));

        // Clean ZFS scrub reports are info notices, not warnings.
        let scrub = json!({
            "title": "ZFS scrub finish event for tank",
            "message": "scrub repaired 0B in 00:05:12 with 0 errors on Sun Jan 1",
            "severity": "unknown",
            "timestamp": 1_767_225_600,
            "fields": { "type": "system-mail", "hostname": "pve-1" }
        });
        let Event::Notice(s) = pve(scrub, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!((s.nature, s.severity), (Nature::Task, Severity::Info));
    }

    #[test]
    fn notice_severity_does_not_resolve_failed_recurring_job() {
        let notice_event = json!({
            "title": "vzdump notice (pve-1)",
            "message": "Guest skipped due to lock",
            "severity": "notice",
            "timestamp": 1_767_225_600,
            "fields": { "type": "vzdump", "hostname": "pve-1", "job-id": "backup-nightly" }
        });
        assert!(matches!(
            pve(notice_event, false).remove(0),
            Event::Notice(details) if details.severity == Severity::Info
        ));
    }

    #[test]
    fn pbs_prefers_job_id_over_datastore_and_falls_back_to_datastore() {
        let verify_fail = json!({
            "title": "Verify datastore 'main' failed",
            "message": "corrupt chunk",
            "severity": "error",
            "timestamp": 1_767_225_600,
            "fields": {
                "type": "verification",
                "hostname": "pbs-1",
                "job-id": "verify-main",
                "datastore": "main"
            }
        });
        let Event::Firing(v) = pbs(verify_fail, false).remove(0) else {
            panic!("expected firing");
        };
        assert_eq!(v.key, "pbs-1/verification/verify-main");
        assert_eq!(v.labels["product"], "pbs");
        assert_eq!(v.labels["datastore"], "main");

        let gc_fail = json!({
            "title": "Garbage collection failed",
            "message": "I/O error",
            "severity": "error",
            "timestamp": 1_767_225_600,
            "fields": { "type": "gc", "hostname": "pbs-1", "datastore": "main" }
        });
        let Event::Firing(g) = pbs(gc_fail, false).remove(0) else {
            panic!("expected firing");
        };
        assert_eq!(g.key, "pbs-1/gc/main");

        let gc_ok = json!({
            "title": "Garbage collection finished",
            "message": "Removed 10 GB",
            "severity": "info",
            "timestamp": 1_767_312_000,
            "fields": { "type": "gc", "hostname": "pbs-1", "datastore": "main" }
        });
        assert_eq!(pbs(gc_ok, false), vec![Event::resolved("pbs-1/gc/main")]);

        // Datastore names in PBS are case-sensitive ("Main" != "main").
        let gc_upper_fail = json!({
            "title": "Garbage collection failed",
            "message": "I/O error",
            "severity": "error",
            "timestamp": 1_767_225_600,
            "fields": { "type": "gc", "hostname": "pbs-1", "datastore": "Main" }
        });
        let Event::Firing(g_upper) = pbs(gc_upper_fail, false).remove(0) else {
            panic!("expected firing");
        };
        assert_eq!(g_upper.key, "pbs-1/gc/Main");
        assert_ne!(g_upper.key, g.key);

        let tape = json!({
            "title": "Please insert tape T0001",
            "message": "Waiting for media",
            "severity": "notice",
            "timestamp": 1_767_225_600,
            "fields": { "type": "tape-load", "hostname": "pbs-1" }
        });
        let Event::Notice(t) = pbs(tape, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!((t.nature, t.severity), (Nature::Task, Severity::Warning));
    }

    #[test]
    fn gui_test_and_unknown_types_and_nature_override() {
        let ts = 1_767_225_600;
        let test = json!({
            "title": "Test notification",
            "message": "This is a test",
            "severity": "info",
            "timestamp": ts,
            "fields": {}
        });
        let Event::Notice(pve_test) = pve(test.clone(), false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!(pve_test.key, format!("proxmox/test/{ts}"));
        assert!(pve_test.about.is_empty());

        let Event::Notice(pbs_test) = pbs(test, false).remove(0) else {
            panic!("expected notice");
        };
        assert_eq!(pbs_test.key, format!("pbs/test/{ts}"));

        let unknown = json!({
            "title": "New event",
            "message": "Details",
            "severity": "warning",
            "timestamp": 1_767_225_600,
            "fields": { "type": "future-feature", "hostname": "pve-1" }
        });
        let Event::Notice(u) =
            parse_pve(unknown.to_string().as_bytes(), Some(Nature::Outage), false)
                .unwrap()
                .remove(0)
        else {
            panic!("expected notice");
        };
        assert_eq!(u.nature, Nature::Outage);
        assert_eq!(u.severity, Severity::Warning);
    }

    #[test]
    fn malformed_json_points_to_handlebars_helpers() {
        let Err(SourceError::Malformed(error)) = parse_pve(br#"{"title":"unquoted"#, None, false)
        else {
            panic!("expected error");
        };
        assert!(error.contains("{{ json ... }}"), "{error}");
        assert!(error.contains("{{ timestamp }}"), "{error}");
    }
}
