//! Normalized TLS certificate alerts from self-hosted hooks, managed KMS/edge
//! push adapters, local TLS checks, and Certificate Transparency watchers.

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use jiff::Timestamp;
use serde::Deserialize;

use super::SourceError;

const DEFAULT_PORT: u16 = 443;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    SelfHosted,
    ManagedEdge,
    ManagedKms,
    CtLog,
}

impl Scope {
    fn as_str(self) -> &'static str {
        match self {
            Self::SelfHosted => "self_hosted",
            Self::ManagedEdge => "managed_edge",
            Self::ManagedKms => "managed_kms",
            Self::CtLog => "ct_log",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TlsStatus {
    Expiring,
    Expired,
    RenewalFailed,
    Invalid,
    Unreachable,
    UnexpectedIssuance,
    Ok,
}

#[derive(Debug, Deserialize)]
struct Payload {
    scope: Scope,
    provider: String,
    #[serde(default)]
    account_or_zone: Option<String>,
    domain: String,
    #[serde(default = "default_port")]
    port: u16,
    status: TlsStatus,
    #[serde(default)]
    expires_at: Option<Timestamp>,
    #[serde(default)]
    days_left: Option<i64>,
    #[serde(default)]
    issuer: Option<String>,
    /// Certificate fingerprint or serial to distinguish separate CT issuances.
    #[serde(default)]
    fingerprint: Option<String>,
    /// Optional diagnostic error detail (e.g. network or TLS handshake error).
    #[serde(default)]
    detail: Option<String>,
}

const fn default_port() -> u16 {
    DEFAULT_PORT
}

fn normalized_identifier(value: &str, field: &str) -> Result<String, SourceError> {
    let trimmed = value.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(SourceError::Malformed(format!("{field} is empty")));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(SourceError::Malformed(format!(
            "{field} must not contain whitespace"
        )));
    }
    Ok(trimmed)
}

fn normalized_domain(value: &str) -> Result<String, SourceError> {
    let trimmed = normalized_identifier(value, "domain")?;
    let domain = trimmed.trim_end_matches('.');
    if domain.is_empty() {
        return Err(SourceError::Malformed("domain is empty".to_owned()));
    }
    // The key has an IPv6 address between them, and nothing else may look like one.
    if domain.contains(['[', ']']) {
        return Err(SourceError::Malformed(
            "domain must not contain brackets".to_owned(),
        ));
    }
    if domain.contains(':') && domain.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(SourceError::Malformed(
            "domain must not contain colons, except in an IPv6 address".to_owned(),
        ));
    }
    Ok(domain.to_owned())
}

fn normalized_fingerprint(value: &str) -> Option<String> {
    let compact: String = value
        .trim()
        .chars()
        .filter(|ch| *ch != ':' && !ch.is_whitespace())
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    (!compact.is_empty()).then_some(compact)
}

fn clean_optional(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|text| !text.is_empty())
}

/// That a renewal failed is another alert, and the daily notices of the expiry do not hide it.
fn renewal_key(base_key: &str) -> String {
    format!("{base_key}:renewal")
}

pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    let payload: Payload = serde_json::from_slice(body)?;
    let scope = payload.scope.as_str();
    let provider = normalized_identifier(&payload.provider, "provider")?;
    // It would be taken for what separates the parts of the key.
    if provider.contains(':') {
        return Err(SourceError::Malformed(
            "provider must not contain colons".to_owned(),
        ));
    }
    let domain = normalized_domain(&payload.domain)?;
    if payload.port == 0 {
        return Err(SourceError::Malformed("port must be 1..=65535".to_owned()));
    }

    let account_or_zone = clean_optional(payload.account_or_zone.as_deref());
    // What it says, or what its date says.
    let days_left = payload.days_left.or_else(|| {
        let expires_at = payload.expires_at?;
        (payload.status == TlsStatus::Expiring)
            .then(|| crate::tls_check::days_left(expires_at, Timestamp::now()))
    });
    // The colons of an IPv6 address are not those between the parts of the key.
    let host = if domain.contains(':') {
        format!("[{domain}]")
    } else {
        domain.clone()
    };
    let base_key = match account_or_zone {
        Some(zone) => {
            let normalized_zone = zone.to_ascii_lowercase();
            format!(
                "tls:{scope}:{provider}:{normalized_zone}:{host}:{}",
                payload.port
            )
        }
        None => format!("tls:{scope}:{provider}:{host}:{}", payload.port),
    };
    if payload.status == TlsStatus::Ok {
        let renewal = Event::resolved(renewal_key(&base_key));
        let mut ended = vec![Event::resolved(base_key)];
        // One that is too long was refused when it started, and would take the other with it.
        if renewal.validate().is_ok() {
            ended.push(renewal);
        }
        return Ok(ended);
    }

    let (nature, severity, title) = match payload.status {
        TlsStatus::Expiring => {
            let urgent = days_left.is_some_and(|days| days <= 2);
            let nature = if urgent {
                Nature::Degradation
            } else {
                Nature::Task
            };
            let severity = if urgent {
                Severity::Critical
            } else {
                Severity::Warning
            };
            let when = match days_left {
                Some(1) => "in 1 day".to_owned(),
                Some(days) => format!("in {days} days"),
                None => "soon".to_owned(),
            };
            (
                nature,
                severity,
                format!("TLS certificate for {domain} expires {when}"),
            )
        }
        TlsStatus::Expired => (
            Nature::Outage,
            Severity::Critical,
            format!("TLS certificate for {domain} has expired"),
        ),
        TlsStatus::RenewalFailed => (
            Nature::Outage,
            Severity::Critical,
            format!("TLS renewal failed for {domain}"),
        ),
        TlsStatus::Invalid => (
            Nature::Security,
            Severity::Critical,
            format!("TLS certificate for {domain} is invalid"),
        ),
        TlsStatus::Unreachable => (
            Nature::Outage,
            Severity::Critical,
            format!("TLS endpoint {domain}:{} is unreachable", payload.port),
        ),
        TlsStatus::UnexpectedIssuance => (
            Nature::Security,
            Severity::Warning,
            format!("Unexpected TLS certificate issued for {domain}"),
        ),
        TlsStatus::Ok => unreachable!("handled above"),
    };

    let issuer = clean_optional(payload.issuer.as_deref());
    let detail = clean_optional(payload.detail.as_deref());
    let fingerprint = payload
        .fingerprint
        .as_deref()
        .and_then(normalized_fingerprint);

    let mut summary = Vec::new();
    if let Some(zone) = account_or_zone {
        summary.push(format!("Account/Zone: {zone}"));
    }
    if let Some(expires_at) = payload.expires_at {
        summary.push(format!(
            "Expires at: {}",
            expires_at.strftime("%Y-%m-%d %H:%M UTC")
        ));
    }
    if let Some(days_left) = days_left {
        summary.push(format!("Days left: {days_left}"));
    }
    if let Some(issuer) = issuer {
        summary.push(format!("Issuer: {issuer}"));
    }
    if let Some(fp) = &fingerprint {
        summary.push(format!("Fingerprint: {fp}"));
    }
    if let Some(detail) = detail {
        summary.push(format!("Detail: {detail}"));
    }

    // CT log issuances are immutable events rather than ongoing conditions.
    // Suffix with fingerprint (or expiry) so a second unexpected cert is not
    // suppressed while retries of the same cert remain idempotent.
    let key = match payload.status {
        TlsStatus::UnexpectedIssuance => match (&fingerprint, payload.expires_at) {
            (Some(fp), _) => format!("{base_key}:{fp}"),
            (None, Some(expires_at)) => format!("{base_key}:{expires_at}"),
            // Without either, another certificate would be taken for this one.
            (None, None) => {
                return Err(SourceError::Malformed(
                    "unexpected_issuance needs a fingerprint or expires_at".to_owned(),
                ));
            }
        },
        TlsStatus::RenewalFailed => renewal_key(&base_key),
        _ => base_key,
    };

    let mut details = Details::new(key, default.unwrap_or(nature), severity, title)
        .summary(summary.join("\n"))
        .service(domain.clone())
        .label("scope", scope)
        .label("provider", provider)
        .label("domain", domain.clone())
        .label("port", payload.port.to_string());

    // Only relate as a Site when it looks like a hostname (Key Vault object names may not be).
    if domain.contains('.') {
        details = details.about(SubjectKind::Site, domain);
    }

    if let Some(zone) = account_or_zone {
        details = details.label("account_or_zone", zone);
    }
    if let Some(issuer) = issuer {
        details = details.label("issuer", issuer);
    }
    if let Some(expires_at) = payload.expires_at {
        details = details.label("expires_at", expires_at.to_string());
    }
    if let Some(days_left) = days_left {
        details = details.label("days_left", days_left.to_string());
    }
    if let Some(fp) = fingerprint {
        details = details.label("fingerprint", fp);
    }

    let event = if payload.status == TlsStatus::UnexpectedIssuance {
        Event::Notice(details.clamp())
    } else {
        Event::Firing(details.clamp())
    };
    Ok(vec![event])
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn parse_one(payload: Value) -> Result<Event, SourceError> {
        let mut events = parse(payload.to_string().as_bytes(), None)?;
        Ok(events.remove(0))
    }

    fn firing(payload: Value) -> Details {
        match parse_one(payload).unwrap() {
            Event::Firing(details) => details,
            other => panic!("expected firing, got {other:?}"),
        }
    }

    #[test]
    fn expiring_transitions_from_task_warning_to_degradation_critical() {
        let fourteen = firing(json!({
            "scope": "self_hosted",
            "provider": "Certbot",
            "domain": "Shop.Example.com",
            "port": 443,
            "status": "expiring",
            "expires_at": "2030-01-15T00:00:00Z",
            "days_left": 14,
            "issuer": "Let's Encrypt"
        }));
        assert_eq!(fourteen.key, "tls:self_hosted:certbot:shop.example.com:443");
        assert_eq!(fourteen.nature, Nature::Task);
        assert_eq!(fourteen.severity, Severity::Warning);
        assert_eq!(
            fourteen.title,
            "TLS certificate for shop.example.com expires in 14 days"
        );
        assert_eq!(fourteen.labels["issuer"], "Let's Encrypt");

        let two = firing(json!({
            "scope": "self_hosted",
            "provider": "certbot",
            "domain": "shop.example.com",
            "status": "expiring",
            "days_left": 2
        }));
        assert_eq!(two.key, fourteen.key);
        assert_eq!(two.nature, Nature::Degradation);
        assert_eq!(two.severity, Severity::Critical);
        assert_eq!(
            two.title,
            "TLS certificate for shop.example.com expires in 2 days"
        );
    }

    #[test]
    fn expired_renewal_failed_and_invalid_map_to_expected_natures() {
        let expired = firing(json!({
            "scope": "self_hosted",
            "provider": "caddy",
            "domain": "api.example.com",
            "status": "expired"
        }));
        assert_eq!(expired.nature, Nature::Outage);
        assert_eq!(expired.severity, Severity::Critical);
        assert_eq!(expired.key, "tls:self_hosted:caddy:api.example.com:443");

        let renewal = firing(json!({
            "scope": "managed_kms",
            "provider": "aws-acm",
            "account_or_zone": "123456789012",
            "domain": "edge.example.com",
            "status": "renewal_failed"
        }));
        assert_eq!(renewal.nature, Nature::Outage);
        assert_eq!(renewal.severity, Severity::Critical);
        assert_eq!(renewal.labels["account_or_zone"], "123456789012");

        let invalid = firing(json!({
            "scope": "managed_edge",
            "provider": "cloudflare",
            "domain": "*.example.com",
            "port": 8443,
            "status": "invalid"
        }));
        assert_eq!(invalid.nature, Nature::Security);
        assert_eq!(invalid.severity, Severity::Critical);
        assert_eq!(
            invalid.key,
            "tls:managed_edge:cloudflare:*.example.com:8443"
        );
    }

    #[test]
    fn ok_resolves_the_matching_base_key() {
        let event = parse_one(json!({
            "scope": "self_hosted",
            "provider": "certbot",
            "domain": "Shop.Example.com",
            "port": 443,
            "status": "ok"
        }))
        .unwrap();
        assert_eq!(
            event,
            Event::resolved("tls:self_hosted:certbot:shop.example.com:443")
        );
    }

    #[test]
    fn the_parts_of_a_key_cannot_be_taken_for_others() {
        let key = |zone: Option<&str>, domain: &str| {
            firing(json!({
                "scope": "self_hosted",
                "provider": "check-tls",
                "account_or_zone": zone,
                "domain": domain,
                "status": "expired"
            }))
            .key
        };
        assert_eq!(key(None, "::1"), "tls:self_hosted:check-tls:[::1]:443");
        assert_ne!(key(Some("fd00:"), "a"), key(None, "fd00::a"));
        // With "prod:[:" and "1]" it would be the same as this one.
        assert_eq!(
            key(Some("prod"), "::1"),
            "tls:self_hosted:check-tls:prod:[::1]:443"
        );
        for domain in ["1]", "[::1]", "[a"] {
            let refused = parse_one(json!({
                "scope": "self_hosted",
                "provider": "check-tls",
                "account_or_zone": "prod:[:",
                "domain": domain,
                "status": "ok"
            }));
            assert!(
                matches!(refused, Err(SourceError::Malformed(_))),
                "{domain}"
            );
        }
    }

    #[test]
    fn ok_ends_the_expiry_even_if_the_key_of_the_renewal_is_too_long() {
        let of = |status: &str, zone: usize| {
            json!({
                "scope": "managed_kms",
                "provider": "aws-acm",
                "account_or_zone": "z".repeat(zone),
                "domain": "api.example.com",
                "status": status
            })
        };
        let rest = firing(of("expired", 1)).key.len() - 1;
        for (length, ends) in [(504, 2), (505, 1), (512, 1)] {
            let zone = length - rest;
            let expired = firing(of("expired", zone));
            assert_eq!(expired.key.len(), length);
            let ended = parse(of("ok", zone).to_string().as_bytes(), None).unwrap();
            assert_eq!(ended.len(), ends, "{length}");
            assert_eq!(ended[0], Event::resolved(expired.key));
            assert!(ended.iter().all(|event| event.validate().is_ok()));
        }
    }

    #[test]
    fn a_failed_renewal_is_not_hidden_by_the_expiry_and_ok_ends_both() {
        let of = |status: &str| {
            json!({
                "scope": "managed_kms",
                "provider": "aws-acm",
                "domain": "api.example.com",
                "status": status,
                "days_left": 30
            })
        };
        let failed = firing(of("renewal_failed"));
        let expiring = firing(of("expiring"));
        assert_ne!(failed.key, expiring.key);
        assert_eq!(
            parse(of("ok").to_string().as_bytes(), None).unwrap(),
            [Event::resolved(expiring.key), Event::resolved(failed.key)]
        );
    }

    #[test]
    fn the_days_left_come_from_the_date_if_they_are_missing() {
        let of = |hours: i64| {
            let expires_at = Timestamp::now() + jiff::SignedDuration::from_hours(hours);
            firing(json!({
                "scope": "self_hosted",
                "provider": "certbot",
                "domain": "shop.example.com",
                "status": "expiring",
                "expires_at": expires_at.to_string()
            }))
        };
        let soon = of(12);
        assert_eq!(soon.severity, Severity::Critical);
        assert_eq!(soon.labels["days_left"], "0");
        let later = of(24 * 10 + 1);
        assert_eq!(later.severity, Severity::Warning);
        assert_eq!(later.labels["days_left"], "10");
    }

    #[test]
    fn unexpected_issuance_emits_security_notice_with_normalized_fingerprint() {
        let Event::Notice(details) = parse_one(json!({
            "scope": "ct_log",
            "provider": "certspotter",
            "domain": "example.com",
            "status": "unexpected_issuance",
            "issuer": "Unknown CA",
            "fingerprint": "AA:BB:CC:DD"
        }))
        .unwrap() else {
            panic!("expected notice");
        };
        assert_eq!(details.nature, Nature::Security);
        assert_eq!(details.severity, Severity::Warning);
        assert_eq!(
            details.key,
            "tls:ct_log:certspotter:example.com:443:aabbccdd"
        );
        assert_eq!(details.labels["fingerprint"], "aabbccdd");

        let Event::Notice(by_expiry) = parse_one(json!({
            "scope": "ct_log",
            "provider": "certspotter",
            "domain": "example.com",
            "status": "unexpected_issuance",
            "expires_at": "2030-06-01T00:00:00Z"
        }))
        .unwrap() else {
            panic!("expected notice");
        };
        assert_eq!(
            by_expiry.key,
            "tls:ct_log:certspotter:example.com:443:2030-06-01T00:00:00Z"
        );
    }

    #[test]
    fn rejects_invalid_identifiers_and_port() {
        for bad in [
            json!({"scope": "self_hosted", "provider": "", "domain": "a.example", "status": "ok"}),
            json!({"scope": "self_hosted", "provider": "certbot", "domain": " ", "status": "ok"}),
            json!({"scope": "self_hosted", "provider": "cert bot", "domain": "a.example", "status": "ok"}),
            json!({"scope": "self_hosted", "provider": "certbot", "domain": "node-1:a.example", "status": "ok"}),
            json!({"scope": "ct_log", "provider": "certspotter", "domain": "a.example", "status": "unexpected_issuance"}),
            json!({"scope": "self_hosted", "provider": "probe:1", "domain": "a.example", "status": "ok"}),
            json!({"scope": "self_hosted", "provider": "certbot", "domain": "a.example", "port": 0, "status": "ok"}),
        ] {
            assert!(matches!(parse_one(bad), Err(SourceError::Malformed(_))));
        }
    }

    #[test]
    fn source_default_nature_overrides_mapping() {
        let body = json!({
            "scope": "self_hosted",
            "provider": "certbot",
            "domain": "example.com",
            "status": "expiring",
            "days_left": 10
        })
        .to_string();
        let Event::Firing(details) = parse(body.as_bytes(), Some(Nature::Degradation))
            .unwrap()
            .remove(0)
        else {
            panic!("expected firing");
        };
        assert_eq!(details.nature, Nature::Degradation);
    }

    #[test]
    fn normalizes_trailing_dots_and_preserves_wildcards() {
        let fqdn = firing(json!({
            "scope": "self_hosted",
            "provider": "certbot",
            "domain": "Shop.Example.com.",
            "status": "expiring",
            "days_left": 10
        }));
        let resolved = parse_one(json!({
            "scope": "self_hosted",
            "provider": "certbot",
            "domain": "shop.example.com",
            "status": "ok"
        }))
        .unwrap();
        assert_eq!(resolved, Event::resolved(fqdn.key.clone()));

        let wildcard = firing(json!({
            "scope": "managed_edge",
            "provider": "cloudflare",
            "domain": "*.AlertFold.com.",
            "status": "invalid"
        }));
        assert_eq!(
            wildcard.key,
            "tls:managed_edge:cloudflare:*.alertfold.com:443"
        );
        assert_eq!(wildcard.service.as_deref(), Some("*.alertfold.com"));
        assert!(matches!(
            parse_one(
                json!({"scope": "self_hosted", "provider": "certbot", "domain": ".", "status": "ok"})
            ),
            Err(SourceError::Malformed(_))
        ));
    }

    #[test]
    fn separates_ports_and_supports_fast_renewal_and_distinct_ct_certs() {
        let p443 = firing(json!({
            "scope": "self_hosted",
            "provider": "caddy",
            "domain": "api.example.com",
            "port": 443,
            "status": "expiring",
            "days_left": 5
        }));
        let p8443 = firing(json!({
            "scope": "self_hosted",
            "provider": "caddy",
            "domain": "api.example.com",
            "port": 8443,
            "status": "renewal_failed"
        }));
        assert_ne!(p443.key, p8443.key);

        let resolve_443 = parse_one(json!({
            "scope": "self_hosted",
            "provider": "caddy",
            "domain": "api.example.com",
            "port": 443,
            "status": "ok"
        }))
        .unwrap();
        assert_eq!(resolve_443, Event::resolved(p443.key));
        assert_ne!(resolve_443, Event::resolved(p8443.key));

        let Event::Notice(ct_one) = parse_one(json!({
            "scope": "ct_log",
            "provider": "certspotter",
            "domain": "*.example.com",
            "status": "unexpected_issuance",
            "fingerprint": "AA:11"
        }))
        .unwrap() else {
            panic!("expected notice");
        };
        let Event::Notice(ct_retry) = parse_one(json!({
            "scope": "ct_log",
            "provider": "certspotter",
            "domain": "*.example.com",
            "status": "unexpected_issuance",
            "fingerprint": "aa11"
        }))
        .unwrap() else {
            panic!("expected notice");
        };
        let Event::Notice(ct_two) = parse_one(json!({
            "scope": "ct_log",
            "provider": "certspotter",
            "domain": "*.example.com",
            "status": "unexpected_issuance",
            "fingerprint": "BB:22"
        }))
        .unwrap() else {
            panic!("expected notice");
        };
        assert_eq!(ct_one.key, ct_retry.key);
        assert_ne!(ct_one.key, ct_two.key);
    }

    #[test]
    fn isolates_alerts_by_account_or_zone_and_includes_detail_and_site_check() {
        let east = firing(json!({
            "scope": "managed_kms",
            "provider": "aws-acm",
            "account_or_zone": "123456789012/us-east-1",
            "domain": "api.example.com",
            "status": "expired"
        }));
        let west = firing(json!({
            "scope": "managed_kms",
            "provider": "aws-acm",
            "account_or_zone": "123456789012/eu-west-1",
            "domain": "api.example.com",
            "status": "expired"
        }));
        assert_ne!(east.key, west.key);

        let resolve_east = parse_one(json!({
            "scope": "managed_kms",
            "provider": "aws-acm",
            "account_or_zone": "123456789012/us-east-1",
            "domain": "api.example.com",
            "status": "ok"
        }))
        .unwrap();
        assert_eq!(resolve_east, Event::resolved(east.key));
        assert_ne!(resolve_east, Event::resolved(west.key));

        let unreachable = firing(json!({
            "scope": "self_hosted",
            "provider": "check-tls",
            "domain": "edge.example.com",
            "port": 8443,
            "status": "unreachable",
            "detail": "connection refused"
        }));
        assert_eq!(unreachable.nature, Nature::Outage);
        assert_eq!(unreachable.severity, Severity::Critical);
        assert!(unreachable.summary.contains("connection refused"));

        let kv_cert = firing(json!({
            "scope": "managed_kms",
            "provider": "azure-keyvault",
            "account_or_zone": "prod-kv",
            "domain": "portal-cert",
            "status": "expiring",
            "days_left": 10
        }));
        assert!(kv_cert.about.is_empty());
    }
}
