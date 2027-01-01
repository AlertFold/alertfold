//! Direct TLS certificate probing and X.509 DER parsing for `alertfold check-tls`.

use std::{
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

use jiff::{Timestamp, civil::DateTime, tz::TimeZone};
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use rustls_platform_verifier::Verifier;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::settings::TlsCheck;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const SECONDS_PER_DAY: i64 = 86_400;
const SCOPE: &str = "self_hosted";

// DER universal and context-specific tags.
const TAG_INTEGER: u8 = 0x02;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_TELETEX_STRING: u8 = 0x14;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_BMP_STRING: u8 = 0x1E;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CONTEXT_0: u8 = 0xA0;

// X.509 Name attribute OIDs: CN (2.5.4.3) and O (2.5.4.10).
const OID_ATTR_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_ATTR_O: &[u8] = &[0x55, 0x04, 0x0A];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Expiring,
    Expired,
    Invalid,
    Unreachable,
}

impl CheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Expiring => "expiring",
            Self::Expired => "expired",
            Self::Invalid => "invalid",
            Self::Unreachable => "unreachable",
        }
    }

    pub const fn is_failure(self) -> bool {
        matches!(self, Self::Expired | Self::Invalid | Self::Unreachable)
    }
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized TLS payload emitted to `POST /api/v1/events` for a `kind = "tls"` source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckResult {
    pub scope: &'static str,
    pub provider: String,
    pub domain: String,
    pub port: u16,
    pub status: CheckStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_left: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Metadata extracted from a DER-encoded X.509 leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    pub expires_at: Timestamp,
    pub issuer: Option<String>,
    pub fingerprint: String,
}

/// Errors encountered while decoding a DER-encoded X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DerError {
    #[error("unexpected end of DER input")]
    Truncated,
    #[error("unsupported indefinite DER length")]
    IndefiniteLength,
    #[error("DER length overflows supported size")]
    LengthOverflow,
    #[error("expected DER tag 0x{expected:02x}, got 0x{actual:02x}")]
    UnexpectedTag { expected: u8, actual: u8 },
    #[error("invalid ASN.1 time value: {0}")]
    InvalidTime(String),
}

/// A source's configured TLS checks and optional bearer token (when ingesting).
pub struct CheckTarget {
    pub source_name: String,
    pub token: Option<String>,
    pub checks: Vec<TlsCheck>,
}

/// Summary line printed after each probe.
pub fn format_result(result: &CheckResult) -> String {
    let days = result
        .days_left
        .map_or_else(|| "-".to_owned(), |d| format!("{d}d"));
    let issuer = result.issuer.as_deref().unwrap_or("-");
    let mut parts = vec![
        format!("{}:{}", result.domain, result.port),
        result.status.as_str().to_owned(),
        days,
        issuer.to_owned(),
    ];
    if let Some(expires_at) = result.expires_at {
        parts.push(format!("expires {expires_at}"));
    }
    if let Some(detail) = &result.detail {
        parts.push(detail.clone());
    }
    parts.join("  ")
}

/// Signed whole days remaining until `expires_at` (negative once expired).
pub fn days_left(expires_at: Timestamp, now: Timestamp) -> i64 {
    (expires_at.as_second() - now.as_second()).div_euclid(SECONDS_PER_DAY)
}

/// Maps TLS handshake outcome and expiry to the normalized `tls` status.
pub fn classify(
    chain_ok: bool,
    chain_expired: bool,
    expires_at: Option<Timestamp>,
    now: Timestamp,
    warn_days: i64,
) -> CheckStatus {
    if chain_expired || expires_at.is_some_and(|exp| exp <= now) {
        CheckStatus::Expired
    } else if !chain_ok {
        CheckStatus::Invalid
    } else if expires_at.is_some_and(|exp| days_left(exp, now) <= warn_days) {
        CheckStatus::Expiring
    } else {
        CheckStatus::Ok
    }
}

/// Parses `notAfter`, `issuer`, and SHA-256 fingerprint from a DER-encoded X.509 certificate.
pub fn parse_certificate(der: &[u8]) -> Result<CertificateInfo, DerError> {
    let (cert_body, _) = expect_tag(der, TAG_SEQUENCE)?;
    let (tbs_body, _) = expect_tag(cert_body, TAG_SEQUENCE)?;

    // Optional explicit [0] version field (v2/v3).
    let rest = if tbs_body.first() == Some(&TAG_CONTEXT_0) {
        let (_, after_version) = expect_tag(tbs_body, TAG_CONTEXT_0)?;
        after_version
    } else {
        tbs_body
    };

    // serialNumber, signature
    let (_, rest) = expect_tag(rest, TAG_INTEGER)?;
    let (_, rest) = expect_tag(rest, TAG_SEQUENCE)?;

    // issuer Name
    let (issuer_body, rest) = expect_tag(rest, TAG_SEQUENCE)?;
    let issuer = parse_issuer(issuer_body);

    // validity SEQUENCE { notBefore, notAfter }
    let (validity_body, _) = expect_tag(rest, TAG_SEQUENCE)?;
    let (nb_tag, _, after_not_before) = read_tlv(validity_body)?;
    if !matches!(nb_tag, TAG_UTC_TIME | TAG_GENERALIZED_TIME) {
        return Err(DerError::UnexpectedTag {
            expected: TAG_UTC_TIME,
            actual: nb_tag,
        });
    }
    let (na_tag, na_bytes, _) = read_tlv(after_not_before)?;
    let expires_at = parse_asn1_time(na_tag, na_bytes)?;

    let fingerprint = sha256_hex(der);
    Ok(CertificateInfo {
        expires_at,
        issuer,
        fingerprint,
    })
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), DerError> {
    let (&tag, after_tag) = input.split_first().ok_or(DerError::Truncated)?;
    let (&first_len, mut rest) = after_tag.split_first().ok_or(DerError::Truncated)?;
    let len = if first_len < 0x80 {
        usize::from(first_len)
    } else if first_len == 0x80 {
        return Err(DerError::IndefiniteLength);
    } else {
        let count = usize::from(first_len & 0x7F);
        if count > 4 {
            return Err(DerError::LengthOverflow);
        }
        let (len_bytes, after_len) = rest.split_at_checked(count).ok_or(DerError::Truncated)?;
        rest = after_len;
        let mut value = 0usize;
        for &byte in len_bytes {
            value = value
                .checked_shl(8)
                .and_then(|v| v.checked_add(usize::from(byte)))
                .ok_or(DerError::LengthOverflow)?;
        }
        value
    };
    let (value, remaining) = rest.split_at_checked(len).ok_or(DerError::Truncated)?;
    Ok((tag, value, remaining))
}

fn expect_tag(input: &[u8], expected: u8) -> Result<(&[u8], &[u8]), DerError> {
    let (actual, value, rest) = read_tlv(input)?;
    if actual != expected {
        return Err(DerError::UnexpectedTag { expected, actual });
    }
    Ok((value, rest))
}

fn parse_issuer(mut input: &[u8]) -> Option<String> {
    let mut org = None;
    let mut common_name = None;
    while !input.is_empty() {
        let Ok((mut rdn, next)) = expect_tag(input, TAG_SET) else {
            break;
        };
        input = next;
        while !rdn.is_empty() {
            let Ok((atv, next_rdn)) = expect_tag(rdn, TAG_SEQUENCE) else {
                break;
            };
            rdn = next_rdn;
            let Ok((oid, after_oid)) = expect_tag(atv, TAG_OID) else {
                continue;
            };
            let Ok((val_tag, val_bytes, _)) = read_tlv(after_oid) else {
                continue;
            };
            let Some(text) = decode_asn1_string(val_tag, val_bytes) else {
                continue;
            };
            let text = text.trim();
            if text.is_empty() {
                continue;
            }
            if oid == OID_ATTR_CN {
                common_name = Some(text.to_owned());
            } else if oid == OID_ATTR_O {
                org = Some(text.to_owned());
            }
        }
    }
    match (org, common_name) {
        (Some(o), Some(cn)) if o != cn => Some(format!("{o} ({cn})")),
        (Some(o), _) => Some(o),
        (None, Some(cn)) => Some(cn),
        (None, None) => None,
    }
}

fn decode_asn1_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING => {
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        }
        TAG_TELETEX_STRING => Some(bytes.iter().map(|&b| char::from(b)).collect()),
        TAG_BMP_STRING => {
            if !bytes.len().is_multiple_of(2) {
                return None;
            }
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| u16::from_be_bytes(pair))
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<Timestamp, DerError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| DerError::InvalidTime("non-UTF-8 time field".to_owned()))?;
    let body = text
        .strip_suffix('Z')
        .ok_or_else(|| DerError::InvalidTime(format!("{text:?} missing trailing Z")))?;
    let (year, rest) = match tag {
        TAG_UTC_TIME => {
            let (yy, rest) = take_digits(body, 2)?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, rest)
        }
        TAG_GENERALIZED_TIME => {
            let (yyyy, rest) = take_digits(body, 4)?;
            (yyyy, rest)
        }
        actual => {
            return Err(DerError::UnexpectedTag {
                expected: TAG_UTC_TIME,
                actual,
            });
        }
    };
    let (month, rest) = take_digits(rest, 2)?;
    let (day, rest) = take_digits(rest, 2)?;
    let (hour, rest) = take_digits(rest, 2)?;
    let (minute, rest) = take_digits(rest, 2)?;
    let (second, rest) = take_digits(rest, 2)?;
    if !rest.is_empty() {
        return Err(DerError::InvalidTime(format!(
            "unexpected suffix in {text:?}"
        )));
    }
    let dt = DateTime::new(
        year as i16,
        month as i8,
        day as i8,
        hour as i8,
        minute as i8,
        second as i8,
        0,
    )
    .map_err(|e| DerError::InvalidTime(e.to_string()))?;
    TimeZone::UTC
        .to_timestamp(dt)
        .map_err(|e| DerError::InvalidTime(e.to_string()))
}

fn take_digits(input: &str, count: usize) -> Result<(i32, &str), DerError> {
    let (slice, rest) = input
        .split_at_checked(count)
        .ok_or_else(|| DerError::InvalidTime(format!("expected {count} digits in {input:?}")))?;
    if !slice.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DerError::InvalidTime(format!(
            "expected {count} ASCII digits in {input:?}"
        )));
    }
    let value = slice
        .parse::<i32>()
        .map_err(|_| DerError::InvalidTime(format!("invalid number {slice:?}")))?;
    Ok((value, rest))
}

/// Records the leaf certificate DER during a rejected diagnostic handshake.
/// Always returns `Err` so no unverified connection can complete.
#[derive(Debug)]
struct RecordingVerifier {
    leaf: Mutex<Option<Vec<u8>>>,
}

impl RecordingVerifier {
    fn new() -> Self {
        Self {
            leaf: Mutex::new(None),
        }
    }

    fn take_leaf(&self) -> Option<Vec<u8>> {
        self.leaf.lock().ok().and_then(|mut guard| guard.take())
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut guard) = self.leaf.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        Err(rustls::Error::General("inspection complete".to_owned()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("inspection only".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("inspection only".to_owned()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_strict_config() -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(
        Verifier::new(Arc::clone(&provider))
            .map_err(|e| format!("cannot initialize platform TLS verifier: {e}"))?,
    );
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("cannot configure TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn build_recording_config(verifier: Arc<RecordingVerifier>) -> Result<Arc<ClientConfig>, String> {
    let provider: Arc<CryptoProvider> = Arc::new(aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("cannot configure TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

async fn inspect_leaf_der(domain: &str, port: u16, timeout: Duration) -> Option<Vec<u8>> {
    let recorder = Arc::new(RecordingVerifier::new());
    let config = build_recording_config(Arc::clone(&recorder)).ok()?;
    let server_name = ServerName::try_from(domain.to_owned()).ok()?;
    let connector = TlsConnector::from(config);
    let _ = tokio::time::timeout(timeout, async {
        let stream = TcpStream::connect((domain, port)).await?;
        let _ = connector.connect(server_name, stream).await;
        Ok::<(), std::io::Error>(())
    })
    .await;
    recorder.take_leaf()
}

fn is_expired_error(error: &std::io::Error) -> bool {
    let Some(inner) = error.get_ref() else {
        return false;
    };
    let Some(tls_err) = inner.downcast_ref::<rustls::Error>() else {
        return false;
    };
    matches!(
        tls_err,
        rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired | rustls::CertificateError::ExpiredContext { .. }
        )
    )
}

/// Whether the handshake failed because of the certificate, and not because the connection
/// was cut or the two sides do not speak the same protocol.
fn is_certificate_error(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|tls_err| {
            matches!(
                tls_err,
                rustls::Error::InvalidCertificate(_)
                    | rustls::Error::NoCertificatesPresented
                    | rustls::Error::General(_)
            )
        })
}

struct HandshakeOutcome<'a> {
    chain_ok: bool,
    chain_expired: bool,
    leaf_der: Option<&'a [u8]>,
    detail: Option<String>,
}

fn result_of_handshake(
    domain: String,
    provider: String,
    port: u16,
    warn_days: i64,
    now: Timestamp,
    outcome: HandshakeOutcome<'_>,
) -> CheckResult {
    let parsed = outcome.leaf_der.and_then(|der| parse_certificate(der).ok());
    let expires_at = parsed.as_ref().map(|info| info.expires_at);
    let status = classify(
        outcome.chain_ok,
        outcome.chain_expired,
        expires_at,
        now,
        warn_days,
    );
    let days = expires_at.map(|exp| days_left(exp, now));
    CheckResult {
        scope: SCOPE,
        provider,
        domain,
        port,
        status,
        expires_at,
        days_left: days,
        issuer: parsed.as_ref().and_then(|info| info.issuer.clone()),
        fingerprint: parsed.map(|info| info.fingerprint),
        detail: outcome.detail,
    }
}

/// Probes a single configured domain and port with a strict timeout.
pub async fn probe(check: &TlsCheck, timeout: Duration) -> CheckResult {
    let domain = check.domain.trim().to_ascii_lowercase();
    let provider = check.provider.trim().to_ascii_lowercase();
    let port = check.port;
    let now = Timestamp::now();

    let server_name = match ServerName::try_from(domain.clone()) {
        Ok(name) => name,
        Err(error) => {
            return CheckResult {
                scope: SCOPE,
                provider,
                domain,
                port,
                status: CheckStatus::Invalid,
                expires_at: None,
                days_left: None,
                issuer: None,
                fingerprint: None,
                detail: Some(format!("invalid server name: {error}")),
            };
        }
    };

    let config = match build_strict_config() {
        Ok(config) => config,
        Err(error) => {
            return CheckResult {
                scope: SCOPE,
                provider,
                domain,
                port,
                status: CheckStatus::Invalid,
                expires_at: None,
                days_left: None,
                issuer: None,
                fingerprint: None,
                detail: Some(error),
            };
        }
    };

    let connector = TlsConnector::from(config);
    let tcp = match tokio::time::timeout(timeout, TcpStream::connect((domain.as_str(), port))).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            return CheckResult {
                scope: SCOPE,
                provider,
                domain,
                port,
                status: CheckStatus::Unreachable,
                expires_at: None,
                days_left: None,
                issuer: None,
                fingerprint: None,
                detail: Some(error.to_string()),
            };
        }
        Err(_) => {
            return CheckResult {
                scope: SCOPE,
                provider,
                domain,
                port,
                status: CheckStatus::Unreachable,
                expires_at: None,
                days_left: None,
                issuer: None,
                fingerprint: None,
                detail: Some(format!("timed out after {}s", timeout.as_secs())),
            };
        }
    };

    let connect = tokio::time::timeout(timeout, connector.connect(server_name, tcp)).await;

    match connect {
        Ok(Ok(stream)) => {
            let leaf = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|cert| cert.as_ref().to_vec());
            result_of_handshake(
                domain,
                provider,
                port,
                check.warn_days,
                now,
                HandshakeOutcome {
                    chain_ok: true,
                    chain_expired: false,
                    leaf_der: leaf.as_deref(),
                    detail: None,
                },
            )
        }
        Ok(Err(error)) => {
            let expired = is_expired_error(&error);
            let about_certificate = is_certificate_error(&error);
            let detail = error.to_string();
            let leaf = inspect_leaf_der(&domain, port, timeout).await;
            let mut result = result_of_handshake(
                domain,
                provider,
                port,
                check.warn_days,
                now,
                HandshakeOutcome {
                    chain_ok: false,
                    chain_expired: expired,
                    leaf_der: leaf.as_deref(),
                    detail: Some(detail),
                },
            );
            if result.status == CheckStatus::Invalid && !about_certificate {
                result.status = CheckStatus::Unreachable;
            }
            result
        }
        Err(_) => CheckResult {
            scope: SCOPE,
            provider,
            domain,
            port,
            status: CheckStatus::Unreachable,
            expires_at: None,
            days_left: None,
            issuer: None,
            fingerprint: None,
            detail: Some(format!(
                "TLS handshake timed out after {}s",
                timeout.as_secs()
            )),
        },
    }
}

/// Posts a normalized TLS check result to `POST {base_url}/api/v1/events`.
pub async fn send_report(
    client: &reqwest::Client,
    base_url: &str,
    token: &str,
    result: &CheckResult,
) -> Result<(), String> {
    let url = format!("{}/api/v1/events", base_url.trim_end_matches('/'));
    let response = client
        .post(&url)
        .bearer_auth(token)
        .json(result)
        .send()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        return Err(format!("{url} returned {status}: {body}"));
    }
    Ok(())
}

/// Runs all configured TLS checks once, prints each line, and optionally ingests
/// into Alertfold. Returns `true` when any domain reported `expired` or `invalid`.
pub async fn run_once(targets: &[CheckTarget], url: Option<&str>) -> Result<bool, String> {
    let client = if url.is_some() {
        Some(
            reqwest::Client::builder()
                .timeout(DEFAULT_TIMEOUT)
                .build()
                .map_err(|e| format!("cannot build HTTP client: {e}"))?,
        )
    } else {
        None
    };

    // A problem of this machine, and not of any of the domains.
    build_strict_config()?;

    let mut has_failure = false;
    let mut report_errors = Vec::new();
    for target in targets {
        for check in &target.checks {
            let result = probe(check, DEFAULT_TIMEOUT).await;
            println!("{}", format_result(&result));
            if result.status.is_failure() {
                has_failure = true;
            }
            if let (Some(base_url), Some(http)) = (url, &client) {
                match target.token.as_deref() {
                    Some(token) => {
                        if let Err(error) = send_report(http, base_url, token, &result).await {
                            eprintln!(
                                "failed to report {}:{} ({error})",
                                result.domain, result.port
                            );
                            report_errors.push(error);
                        }
                    }
                    None => {
                        let error = format!(
                            "source {:?} has no loaded token to ingest TLS check results",
                            target.source_name
                        );
                        eprintln!("{error}");
                        report_errors.push(error);
                    }
                }
            }
        }
    }
    if !report_errors.is_empty() {
        return Err(report_errors.join("; "));
    }
    Ok(has_failure)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::sources;

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len() + 5);
        out.push(tag);
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn der_rdn(oid: &[u8], tag: u8, value: &str) -> Vec<u8> {
        let mut atv = der_tlv(TAG_OID, oid);
        atv.extend_from_slice(&der_tlv(tag, value.as_bytes()));
        der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &atv))
    }

    fn synthetic_cert(
        version: Option<u8>,
        issuer_items: &[(&[u8], u8, &str)],
        not_before: (u8, &str),
        not_after: (u8, &str),
    ) -> Vec<u8> {
        let mut tbs = Vec::new();
        if let Some(v) = version {
            tbs.extend_from_slice(&der_tlv(TAG_CONTEXT_0, &der_tlv(TAG_INTEGER, &[v])));
        }
        // serialNumber + signature AlgorithmIdentifier
        tbs.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01, 0x02]));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, &[0x2A, 0x86])));

        let mut issuer = Vec::new();
        for (oid, tag, val) in issuer_items {
            issuer.extend_from_slice(&der_rdn(oid, *tag, val));
        }
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &issuer));

        let mut validity = der_tlv(not_before.0, not_before.1.as_bytes());
        validity.extend_from_slice(&der_tlv(not_after.0, not_after.1.as_bytes()));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &validity));

        // subject + spki placeholders
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));

        let mut cert = der_tlv(TAG_SEQUENCE, &tbs);
        cert.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        cert.extend_from_slice(&der_tlv(0x03, &[0x00, 0xFF]));
        der_tlv(TAG_SEQUENCE, &cert)
    }

    #[test]
    fn parses_v3_utctime_and_issuer_org_plus_cn() {
        let der = synthetic_cert(
            Some(2),
            &[
                (OID_ATTR_O, TAG_PRINTABLE_STRING, "Let's Encrypt"),
                (OID_ATTR_CN, TAG_UTF8_STRING, "R11"),
            ],
            (TAG_UTC_TIME, "260101000000Z"),
            (TAG_UTC_TIME, "300115123045Z"),
        );
        let info = parse_certificate(&der).unwrap();
        assert_eq!(info.expires_at.to_string(), "2030-01-15T12:30:45Z");
        assert_eq!(info.issuer.as_deref(), Some("Let's Encrypt (R11)"));
        assert_eq!(info.fingerprint.len(), 64);
    }

    #[test]
    fn parses_v1_generalized_time_without_version_field() {
        let der = synthetic_cert(
            None,
            &[(OID_ATTR_CN, TAG_UTF8_STRING, "Internal CA")],
            (TAG_GENERALIZED_TIME, "20260101000000Z"),
            (TAG_GENERALIZED_TIME, "20550601080000Z"),
        );
        let info = parse_certificate(&der).unwrap();
        assert_eq!(info.expires_at.to_string(), "2055-06-01T08:00:00Z");
        assert_eq!(info.issuer.as_deref(), Some("Internal CA"));
    }

    #[test]
    fn parses_utctime_year_boundary_and_rejects_malformed_der() {
        let ninety_nine = parse_asn1_time(TAG_UTC_TIME, b"991231235959Z").unwrap();
        assert_eq!(ninety_nine.to_string(), "1999-12-31T23:59:59Z");
        let zero = parse_asn1_time(TAG_UTC_TIME, b"000101000000Z").unwrap();
        assert_eq!(zero.to_string(), "2000-01-01T00:00:00Z");

        assert!(matches!(parse_certificate(&[]), Err(DerError::Truncated)));
        assert!(matches!(
            parse_certificate(&[TAG_SEQUENCE, 0x80, 0x00, 0x00]),
            Err(DerError::IndefiniteLength)
        ));
        assert!(matches!(
            parse_asn1_time(TAG_UTC_TIME, b"300115123045"),
            Err(DerError::InvalidTime(_))
        ));
    }

    #[test]
    fn calculates_days_left_and_classifies_statuses() {
        let now: Timestamp = "2030-01-01T00:00:00Z".parse().unwrap();
        let in_30d: Timestamp = "2030-01-31T00:00:00Z".parse().unwrap();
        let in_14d: Timestamp = "2030-01-15T00:00:00Z".parse().unwrap();
        let in_2d: Timestamp = "2030-01-03T00:00:00Z".parse().unwrap();
        let ago_1s: Timestamp = "2029-12-31T23:59:59Z".parse().unwrap();

        assert_eq!(days_left(in_30d, now), 30);
        assert_eq!(days_left(in_14d, now), 14);
        assert_eq!(days_left(in_2d, now), 2);
        assert_eq!(days_left(ago_1s, now), -1);

        assert_eq!(
            classify(true, false, Some(in_30d), now, 14),
            CheckStatus::Ok
        );
        assert_eq!(
            classify(true, false, Some(in_14d), now, 14),
            CheckStatus::Expiring
        );
        assert_eq!(
            classify(true, false, Some(in_2d), now, 14),
            CheckStatus::Expiring
        );
        assert_eq!(
            classify(true, false, Some(now), now, 14),
            CheckStatus::Expired
        );
        assert_eq!(
            classify(false, true, Some(in_30d), now, 14),
            CheckStatus::Expired
        );
        assert_eq!(
            classify(false, false, Some(in_30d), now, 14),
            CheckStatus::Invalid
        );
        assert_eq!(classify(false, false, None, now, 14), CheckStatus::Invalid);
    }

    #[test]
    fn emitted_json_round_trips_through_tls_source_parser() {
        let now: Timestamp = "2030-01-01T00:00:00Z".parse().unwrap();
        let in_10d: Timestamp = "2030-01-11T00:00:00Z".parse().unwrap();
        let der = synthetic_cert(
            Some(2),
            &[(OID_ATTR_O, TAG_UTF8_STRING, "Let's Encrypt")],
            (TAG_UTC_TIME, "291015000000Z"),
            (TAG_UTC_TIME, "300111000000Z"),
        );
        let result = result_of_handshake(
            "shop.example.com".to_owned(),
            "check-tls".to_owned(),
            443,
            14,
            now,
            HandshakeOutcome {
                chain_ok: true,
                chain_expired: false,
                leaf_der: Some(&der),
                detail: None,
            },
        );
        assert_eq!(result.status, CheckStatus::Expiring);
        assert_eq!(result.expires_at, Some(in_10d));
        let json = serde_json::to_vec(&result).unwrap();
        let events = sources::tls::parse(&json, None).unwrap();
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn formats_results_and_status_helpers() {
        assert_eq!(CheckStatus::Ok.to_string(), "ok");
        assert_eq!(CheckStatus::Expiring.to_string(), "expiring");
        assert_eq!(CheckStatus::Expired.to_string(), "expired");
        assert_eq!(CheckStatus::Invalid.to_string(), "invalid");
        assert!(!CheckStatus::Ok.is_failure());
        assert!(!CheckStatus::Expiring.is_failure());
        assert!(CheckStatus::Expired.is_failure());
        assert!(CheckStatus::Invalid.is_failure());

        let full = CheckResult {
            scope: SCOPE,
            provider: "check-tls".to_owned(),
            domain: "shop.example.com".to_owned(),
            port: 443,
            status: CheckStatus::Expired,
            expires_at: Some("2030-01-01T00:00:00Z".parse().unwrap()),
            days_left: Some(-2),
            issuer: Some("Let's Encrypt".to_owned()),
            fingerprint: Some("abcd".to_owned()),
            detail: Some("expired".to_owned()),
        };
        let line = format_result(&full);
        assert!(line.contains("shop.example.com:443"));
        assert!(line.contains("expired"));
        assert!(line.contains("-2d"));
        assert!(line.contains("Let's Encrypt"));
        assert!(line.contains("expires 2030-01-01T00:00:00Z"));

        let minimal = CheckResult {
            scope: SCOPE,
            provider: "check-tls".to_owned(),
            domain: "edge.example.com".to_owned(),
            port: 8443,
            status: CheckStatus::Invalid,
            expires_at: None,
            days_left: None,
            issuer: None,
            fingerprint: None,
            detail: None,
        };
        assert_eq!(
            format_result(&minimal),
            "edge.example.com:8443  invalid  -  -"
        );
    }

    #[test]
    fn covers_der_strings_issuer_variants_and_error_branches() {
        assert_eq!(
            decode_asn1_string(TAG_TELETEX_STRING, b"CA").as_deref(),
            Some("CA")
        );
        let bmp: Vec<u8> = "CA".encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert_eq!(
            decode_asn1_string(TAG_BMP_STRING, &bmp).as_deref(),
            Some("CA")
        );
        assert_eq!(decode_asn1_string(TAG_BMP_STRING, &[0x00]), None);
        assert_eq!(decode_asn1_string(0x05, b"x"), None);

        // Issuer with same O and CN collapses to O; O only returns O; empty returns None.
        let same_der = synthetic_cert(
            Some(2),
            &[
                (OID_ATTR_O, TAG_UTF8_STRING, "Acme"),
                (OID_ATTR_CN, TAG_UTF8_STRING, "Acme"),
            ],
            (TAG_UTC_TIME, "260101000000Z"),
            (TAG_UTC_TIME, "300115123045Z"),
        );
        assert_eq!(
            parse_certificate(&same_der).unwrap().issuer.as_deref(),
            Some("Acme")
        );

        let empty_issuer = synthetic_cert(
            Some(2),
            &[(OID_ATTR_O, TAG_UTF8_STRING, "   ")],
            (TAG_UTC_TIME, "260101000000Z"),
            (TAG_UTC_TIME, "300115123045Z"),
        );
        assert_eq!(parse_certificate(&empty_issuer).unwrap().issuer, None);

        // Long-form multi-byte DER length (len > 255) and overflow length.
        let big = der_tlv(TAG_UTF8_STRING, &vec![b'a'; 260]);
        assert_eq!(read_tlv(&big).unwrap().1.len(), 260);
        assert!(matches!(
            read_tlv(&[TAG_SEQUENCE, 0x85, 0, 0, 0, 0, 0]),
            Err(DerError::LengthOverflow)
        ));
        assert!(matches!(
            read_tlv(&[TAG_SEQUENCE]),
            Err(DerError::Truncated)
        ));
        assert!(matches!(
            expect_tag(&[TAG_INTEGER, 0x01, 0x00], TAG_SEQUENCE),
            Err(DerError::UnexpectedTag { .. })
        ));
        assert!(matches!(
            parse_asn1_time(TAG_INTEGER, b"300115123045Z"),
            Err(DerError::UnexpectedTag { .. })
        ));
        assert!(matches!(
            parse_asn1_time(TAG_UTC_TIME, &[0xFF, 0xFE]),
            Err(DerError::InvalidTime(_))
        ));
        assert!(matches!(
            parse_asn1_time(TAG_UTC_TIME, b"300115123045extraZ"),
            Err(DerError::InvalidTime(_))
        ));
        assert!(matches!(
            parse_asn1_time(TAG_UTC_TIME, b"3X0115123045Z"),
            Err(DerError::InvalidTime(_))
        ));
        assert!(matches!(
            parse_asn1_time(TAG_UTC_TIME, b"301399123045Z"),
            Err(DerError::InvalidTime(_))
        ));
        assert!(matches!(
            parse_asn1_time(TAG_UTC_TIME, b"30Z"),
            Err(DerError::InvalidTime(_))
        ));

        // Invalid notBefore tag rejected.
        let bad_validity = synthetic_cert(
            Some(2),
            &[],
            (TAG_INTEGER, "0"),
            (TAG_UTC_TIME, "300115123045Z"),
        );
        assert!(matches!(
            parse_certificate(&bad_validity),
            Err(DerError::UnexpectedTag { .. })
        ));

        // Malformed issuer RDN/ATV entries are skipped without panicking.
        let weird_issuer = der_tlv(TAG_INTEGER, &[1]);
        assert_eq!(parse_issuer(&weird_issuer), None);
        let weird_atv = der_tlv(TAG_SET, &der_tlv(TAG_INTEGER, &[1]));
        assert_eq!(parse_issuer(&weird_atv), None);
        let bad_oid = der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &der_tlv(TAG_INTEGER, &[1])));
        assert_eq!(parse_issuer(&bad_oid), None);
        let no_val = der_tlv(
            TAG_SET,
            &der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, OID_ATTR_CN)),
        );
        assert_eq!(parse_issuer(&no_val), None);
        let bad_str = der_tlv(
            TAG_SET,
            &der_tlv(
                TAG_SEQUENCE,
                &[der_tlv(TAG_OID, OID_ATTR_CN), der_tlv(0x05, &[])].concat(),
            ),
        );
        assert_eq!(parse_issuer(&bad_str), None);
    }

    #[test]
    fn recording_verifier_always_rejects_and_captures_leaf() {
        let verifier = RecordingVerifier::new();
        assert_eq!(verifier.take_leaf(), None);
        let cert = CertificateDer::from(vec![1u8, 2, 3]);
        let name = ServerName::try_from("example.com".to_owned()).unwrap();
        let res = verifier.verify_server_cert(&cert, &[], &name, &[], UnixTime::now());
        assert!(res.is_err());
        assert_eq!(verifier.take_leaf().as_deref(), Some(&[1u8, 2, 3][..]));
        assert!(!verifier.supported_verify_schemes().is_empty());

        assert!(build_recording_config(Arc::new(RecordingVerifier::new())).is_ok());
        assert!(build_strict_config().is_ok());
    }

    #[test]
    fn detects_expired_tls_errors() {
        let expired = std::io::Error::other(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired,
        ));
        assert!(is_expired_error(&expired));

        assert!(is_certificate_error(&expired));

        let other_tls = std::io::Error::other(rustls::Error::General("boom".to_owned()));
        assert!(!is_expired_error(&other_tls));
        assert!(is_certificate_error(&other_tls));

        let protocol = std::io::Error::other(rustls::Error::HandshakeNotComplete);
        assert!(!is_certificate_error(&protocol));

        let plain = std::io::Error::other("not tls");
        assert!(!is_expired_error(&plain));

        let no_inner = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(!is_expired_error(&no_inner));
        assert!(!is_certificate_error(&no_inner));
    }

    #[tokio::test]
    async fn probe_handles_invalid_name_and_unreachable_port() {
        let bad = TlsCheck {
            domain: "not a host/name".to_owned(),
            port: 443,
            warn_days: 14,
            provider: "check-tls".to_owned(),
        };
        let bad_result = probe(&bad, Duration::from_secs(1)).await;
        assert_eq!(bad_result.status, CheckStatus::Invalid);
        assert!(bad_result.detail.is_some());

        // Bind and immediately drop a loopback listener so connecting fails fast.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let closed = TlsCheck {
            domain: "127.0.0.1".to_owned(),
            port,
            warn_days: 14,
            provider: "check-tls".to_owned(),
        };
        let closed_result = probe(&closed, Duration::from_secs(2)).await;
        assert_eq!(closed_result.status, CheckStatus::Unreachable);
        assert!(closed_result.detail.is_some());

        // One that accepts and hangs up says nothing about the certificate.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let hangs_up = TlsCheck { port, ..closed };
        let cut_result = probe(&hangs_up, Duration::from_secs(2)).await;
        server.abort();
        assert_eq!(cut_result.status, CheckStatus::Unreachable);
        assert!(cut_result.detail.is_some());
    }

    #[tokio::test]
    async fn send_report_and_run_once_work_against_mock_server() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{header, method, path},
        };

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/events"))
            .and(header("authorization", "Bearer test-token-123"))
            .respond_with(ResponseTemplate::new(202))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let result = CheckResult {
            scope: SCOPE,
            provider: "check-tls".to_owned(),
            domain: "shop.example.com".to_owned(),
            port: 443,
            status: CheckStatus::Ok,
            expires_at: None,
            days_left: None,
            issuer: None,
            fingerprint: None,
            detail: None,
        };
        send_report(&client, &server.uri(), "test-token-123", &result)
            .await
            .unwrap();

        let err_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&err_server)
            .await;
        let err = send_report(&client, &err_server.uri(), "tok", &result)
            .await
            .unwrap_err();
        assert!(err.contains("500"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = CheckTarget {
            source_name: "tls".to_owned(),
            token: Some("test-token-123".to_owned()),
            checks: vec![TlsCheck {
                domain: "127.0.0.1".to_owned(),
                port,
                warn_days: 14,
                provider: "check-tls".to_owned(),
            }],
        };
        let failed = run_once(std::slice::from_ref(&target), Some(&server.uri()))
            .await
            .unwrap();
        assert!(failed);

        let no_url_failed = run_once(std::slice::from_ref(&target), None).await.unwrap();
        assert!(no_url_failed);

        let missing_token = CheckTarget {
            source_name: "tls".to_owned(),
            token: None,
            checks: target.checks.clone(),
        };
        let token_err = run_once(&[missing_token], Some(&server.uri()))
            .await
            .unwrap_err();
        assert!(token_err.contains("no loaded token"));

        // A failed report for the first target must not prevent reporting the second.
        let ok_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/events"))
            .and(header("authorization", "Bearer ok-token-123"))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&ok_server)
            .await;
        let bad_target = CheckTarget {
            source_name: "bad".to_owned(),
            token: None,
            checks: target.checks.clone(),
        };
        let good_target = CheckTarget {
            source_name: "good".to_owned(),
            token: Some("ok-token-123".to_owned()),
            checks: target.checks.clone(),
        };
        let partial_err = run_once(&[bad_target, good_target], Some(&ok_server.uri()))
            .await
            .unwrap_err();
        assert!(partial_err.contains("no loaded token"));
        ok_server.verify().await;
    }
}
