//! Posts the incident as JSON to an address.

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use reqwest::header::{CONTENT_TYPE, HeaderName};
use sha2::Sha256;

use super::{Channel, ChannelError};
use crate::{incident::Incident, settings::Secret};

const TIMESTAMP: HeaderName = HeaderName::from_static("x-alertfold-timestamp");
const SIGNATURE: HeaderName = HeaderName::from_static("x-alertfold-signature");

pub struct Webhook {
    http: reqwest::Client,
    url: String,
    secret: Option<Secret>,
}

impl Webhook {
    pub fn new(http: reqwest::Client, url: String, secret: Option<Secret>) -> Self {
        Self { http, url, secret }
    }
}

#[async_trait]
impl Channel for Webhook {
    fn can_edit(&self) -> bool {
        false
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        let body = serde_json::to_vec(incident).map_err(|e| ChannelError::Failed(e.to_string()))?;
        let mut request = self
            .http
            .post(&self.url)
            .header(CONTENT_TYPE, "application/json");
        if let Some(secret) = &self.secret {
            let timestamp = Timestamp::now().as_second().to_string();
            let signature = sign(secret, &timestamp, &body);
            request = request
                .header(TIMESTAMP, timestamp)
                .header(SIGNATURE, signature);
        }
        let status = request.body(body).send().await?.status();
        if status.is_success() {
            Ok(String::new())
        } else {
            Err(ChannelError::Failed(format!(
                "the webhook answered {status}"
            )))
        }
    }

    async fn edit(&self, _: &str, _: &Incident) -> Result<(), ChannelError> {
        Err(ChannelError::Gone)
    }
}

/// The time is signed too, so an old request cannot be sent again as new.
fn sign(secret: &Secret, timestamp: &str, body: &[u8]) -> String {
    #[expect(clippy::expect_used, reason = "HMAC takes a key of any length")]
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.expose().as_bytes()).expect("any length");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    let hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256={hex}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_the_time_and_the_body() {
        // printf '1.{}' | openssl dgst -sha256 -hmac key
        let expected = "1ba6b8171186efc613e8bcc0cbdab2748f24984d7c5a84faa2637afa0e40d224";
        assert_eq!(
            sign(&Secret::from("key"), "1", b"{}"),
            format!("sha256={expected}")
        );
    }
}
