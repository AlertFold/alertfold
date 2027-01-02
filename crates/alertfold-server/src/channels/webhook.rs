//! Posts JSON to an address: the incident, or what a template makes of it.

use std::collections::BTreeMap;

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use reqwest::header::{CONTENT_TYPE, HeaderName};
use sha2::Sha256;

use super::{
    Channel, ChannelError, Given,
    markup::Rules,
    recipients::{Recipients, of_each},
    standard,
    template::{Dialect, Format, Own, Templates},
};
use crate::{
    incident::Incident,
    settings::{Secret, WebhookConfig},
    store::StoreError,
};

const TIMESTAMP: HeaderName = HeaderName::from_static("x-alertfold-timestamp");
const SIGNATURE: HeaderName = HeaderName::from_static("x-alertfold-signature");

pub static DIALECT: Dialect = Dialect {
    rules: Rules {
        name: "a webhook",
        tags: &[],
        also: |_| false,
        addresses: &[],
    },
    key: "template",
    table: "webhook",
    format: Format::Json,
    titled: false,
    standard: standard::WEBHOOK,
    standard_group: "",
    summary: usize::MAX,
    check: |_| Ok(()),
};

pub struct Webhook {
    http: reqwest::Client,
    url: String,
    secret: Option<Secret>,
    templates: Templates,
}

impl Webhook {
    pub fn new(http: reqwest::Client, config: &WebhookConfig, name: &str) -> Self {
        let templates = config.templates.iter();
        let own = Own {
            template: config.template.as_ref().map(|own| own.0.clone()),
            templates: templates
                .map(|(nature, own)| (*nature, own.0.clone()))
                .collect(),
            group_template: None,
            group_templates: BTreeMap::new(),
        };
        Self {
            http,
            url: config.url.clone(),
            secret: config.secret.clone(),
            templates: Templates::new(&DIALECT, name, own),
        }
    }

    async fn post(&self, body: Vec<u8>) -> Result<String, ChannelError> {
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
}

#[async_trait]
impl Channel for Webhook {
    fn can_edit(&self) -> bool {
        false
    }

    async fn recipients(&self) -> Result<Recipients, StoreError> {
        Ok(of_each(|_| vec![format!("webhook {}", self.url)]))
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        let body = if self.templates.is_standard(incident.nature) {
            serde_json::to_vec(incident).map_err(|e| ChannelError::Failed(e.to_string()))?
        } else {
            self.templates.message(incident).message.text.into_bytes()
        };
        self.post(body).await
    }

    async fn edit(&self, _: &str, _: &Incident) -> Result<(), ChannelError> {
        Err(ChannelError::Gone)
    }

    fn templates(&self) -> Option<&Templates> {
        Some(&self.templates)
    }

    async fn send_test(&self, incident: &Incident, given: Given<'_>) -> Result<(), ChannelError> {
        let mut incident = incident.clone();
        incident.title = format!("Test: {}", incident.title);
        let drawn = self.templates.preview(&incident, given.template);
        let drawn = drawn.map_err(ChannelError::Failed)?;
        self.post(drawn.text.into_bytes()).await.map(|_| ())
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
    use alertfold_sdk::{Nature, Severity};
    use serde_json::{Value, json};
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

    use super::*;
    use crate::channels::http_client;

    #[test]
    fn signs_the_time_and_the_body() {
        // printf '1.{}' | openssl dgst -sha256 -hmac key
        let expected = "1ba6b8171186efc613e8bcc0cbdab2748f24984d7c5a84faa2637afa0e40d224";
        assert_eq!(
            sign(&Secret::from("key"), "1", b"{}"),
            format!("sha256={expected}")
        );
    }

    fn webhook(url: &str, extra: &str) -> Webhook {
        let config = format!("url = {url:?}\nsecret = \"key\"\n{extra}");
        let config: WebhookConfig<String> = toml::from_str(&config).unwrap();
        let config = WebhookConfig {
            url: config.url,
            secret: config.secret.map(|secret| secret.as_str().into()),
            template: config.template,
            templates: config.templates,
        };
        Webhook::new(http_client().unwrap(), &config, "hook")
    }

    fn incident() -> Incident {
        Incident {
            title: "\"Shop\" is\n<down>".into(),
            ..Incident::example(Nature::Outage, Severity::Critical)
        }
    }

    #[test]
    fn the_standard_template_has_all_that_the_alert_has() {
        let webhook = webhook("http://a.example", "");
        let mut full = incident();
        full.resolved_at = Some(full.last_seen);
        full.silenced = Some(crate::incident::Silence {
            by: "Mira".into(),
            until: None,
        });
        for incident in [incident(), full] {
            let made = webhook.templates.standard(&incident).text;
            let made: Value = serde_json::from_str(&made).unwrap();
            assert_eq!(made, serde_json::to_value(&incident).unwrap());
        }
    }

    #[tokio::test]
    async fn a_template_changes_what_is_sent_and_it_is_signed() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let extra = "template = '{\"text\": {{ icon ~ \" \" ~ title }}, \"team\": {{ labels.no }}, \
                     \"n\": {{ count }}}'\ntemplates.task = '{{ title }}'";
        let webhook = webhook(&server.uri(), extra);
        assert_eq!(webhook.problem(), None);
        webhook.send(&incident()).await.unwrap();
        let task = Incident {
            nature: Nature::Task,
            ..incident()
        };
        webhook.send_test(&task, Given::default()).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        let body: Value = requests[0].body_json().unwrap();
        assert_eq!(
            body,
            json!({"text": "🔴 \"Shop\" is\n<down>", "team": null, "n": 3})
        );
        let header = |name: HeaderName| requests[0].headers[name].to_str().unwrap();
        assert_eq!(
            header(SIGNATURE),
            sign(&"key".into(), header(TIMESTAMP), &requests[0].body)
        );
        let body: Value = requests[1].body_json().unwrap();
        assert_eq!(body, json!("Test: \"Shop\" is\n<down>"));
    }
}
