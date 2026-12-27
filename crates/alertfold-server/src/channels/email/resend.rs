//! Through the API of Resend: <https://resend.com/docs/api-reference/emails>

use std::{collections::BTreeMap, time::Duration};

use async_trait::async_trait;
use lettre::message::Mailbox;
use reqwest::{
    StatusCode,
    header::{RETRY_AFTER, USER_AGENT},
};
use serde::Deserialize;
use serde_json::json;

use super::{Letter, Sender};
use crate::{
    channels::ChannelError,
    settings::{ResendConfig, Secret},
};

/// It refuses requests that do not say who they are.
const AGENT: &str = concat!("alertfold/", env!("CARGO_PKG_VERSION"));
const LONGEST_WAIT: u64 = 15 * 60;
const MAX_REASON: usize = 300;

pub struct Resend {
    http: reqwest::Client,
    api_url: String,
    api_key: Secret,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Problem {
    name: String,
    message: String,
}

impl Resend {
    pub fn new(http: reqwest::Client, config: &ResendConfig) -> Self {
        Self {
            http,
            api_url: config.api_url.trim_end_matches('/').to_owned(),
            api_key: config.api_key.clone(),
        }
    }
}

#[async_trait]
impl Sender for Resend {
    async fn send(&self, letter: &Letter) -> Result<(), ChannelError> {
        let list = |people: &[Mailbox]| people.iter().map(Mailbox::to_string).collect::<Vec<_>>();
        let people = &letter.people;
        let mut body = json!({
            "from": people.from.to_string(),
            "to": list(&people.to),
            "subject": letter.subject,
            "text": letter.text,
            "html": letter.html,
            "headers": BTreeMap::from(letter.headers()),
        });
        for (name, people) in [
            ("cc", &people.cc),
            ("bcc", &people.bcc),
            ("reply_to", &people.reply_to),
        ] {
            if !people.is_empty() {
                body[name] = list(people).into();
            }
        }
        let response = self
            .http
            .post(format!("{}/emails", self.api_url))
            .bearer_auth(self.api_key.expose())
            .header(USER_AGENT, AGENT)
            // Sending it again within a day does not send another.
            .header("Idempotency-Key", &letter.key)
            .json(&body)
            .send()
            .await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let wait = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|seconds| seconds.to_str().ok()?.parse::<u64>().ok());
        let body = response.bytes().await.unwrap_or_default();
        let problem: Problem = serde_json::from_slice(&body).unwrap_or_default();
        // The other reason for this status is that there are none left today or
        // this month, which is better said than only waited for.
        if status == StatusCode::TOO_MANY_REQUESTS && !problem.name.contains("quota") {
            let wait = wait.unwrap_or(1).clamp(1, LONGEST_WAIT);
            return Err(ChannelError::Wait(Duration::from_secs(wait)));
        }
        let reason: String = problem.message.chars().take(MAX_REASON).collect();
        let reason = if reason.is_empty() {
            reason
        } else {
            format!(": {reason}")
        };
        Err(ChannelError::Failed(format!(
            "Resend answered {status}{reason}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::{super::tests::*, *};
    use crate::channels::http_client;

    async fn send(answer: ResponseTemplate) -> (MockServer, Result<(), ChannelError>) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/emails"))
            .and(header("authorization", "Bearer re_key"))
            .respond_with(answer)
            .mount(&server)
            .await;
        let config = ResendConfig {
            api_key: "re_key".into(),
            api_url: format!("{}/", server.uri()),
        };
        let resend = Resend::new(http_client().unwrap(), &config);
        let result = resend.send(&letter(&incident())).await;
        (server, result)
    }

    #[tokio::test]
    async fn sends_what_the_api_asks_for() {
        let (server, result) = send(ResponseTemplate::new(200)).await;
        assert_eq!(result, Ok(()));
        let requests = server.received_requests().await.unwrap();
        let expected = letter(&incident());
        assert_eq!(
            requests[0].headers["idempotency-key"],
            expected.key.as_str()
        );
        assert!(requests[0].headers.contains_key("user-agent"));
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["from"], "Alertfold <alerts@example.com>");
        assert_eq!(
            body["to"],
            json!(["ops@example.com", "Mira <mira@example.com>"])
        );
        assert_eq!(body["cc"], json!(["shop@example.com"]));
        assert_eq!(
            body["bcc"],
            json!(["audit@example.com", "Archive <archive@example.com>"])
        );
        assert_eq!(body["reply_to"], json!(["team@example.com"]));
        assert_eq!(body["subject"], "[outage] Shop is <down>");
        assert_eq!(body["headers"]["References"], expected.thread);
        assert!(body["text"].is_string() && body["html"].is_string());
    }

    #[tokio::test]
    async fn waits_only_if_waiting_helps() {
        let refuse = |status, name: &str| {
            ResponseTemplate::new(status)
                .insert_header("retry-after", "3")
                .set_body_json(json!({"name": name, "message": "because"}))
        };
        let (_, result) = send(refuse(429, "rate_limit_exceeded")).await;
        assert_eq!(result, Err(ChannelError::Wait(Duration::from_secs(3))));
        for (status, name) in [(429, "daily_quota_exceeded"), (403, "validation_error")] {
            let (_, result) = send(refuse(status, name)).await;
            let Err(ChannelError::Failed(why)) = result else {
                panic!("{result:?}")
            };
            assert!(why.contains(&status.to_string()) && why.ends_with(": because"));
        }
        let (_, result) = send(ResponseTemplate::new(500).set_body_string("<html>")).await;
        assert!(matches!(result, Err(ChannelError::Failed(why)) if why.contains("500")));
    }
}
