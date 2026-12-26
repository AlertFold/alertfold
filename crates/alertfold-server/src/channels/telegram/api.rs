//! Talking to Telegram.

use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;

use crate::{channels::ChannelError, settings::Secret};

/// The only updates that are of use here.
const UPDATES: [&str; 2] = ["message", "callback_query"];

pub struct Bot {
    http: reqwest::Client,
    api_url: String,
    token: Secret,
}

pub enum Refusal {
    /// The group became a supergroup, which has another id.
    Moved(i64),
    Said(String),
    Channel(ChannelError),
}

#[derive(Deserialize)]
struct Answer {
    ok: bool,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    description: String,
    parameters: Option<Parameters>,
}

#[derive(Default, Deserialize)]
struct Parameters {
    retry_after: Option<u64>,
    migrate_to_chat_id: Option<i64>,
}

impl Bot {
    pub fn new(http: reqwest::Client, api_url: &str, token: Secret) -> Self {
        Self {
            http,
            api_url: api_url.trim_end_matches('/').to_owned(),
            token,
        }
    }

    /// Whether both have the same token.
    pub fn is(&self, other: &Self) -> bool {
        self.token.expose() == other.token.expose()
    }

    pub async fn call(&self, method: &str, body: &Value) -> Result<Value, Refusal> {
        self.request(method, body, Duration::from_secs(15)).await
    }

    /// What happened since `offset`, waiting for something to happen.
    pub async fn updates(&self, offset: i64, wait: Duration) -> Result<Vec<Value>, Refusal> {
        let body = json!({
            "offset": offset,
            "timeout": wait.as_secs(),
            "allowed_updates": UPDATES,
        });
        match self
            .request("getUpdates", &body, wait + Duration::from_secs(10))
            .await?
        {
            Value::Array(updates) => Ok(updates),
            _ => Err(ChannelError::Failed("Telegram sent no list of updates".to_owned()).into()),
        }
    }

    /// Has Telegram send the updates to an address, which ends `updates`.
    pub async fn set_webhook(&self, url: &str) -> Result<(), Refusal> {
        let body = json!({
            "url": url,
            "secret_token": self.webhook_secret(),
            "allowed_updates": UPDATES,
        });
        self.call("setWebhook", &body).await.map(|_| ())
    }

    /// What Telegram adds to each update to show that it is Telegram. Comes
    /// from the token, so there is no other secret to configure.
    pub fn webhook_secret(&self) -> String {
        #[expect(clippy::expect_used, reason = "HMAC takes a key of any length")]
        let mut mac =
            Hmac::<Sha256>::new_from_slice(self.token.expose().as_bytes()).expect("any length");
        mac.update(b"alertfold telegram webhook");
        let bytes = mac.finalize().into_bytes();
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    async fn request(
        &self,
        method: &str,
        body: &Value,
        timeout: Duration,
    ) -> Result<Value, Refusal> {
        let url = format!("{}/bot{}/{method}", self.api_url, self.token.expose());
        let request = self.http.post(url).timeout(timeout).json(body);
        let response = request.send().await.map_err(ChannelError::from)?;
        let status = response.status();
        let answer: Answer = response.json().await.map_err(|_| {
            ChannelError::Failed(format!("Telegram answered {status} and no valid JSON"))
        })?;
        if answer.ok {
            return Ok(answer.result);
        }
        let parameters = answer.parameters.unwrap_or_default();
        if let Some(seconds) = parameters.retry_after {
            return Err(ChannelError::Wait(Duration::from_secs(seconds)).into());
        }
        Err(match parameters.migrate_to_chat_id {
            Some(chat) => Refusal::Moved(chat),
            None => Refusal::Said(answer.description),
        })
    }
}

impl From<ChannelError> for Refusal {
    fn from(error: ChannelError) -> Self {
        Self::Channel(error)
    }
}

impl From<Refusal> for ChannelError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Moved(_) => Self::Failed("the group moved again".to_owned()),
            Refusal::Said(description) => Self::Failed(description),
            Refusal::Channel(error) => error,
        }
    }
}
