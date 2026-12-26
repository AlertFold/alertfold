//! Talking to Telegram.

use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use crate::{channels::ChannelError, config::Secret};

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

    pub async fn call(&self, method: &str, body: &Value) -> Result<Value, Refusal> {
        self.request(method, body, Duration::from_secs(15)).await
    }

    /// What happened since `offset`, waiting for something to happen.
    pub async fn updates(&self, offset: i64, wait: Duration) -> Result<Vec<Value>, Refusal> {
        let body = serde_json::json!({
            "offset": offset,
            "timeout": wait.as_secs(),
            "allowed_updates": ["message", "callback_query"],
        });
        match self
            .request("getUpdates", &body, wait + Duration::from_secs(10))
            .await?
        {
            Value::Array(updates) => Ok(updates),
            _ => Err(ChannelError::Failed("Telegram sent no list of updates".to_owned()).into()),
        }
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
