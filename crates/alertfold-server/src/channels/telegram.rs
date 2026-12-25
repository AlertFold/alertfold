//! A Telegram group, with one topic per nature if the group has topics.

use std::{collections::BTreeMap, time::Duration};

use alertfold_sdk::{Nature, Severity};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use super::{Channel, ChannelError};
use crate::{
    config::{Secret, TelegramConfig},
    incident::{Incident, Status},
    store::{Store, StoreError},
};

/// Telegram takes 4096, counted after reading the HTML.
const MAX_SUMMARY: usize = 2_500;

pub struct Telegram {
    http: reqwest::Client,
    api_url: String,
    token: Secret,
    chat_id: i64,
    create_topics: bool,
    topics: BTreeMap<Nature, i64>,
    sound_from: Severity,
    store: Store,
    destination: String,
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

enum Refusal {
    /// The group became a supergroup, which has another id.
    Moved(i64),
    Said(String),
    Channel(ChannelError),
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

impl From<StoreError> for ChannelError {
    fn from(error: StoreError) -> Self {
        Self::Failed(error.to_string())
    }
}

impl Telegram {
    pub fn new(
        http: reqwest::Client,
        config: &TelegramConfig,
        token: Secret,
        store: Store,
        destination: String,
    ) -> Self {
        Self {
            http,
            api_url: config.api_url.trim_end_matches('/').to_owned(),
            token,
            chat_id: config.chat_id,
            create_topics: config.create_topics,
            topics: config.topics.clone(),
            sound_from: config.sound_from,
            store,
            destination,
        }
    }

    async fn call(&self, method: &str, body: &Value) -> Result<Value, Refusal> {
        let url = format!("{}/bot{}/{method}", self.api_url, self.token.expose());
        let response = self
            .http
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(ChannelError::from)?;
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

    async fn recall(&self, key: &str) -> Result<Option<i64>, ChannelError> {
        let value = self.store.channel_state(&self.destination, key).await?;
        Ok(value.and_then(|value| value.parse().ok()))
    }

    async fn remember(&self, key: &str, value: Option<i64>) -> Result<(), ChannelError> {
        let value = value.map(|value| value.to_string());
        Ok(self
            .store
            .set_channel_state(&self.destination, key, value)
            .await?)
    }

    /// The chat of the configuration, or the one it became.
    async fn chat(&self) -> Result<i64, ChannelError> {
        Ok(self
            .recall(&self.moved_key())
            .await?
            .unwrap_or(self.chat_id))
    }

    async fn moved(&self, to: i64) -> Result<(), ChannelError> {
        warn!(
            destination = self.destination,
            "the Telegram group is now {to}: update chat_id"
        );
        self.remember(&self.moved_key(), Some(to)).await
    }

    /// Has the configured id in it, so changing that id starts afresh.
    fn moved_key(&self) -> String {
        format!("moved:{}", self.chat_id)
    }

    /// The topic for a nature. `None` is the general one, which is where
    /// everything goes when a topic cannot be created: an alert in the wrong
    /// place is better than none.
    async fn topic(&self, chat: i64, nature: Nature) -> Result<Option<i64>, Refusal> {
        if let Some(topic) = self.topics.get(&nature) {
            return Ok(Some(*topic));
        }
        if !self.create_topics {
            return Ok(None);
        }
        let key = topic_key(chat, nature);
        if let Some(topic) = self.recall(&key).await? {
            return Ok(Some(topic));
        }
        let body = json!({"chat_id": chat, "name": topic_name(nature)});
        match self.call("createForumTopic", &body).await {
            Ok(result) => {
                let topic = result["message_thread_id"].as_i64();
                self.remember(&key, topic).await?;
                Ok(topic)
            }
            Err(Refusal::Said(why)) => {
                warn!(destination = self.destination, %nature, "cannot create the topic: {why}");
                Ok(None)
            }
            Err(other) => Err(other),
        }
    }

    async fn try_send(&self, chat: i64, incident: &Incident) -> Result<String, Refusal> {
        let topic = self.topic(chat, incident.nature).await?;
        let mut body = json!({
            "chat_id": chat,
            "text": text(incident),
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": true},
            "disable_notification": incident.severity < self.sound_from,
        });
        if let Some(topic) = topic {
            body["message_thread_id"] = topic.into();
        }
        let result = match self.call("sendMessage", &body).await {
            // Somebody deleted the topic. The next message creates it again.
            Err(Refusal::Said(why)) if topic.is_some() && no_topic(&why) => {
                warn!(destination = self.destination, nature = %incident.nature, "{why}");
                self.remember(&topic_key(chat, incident.nature), None)
                    .await?;
                body.as_object_mut()
                    .map(|body| body.remove("message_thread_id"));
                self.call("sendMessage", &body).await?
            }
            result => result?,
        };
        let message = result["message_id"].as_i64().ok_or_else(|| {
            ChannelError::Failed("Telegram did not say which message it sent".to_owned())
        })?;
        Ok(format!("{chat}:{message}"))
    }
}

#[async_trait]
impl Channel for Telegram {
    fn can_edit(&self) -> bool {
        true
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        match self.try_send(self.chat().await?, incident).await {
            Err(Refusal::Moved(to)) => {
                self.moved(to).await?;
                Ok(self.try_send(to, incident).await?)
            }
            result => Ok(result?),
        }
    }

    async fn edit(&self, message: &str, incident: &Incident) -> Result<(), ChannelError> {
        let ids = message.split_once(':').and_then(|(chat, message)| {
            Some((chat.parse::<i64>().ok()?, message.parse::<i64>().ok()?))
        });
        let Some((chat, message)) = ids else {
            return Err(ChannelError::Gone);
        };
        let body = json!({
            "chat_id": chat,
            "message_id": message,
            "text": text(incident),
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": true},
        });
        match self.call("editMessageText", &body).await {
            Ok(_) => Ok(()),
            Err(Refusal::Said(why)) if why.contains("message is not modified") => Ok(()),
            Err(Refusal::Said(why))
                if why.contains("message to edit not found")
                    || why.contains("message can't be edited") =>
            {
                Err(ChannelError::Gone)
            }
            // Messages keep neither their id nor their place.
            Err(Refusal::Moved(to)) => {
                self.moved(to).await?;
                Err(ChannelError::Gone)
            }
            Err(other) => Err(other.into()),
        }
    }
}

fn topic_key(chat: i64, nature: Nature) -> String {
    format!("topic:{chat}:{nature}")
}

fn no_topic(why: &str) -> bool {
    let why = why.to_lowercase();
    why.contains("thread not found") || why.contains("topic_deleted")
}

fn topic_name(nature: Nature) -> &'static str {
    match nature {
        Nature::Outage => "🔴 Outages",
        Nature::Degradation => "🟠 Degradation",
        Nature::Security => "🛡️ Security",
        Nature::Vulnerability => "🐞 Vulnerabilities",
        Nature::Update => "📦 Updates",
        Nature::Task => "💾 Tasks",
    }
}

fn text(incident: &Incident) -> String {
    let icon = match (incident.status, incident.severity) {
        (Status::Resolved, _) => "✅",
        (_, Severity::Critical) => "🔴",
        (_, Severity::Warning) => "🟠",
        (_, Severity::Info) => "🔵",
    };
    let mut text = format!("{icon} <b>{}</b>", escape(&incident.title));
    if let Some(duration) = incident.duration() {
        text += &format!("\nResolved after {duration}");
    }
    let mut summary = incident.summary.trim().to_owned();
    if let Some((end, _)) = summary.char_indices().nth(MAX_SUMMARY) {
        summary.truncate(end);
        summary.push('…');
    }
    if !summary.is_empty() {
        text += &format!("\n{}", escape(&summary));
    }
    let origin: Vec<_> = incident
        .service
        .iter()
        .chain([&incident.source])
        .map(|part| escape(part))
        .collect();
    text += &format!("\n<i>{}</i>", origin.join(" · "));

    let links: Vec<_> = incident
        .links
        .iter()
        .map(|link| {
            format!(
                "<a href=\"{}\">{}</a>",
                escape(&link.url),
                escape(&link.title)
            )
        })
        .collect();
    // Links can be long, and what they add is little: they go if they do not fit.
    if !links.is_empty() && links.iter().map(String::len).sum::<usize>() < 4_000 {
        text += &format!("\n{}", links.join(" · "));
    }
    text
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::Link;
    use jiff::Timestamp;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_partial_json, method, path},
    };

    use super::*;

    const TOKEN: &str = "123:very-secret";

    fn incident() -> Incident {
        Incident {
            id: 1,
            source: "gatus".into(),
            status: Status::Open,
            nature: Nature::Outage,
            severity: Severity::Critical,
            title: "Web <1> is failing".into(),
            summary: "a & b".into(),
            service: Some("web".into()),
            labels: BTreeMap::new(),
            links: vec![Link {
                title: "Go".into(),
                url: "https://example.com/?a=1&b=2".into(),
            }],
            count: 1,
            first_seen: Timestamp::UNIX_EPOCH,
            last_seen: Timestamp::UNIX_EPOCH,
            resolved_at: None,
        }
    }

    fn telegram(api_url: &str, extra: &str) -> Telegram {
        let config: TelegramConfig = toml::from_str(&format!(
            "token = {{ env = \"X\" }}\nchat_id = -5\napi_url = \"{api_url}\"\n{extra}"
        ))
        .unwrap();
        Telegram::new(
            crate::channels::http_client().unwrap(),
            &config,
            Secret::from(TOKEN),
            Store::in_memory().unwrap(),
            "ops".into(),
        )
    }

    async fn answer(
        server: &MockServer,
        call: &str,
        body: Value,
        code: u16,
        result: Value,
        times: u64,
    ) {
        Mock::given(method("POST"))
            .and(path(format!("/bot{TOKEN}/{call}")))
            .and(body_partial_json(body))
            .respond_with(ResponseTemplate::new(code).set_body_json(result))
            .up_to_n_times(times)
            .expect(times)
            .mount(server)
            .await;
    }

    fn sent(message: i64) -> Value {
        json!({"ok": true, "result": {"message_id": message}})
    }

    fn refused(description: &str) -> Value {
        json!({"ok": false, "error_code": 400, "description": description})
    }

    #[test]
    fn the_text_is_escaped() {
        assert_eq!(
            text(&incident()),
            "🔴 <b>Web &lt;1&gt; is failing</b>\na &amp; b\n<i>web · gatus</i>\n\
             <a href=\"https://example.com/?a=1&amp;b=2\">Go</a>"
        );
    }

    #[test]
    fn a_long_summary_fits() {
        let long = Incident {
            summary: "é".repeat(8_000),
            ..incident()
        };
        assert!(text(&long).chars().count() < 4_096);
    }

    #[tokio::test]
    async fn creates_each_topic_once() {
        let server = MockServer::start().await;
        let topic = json!({"ok": true, "result": {"message_thread_id": 7}});
        answer(
            &server,
            "createForumTopic",
            json!({"chat_id": -5}),
            200,
            topic,
            1,
        )
        .await;
        let body = json!({"message_thread_id": 7, "disable_notification": false});
        answer(&server, "sendMessage", body, 200, sent(42), 2).await;
        let telegram = telegram(&server.uri(), "");
        for _ in 0..2 {
            assert_eq!(telegram.send(&incident()).await.unwrap(), "-5:42");
        }
    }

    #[tokio::test]
    async fn uses_the_topics_it_is_given_and_is_quiet_below_critical() {
        let server = MockServer::start().await;
        let body = json!({"message_thread_id": 3, "disable_notification": true});
        answer(&server, "sendMessage", body, 200, sent(1), 1).await;
        let telegram = telegram(&server.uri(), "topics = { outage = 3 }");
        let warning = Incident {
            severity: Severity::Warning,
            ..incident()
        };
        telegram.send(&warning).await.unwrap();
    }

    #[tokio::test]
    async fn without_topics_it_still_sends() {
        let server = MockServer::start().await;
        let no = refused("Bad Request: the chat is not a forum");
        answer(&server, "createForumTopic", json!({}), 400, no, 1).await;
        answer(
            &server,
            "sendMessage",
            json!({"chat_id": -5}),
            200,
            sent(1),
            1,
        )
        .await;
        telegram(&server.uri(), "").send(&incident()).await.unwrap();
    }

    #[tokio::test]
    async fn a_deleted_topic_does_not_lose_the_alert() {
        let server = MockServer::start().await;
        let no = refused("Bad Request: message thread not found");
        answer(
            &server,
            "sendMessage",
            json!({"message_thread_id": 9}),
            400,
            no,
            1,
        )
        .await;
        answer(
            &server,
            "sendMessage",
            json!({"chat_id": -5}),
            200,
            sent(1),
            1,
        )
        .await;
        let telegram = telegram(&server.uri(), "");
        let key = topic_key(-5, Nature::Outage);
        telegram.remember(&key, Some(9)).await.unwrap();
        telegram.send(&incident()).await.unwrap();
        assert_eq!(telegram.recall(&key).await.unwrap(), None);
    }

    /// Turning topics on changes the id of a basic group.
    #[tokio::test]
    async fn follows_a_group_that_moved() {
        let server = MockServer::start().await;
        let moved = json!({"ok": false, "error_code": 400, "description": "upgraded",
                           "parameters": {"migrate_to_chat_id": -100}});
        answer(
            &server,
            "sendMessage",
            json!({"chat_id": -5}),
            400,
            moved,
            1,
        )
        .await;
        answer(
            &server,
            "sendMessage",
            json!({"chat_id": -100}),
            200,
            sent(1),
            2,
        )
        .await;
        let telegram = telegram(&server.uri(), "create_topics = false");
        for _ in 0..2 {
            assert_eq!(telegram.send(&incident()).await.unwrap(), "-100:1");
        }
    }

    #[tokio::test]
    async fn waits_when_told_to() {
        let server = MockServer::start().await;
        let slow = json!({"ok": false, "error_code": 429, "description": "Too Many Requests",
                          "parameters": {"retry_after": 12}});
        answer(&server, "sendMessage", json!({}), 429, slow, 1).await;
        let error = telegram(&server.uri(), "create_topics = false")
            .send(&incident())
            .await
            .unwrap_err();
        assert_eq!(error, ChannelError::Wait(Duration::from_secs(12)));
    }

    #[tokio::test]
    async fn edits_and_knows_when_it_cannot() {
        for (description, expected) in [
            ("Bad Request: message is not modified: same", Ok(())),
            (
                "Bad Request: message to edit not found",
                Err(ChannelError::Gone),
            ),
            (
                "Bad Request: other",
                Err(ChannelError::Failed("Bad Request: other".into())),
            ),
        ] {
            let server = MockServer::start().await;
            let body = json!({"chat_id": -5, "message_id": 42});
            answer(
                &server,
                "editMessageText",
                body,
                400,
                refused(description),
                1,
            )
            .await;
            assert_eq!(
                telegram(&server.uri(), "").edit("-5:42", &incident()).await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn an_error_never_has_the_token() {
        let telegram = telegram("http://127.0.0.1:1", "create_topics = false");
        let error = telegram.send(&incident()).await.unwrap_err().to_string();
        assert!(!error.contains("very-secret"), "{error}");
    }
}
