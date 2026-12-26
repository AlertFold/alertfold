//! A Telegram chat, private or a group, with one topic per nature if it has
//! topics.

mod api;
pub mod buttons;
pub mod onboarding;
pub mod template;

use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
};

use alertfold_sdk::{Nature, Severity};
use async_trait::async_trait;
use serde_json::{Value, json};
use tracing::warn;

use self::{
    api::{Bot, Refusal},
    template::Template,
};
use super::{Channel, ChannelError};
use crate::{
    incident::Incident,
    settings::{Secret, TelegramConfig},
    store::{Store, StoreError},
};

pub struct Telegram {
    bot: Bot,
    /// `None` until somebody links a chat, which is then in the store.
    chat_id: Option<i64>,
    webhook_url: Option<String>,
    listens: bool,
    buttons: bool,
    create_topics: bool,
    topics: BTreeMap<Nature, i64>,
    sound_from: Severity,
    template: Option<Template>,
    templates: BTreeMap<Nature, Template>,
    /// Why the last message about a nature could not use its template.
    problems: Mutex<BTreeMap<Nature, String>>,
    store: Store,
    destination: String,
}

/// What the store remembers.
const CHAT: &str = "chat";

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
            bot: Bot::new(http, &config.api_url, token),
            chat_id: config.chat_id,
            webhook_url: config.webhook_url.clone(),
            listens: config.listens(),
            buttons: config.buttons.unwrap_or(config.chat_id.is_none()),
            create_topics: config.create_topics,
            topics: config.topics.clone(),
            sound_from: config.sound_from,
            template: config.template.clone(),
            templates: config.templates.clone(),
            problems: Mutex::default(),
            store,
            destination,
        }
    }

    async fn read(&self, key: &str) -> Result<Option<String>, ChannelError> {
        Ok(self.store.channel_state(&self.destination, key).await?)
    }

    async fn write(&self, key: &str, value: Option<String>) -> Result<(), ChannelError> {
        Ok(self
            .store
            .set_channel_state(&self.destination, key, value)
            .await?)
    }

    async fn recall(&self, key: &str) -> Result<Option<i64>, ChannelError> {
        Ok(self.read(key).await?.and_then(|value| value.parse().ok()))
    }

    async fn remember(&self, key: &str, value: Option<i64>) -> Result<(), ChannelError> {
        self.write(key, value.map(|value| value.to_string())).await
    }

    /// The chat of the configuration or the one that was linked, or what it
    /// became.
    async fn chat(&self) -> Result<Option<i64>, ChannelError> {
        let chat = match self.chat_id {
            Some(chat) => chat,
            None => match self.recall(CHAT).await? {
                Some(chat) => chat,
                None => return Ok(None),
            },
        };
        Ok(Some(self.recall(&moved_key(chat)).await?.unwrap_or(chat)))
    }

    async fn moved(&self, from: i64, to: i64) -> Result<(), ChannelError> {
        warn!(
            destination = self.destination,
            "the Telegram group {from} is now {to}"
        );
        // From the first one, which is the one in the configuration.
        let first = match self.chat_id {
            Some(chat) => chat,
            None => self.recall(CHAT).await?.unwrap_or(from),
        };
        self.remember(&moved_key(first), Some(to)).await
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
        let (name, icon) = topic_look(nature);
        let body = json!({"chat_id": chat, "name": name, "icon_custom_emoji_id": icon});
        let created = match self.bot.call("createForumTopic", &body).await {
            // Telegram may stop offering an icon. The topic matters more.
            Err(Refusal::Said(_)) => {
                let body = json!({"chat_id": chat, "name": name});
                self.bot.call("createForumTopic", &body).await
            }
            result => result,
        };
        match created {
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

    /// The template of the configuration for a nature.
    fn own_template(&self, nature: Nature) -> Option<&Template> {
        self.templates.get(&nature).or(self.template.as_ref())
    }

    fn message(&self, incident: &Incident) -> Message {
        let (text, own) = match self.own_template(incident.nature) {
            Some(template) => match template.render(incident) {
                Ok(text) => (buttons::with_state(text, incident), true),
                Err(why) => {
                    self.blame(incident.nature, Some(why));
                    (standard(incident), false)
                }
            },
            None => (standard(incident), false),
        };
        let keyboard = self.buttons.then(|| buttons::keyboard(incident)).flatten();
        Message {
            text,
            own,
            keyboard,
        }
    }

    /// Writes down what is wrong with the template of a nature, if anything.
    fn blame(&self, nature: Nature, why: Option<String>) {
        let mut problems = self.problems.lock().unwrap_or_else(PoisonError::into_inner);
        match why {
            Some(why) => {
                warn!(destination = self.destination, %nature, "cannot use the template: {why}");
                problems.insert(nature, why);
            }
            None => {
                problems.remove(&nature);
            }
        }
    }

    /// Sends or edits a message. One that Telegram does not understand because
    /// of its template goes with the standard one: no alert is lost to a typo.
    async fn say(
        &self,
        call: &str,
        body: &mut Value,
        incident: &Incident,
        message: &Message,
    ) -> Result<Value, Refusal> {
        body["text"] = message.text.as_str().into();
        // Without it, the ones there were go away.
        if let Some(keyboard) = &message.keyboard {
            body["reply_markup"] = keyboard.clone();
        }
        match self.bot.call(call, body).await {
            Err(Refusal::Said(why)) if message.own && is_about_the_text(&why) => {
                self.blame(incident.nature, Some(why));
                body["text"] = standard(incident).into();
                self.bot.call(call, body).await
            }
            result => {
                if message.own && result.is_ok() {
                    self.blame(incident.nature, None);
                }
                result
            }
        }
    }

    async fn deliver(
        &self,
        incident: &Incident,
        message: &Message,
    ) -> Result<String, ChannelError> {
        let chat = self
            .chat()
            .await?
            .ok_or_else(|| ChannelError::Failed("it is not linked to a chat yet".to_owned()))?;
        match self.try_send(chat, incident, message).await {
            Err(Refusal::Moved(to)) => {
                self.moved(chat, to).await?;
                Ok(self.try_send(to, incident, message).await?)
            }
            result => Ok(result?),
        }
    }

    async fn try_send(
        &self,
        chat: i64,
        incident: &Incident,
        message: &Message,
    ) -> Result<String, Refusal> {
        let topic = self.topic(chat, incident.nature).await?;
        let mut body = json!({
            "chat_id": chat,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": true},
            "disable_notification": incident.severity < self.sound_from,
        });
        if let Some(topic) = topic {
            body["message_thread_id"] = topic.into();
        }
        let result = match self.say("sendMessage", &mut body, incident, message).await {
            // Somebody deleted the topic. The next message creates it again.
            Err(Refusal::Said(why)) if topic.is_some() && no_topic(&why) => {
                warn!(destination = self.destination, nature = %incident.nature, "{why}");
                self.remember(&topic_key(chat, incident.nature), None)
                    .await?;
                body.as_object_mut()
                    .map(|body| body.remove("message_thread_id"));
                self.say("sendMessage", &mut body, incident, message)
                    .await?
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
        self.deliver(incident, &self.message(incident)).await
    }

    async fn edit(&self, message: &str, incident: &Incident) -> Result<(), ChannelError> {
        let ids = message.split_once(':').and_then(|(chat, message)| {
            Some((chat.parse::<i64>().ok()?, message.parse::<i64>().ok()?))
        });
        let Some((chat, message)) = ids else {
            return Err(ChannelError::Gone);
        };
        let mut body = json!({
            "chat_id": chat,
            "message_id": message,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": true},
        });
        let text = self.message(incident);
        match self
            .say("editMessageText", &mut body, incident, &text)
            .await
        {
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
                self.moved(chat, to).await?;
                Err(ChannelError::Gone)
            }
            Err(other) => Err(other.into()),
        }
    }

    fn problem(&self) -> Option<String> {
        let problems = self.problems.lock().unwrap_or_else(PoisonError::into_inner);
        let (nature, why) = problems.first_key_value()?;
        Some(format!("cannot use the template for {nature}: {why}"))
    }

    fn template(&self, nature: Nature) -> Option<&str> {
        Some(
            self.own_template(nature)
                .map_or(template::STANDARD, Template::source),
        )
    }

    fn preview(&self, incident: &Incident, template: Option<&str>) -> Result<String, String> {
        match template {
            Some(template) => Template::try_from(template.to_owned())?.render(incident),
            None => match self.own_template(incident.nature) {
                Some(template) => template.render(incident),
                None => Ok(template::standard(incident)),
            },
        }
    }

    async fn send_test(
        &self,
        incident: &Incident,
        template: Option<&str>,
    ) -> Result<(), ChannelError> {
        let text = self
            .preview(incident, template)
            .map_err(ChannelError::Failed)?;
        // Whoever tries a template wants to know what is wrong, not to get
        // another message.
        let message = Message {
            text: format!("🧪 <i>Test</i>\n{text}"),
            own: false,
            keyboard: None,
        };
        self.deliver(incident, &message).await.map(|_| ())
    }
}

struct Message {
    text: String,
    /// Made with a template of the configuration.
    own: bool,
    keyboard: Option<Value>,
}

fn standard(incident: &Incident) -> String {
    buttons::with_state(template::standard(incident), incident)
}

fn is_about_the_text(why: &str) -> bool {
    let why = why.to_lowercase();
    [
        "can't parse entities",
        "message is too long",
        "text is empty",
        "text must be non-empty",
    ]
    .iter()
    .any(|known| why.contains(known))
}

fn moved_key(chat: i64) -> String {
    format!("moved:{chat}")
}

fn topic_key(chat: i64, nature: Nature) -> String {
    format!("topic:{chat}:{nature}")
}

fn no_topic(why: &str) -> bool {
    let why = why.to_lowercase();
    why.contains("thread not found") || why.contains("topic_deleted")
}

/// The name of a topic and its icon, which has to be one of those that
/// `getForumTopicIconStickers` gives.
/// The sidebar of a private chat breaks a name of more than ten letters.
fn topic_look(nature: Nature) -> (&'static str, &'static str) {
    match nature {
        // 🔥
        Nature::Outage => ("Outages", "5312241539987020022"),
        // 📉
        Nature::Degradation => ("Degraded", "5350713563512052787"),
        // 👮
        Nature::Security => ("Security", "5377494501373780436"),
        // 🦠
        Nature::Vulnerability => ("CVEs", "5312424913615723286"),
        // 🔝
        Nature::Update => ("Updates", "5418085807791545980"),
        // 📆
        Nature::Task => ("Tasks", "5433614043006903194"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use alertfold_sdk::Link;
    use jiff::Timestamp;
    use serde_json::Value;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_partial_json, method, path},
    };

    use super::*;
    use crate::incident::Status;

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
            acknowledged_by: None,
            silenced: None,
        }
    }

    fn telegram(api_url: &str, extra: &str) -> Telegram {
        let config =
            TelegramConfig::for_tests(&format!("chat_id = -5\napi_url = \"{api_url}\"\n{extra}"));
        Telegram::new(
            crate::channels::http_client().unwrap(),
            &config,
            Secret::from(TOKEN),
            Store::in_memory().unwrap(),
            "ops".into(),
        )
    }

    #[test]
    fn buttons_and_who_did_what_are_in_the_message() {
        let mut incident = incident();
        // Nobody would read what they send.
        let without = telegram("http://unused", "").message(&incident);
        assert_eq!(without.keyboard, None);

        let telegram = telegram(
            "http://unused",
            "buttons = true\ntemplate = \"{{ title }}\"",
        );
        let texts = |incident: &Incident| -> Vec<String> {
            let rows = telegram.message(incident).keyboard.unwrap_or_default();
            let rows = rows["inline_keyboard"].as_array().cloned();
            rows.iter()
                .flatten()
                .flat_map(|row| row.as_array().unwrap())
                .map(|button| button["text"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(
            texts(&incident),
            ["✋ I'm on it", "🔕 1 hour", "🔕 1 day", "🔕 Until it ends"]
        );
        incident.acknowledged_by = Some("Ana <Gil>".into());
        incident.silenced = Some(crate::incident::Silence {
            by: "Bo".into(),
            until: Some(Timestamp::UNIX_EPOCH),
        });
        assert_eq!(texts(&incident), ["↩️ Release", "🔔 Unsilence"]);
        assert_eq!(
            telegram.message(&incident).text,
            "Web &lt;1&gt; is failing\n✋ Ana &lt;Gil&gt; is on it\n\
             🔕 Silenced by Bo until Jan 1, 00:00 UTC"
        );
        incident.status = Status::Resolved;
        assert_eq!(telegram.message(&incident).text, "Web &lt;1&gt; is failing");
        assert!(texts(&incident).is_empty());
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

    #[tokio::test]
    async fn each_nature_can_have_its_template() {
        let server = MockServer::start().await;
        for text in ["general", "for tasks"] {
            answer(
                &server,
                "sendMessage",
                json!({"text": text}),
                200,
                sent(1),
                1,
            )
            .await;
        }
        let telegram = telegram(
            &server.uri(),
            "create_topics = false\ntemplate = \"general\"\ntemplates.task = \"for tasks\"",
        );
        for nature in [Nature::Outage, Nature::Task] {
            let incident = Incident {
                nature,
                ..incident()
            };
            telegram.send(&incident).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_bad_template_does_not_lose_the_alert() {
        // Refused by Telegram, or before asking it.
        for (template, refusals) in [("{{ title }}", 1), ("{{ title / 2 }}", 0)] {
            let server = MockServer::start().await;
            if refusals > 0 {
                let no = refused("Bad Request: can't parse entities: whatever");
                answer(&server, "sendMessage", json!({}), 400, no, refusals).await;
            }
            let body = json!({"text": template::standard(&incident())});
            answer(&server, "sendMessage", body, 200, sent(1), 1).await;
            let extra = format!("create_topics = false\ntemplate = \"{template}\"");
            let telegram = telegram(&server.uri(), &extra);
            telegram.send(&incident()).await.unwrap();
            assert!(telegram.problem().unwrap().contains("outage"));
        }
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
        answer(&server, "createForumTopic", json!({}), 400, no, 2).await;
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
    async fn a_topic_without_its_icon_is_better_than_none() {
        let server = MockServer::start().await;
        let icon = json!({"name": "Outages", "icon_custom_emoji_id": "5312241539987020022"});
        let no = refused("Bad Request: no such icon");
        answer(&server, "createForumTopic", icon, 400, no, 1).await;
        let topic = json!({"ok": true, "result": {"message_thread_id": 7}});
        let plain = json!({"name": "Outages"});
        answer(&server, "createForumTopic", plain, 200, topic, 1).await;
        let body = json!({"message_thread_id": 7});
        answer(&server, "sendMessage", body, 200, sent(1), 1).await;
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
