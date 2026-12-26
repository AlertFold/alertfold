//! Links a chat to a bot without anybody having to look for its id: whoever
//! opens the link that Alertfold shows, and only them, links the chat they
//! open it from.
//!
//! Only runs without a `chat_id`, because a bot's updates can have one reader.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use alertfold_sdk::{Details, Event, Nature, Severity};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc, watch};
use tracing::{info, warn};

use super::{CHAT, Telegram, api::Refusal};
use crate::{
    channels::ChannelError,
    store::{Routed, Store, StoreError},
};

const POLL: Duration = Duration::from_secs(50);
const CODE: &str = "code";
/// The link to show while there is no chat.
const LINK: &str = "link";
/// Set while Telegram sends the updates here.
const WEBHOOK: &str = "webhook";
/// Updates that wait their turn. Telegram repeats those that do not fit.
const INBOX: usize = 100;
const TEST_KEY: &str = "test";

pub struct Onboarding {
    telegram: Arc<Telegram>,
    bell: Arc<Notify>,
    /// Whether this run has shown the link.
    shown: AtomicBool,
    /// How long the test alert lasts.
    test: Duration,
    webhook: Option<Webhook>,
}

struct Webhook {
    url: String,
    updates: mpsc::Receiver<Value>,
}

/// Where to leave the updates that Telegram sends.
pub struct Inbox {
    pub secret: String,
    pub updates: mpsc::Sender<Value>,
}

#[derive(Deserialize)]
struct Me {
    username: String,
    #[serde(default)]
    has_topics_enabled: bool,
}

#[derive(Deserialize)]
struct Update {
    message: Option<Message>,
    callback_query: Option<Callback>,
}

#[derive(Deserialize)]
struct Message {
    chat: Chat,
    text: Option<String>,
    /// The group became a supergroup, as when its topics are turned on.
    migrate_to_chat_id: Option<i64>,
}

#[derive(Deserialize)]
struct Chat {
    id: i64,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct Callback {
    id: String,
    data: Option<String>,
    message: Option<Message>,
}

impl Onboarding {
    /// `None` if the chat is in the configuration.
    pub fn new(telegram: &Arc<Telegram>, bell: &Arc<Notify>) -> Option<Self> {
        telegram.chat_id.is_none().then(|| Self {
            telegram: Arc::clone(telegram),
            bell: Arc::clone(bell),
            shown: AtomicBool::new(false),
            test: Duration::from_secs(4),
            webhook: None,
        })
    }

    /// Waits for Telegram to send the updates, instead of asking for them.
    pub fn with_webhook(&mut self, url: String) -> Inbox {
        let (sender, updates) = mpsc::channel(INBOX);
        self.webhook = Some(Webhook { url, updates });
        Inbox {
            secret: self.telegram.bot.webhook_secret(),
            updates: sender,
        }
    }

    pub async fn run(mut self, mut stop: watch::Receiver<bool>) {
        let work = async {
            let mut offset = 0;
            let mut webhook = self.webhook.take();
            loop {
                if let Err(error) = self.listen(&mut offset, webhook.as_mut()).await {
                    let wait = match error {
                        ChannelError::Wait(wait) => wait,
                        _ => Duration::from_secs(15),
                    };
                    let destination = &self.telegram.destination;
                    warn!(destination, %error, "cannot listen to the Telegram bot");
                    tokio::time::sleep(wait).await;
                }
            }
        };
        tokio::select! {
            () = work => {}
            _ = stop.changed() => {}
        }
    }

    /// Until something fails.
    async fn listen(
        &self,
        offset: &mut i64,
        mut webhook: Option<&mut Webhook>,
    ) -> Result<(), ChannelError> {
        let me = self.telegram.bot.call("getMe", &json!({})).await?;
        let me: Me = serde_json::from_value(me)
            .map_err(|_| ChannelError::Failed("Telegram did not say who the bot is".to_owned()))?;
        self.choose(webhook.as_ref().map(|webhook| webhook.url.as_str()))
            .await?;
        loop {
            self.announce(&me).await?;
            let updates = match &mut webhook {
                Some(webhook) => tokio::time::timeout(POLL, webhook.updates.recv())
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .collect(),
                None => self.telegram.bot.updates(*offset, POLL).await?,
            };
            for update in updates {
                // First of all, so one that fails is not read for ever.
                *offset = update["update_id"].as_i64().map_or(*offset, |id| id + 1);
                if let Ok(update) = serde_json::from_value(update) {
                    self.handle(&me, update).await?;
                }
            }
        }
    }

    /// Tells Telegram how the updates get here: it refuses to be asked for them
    /// while it has an address.
    async fn choose(&self, url: Option<&str>) -> Result<(), ChannelError> {
        let telegram = &self.telegram;
        if let Some(url) = url {
            telegram.bot.set_webhook(url).await?;
            return telegram.write(WEBHOOK, Some(url.to_owned())).await;
        }
        // Only the one that was set here: another could be in use.
        if telegram.read(WEBHOOK).await?.is_some() {
            telegram.bot.call("deleteWebhook", &json!({})).await?;
            telegram.write(WEBHOOK, None).await?;
        }
        Ok(())
    }

    /// Shows the link, if there is no chat and it has not been shown.
    async fn announce(&self, me: &Me) -> Result<(), ChannelError> {
        let telegram = &self.telegram;
        if telegram.chat().await?.is_some() {
            return Ok(());
        }
        let code = match telegram.read(CODE).await? {
            Some(code) => code,
            None => {
                let code = random_code()?;
                telegram.write(CODE, Some(code.clone())).await?;
                code
            }
        };
        let link = format!("https://t.me/{}?start={code}", me.username);
        if self.shown.swap(true, Ordering::Relaxed)
            && telegram.read(LINK).await?.as_ref() == Some(&link)
        {
            return Ok(());
        }
        telegram.write(LINK, Some(link.clone())).await?;
        let group = format!(
            "https://t.me/{}?startgroup={code}&admin=manage_topics",
            me.username
        );
        info!(
            "\n\n  Telegram destination {:?} has no chat yet. Open one of these, once:\n\n    \
             for you      {link}\n    for a group  {group}\n",
            telegram.destination
        );
        Ok(())
    }

    async fn handle(&self, me: &Me, update: Update) -> Result<(), ChannelError> {
        if let Some(callback) = update.callback_query {
            let answer = json!({"callback_query_id": callback.id});
            // Too late to answer is no reason to stop.
            let _ = self.telegram.bot.call("answerCallbackQuery", &answer).await;
            let chat = callback.message.map(|message| message.chat.id);
            if callback.data.as_deref() == Some(TEST_KEY) && self.is_linked(chat).await? {
                self.test().await?;
            }
            return Ok(());
        }
        let Some(message) = update.message else {
            return Ok(());
        };
        if let Some(to) = message.migrate_to_chat_id {
            if self.is_linked(Some(message.chat.id)).await? {
                self.telegram.moved(message.chat.id, to).await?;
            }
            return Ok(());
        }
        let (chat, Some(text)) = (message.chat, message.text) else {
            return Ok(());
        };
        let mut words = text.split_whitespace();
        let command = words.next().unwrap_or_default();
        // In a group they come as /start@the_bot.
        let command = match command.split_once('@') {
            Some((command, bot)) if bot.eq_ignore_ascii_case(&me.username) => command,
            Some(_) => return Ok(()),
            None => command,
        };
        let linked = self.is_linked(Some(chat.id)).await?;
        match (command, words.next()) {
            ("/start", Some(code)) if self.telegram.read(CODE).await?.as_deref() == Some(code) => {
                self.link(me, &chat).await
            }
            ("/start", _) if linked => self.say(chat.id, "This chat gets the alerts.", true).await,
            ("/test", _) if linked => self.test().await,
            ("/start", _) if chat.kind == "private" => {
                let text = "This is somebody's Alertfold. If it is yours, open the link that it \
                            shows when it starts.";
                self.say(chat.id, text, false).await
            }
            _ => Ok(()),
        }
    }

    async fn is_linked(&self, chat: Option<i64>) -> Result<bool, ChannelError> {
        Ok(chat.is_some() && self.telegram.chat().await? == chat)
    }

    async fn link(&self, me: &Me, chat: &Chat) -> Result<(), ChannelError> {
        let telegram = &self.telegram;
        // The code only works once.
        telegram.write(CODE, None).await?;
        telegram.write(LINK, None).await?;
        telegram.remember(CHAT, Some(chat.id)).await?;
        info!(
            destination = telegram.destination,
            chat = chat.id,
            "linked a Telegram chat"
        );

        let topics = telegram.create_topics && self.create_topics(me, chat).await;
        let text = match (topics, chat.kind.as_str()) {
            (true, _) => "✅ <b>Linked.</b> Each kind of alert has a topic of its own here.",
            (false, _) if !telegram.create_topics => "✅ <b>Linked.</b> The alerts will come here.",
            (false, "private") => {
                "✅ <b>Linked.</b> The alerts will come here. To sort them into topics, turn on \
                 the topics of this bot in @BotFather."
            }
            (false, _) => {
                "✅ <b>Linked.</b> The alerts will come here. To sort them into topics, turn on \
                 Topics in the group and make me an administrator that can manage them."
            }
        };
        // Whatever was waiting for a chat.
        telegram.store.retry_now(&telegram.destination).await?;
        let said = self.say(chat.id, text, true).await;
        self.bell.notify_one();
        said
    }

    /// All of them now, so they are in order and there is something to see.
    async fn create_topics(&self, me: &Me, chat: &Chat) -> bool {
        let telegram = &self.telegram;
        if chat.kind == "private" && !me.has_topics_enabled {
            let settings = json!({"has_topics_enabled": true, "has_topic_sidebar": true});
            if let Err(Refusal::Said(why)) = telegram.bot.call("setMySettings", &settings).await {
                warn!(
                    destination = telegram.destination,
                    "cannot turn on the topics: {why}"
                );
                return false;
            }
        }
        for nature in Nature::ALL {
            match telegram.topic(chat.id, *nature).await {
                Ok(Some(_)) => {}
                // The alerts will try again when they need it.
                Ok(None) | Err(_) => return false,
            }
        }
        true
    }

    async fn say(&self, chat: i64, text: &str, button: bool) -> Result<(), ChannelError> {
        let mut body = json!({"chat_id": chat, "text": text, "parse_mode": "HTML"});
        if button {
            let button = json!({"text": "Send a test alert", "callback_data": TEST_KEY});
            body["reply_markup"] = json!({"inline_keyboard": [[button]]});
        }
        match self.telegram.bot.call("sendMessage", &body).await {
            Ok(_) => Ok(()),
            // Such as a stranger that has blocked the bot since.
            Err(Refusal::Said(why)) => {
                warn!(
                    destination = self.telegram.destination,
                    "cannot answer: {why}"
                );
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Goes the same way as any other alert, so it proves that they arrive.
    async fn test(&self) -> Result<(), ChannelError> {
        let details = Details::new(
            TEST_KEY,
            Nature::Outage,
            Severity::Critical,
            "This is a test alert",
        )
        .summary("In a few seconds it will be resolved, and this message will change.")
        .service("alertfold");
        self.ingest(Event::Firing(details)).await?;
        tokio::time::sleep(self.test).await;
        self.ingest(Event::resolved(TEST_KEY)).await
    }

    async fn ingest(&self, event: Event) -> Result<(), ChannelError> {
        let Telegram {
            store, destination, ..
        } = &*self.telegram;
        let events = vec![Routed {
            event,
            destinations: vec![destination.clone()],
        }];
        // Not a name that a source can have.
        let source = format!("test:{destination}");
        store.ingest(&source, events, Timestamp::now()).await?;
        self.bell.notify_one();
        Ok(())
    }
}

/// The link of a destination that is waiting for a chat.
pub async fn link(store: &Store, destination: &str) -> Result<Option<String>, StoreError> {
    store.channel_state(destination, LINK).await
}

/// Forgets the chat, so another one can be linked.
pub async fn unlink(store: &Store, destination: &str) -> Result<(), StoreError> {
    for key in [CHAT, CODE, LINK] {
        store.set_channel_state(destination, key, None).await?;
    }
    Ok(())
}

fn random_code() -> Result<String, ChannelError> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| ChannelError::Failed(e.to_string()))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::any};

    use super::*;
    use crate::{
        channels::http_client,
        config::{Secret, TelegramConfig},
        store::Pending,
    };

    /// A Telegram that accepts everything but the methods in `refuses`.
    async fn telegram(refuses: &'static [&'static str]) -> (MockServer, Onboarding) {
        let server = MockServer::start().await;
        let ids = Mutex::new(100);
        Mock::given(any())
            .respond_with(move |request: &Request| {
                let method = request
                    .url
                    .path()
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                if refuses.contains(&method.as_str()) {
                    let no = json!({"ok": false, "description": "Bad Request: no"});
                    return ResponseTemplate::new(400).set_body_json(no);
                }
                let mut id = ids.lock().unwrap();
                *id += 1;
                let result = json!({"message_id": *id, "message_thread_id": *id});
                ResponseTemplate::new(200).set_body_json(json!({"ok": true, "result": result}))
            })
            .mount(&server)
            .await;
        let config: TelegramConfig = toml::from_str(&format!(
            "token = {{ env = \"X\" }}\napi_url = \"{}\"",
            server.uri()
        ))
        .unwrap();
        let telegram = Arc::new(Telegram::new(
            http_client().unwrap(),
            &config,
            Secret::from("1:x"),
            Store::in_memory().unwrap(),
            "me".into(),
        ));
        let onboarding = Onboarding::new(&telegram, &Arc::default()).unwrap();
        (
            server,
            Onboarding {
                test: Duration::ZERO,
                ..onboarding
            },
        )
    }

    fn me() -> Me {
        Me {
            username: "the_bot".into(),
            has_topics_enabled: false,
        }
    }

    impl Onboarding {
        async fn write(&self, chat: i64, kind: &str, text: &str) {
            let update = json!({"update_id": 1, "message": {
                "message_id": 1, "chat": {"id": chat, "type": kind}, "text": text,
            }});
            self.handle(&me(), serde_json::from_value(update).unwrap())
                .await
                .unwrap();
        }

        async fn code(&self) -> String {
            self.announce(&me()).await.unwrap();
            self.telegram.read(CODE).await.unwrap().unwrap()
        }

        async fn pending(&self) -> Option<Pending> {
            let Telegram {
                store, destination, ..
            } = &*self.telegram;
            store
                .next_pending(destination, Timestamp::now())
                .await
                .unwrap()
        }
    }

    async fn calls(server: &MockServer) -> Vec<(String, Value)> {
        let requests = server.received_requests().await.unwrap();
        requests
            .iter()
            .map(|r| (r.url.path().replace("/bot1:x/", ""), r.body_json().unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn the_link_links_a_private_chat_with_its_topics() {
        let (server, onboarding) = telegram(&[]).await;
        let code = onboarding.code().await;
        let Telegram { store, .. } = &*onboarding.telegram;
        let shown = link(store, "me").await.unwrap().unwrap();
        assert_eq!(shown, format!("https://t.me/the_bot?start={code}"));

        onboarding
            .write(5, "private", &format!("/start {code}"))
            .await;
        assert_eq!(onboarding.telegram.chat().await.unwrap(), Some(5));
        assert_eq!(link(store, "me").await.unwrap(), None);
        let calls = calls(&server).await;
        assert_eq!(calls[0].0, "setMySettings");
        assert_eq!(calls[0].1["has_topics_enabled"], true);
        assert_eq!(
            calls.iter().filter(|c| c.0 == "createForumTopic").count(),
            Nature::ALL.len()
        );
        let (last, body) = calls.last().unwrap();
        assert_eq!(
            (last.as_str(), &body["chat_id"]),
            ("sendMessage", &json!(5))
        );
    }

    #[tokio::test]
    async fn a_code_works_once_and_a_guess_never() {
        let (_server, onboarding) = telegram(&[]).await;
        let code = onboarding.code().await;
        onboarding.write(6, "private", "/start").await;
        onboarding.write(6, "private", "/start 0123").await;
        assert_eq!(onboarding.telegram.chat().await.unwrap(), None);
        for chat in [5, 6] {
            onboarding
                .write(chat, "private", &format!("/start {code}"))
                .await;
        }
        assert_eq!(onboarding.telegram.chat().await.unwrap(), Some(5));
    }

    #[tokio::test]
    async fn links_a_group_that_has_no_topics() {
        let (server, onboarding) = telegram(&["createForumTopic"]).await;
        let code = onboarding.code().await;
        onboarding
            .write(-7, "group", &format!("/start@other_bot {code}"))
            .await;
        assert_eq!(onboarding.telegram.chat().await.unwrap(), None);
        onboarding
            .write(-7, "group", &format!("/start@the_bot {code}"))
            .await;
        assert_eq!(onboarding.telegram.chat().await.unwrap(), Some(-7));
        let calls = calls(&server).await;
        assert!(calls.iter().all(|call| call.0 != "setMySettings"));
        let welcome = calls.last().unwrap().1["text"].as_str().unwrap().to_owned();
        assert!(welcome.contains("turn on Topics in the group"), "{welcome}");
    }

    #[tokio::test]
    async fn follows_a_group_whose_topics_are_turned_on() {
        let (_server, onboarding) = telegram(&[]).await;
        let code = onboarding.code().await;
        onboarding
            .write(-7, "group", &format!("/start@the_bot {code}"))
            .await;
        let moves = |chat: i64| {
            let update = json!({"message": {"chat": {"id": chat, "type": "group"},
                                            "migrate_to_chat_id": -100}});
            serde_json::from_value::<Update>(update).unwrap()
        };
        onboarding.handle(&me(), moves(-8)).await.unwrap();
        assert_eq!(onboarding.telegram.chat().await.unwrap(), Some(-7));
        onboarding.handle(&me(), moves(-7)).await.unwrap();
        assert_eq!(onboarding.telegram.chat().await.unwrap(), Some(-100));
    }

    #[tokio::test]
    async fn what_was_waiting_goes_out_when_a_chat_is_linked() {
        let (_server, onboarding) = telegram(&[]).await;
        let code = onboarding.code().await;
        let details = Details::new("k", Nature::Task, Severity::Info, "t");
        onboarding.ingest(Event::Firing(details)).await.unwrap();
        let id = onboarding.pending().await.unwrap().incident.id;
        let store = &onboarding.telegram.store;
        store
            .failed("me", id, "not linked".into(), Timestamp::MAX)
            .await
            .unwrap();
        assert!(onboarding.pending().await.is_none());
        onboarding
            .write(5, "private", &format!("/start {code}"))
            .await;
        assert!(onboarding.pending().await.is_some());
    }

    #[tokio::test]
    async fn only_the_linked_chat_can_send_a_test() {
        let (_server, onboarding) = telegram(&[]).await;
        let code = onboarding.code().await;
        onboarding
            .write(5, "private", &format!("/start {code}"))
            .await;
        let press = |chat: i64| {
            let update = json!({"callback_query": {"id": "1", "data": "test",
                "message": {"chat": {"id": chat, "type": "private"}}}});
            serde_json::from_value::<Update>(update).unwrap()
        };
        onboarding.write(6, "private", "/test").await;
        onboarding.handle(&me(), press(6)).await.unwrap();
        assert!(onboarding.pending().await.is_none());
        onboarding.handle(&me(), press(5)).await.unwrap();
        assert!(
            onboarding
                .pending()
                .await
                .unwrap()
                .incident
                .resolved_at
                .is_some()
        );
    }

    #[tokio::test]
    async fn going_back_to_asking_removes_only_its_own_webhook() {
        let (server, onboarding) = telegram(&[]).await;
        onboarding.choose(None).await.unwrap();
        assert!(calls(&server).await.is_empty());
        let url = "https://a.example/telegram/me";
        onboarding.choose(Some(url)).await.unwrap();
        onboarding.choose(None).await.unwrap();
        onboarding.choose(None).await.unwrap();
        let calls = calls(&server).await;
        assert_eq!(calls.len(), 2);
        assert_eq!(
            (calls[0].0.as_str(), &calls[0].1["url"]),
            ("setWebhook", &json!(url))
        );
        assert_eq!(calls[1].0, "deleteWebhook");
    }

    #[tokio::test]
    async fn unlinking_gives_another_code() {
        let (_server, onboarding) = telegram(&[]).await;
        let code = onboarding.code().await;
        onboarding
            .write(5, "private", &format!("/start {code}"))
            .await;
        let Telegram { store, .. } = &*onboarding.telegram;
        unlink(store, "me").await.unwrap();
        assert_eq!(onboarding.telegram.chat().await.unwrap(), None);
        assert_ne!(onboarding.code().await, code);
    }
}
