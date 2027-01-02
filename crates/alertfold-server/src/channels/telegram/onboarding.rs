//! Links a chat to a bot without anybody having to look for its id: whoever
//! opens the link that Alertfold shows, and only them, links the chat they
//! open it from.
//!
//! It also does what the buttons of the messages say.
//!
//! Only runs without a `chat_id` or with buttons, and once per bot, because a bot's updates can
//! have one reader. Several destinations can share the bot.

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

use super::{CHAT, Telegram, api::Refusal, buttons};
use crate::{
    channels::{
        ChannelError,
        recipients::{self, Recipients},
    },
    config::ConfigError,
    store::{Action, Routed, Store, StoreError, Target},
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
const MAX_NAME: usize = 64;

/// Reads what people write to a bot, for all the destinations that use it.
pub struct Listener {
    first: Onboarding,
    others: Vec<Onboarding>,
    webhook: Option<Webhook>,
    /// Of every destination: an alert can be in several.
    bells: Vec<Arc<Notify>>,
}

/// Links a chat to one destination.
struct Onboarding {
    telegram: Arc<Telegram>,
    bell: Arc<Notify>,
    /// Whether this run has shown the link.
    shown: AtomicBool,
    /// How long the test alert lasts.
    test: Duration,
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
    from: User,
}

#[derive(Deserialize)]
struct User {
    first_name: String,
    #[serde(default)]
    last_name: String,
}

impl User {
    fn name(&self) -> String {
        let name = format!("{} {}", self.first_name, self.last_name);
        let name: String = name.trim().chars().take(MAX_NAME).collect();
        if name.is_empty() {
            "Somebody".to_owned()
        } else {
            name
        }
    }
}

/// One listener per bot, for the destinations whose chat is not in the
/// configuration or that have buttons.
pub fn listeners(
    destinations: &[(Arc<Telegram>, Arc<Notify>)],
    bells: &[Arc<Notify>],
) -> Result<Vec<Listener>, ConfigError> {
    let mut listeners: Vec<Listener> = Vec::new();
    for (telegram, bell) in destinations {
        if !telegram.listens {
            continue;
        }
        let onboarding = Onboarding {
            telegram: Arc::clone(telegram),
            bell: Arc::clone(bell),
            shown: AtomicBool::new(false),
            test: Duration::from_secs(4),
        };
        let same_bot = |listener: &&mut Listener| listener.first.telegram.bot.is(&telegram.bot);
        let Some(listener) = listeners.iter_mut().find(same_bot) else {
            listeners.push(Listener {
                first: onboarding,
                others: Vec::new(),
                webhook: None,
                bells: bells.to_vec(),
            });
            continue;
        };
        let first = &listener.first.telegram;
        if first.webhook_url != telegram.webhook_url {
            return Err(ConfigError::Invalid(format!(
                "destinations {:?} and {:?} use the same bot, so they need the same `webhook_url`",
                first.destination, telegram.destination
            )));
        }
        listener.others.push(onboarding);
    }
    Ok(listeners)
}

impl Listener {
    /// If Telegram is to send the updates, the name that goes in the address and
    /// where to leave them.
    pub fn open_webhook(&mut self) -> Option<(String, Inbox)> {
        let telegram = &self.first.telegram;
        let base = telegram.webhook_url.as_ref()?.trim_end_matches('/');
        let name = telegram.destination.clone();
        let (sender, updates) = mpsc::channel(INBOX);
        // The address that `http::router` serves.
        let url = format!("{base}/telegram/{name}");
        self.webhook = Some(Webhook { url, updates });
        let secret = telegram.bot.webhook_secret();
        Some((
            name,
            Inbox {
                secret,
                updates: sender,
            },
        ))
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
                    let destination = &self.first.telegram.destination;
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

    fn all(&self) -> impl Iterator<Item = &Onboarding> {
        std::iter::once(&self.first).chain(&self.others)
    }

    /// Until something fails.
    async fn listen(
        &self,
        offset: &mut i64,
        mut webhook: Option<&mut Webhook>,
    ) -> Result<(), ChannelError> {
        let bot = &self.first.telegram.bot;
        let me = bot.call("getMe", &json!({})).await?;
        let me: Me = serde_json::from_value(me)
            .map_err(|_| ChannelError::Failed("Telegram did not say who the bot is".to_owned()))?;
        self.choose(webhook.as_ref().map(|webhook| webhook.url.as_str()))
            .await?;
        loop {
            for onboarding in self.all() {
                onboarding.announce(&me).await?;
            }
            let updates = match &mut webhook {
                Some(webhook) => tokio::time::timeout(POLL, webhook.updates.recv())
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .collect(),
                None => bot.updates(*offset, POLL).await?,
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
        let bot = &self.first.telegram.bot;
        if let Some(url) = url {
            bot.set_webhook(url).await?;
            return self
                .first
                .telegram
                .write(WEBHOOK, Some(url.to_owned()))
                .await;
        }
        // Only one that was set here: another could be in use. Which of the
        // destinations was the first may have changed since.
        for Onboarding { telegram, .. } in self.all() {
            if telegram.read(WEBHOOK).await?.is_some() {
                bot.call("deleteWebhook", &json!({})).await?;
                telegram.write(WEBHOOK, None).await?;
            }
        }
        Ok(())
    }

    async fn handle(&self, me: &Me, update: Update) -> Result<(), ChannelError> {
        if let Some(callback) = update.callback_query {
            return self.press(callback).await;
        }
        let Some(message) = update.message else {
            return Ok(());
        };
        let linked = self.linked_to(message.chat.id).await?;
        if let Some(to) = message.migrate_to_chat_id {
            return match linked {
                Some(linked) => linked.telegram.moved(message.chat.id, to).await,
                None => Ok(()),
            };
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
        match (command, linked) {
            // One destination per chat, or it would get everything twice.
            ("/start", Some(linked)) => {
                let text = format!(
                    "This chat already gets the alerts of <b>{}</b>.",
                    linked.telegram.destination
                );
                linked.say(chat.id, &text, true).await
            }
            ("/test", Some(linked)) => linked.test().await,
            ("/start", None) => {
                if let Some(code) = words.next() {
                    for onboarding in self.all() {
                        if onboarding.telegram.read(CODE).await?.as_deref() == Some(code) {
                            return onboarding.link(me, &chat).await;
                        }
                    }
                }
                if chat.kind != "private" {
                    return Ok(());
                }
                let text = "This is somebody's Alertfold. If it is yours, open the link that it \
                            shows when it starts.";
                self.first.say(chat.id, text, false).await
            }
            _ => Ok(()),
        }
    }

    /// Somebody pressed a button. Whoever is in the chat can.
    async fn press(&self, callback: Callback) -> Result<(), ChannelError> {
        let data = callback.data.as_deref().unwrap_or_default();
        let linked = match &callback.message {
            Some(message) => self.linked_to(message.chat.id).await?,
            None => None,
        };
        let mut answer = json!({"callback_query_id": callback.id});
        if let (Some(message), Some((target, action))) = (&callback.message, buttons::read(data))
            && linked.is_some()
        {
            let who = callback.from.name();
            let done = self.act(message.chat.id, target, action, &who).await?;
            answer["text"] = if done {
                buttons::answer(action)
            } else {
                // It may have been taken from this chat, whose message stays as it was.
                "This alert has ended, or is not for this chat any more"
            }
            .into();
        }
        // Too late to answer is no reason to stop.
        let bot = &self.first.telegram.bot;
        let _ = bot.call("answerCallbackQuery", &answer).await;
        match linked {
            Some(linked) if data == TEST_KEY => linked.test().await,
            _ => Ok(()),
        }
    }

    /// Several destinations can have the same chat, if it is in the
    /// configuration. False if none of them has it open.
    async fn act(
        &self,
        chat: i64,
        target: Target,
        action: Action,
        who: &str,
    ) -> Result<bool, ChannelError> {
        for Onboarding { telegram, .. } in self.all() {
            let Telegram {
                store, destination, ..
            } = &**telegram;
            if !telegram.buttons || telegram.chat().await? != Some(chat) {
                continue;
            }
            let now = Timestamp::now();
            if store
                .act(Some(destination), target, action, who, now)
                .await?
            {
                info!(destination, ?target, ?action, who, "a button was pressed");
                self.bells.iter().for_each(|bell| bell.notify_one());
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn linked_to(&self, chat: i64) -> Result<Option<&Onboarding>, ChannelError> {
        for onboarding in self.all() {
            if onboarding.telegram.chat().await? == Some(chat) {
                return Ok(Some(onboarding));
            }
        }
        Ok(None)
    }
}

impl Onboarding {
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
        let Links { you, group } = Links::new(link);
        info!(
            "\n\n  Telegram destination {:?} has no chat yet. Open one of these, once:\n\n    \
             for you      {you}\n    for a group  {group}\n",
            telegram.destination
        );
        Ok(())
    }

    async fn link(&self, me: &Me, chat: &Chat) -> Result<(), ChannelError> {
        let telegram = &self.telegram;
        // The code only works once.
        telegram.write(CODE, None).await?;
        telegram.write(LINK, None).await?;
        telegram.remember(CHAT, Some(chat.id)).await?;
        telegram.remember_recipients().await?;
        info!(
            destination = telegram.destination,
            chat = chat.id,
            "linked a Telegram chat"
        );

        let topics = telegram.create_topics && self.create_topics(me, chat).await;
        let text = match (topics, chat.kind.as_str()) {
            (true, _) => "Each kind of alert has a topic of its own here.",
            (false, _) if !telegram.create_topics => "The alerts will come here.",
            (false, "private") => {
                "The alerts will come here. To sort them into topics, turn on \
                 the topics of this bot in @BotFather."
            }
            (false, _) => {
                "The alerts will come here. To sort them into topics, turn on \
                 Topics in the group and make me an administrator that can manage them."
            }
        };
        let text = format!("✅ <b>Linked to {}.</b> {text}", telegram.destination);
        // Whatever was waiting for a chat.
        telegram.store.retry_now(&telegram.destination).await?;
        let said = self.say(chat.id, &text, true).await;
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
            copy: None,
            hosts: Default::default(),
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

/// Both have the same code, so only one can be used.
#[derive(serde::Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Links {
    pub you: String,
    pub group: String,
}

impl Links {
    fn new(you: String) -> Self {
        let group = you.replacen("?start=", "?startgroup=", 1) + "&admin=manage_topics";
        Self { you, group }
    }
}

/// The links of a destination that is waiting for a chat.
pub async fn links(store: &dyn Store, destination: &str) -> Result<Option<Links>, StoreError> {
    let you = store.channel_state(destination, LINK).await?;
    Ok(you.map(Links::new))
}

/// Forgets the chat, so another one can be linked.
pub async fn unlink(store: &dyn Store, destination: &str) -> Result<(), StoreError> {
    for key in [CHAT, CODE, LINK] {
        store.set_channel_state(destination, key, None).await?;
    }
    recipients::remember(store, destination, &Recipients::new()).await?;
    // Now that nothing can be sent to it: the next chat can be of somebody else.
    store.hand_over(destination, Nature::ALL.to_vec()).await?;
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
        settings::{Secret, TelegramConfig},
        store::{Next, Pending, Sqlite},
    };

    /// A Telegram that accepts everything but the methods in `refuses`, and a
    /// destination that uses it.
    async fn telegram(refuses: &'static [&'static str]) -> (MockServer, Listener) {
        shared(refuses, &["me"]).await
    }

    async fn shared(refuses: &'static [&'static str], names: &[&str]) -> (MockServer, Listener) {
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
        let config = TelegramConfig::for_tests(&format!("api_url = \"{}\"", server.uri()));
        let store: Arc<dyn Store> = Arc::new(Sqlite::in_memory().unwrap());
        let destinations: Vec<_> = names
            .iter()
            .map(|name| {
                (
                    Arc::new(build(&config, "1:x", &store, name)),
                    Arc::default(),
                )
            })
            .collect();
        let bells: Vec<_> = destinations
            .iter()
            .map(|(_, bell)| Arc::clone(bell))
            .collect();
        let mut listeners = listeners(&destinations, &bells).unwrap();
        assert_eq!(listeners.len(), 1);
        let mut listener = listeners.remove(0);
        listener.first.test = Duration::ZERO;
        (server, listener)
    }

    fn build(config: &TelegramConfig, token: &str, store: &Arc<dyn Store>, name: &str) -> Telegram {
        Telegram::new(
            http_client().unwrap(),
            config,
            Secret::from(token),
            store.clone(),
            name.into(),
        )
    }

    fn me() -> Me {
        Me {
            username: "the_bot".into(),
            has_topics_enabled: false,
        }
    }

    impl Listener {
        async fn write(&self, chat: i64, kind: &str, text: &str) {
            let update = json!({"update_id": 1, "message": {
                "message_id": 1, "chat": {"id": chat, "type": kind}, "text": text,
            }});
            self.handle(&me(), serde_json::from_value(update).unwrap())
                .await
                .unwrap();
        }
    }

    impl Onboarding {
        async fn code(&self) -> String {
            self.announce(&me()).await.unwrap();
            self.telegram.read(CODE).await.unwrap().unwrap()
        }

        async fn pending(&self) -> Option<Pending> {
            let Telegram {
                store, destination, ..
            } = &*self.telegram;
            let next = store.next_pending(destination, Arc::default(), Timestamp::now());
            match next.await.unwrap()? {
                Next::One(pending) => Some(*pending),
                Next::Group(group) => panic!("{group:?}"),
            }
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
        let (server, listener) = telegram(&[]).await;
        let code = listener.first.code().await;
        let Telegram { store, .. } = &*listener.first.telegram;
        let shown = links(&**store, "me").await.unwrap().unwrap();
        assert_eq!(shown.you, format!("https://t.me/the_bot?start={code}"));
        assert_eq!(
            shown.group,
            format!("https://t.me/the_bot?startgroup={code}&admin=manage_topics")
        );

        listener
            .write(5, "private", &format!("/start {code}"))
            .await;
        assert_eq!(listener.first.telegram.chat().await.unwrap(), Some(5));
        assert!(links(&**store, "me").await.unwrap().is_none());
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
        let (_server, listener) = telegram(&[]).await;
        let code = listener.first.code().await;
        listener.write(6, "private", "/start").await;
        listener.write(6, "private", "/start 0123").await;
        assert_eq!(listener.first.telegram.chat().await.unwrap(), None);
        for chat in [5, 6] {
            listener
                .write(chat, "private", &format!("/start {code}"))
                .await;
        }
        assert_eq!(listener.first.telegram.chat().await.unwrap(), Some(5));
    }

    #[tokio::test]
    async fn links_a_group_that_has_no_topics() {
        let (server, listener) = telegram(&["createForumTopic"]).await;
        let code = listener.first.code().await;
        listener
            .write(-7, "group", &format!("/start@other_bot {code}"))
            .await;
        assert_eq!(listener.first.telegram.chat().await.unwrap(), None);
        listener
            .write(-7, "group", &format!("/start@the_bot {code}"))
            .await;
        assert_eq!(listener.first.telegram.chat().await.unwrap(), Some(-7));
        let calls = calls(&server).await;
        assert!(calls.iter().all(|call| call.0 != "setMySettings"));
        let welcome = calls.last().unwrap().1["text"].as_str().unwrap().to_owned();
        assert!(welcome.contains("turn on Topics in the group"), "{welcome}");
    }

    #[tokio::test]
    async fn follows_a_group_whose_topics_are_turned_on() {
        let (_server, listener) = telegram(&[]).await;
        let code = listener.first.code().await;
        listener
            .write(-7, "group", &format!("/start@the_bot {code}"))
            .await;
        let moves = |chat: i64| {
            let update = json!({"message": {"chat": {"id": chat, "type": "group"},
                                            "migrate_to_chat_id": -100}});
            serde_json::from_value::<Update>(update).unwrap()
        };
        listener.handle(&me(), moves(-8)).await.unwrap();
        assert_eq!(listener.first.telegram.chat().await.unwrap(), Some(-7));
        listener.handle(&me(), moves(-7)).await.unwrap();
        assert_eq!(listener.first.telegram.chat().await.unwrap(), Some(-100));
    }

    #[tokio::test]
    async fn what_was_waiting_goes_out_when_a_chat_is_linked() {
        let (_server, listener) = telegram(&[]).await;
        let code = listener.first.code().await;
        let details = Details::new("k", Nature::Task, Severity::Info, "t");
        listener.first.ingest(Event::Firing(details)).await.unwrap();
        let id = listener.first.pending().await.unwrap().incident.id;
        let store = &listener.first.telegram.store;
        store
            .failed(
                "me",
                vec![(id, Severity::Info)],
                "not linked".into(),
                Timestamp::MAX,
            )
            .await
            .unwrap();
        assert!(listener.first.pending().await.is_none());
        listener
            .write(5, "private", &format!("/start {code}"))
            .await;
        assert!(listener.first.pending().await.is_some());
    }

    #[tokio::test]
    async fn only_the_chat_that_has_an_alert_can_silence_it() {
        let (server, listener) = shared(&[], &["me", "ops"]).await;
        for (chat, onboarding) in [(5, &listener.first), (6, &listener.others[0])] {
            let code = onboarding.code().await;
            let text = format!("/start {code}");
            listener.write(chat, "private", &text).await;
        }
        let details = Details::new("db-1", Nature::Outage, Severity::Warning, "db-1 is down");
        listener.first.ingest(Event::Firing(details)).await.unwrap();
        let press = |chat: i64, data: &str| {
            let update = json!({"callback_query": {"id": "1", "data": data,
                "from": {"first_name": "Mira", "last_name": "<Gil>"},
                "message": {"chat": {"id": chat, "type": "private"}}}});
            serde_json::from_value::<Update>(update).unwrap()
        };
        let store = &listener.first.telegram.store;
        for (chat, data) in [(6, "ack:1"), (7, "ack:1"), (5, "ack:2"), (5, "silence:1:9")] {
            listener.handle(&me(), press(chat, data)).await.unwrap();
        }
        let incident = store.incident(1).await.unwrap().unwrap();
        assert_eq!((incident.acknowledged_by, incident.silenced), (None, None));

        for data in ["ack:1", "silence:1"] {
            listener.handle(&me(), press(5, data)).await.unwrap();
        }
        let incident = store.incident(1).await.unwrap().unwrap();
        assert_eq!(incident.acknowledged_by.as_deref(), Some("Mira <Gil>"));
        assert_eq!(incident.silenced.unwrap().by, "Mira <Gil>");
        let answers: Vec<_> = calls(&server)
            .await
            .into_iter()
            .filter(|(call, _)| call == "answerCallbackQuery")
            .map(|(_, body)| body["text"].as_str().unwrap_or_default().to_owned())
            .collect();
        let ended = "This alert has ended, or is not for this chat any more";
        let silenced = "Silenced until it ends. If it gets worse, it will tell";
        assert_eq!(answers, [ended, "", ended, "", "You are on it", silenced]);
    }

    #[tokio::test]
    async fn only_the_linked_chat_can_send_a_test() {
        let (_server, listener) = telegram(&[]).await;
        let code = listener.first.code().await;
        listener
            .write(5, "private", &format!("/start {code}"))
            .await;
        let press = |chat: i64| {
            let update = json!({"callback_query": {"id": "1", "data": "test",
                "from": {"first_name": "Mira"}, "message": {"chat": {"id": chat, "type": "private"}}}});
            serde_json::from_value::<Update>(update).unwrap()
        };
        listener.write(6, "private", "/test").await;
        listener.handle(&me(), press(6)).await.unwrap();
        assert!(listener.first.pending().await.is_none());
        listener.handle(&me(), press(5)).await.unwrap();
        assert!(
            listener
                .first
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
        let (server, listener) = telegram(&[]).await;
        listener.choose(None).await.unwrap();
        assert!(calls(&server).await.is_empty());
        let url = "https://alerts.example.com/telegram/me";
        listener.choose(Some(url)).await.unwrap();
        listener.choose(None).await.unwrap();
        listener.choose(None).await.unwrap();
        let calls = calls(&server).await;
        assert_eq!(calls.len(), 2);
        assert_eq!(
            (calls[0].0.as_str(), &calls[0].1["url"]),
            ("setWebhook", &json!(url))
        );
        assert_eq!(calls[1].0, "deleteWebhook");
    }

    #[tokio::test]
    async fn two_destinations_share_a_bot_and_not_a_chat() {
        let (server, listener) = shared(&[], &["me", "team"]).await;
        let (me, team) = (&listener.first, &listener.others[0]);
        let (mine, theirs) = (me.code().await, team.code().await);
        assert_ne!(mine, theirs);
        listener
            .write(-7, "group", &format!("/start@the_bot {theirs}"))
            .await;
        assert_eq!(me.telegram.chat().await.unwrap(), None);
        assert_eq!(team.telegram.chat().await.unwrap(), Some(-7));

        // It would get everything twice.
        listener
            .write(-7, "group", &format!("/start@the_bot {mine}"))
            .await;
        assert_eq!(me.telegram.chat().await.unwrap(), None);
        let answer = calls(&server).await.pop().unwrap().1["text"].to_string();
        assert!(answer.contains("already gets the alerts"), "{answer}");

        listener
            .write(5, "private", &format!("/start {mine}"))
            .await;
        assert_eq!(me.telegram.chat().await.unwrap(), Some(5));
        assert_eq!(team.telegram.chat().await.unwrap(), Some(-7));
        listener.write(5, "private", "/test").await;
        assert!(me.pending().await.is_some());
        assert!(team.pending().await.is_none());
    }

    #[test]
    fn there_is_a_listener_per_bot() {
        let store: Arc<dyn Store> = Arc::new(Sqlite::in_memory().unwrap());
        let config = TelegramConfig::for_tests;
        let add = |config: &TelegramConfig, token: &str, name: &str| {
            (Arc::new(build(config, token, &store, name)), Arc::default())
        };
        let (plain, webhook) = (
            config(""),
            config("webhook_url = \"https://alerts.example.com\""),
        );
        let mut all = vec![
            add(&plain, "1:x", "a"),
            add(&plain, "2:x", "b"),
            add(&plain, "1:x", "c"),
            add(&config("chat_id = 1"), "3:x", "d"),
        ];
        assert_eq!(listeners(&all, &[]).unwrap().len(), 2);
        all.push(add(&webhook, "1:x", "e"));
        let error = listeners(&all, &[]).err().unwrap().to_string();
        assert!(error.contains("the same `webhook_url`"), "{error}");
    }

    #[tokio::test]
    async fn unlinking_gives_another_code() {
        let (_server, listener) = telegram(&[]).await;
        let code = listener.first.code().await;
        listener
            .write(5, "private", &format!("/start {code}"))
            .await;
        let Telegram { store, .. } = &*listener.first.telegram;
        unlink(&**store, "me").await.unwrap();
        assert_eq!(listener.first.telegram.chat().await.unwrap(), None);
        assert_ne!(listener.first.code().await, code);
    }
}
