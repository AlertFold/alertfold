//! A Discord channel, through one of its webhooks: nobody has to create a bot.
//! For the same reason it has no buttons, which only a bot can have.
//!
//! In a forum there is a post per nature, which is created when it is needed.
//! In other channels a webhook cannot create threads, only write in one.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use alertfold_sdk::{Link, Nature, Severity};
use async_trait::async_trait;
use reqwest::{
    Method, StatusCode, Url,
    header::{RETRY_AFTER, USER_AGENT},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use super::{Channel, ChannelError};
use crate::{
    incident::{Group, Incident, Status},
    settings::DiscordConfig,
    store::Store,
    web,
};

const AGENT: &str = concat!("alertfold/", env!("CARGO_PKG_VERSION"));
const MAX_DESCRIPTION: usize = 4_096;
/// Before what has to be escaped, which can be twice as long.
const MAX_TITLE: usize = 300;
const MAX_SUMMARY: usize = 1_200;
const MAX_REASON: usize = 300;
const LONGEST_WAIT: f64 = 15.0 * 60.0;
/// What gives format, or mentions somebody.
const SPECIAL: [char; 10] = ['\\', '*', '_', '~', '`', '|', '[', ']', '<', '@'];
/// The message arrives without a sound.
const SILENT: u64 = 1 << 12;

// https://docs.discord.com/developers/topics/opcodes-and-status-codes
const UNKNOWN_CHANNEL: u64 = 10_003;
const UNKNOWN_MESSAGE: u64 = 10_008;
/// Of one message, and not of the webhook.
const TOO_MANY_OLD_EDITS: u64 = 30_046;
const ARCHIVED_THREAD: u64 = 50_083;
const FORUM_NEEDS_THREAD: u64 = 220_001;

pub struct Discord {
    http: reqwest::Client,
    /// With its token: it never goes in an error.
    webhook: Url,
    /// The number of the webhook, which is no secret.
    id: String,
    threads: BTreeMap<Nature, u64>,
    sound_from: Severity,
    store: Arc<dyn Store>,
    destination: String,
}

struct Message {
    nature: Nature,
    /// What a notification shows.
    title: String,
    text: String,
    footer: Option<String>,
    color: u32,
    sound: bool,
}

enum Refusal {
    Said(u64, String),
    Channel(ChannelError),
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Problem {
    code: u64,
    message: String,
    retry_after: Option<f64>,
}

#[derive(Deserialize)]
struct Sent {
    id: String,
    /// The thread, if it is in one.
    channel_id: String,
}

impl Discord {
    pub fn new(
        http: reqwest::Client,
        config: &DiscordConfig,
        store: Arc<dyn Store>,
        destination: String,
    ) -> Result<Self, String> {
        let (webhook, id) = address(config.webhook_url.expose()).ok_or(
            "`webhook_url` is not the address of a webhook of Discord, such as \
             https://discord.com/api/webhooks/NUMBER/TOKEN",
        )?;
        Ok(Self {
            http,
            webhook,
            id,
            threads: config.threads.clone(),
            sound_from: config.sound_from,
            store,
            destination,
        })
    }

    async fn call(
        &self,
        method: Method,
        message: Option<&str>,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<reqwest::Response, Refusal> {
        let mut url = self.webhook.clone();
        if let (Some(message), Ok(mut path)) = (message, url.path_segments_mut()) {
            path.extend(["messages", message]);
        }
        url.query_pairs_mut().extend_pairs(query);
        let mut request = self.http.request(method, url).header(USER_AGENT, AGENT);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(ChannelError::from)?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let wait = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|seconds| seconds.to_str().ok()?.parse::<f64>().ok());
        let body = response.bytes().await.unwrap_or_default();
        let problem: Problem = serde_json::from_slice(&body).unwrap_or_default();
        if status == StatusCode::TOO_MANY_REQUESTS && problem.code != TOO_MANY_OLD_EDITS {
            let wait = problem.retry_after.or(wait).unwrap_or(1.0);
            let wait = Duration::from_secs_f64(wait.clamp(0.1, LONGEST_WAIT));
            return Err(ChannelError::Wait(wait).into());
        }
        let reason: String = problem.message.chars().take(MAX_REASON).collect();
        let reason = if reason.is_empty() {
            reason
        } else {
            format!(": {reason}")
        };
        Err(Refusal::Said(
            problem.code,
            format!("Discord answered {status}{reason}"),
        ))
    }

    /// Sends it to its thread, if it has one. An alert in the wrong place is better
    /// than none.
    async fn deliver(&self, message: &Message) -> Result<String, ChannelError> {
        let nature = message.nature;
        let mut body = message.body();
        if !message.sound {
            body["flags"] = SILENT.into();
        }
        let key = format!("thread:{}:{nature}", self.id);
        let kept = self.store.channel_state(&self.destination, &key).await?;
        let own = self.threads.get(&nature).map(u64::to_string);
        for thread in [own, kept].into_iter().flatten() {
            match self.post(&body, Some(&thread)).await {
                Err(Refusal::Said(UNKNOWN_CHANNEL, why)) => {
                    warn!(destination = self.destination, %nature, thread, "{why}");
                }
                result => return Ok(name(Some(&thread), &result?.id)),
            }
        }
        match self.post(&body, None).await {
            Err(Refusal::Said(FORUM_NEEDS_THREAD, _)) => {
                // The message that opens a post stays at the top for good, also if it is
                // deleted, so it is not an alert.
                let title = web::title(nature);
                let first = json!({
                    "content": "Alertfold writes here about the alerts of this kind.",
                    "thread_name": title,
                    "allowed_mentions": {"parse": []},
                    "flags": SILENT,
                });
                let thread = self.post(&first, None).await?.channel_id;
                let kept = Some(thread.clone());
                self.store
                    .set_channel_state(&self.destination, &key, kept)
                    .await?;
                let sent = self.post(&body, Some(&thread)).await?;
                Ok(name(Some(&thread), &sent.id))
            }
            result => Ok(name(None, &result?.id)),
        }
    }

    async fn post(&self, body: &Value, thread: Option<&str>) -> Result<Sent, Refusal> {
        // Without `wait` it does not say which message it is, or if it was kept.
        let mut query = vec![("wait", "true")];
        query.extend(thread.map(|thread| ("thread_id", thread)));
        let answer = self.call(Method::POST, None, &query, Some(body)).await?;
        answer.json().await.map_err(|_| {
            ChannelError::Failed("Discord did not say which message it sent".to_owned()).into()
        })
    }

    async fn change(
        &self,
        method: Method,
        name: &str,
        body: Option<&Value>,
    ) -> Result<(), ChannelError> {
        let (thread, id) = name.split_once('/').ok_or(ChannelError::Gone)?;
        let query = [("thread_id", thread)];
        let query = if thread.is_empty() {
            [].as_slice()
        } else {
            &query
        };
        match self.call(method, Some(id), query, body).await {
            Ok(_) => Ok(()),
            // A new message takes a thread out of the archive, and a change does not.
            Err(Refusal::Said(UNKNOWN_CHANNEL | UNKNOWN_MESSAGE | ARCHIVED_THREAD, _)) => {
                Err(ChannelError::Gone)
            }
            Err(other) => Err(other.into()),
        }
    }

    fn message(&self, incident: &Incident) -> Message {
        message(incident, self.sound_from)
    }

    fn group_message(&self, group: &Group) -> Message {
        group_message(group, self.sound_from)
    }
}

#[async_trait]
impl Channel for Discord {
    fn can_edit(&self) -> bool {
        true
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        self.deliver(&self.message(incident)).await
    }

    async fn edit(&self, name: &str, incident: &Incident) -> Result<(), ChannelError> {
        let body = self.message(incident).body();
        self.change(Method::PATCH, name, Some(&body)).await
    }

    async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
        self.deliver(&self.group_message(group)).await
    }

    async fn edit_group(&self, name: &str, group: &Group) -> Result<(), ChannelError> {
        let body = self.group_message(group).body();
        self.change(Method::PATCH, name, Some(&body)).await
    }

    async fn delete(&self, name: &str) -> Result<(), ChannelError> {
        self.change(Method::DELETE, name, None).await
    }

    fn preview(&self, incident: &Incident, _: Option<&str>) -> Result<String, String> {
        let message = self.message(incident);
        let footer = message.footer.unwrap_or_default();
        Ok(format!("{}\n\n{}\n{footer}", message.title, message.text))
    }
}

impl Message {
    fn body(&self) -> Value {
        let mut embed = json!({"description": self.text, "color": self.color});
        if let Some(footer) = &self.footer {
            embed["footer"] = json!({"text": footer});
        }
        json!({
            "content": self.title,
            "embeds": [embed],
            // No alert can call everybody.
            "allowed_mentions": {"parse": []},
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
            Refusal::Said(_, why) => Self::Failed(why),
            Refusal::Channel(error) => error,
        }
    }
}

/// The address of a webhook, without what may come after it, and its number.
fn address(text: &str) -> Option<(Url, String)> {
    let mut url = Url::parse(text.trim()).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    let path = url.path().trim_end_matches('/').to_owned();
    let (rest, token) = path.rsplit_once('/')?;
    let (rest, id) = rest.rsplit_once('/')?;
    let number = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit());
    let known = ["https", "http"].contains(&url.scheme());
    if !(known && number && !token.is_empty() && rest.ends_with("/webhooks")) {
        return None;
    }
    let id = id.to_owned();
    url.set_path(&path);
    Some((url, id))
}

/// What names a message: its thread, if it is in one, and its number.
fn name(thread: Option<&str>, id: &str) -> String {
    format!("{}/{id}", thread.unwrap_or_default())
}

fn message(incident: &Incident, sound_from: Severity) -> Message {
    let mut lines = Vec::new();
    if let Some(continuation) = incident.continuation() {
        lines.push(continuation);
    }
    if let Some(quiet) = incident.quiet() {
        lines.push(format!("Closed: no news of it for {quiet}"));
    }
    if let Some(duration) = incident.duration() {
        lines.push(format!("Resolved after {duration}"));
    }
    if let Some(recurrence) = incident.recurrence() {
        lines.push(format!("🔁 {recurrence}"));
    }
    if let Some(still_open) = incident.still_open() {
        lines.push(format!("⏰ {still_open}"));
    }
    if !incident.summary.is_empty() {
        lines.push(escape(&cut(&incident.summary, MAX_SUMMARY)));
    }
    if incident.status == Status::Open {
        if let Some(who) = &incident.acknowledged_by {
            lines.push(format!("✋ {} is on it", escape(who)));
        }
        if let Some(silence) = &incident.silenced {
            lines.push(format!("🔕 {}", escape(&silence.to_string())));
        }
    }
    let text = lines.join("\n");
    let links = links(&incident.links, MAX_DESCRIPTION - length(&text) - 1);
    let footer = match &incident.service {
        Some(service) => format!("{service} · {}", incident.source),
        None => incident.source.clone(),
    };
    let title = escape(&cut(&one_line(&incident.title), MAX_TITLE));
    Message {
        nature: incident.nature,
        title: format!("{} **{title}**", incident.icon()),
        text: format!("{text}\n{links}").trim().to_owned(),
        footer: Some(cut(&footer, MAX_TITLE)),
        color: color(incident),
        sound: incident.status != Status::Resolved && incident.severity >= sound_from,
    }
}

fn group_message(group: &Group, sound_from: Severity) -> Message {
    let mut text = String::new();
    let mut named = 0;
    for incident in group.listed() {
        let title = one_line(&incident.title);
        let title = match group.url(incident) {
            Some(url) => link(&title, &url),
            None => escape(&cut(&title, MAX_TITLE)),
        };
        let mut line = format!("{} {title}", incident.icon());
        if let Some(service) = &incident.service {
            line += &format!(" · {}", escape(&cut(&one_line(service), MAX_TITLE)));
        }
        if let Some(recurrence) = incident.recurrence() {
            line += &format!(" 🔁 {recurrence}");
        }
        if let Some(still_open) = incident.still_open() {
            line += &format!(" ⏰ {still_open}");
        }
        if incident.status == Status::Open {
            if let Some(who) = &incident.acknowledged_by {
                line += &format!(" ✋ {}", escape(who));
            }
            if incident.silenced.is_some() {
                line += " 🔕";
            }
        }
        // With room to say how many more there are.
        if length(&text) + length(&line) > MAX_DESCRIPTION - 50 {
            break;
        }
        text += &line;
        text.push('\n');
        named += 1;
    }
    let more = group.incidents.len() - named;
    if more > 0 {
        text += &format!("and {more} more");
    }
    let worst = group.incidents.first();
    let over = group.count(Status::Resolved) == group.incidents.len();
    Message {
        nature: group.nature,
        title: format!(
            "{} **{}: {}**",
            worst.map_or("", Incident::icon),
            web::title(group.nature),
            group.state()
        ),
        text: text.trim_end().to_owned(),
        footer: None,
        color: worst.map_or(0, color),
        sound: !over && group.news >= sound_from,
    }
}

fn color(incident: &Incident) -> u32 {
    match (incident.status, incident.severity) {
        (Status::Resolved, _) if incident.quiet().or(incident.continuation()).is_some() => {
            0x57_60_6a
        }
        (Status::Resolved, _) => 0x1a_7f_37,
        (_, Severity::Critical) => 0xcf_22_2e,
        (_, Severity::Warning) => 0xbc_4c_00,
        (_, Severity::Info) => 0x09_69_da,
    }
}

/// As many as fit. The last one is the page of the alert, which matters most.
fn links(links: &[Link], most: usize) -> String {
    const BETWEEN: &str = " · ";
    let mut left = most;
    let mut fit = Vec::new();
    for one in links.iter().rev() {
        let text = link(&one_line(&one.title), &one.url);
        let Some(rest) = left.checked_sub(length(&text) + length(BETWEEN)) else {
            break;
        };
        left = rest;
        fit.push(text);
    }
    fit.reverse();
    fit.join(BETWEEN)
}

/// In the text of a link Discord shows the escapes, and what looks like a mention or
/// an address breaks it. Only a title that has nothing special can be one.
fn link(title: &str, url: &str) -> String {
    let mut address = String::new();
    for c in url.chars() {
        match c {
            '(' => address += "%28",
            ')' => address += "%29",
            '<' => address += "%3C",
            '>' => address += "%3E",
            c if c.is_whitespace() => address += "%20",
            c => address.push(c),
        }
    }
    let title = cut(title, MAX_TITLE);
    if title.contains(SPECIAL) || title.contains("://") {
        format!("{} ([open]({address}))", escape(&title))
    } else {
        format!("[{title}]({address})")
    }
}

/// What comes from the alert is only text. Its addresses stay as they are, or
/// they could not be opened.
fn escape(text: &str) -> String {
    let mut out = String::new();
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        // Titles, quotes and lists.
        let start = line.trim_start();
        if start.starts_with(['#', '>', '-']) {
            out += &line[..line.len() - start.len()];
            out.push('\\');
            escape_words(start, &mut out);
        } else {
            escape_words(line, &mut out);
        }
    }
    out
}

fn escape_words(line: &str, out: &mut String) {
    for word in line.split_inclusive(' ') {
        if word.starts_with("https://") || word.starts_with("http://") {
            *out += word;
            continue;
        }
        for c in word.chars() {
            if SPECIAL.contains(&c) {
                out.push('\\');
            }
            out.push(c);
        }
    }
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// In UTF-16, which is never less than what Discord counts.
fn length(text: &str) -> usize {
    text.encode_utf16().count()
}

fn cut(text: &str, most: usize) -> String {
    if length(text) <= most {
        return text.to_owned();
    }
    let mut left = most - 1;
    let fits = |c: &char| match left.checked_sub(c.len_utf16()) {
        Some(rest) => {
            left = rest;
            true
        }
        None => false,
    };
    let mut kept: String = text.chars().take_while(fits).collect();
    kept.push('…');
    kept
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use wiremock::{
        Mock, MockServer, Request, ResponseTemplate,
        matchers::{method, query_param, query_param_is_missing},
    };

    use super::*;
    use crate::{channels::http_client, store::Sqlite};

    const MAX_CONTENT: usize = 2_000;

    fn incident() -> Incident {
        let at = |second: i64| Timestamp::from_second(1_800_000_000 + second).unwrap();
        let link = |title: &str, url: &str| Link {
            title: title.into(),
            url: url.into(),
        };
        Incident {
            id: 7,
            source: "gatus".into(),
            status: Status::Open,
            nature: Nature::Outage,
            severity: Severity::Critical,
            title: "The shop is *down*".into(),
            summary: "It answered 502".into(),
            service: Some("app-1".into()),
            labels: BTreeMap::new(),
            links: vec![
                link("Logs [1]", "https://logs.example.com/?q=(a b)"),
                link("Alertfold", "https://alerts.example.com/alerts/7"),
            ],
            about: Vec::new(),
            count: 1,
            episode: 1,
            reminder: None,
            recurring_since: at(0),
            returned_as: None,
            first_seen: at(0),
            last_seen: at(60),
            resolved_at: None,
            acknowledged_by: None,
            silenced: None,
        }
    }

    fn resolved() -> Incident {
        let incident = incident();
        Incident {
            status: Status::Resolved,
            resolved_at: Some(incident.last_seen),
            ..incident
        }
    }

    fn group(incidents: Vec<Incident>) -> Group {
        Group {
            id: 1,
            nature: Nature::Outage,
            incidents,
            news: Severity::Critical,
            list: 50,
            page: Some("https://alerts.example.com".into()),
        }
    }

    fn discord(url: &str, threads: BTreeMap<Nature, u64>) -> Discord {
        let config = DiscordConfig {
            webhook_url: format!("{url}/api/webhooks/12/secret-token")
                .as_str()
                .into(),
            threads,
            sound_from: Severity::Critical,
        };
        let store = Arc::new(Sqlite::in_memory().unwrap());
        Discord::new(http_client().unwrap(), &config, store, "team".into()).unwrap()
    }

    fn sent(id: &str, channel: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({"id": id, "channel_id": channel}))
    }

    fn refused(status: u16, code: u64) -> ResponseTemplate {
        let body = json!({"code": code, "message": "because", "retry_after": 2.5});
        ResponseTemplate::new(status).set_body_json(body)
    }

    async fn server(answer: ResponseTemplate) -> (MockServer, Discord) {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(answer)
            .mount(&server)
            .await;
        let discord = discord(&server.uri(), BTreeMap::new());
        (server, discord)
    }

    fn body(request: &Request) -> Value {
        request.body_json().unwrap()
    }

    #[tokio::test]
    async fn a_problem_is_a_message_that_changes() {
        let (server, discord) = server(sent("34", "5")).await;
        let name = discord.send(&incident()).await.unwrap();
        assert_eq!(name, "/34");
        discord.edit(&name, &resolved()).await.unwrap();
        discord.delete(&name).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let calls: Vec<_> = requests
            .iter()
            .map(|r| (r.method.as_str(), r.url.path(), r.url.query().unwrap_or("")))
            .collect();
        let webhook = "/api/webhooks/12/secret-token";
        let message = format!("{webhook}/messages/34");
        assert_eq!(
            calls,
            [
                ("POST", webhook, "wait=true"),
                ("PATCH", &*message, ""),
                ("DELETE", &*message, ""),
            ]
        );
        assert_eq!(
            body(&requests[0]),
            json!({
                "content": "🔴 **The shop is \\*down\\***",
                "embeds": [{
                    "description": "It answered 502\n\
                        Logs \\[1\\] ([open](https://logs.example.com/?q=%28a%20b%29)) · \
                        [Alertfold](https://alerts.example.com/alerts/7)",
                    "color": 0xcf_22_2e,
                    "footer": {"text": "app-1 · gatus"},
                }],
                "allowed_mentions": {"parse": []},
            })
        );
        let text = body(&requests[1])["embeds"][0]["description"].clone();
        assert!(text.as_str().unwrap().starts_with("Resolved after 1m\n"));
    }

    #[tokio::test]
    async fn a_forum_gets_a_post_for_each_nature() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("thread_id"))
            .respond_with(|request: &Request| {
                if body(request)["thread_name"] == "Outages" {
                    sent("77", "77")
                } else {
                    refused(400, FORUM_NEEDS_THREAD)
                }
            })
            .mount(&server)
            .await;
        Mock::given(query_param("thread_id", "77"))
            .respond_with(sent("78", "77"))
            .mount(&server)
            .await;
        let discord = discord(&server.uri(), BTreeMap::new());
        // Not the message that opens the post, which has to stay.
        assert_eq!(discord.send(&incident()).await.unwrap(), "77/78");
        assert_eq!(discord.send(&incident()).await.unwrap(), "77/78");
        discord.edit("77/78", &resolved()).await.unwrap();
        // Only the first one had to find out.
        assert_eq!(server.received_requests().await.unwrap().len(), 5);
    }

    #[tokio::test]
    async fn without_its_thread_it_goes_to_the_channel() {
        let server = MockServer::start().await;
        Mock::given(query_param("thread_id", "9"))
            .respond_with(refused(404, UNKNOWN_CHANNEL))
            .mount(&server)
            .await;
        Mock::given(query_param_is_missing("thread_id"))
            .respond_with(sent("34", "5"))
            .mount(&server)
            .await;
        let discord = discord(&server.uri(), [(Nature::Outage, 9)].into());
        assert_eq!(discord.send(&incident()).await.unwrap(), "/34");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn what_cannot_change_is_sent_again() {
        for code in [UNKNOWN_MESSAGE, UNKNOWN_CHANNEL, ARCHIVED_THREAD] {
            let (_server, discord) = server(refused(400, code)).await;
            let result = discord.edit("9/34", &incident()).await;
            assert_eq!(result, Err(ChannelError::Gone));
        }
        let discord = discord("http://127.0.0.1:1", BTreeMap::new());
        let other = discord.edit("", &incident()).await;
        assert_eq!(other, Err(ChannelError::Gone));
    }

    #[tokio::test]
    async fn waits_only_if_waiting_helps() {
        let (_server, discord) = server(refused(429, 0)).await;
        let wait = ChannelError::Wait(Duration::from_millis(2_500));
        assert_eq!(discord.send(&incident()).await, Err(wait));
        // The rest of the messages do not have to wait for an old one.
        for (status, code) in [(429, TOO_MANY_OLD_EDITS), (404, 10_015)] {
            let (_server, discord) = server(refused(status, code)).await;
            let Err(ChannelError::Failed(why)) = discord.edit("/34", &incident()).await else {
                panic!("{code} is not a failure")
            };
            assert!(why.contains(&status.to_string()) && why.ends_with(": because"));
        }
    }

    #[tokio::test]
    async fn an_error_does_not_say_the_token() {
        let discord = discord("http://127.0.0.1:1", BTreeMap::new());
        let Err(ChannelError::Failed(why)) = discord.send(&incident()).await else {
            panic!("nobody listens there")
        };
        assert!(!why.contains("secret-token"), "{why}");
    }

    #[test]
    fn only_the_address_of_a_webhook_is_taken() {
        let good = "https://discord.com/api/webhooks/12/abc-DEF_3";
        for more in ["", "/", "?wait=true", " "] {
            let (url, id) = address(&format!("{good}{more}")).unwrap();
            assert_eq!((url.as_str(), id.as_str()), (good, "12"));
        }
        for wrong in [
            "",
            "discord.com/api/webhooks/12/abc",
            "https://discord.com/api/webhooks/12",
            "https://discord.com/api/webhooks/12/abc/slack",
            "https://discord.com/channels/12/34",
            "ftp://discord.com/api/webhooks/12/abc",
        ] {
            assert!(address(wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn what_comes_from_the_alert_is_only_text() {
        for (text, expected) in [
            (
                "a_b **c** `d` ||e||",
                "a\\_b \\*\\*c\\*\\* \\`d\\` \\|\\|e\\|\\|",
            ),
            ("[x](https://a.example)", "\\[x\\](https://a.example)"),
            ("<@1> <#2>", "\\<\\@1> \\<#2>"),
            ("@everyone", "\\@everyone"),
            ("# big\n  - one\n> two", "\\# big\n  \\- one\n\\> two"),
            (
                "see https://a.example/b_c_d ok_",
                "see https://a.example/b_c_d ok\\_",
            ),
        ] {
            assert_eq!(escape(text), expected);
        }
    }

    #[test]
    fn only_a_title_with_nothing_special_is_a_link() {
        for (title, expected) in [
            ("The API is down", "[The API is down](https://a.example)"),
            (
                "node_exporter",
                "node\\_exporter ([open](https://a.example))",
            ),
            ("a [ b", "a \\[ b ([open](https://a.example))"),
            ("@everyone", "\\@everyone ([open](https://a.example))"),
            (
                "https://b.example is down",
                "https://b.example is down ([open](https://a.example))",
            ),
        ] {
            assert_eq!(link(title, "https://a.example"), expected);
        }
    }

    #[test]
    fn everything_fits() {
        let mut long = incident();
        long.title = "*".repeat(300);
        long.summary = "🔥*".repeat(4_000);
        long.service = Some("🔥".repeat(300));
        long.acknowledged_by = Some("*".repeat(64));
        long.links = vec![long.links[0].clone(); 9];
        for link in &mut long.links {
            link.url = format!("https://a.example/{}", "(".repeat(1_900));
        }
        long.links.extend(incident().links.pop());
        let one = message(&long, Severity::Info);
        assert!(length(&one.title) <= MAX_CONTENT);
        assert!(length(&one.text) <= MAX_DESCRIPTION);
        assert!(one.text.ends_with("(https://alerts.example.com/alerts/7)"));

        let many = group_message(&group(vec![long; 50]), Severity::Info);
        assert!(length(&many.text) <= MAX_DESCRIPTION);
        assert!(many.text.ends_with(" more"), "{}", many.text);
    }

    #[test]
    fn several_share_a_message() {
        let mut mine = incident();
        mine.acknowledged_by = Some("Mira".into());
        let message = group_message(&group(vec![mine, resolved()]), Severity::Critical);
        assert_eq!(message.title, "🔴 **Outages: 1 open, 1 resolved**");
        let link = "The shop is \\*down\\* ([open](https://alerts.example.com/alerts/7)) · app-1";
        assert_eq!(message.text, format!("🔴 {link} ✋ Mira\n✅ {link}"));
        assert!(message.sound);
    }

    #[test]
    fn only_what_matters_has_a_sound() {
        let warning = Incident {
            severity: Severity::Warning,
            ..incident()
        };
        assert!(message(&incident(), Severity::Critical).sound);
        assert!(!message(&warning, Severity::Critical).sound);
        assert!(message(&warning, Severity::Warning).sound);
        assert!(!message(&resolved(), Severity::Info).sound);
        assert!(!group_message(&group(vec![resolved()]), Severity::Info).sound);
    }
}
