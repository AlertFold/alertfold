//! A Discord channel, through one of its webhooks: nobody has to create a bot.
//! For the same reason it has no buttons, which only a bot can have.
//!
//! In a forum there is a post per nature, which is created when it is needed.
//! In other channels a webhook cannot create threads, only write in one.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use alertfold_sdk::{Nature, Severity};
use async_trait::async_trait;
use reqwest::{
    Method, StatusCode, Url,
    header::{RETRY_AFTER, USER_AGENT},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use super::{
    Channel, ChannelError, Given,
    markup::{Node, Rules, WEB, plain},
    recipients::{Recipients, of_each},
    standard,
    template::{Dialect, Drawn, Format, Templates, Told, Wrong, one_line},
};
use crate::{
    incident::{Group, Incident, Status},
    settings::{DiscordConfig, own},
    store::{Store, StoreError},
    web,
};

const AGENT: &str = concat!("alertfold/", env!("CARGO_PKG_VERSION"));
const MAX_DESCRIPTION: usize = 4_096;
/// Discord takes 2,000, and a test says that it is one.
const MAX_CONTENT: usize = 1_980;
const MAX_FOOTER: usize = 2_048;
/// Before what has to be escaped, which can be twice as long.
const MAX_TITLE: usize = 300;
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
/// Something in the message is not as it should be.
const INVALID_FORM: u64 = 50_035;
const EMPTY_MESSAGE: u64 = 50_006;

pub static DIALECT: Dialect = Dialect {
    rules: Rules {
        name: "Discord",
        tags: &[
            "b",
            "i",
            "u",
            "s",
            "code",
            "pre",
            "blockquote",
            "tg-spoiler",
            "a",
            "footer",
        ],
        also: |_| false,
        addresses: WEB,
    },
    key: "template",
    table: "discord",
    format: Format::Message,
    titled: true,
    standard: standard::DISCORD,
    standard_group: standard::LINKED_GROUP,
    summary: 1_200,
    check: |drawn| {
        let parts = Parts::new(drawn)?;
        for (length, most) in [
            (length(&parts.title), MAX_CONTENT),
            (length(&parts.text), MAX_DESCRIPTION),
            (length(&parts.footer), MAX_FOOTER),
        ] {
            if length > most {
                return Err(Wrong::too_long(length, most, "Discord"));
            }
        }
        Ok(())
    },
};

pub struct Discord {
    http: reqwest::Client,
    /// With its token: it never goes in an error.
    webhook: Url,
    /// The number of the webhook, which is no secret.
    id: String,
    threads: BTreeMap<Nature, u64>,
    sound_from: Severity,
    templates: Templates,
    store: Arc<dyn Store>,
    destination: String,
}

struct Message {
    nature: Nature,
    told: Told,
    color: u32,
    sound: bool,
}

/// The places of a message, in Markdown.
#[derive(Default)]
struct Parts {
    /// What a notification shows.
    title: String,
    text: String,
    /// It has no format.
    footer: String,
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
            templates: Templates::new(&DIALECT, &destination, own!(config)),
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

    /// The same with a message, or with the standard one if Discord does not take it.
    async fn say(
        &self,
        method: Method,
        name: Option<&str>,
        query: &[(&str, &str)],
        message: &Message,
    ) -> Result<reqwest::Response, Refusal> {
        let body = message.body(&message.told.message, name.is_none());
        let said = self.call(method.clone(), name, query, Some(&body)).await;
        match said {
            Err(Refusal::Said(code @ (INVALID_FORM | EMPTY_MESSAGE), why)) => {
                match self.templates.refused(&message.told, &why) {
                    Some(standard) => {
                        let body = message.body(standard, name.is_none());
                        self.call(method, name, query, Some(&body)).await
                    }
                    None => Err(Refusal::Said(code, why)),
                }
            }
            result => result,
        }
    }

    /// Sends it to its thread, if it has one. An alert in the wrong place is better
    /// than none.
    async fn deliver(&self, message: &Message) -> Result<String, ChannelError> {
        let nature = message.nature;
        let key = format!("thread:{}:{nature}", self.id);
        let kept = self.store.channel_state(&self.destination, &key).await?;
        let own = self.threads.get(&nature).map(u64::to_string);
        for thread in [own, kept].into_iter().flatten() {
            match self.post(message, Some(&thread)).await {
                Err(Refusal::Said(UNKNOWN_CHANNEL, why)) => {
                    warn!(destination = self.destination, %nature, thread, "{why}");
                }
                result => return Ok(name(Some(&thread), &result?.id)),
            }
        }
        match self.post(message, None).await {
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
                let first = self.call(Method::POST, None, WAIT, Some(&first)).await?;
                let thread = sent(first).await?.channel_id;
                let kept = Some(thread.clone());
                self.store
                    .set_channel_state(&self.destination, &key, kept)
                    .await?;
                let sent = self.post(message, Some(&thread)).await?;
                Ok(name(Some(&thread), &sent.id))
            }
            result => Ok(name(None, &result?.id)),
        }
    }

    async fn post(&self, message: &Message, thread: Option<&str>) -> Result<Sent, Refusal> {
        let mut query = WAIT.to_vec();
        query.extend(thread.map(|thread| ("thread_id", thread)));
        sent(self.say(Method::POST, None, &query, message).await?).await
    }

    async fn change(
        &self,
        method: Method,
        name: &str,
        message: Option<&Message>,
    ) -> Result<(), ChannelError> {
        let (thread, id) = name.split_once('/').ok_or(ChannelError::Gone)?;
        let query = [("thread_id", thread)];
        let query = if thread.is_empty() {
            [].as_slice()
        } else {
            &query
        };
        let result = match message {
            Some(message) => self.say(method, Some(id), query, message).await,
            None => self.call(method, Some(id), query, None).await,
        };
        match result {
            Ok(_) => Ok(()),
            // A new message takes a thread out of the archive, and a change does not.
            Err(Refusal::Said(UNKNOWN_CHANNEL | UNKNOWN_MESSAGE | ARCHIVED_THREAD, _)) => {
                Err(ChannelError::Gone)
            }
            Err(other) => Err(other.into()),
        }
    }

    fn message(&self, incident: &Incident) -> Message {
        Message {
            nature: incident.nature,
            told: self.templates.message(incident),
            color: incident.color(),
            sound: incident.status != Status::Resolved && incident.severity >= self.sound_from,
        }
    }

    fn group_message(&self, group: &Group) -> Message {
        let over = group.count(Status::Resolved) == group.incidents.len();
        Message {
            nature: group.nature,
            told: self.templates.group_message(group),
            color: group.incidents.first().map_or(0, Incident::color),
            sound: !over && group.news >= self.sound_from,
        }
    }
}

#[async_trait]
impl Channel for Discord {
    fn can_edit(&self) -> bool {
        true
    }

    async fn recipients(&self) -> Result<Recipients, StoreError> {
        Ok(of_each(|_| vec![format!("discord {}", self.id)]))
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        self.deliver(&self.message(incident)).await
    }

    async fn edit(&self, name: &str, incident: &Incident) -> Result<(), ChannelError> {
        let message = self.message(incident);
        self.change(Method::PATCH, name, Some(&message)).await
    }

    async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
        self.deliver(&self.group_message(group)).await
    }

    async fn edit_group(&self, name: &str, group: &Group) -> Result<(), ChannelError> {
        let message = self.group_message(group);
        self.change(Method::PATCH, name, Some(&message)).await
    }

    async fn delete(&self, name: &str) -> Result<(), ChannelError> {
        self.change(Method::DELETE, name, None).await
    }

    fn templates(&self) -> Option<&Templates> {
        Some(&self.templates)
    }

    async fn send_test(&self, incident: &Incident, given: Given<'_>) -> Result<(), ChannelError> {
        let drawn = self.templates.preview(incident, given.template);
        let mut drawn = drawn.map_err(ChannelError::Failed)?;
        drawn.title_nodes.insert(0, Node::Text("🧪 Test: ".into()));
        let message = Message {
            told: Told::only(drawn),
            ..self.message(incident)
        };
        self.deliver(&message).await.map(|_| ())
    }
}

impl Message {
    /// `new` is if it is not to change another one.
    fn body(&self, drawn: &Drawn, new: bool) -> Value {
        // It was already read once, to know if it fits.
        let parts = Parts::new(drawn).unwrap_or_default();
        let mut embed = json!({"description": parts.text, "color": self.color});
        if !parts.footer.is_empty() {
            embed["footer"] = json!({"text": parts.footer});
        }
        // Discord does not take one with nothing in it.
        let empty = parts.text.is_empty() && parts.footer.is_empty();
        let mut body = json!({
            "content": parts.title,
            "embeds": if empty { json!([]) } else { json!([embed]) },
            // No alert can call everybody.
            "allowed_mentions": {"parse": []},
        });
        if new && !self.sound {
            body["flags"] = SILENT.into();
        }
        body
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

impl Parts {
    fn new(drawn: &Drawn) -> Result<Self, String> {
        let is_footer = |node: &Node| matches!(node, Node::Tag { name, .. } if name == "footer");
        let (text, footer) = match drawn.text_nodes.split_last() {
            Some((last, others)) if is_footer(last) => (others, plain(inside_of(last))),
            _ => (drawn.text_nodes.as_slice(), String::new()),
        };
        if drawn.title_nodes.iter().chain(text).any(has_footer) {
            return Err("<footer> can only be once, at the end and outside other tags".to_owned());
        }
        Ok(Self {
            title: markdown(&drawn.title_nodes),
            text: markdown(text).trim().to_owned(),
            footer: footer.trim().to_owned(),
        })
    }
}

fn inside_of(node: &Node) -> &[Node] {
    match node {
        Node::Text(_) => &[],
        Node::Tag { inside, .. } => inside,
    }
}

fn has_footer(node: &Node) -> bool {
    match node {
        Node::Text(_) => false,
        Node::Tag { name, inside, .. } => name == "footer" || inside.iter().any(has_footer),
    }
}

/// Without `wait` it does not say which message it is, or if it was kept.
const WAIT: &[(&str, &str)] = &[("wait", "true")];

async fn sent(answer: reqwest::Response) -> Result<Sent, Refusal> {
    answer.json().await.map_err(|_| {
        ChannelError::Failed("Discord did not say which message it sent".to_owned()).into()
    })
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

fn markdown(nodes: &[Node]) -> String {
    let mut out = String::new();
    // A quote or a block of code goes until the end of its line.
    let mut full = false;
    for node in nodes {
        if std::mem::take(&mut full) && !plain(std::slice::from_ref(node)).starts_with('\n') {
            out.push('\n');
        }
        match node {
            Node::Text(text) => out += &escape(text),
            Node::Tag { name, url, inside } => match (name.as_str(), url) {
                ("b", _) => around("**", &markdown(inside), &mut out),
                ("i", _) => around("*", &markdown(inside), &mut out),
                ("u", _) => around("__", &markdown(inside), &mut out),
                ("s", _) => around("~~", &markdown(inside), &mut out),
                ("tg-spoiler", _) => around("||", &markdown(inside), &mut out),
                ("code", _) => around("`", &code(inside), &mut out),
                ("pre", _) => {
                    start_line(&mut out);
                    out += &format!("```\n{}\n```", code(inside).trim_matches('\n'));
                    full = true;
                }
                ("blockquote", _) => {
                    start_line(&mut out);
                    let inside = markdown(inside);
                    let lines = inside.trim_matches('\n').lines();
                    let lines: Vec<_> = lines.map(|line| format!("> {line}")).collect();
                    out += &lines.join("\n");
                    full = true;
                }
                ("a", Some(url)) => out += &link(&one_line(&plain(inside)), url),
                _ => out += &markdown(inside),
            },
        }
    }
    out
}

/// Discord does not see marks next to a space, or without anything inside.
fn around(marks: &str, inside: &str, out: &mut String) {
    let text = inside.trim();
    if text.is_empty() {
        *out += inside;
        return;
    }
    let before = &inside[..inside.len() - inside.trim_start().len()];
    let after = &inside[inside.trim_end().len()..];
    *out += &format!("{before}{marks}{text}{marks}{after}");
}

/// There nothing is a mark, except what ends it.
fn code(nodes: &[Node]) -> String {
    plain(nodes).replace('`', "ˋ")
}

fn start_line(out: &mut String) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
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
        matchers::{body_partial_json, method, query_param, query_param_is_missing},
    };

    use super::*;
    use crate::{channels::http_client, store::Sqlite};
    use alertfold_sdk::Link;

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

    fn message(incident: &Incident, sound_from: Severity) -> (Parts, bool) {
        let message = with("http://a", BTreeMap::new(), sound_from, None).message(incident);
        (Parts::new(&message.told.message).unwrap(), message.sound)
    }

    fn group_message(group: &Group, sound_from: Severity) -> (Parts, bool) {
        let message = with("http://a", BTreeMap::new(), sound_from, None).group_message(group);
        (Parts::new(&message.told.message).unwrap(), message.sound)
    }

    fn discord(url: &str, threads: BTreeMap<Nature, u64>) -> Discord {
        with(url, threads, Severity::Critical, None)
    }

    fn with(
        url: &str,
        threads: BTreeMap<Nature, u64>,
        sound_from: Severity,
        template: Option<&str>,
    ) -> Discord {
        let config = DiscordConfig {
            webhook_url: format!("{url}/api/webhooks/12/secret-token")
                .as_str()
                .into(),
            threads,
            sound_from,
            template: template.map(|source| source.to_owned().try_into().unwrap()),
            templates: BTreeMap::new(),
            group_template: None,
            group_templates: BTreeMap::new(),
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
        let (one, _) = message(&long, Severity::Info);
        assert!(length(&one.title) <= MAX_CONTENT);
        assert!(length(&one.text) <= MAX_DESCRIPTION);
        assert!(one.text.ends_with("(https://alerts.example.com/alerts/7)"));

        let (many, _) = group_message(&group(vec![long; 50]), Severity::Info);
        assert!(length(&many.text) <= MAX_DESCRIPTION);
        assert!(many.text.ends_with(" more"), "{}", many.text);
    }

    #[test]
    fn several_share_a_message() {
        let mut mine = incident();
        mine.acknowledged_by = Some("Mira".into());
        let (message, sound) = group_message(&group(vec![mine, resolved()]), Severity::Critical);
        assert_eq!(message.title, "🔴 **Outages: 1 open, 1 resolved**");
        let link = "The shop is \\*down\\* ([open](https://alerts.example.com/alerts/7)) · app-1";
        assert_eq!(message.text, format!("🔴 {link} ✋ Mira\n✅ {link}"));
        assert!(sound);
    }

    #[test]
    fn only_what_matters_has_a_sound() {
        let warning = Incident {
            severity: Severity::Warning,
            ..incident()
        };
        assert!(message(&incident(), Severity::Critical).1);
        assert!(!message(&warning, Severity::Critical).1);
        assert!(message(&warning, Severity::Warning).1);
        assert!(!message(&resolved(), Severity::Info).1);
        assert!(!group_message(&group(vec![resolved()]), Severity::Info).1);
    }

    #[test]
    fn a_template_becomes_markdown() {
        for (source, title, text, footer) in [
            (
                "<b>{{ title }}</b>\n**{{ service }}** <i> a </i><u>b</u><s>c</s><b></b>",
                "**The shop is \\*down\\***",
                "\\*\\*app-1\\*\\*  *a* __b__~~c~~",
                "",
            ),
            (
                "x\n<blockquote>a\nb</blockquote>\nc<pre>`d*`</pre>e<code>f_`</code>",
                "x",
                "> a\n> b\nc\n```\nˋd*ˋ\n```\ne`f_ˋ`",
                "",
            ),
            (
                "x\n<tg-spoiler>{{ count }}</tg-spoiler> <a href=\"https://a/(b)\">c</a>\n\
                 <footer>{{ source }} *</footer>",
                "x",
                "||1|| [c](https://a/%28b%29)",
                "gatus *",
            ),
            ("only {{ count }}", "only 1", "", ""),
        ] {
            let discord = with("http://a", BTreeMap::new(), Severity::Info, Some(source));
            assert_eq!(discord.problem(), None);
            let message = discord.message(&incident());
            let parts = Parts::new(&message.told.message).unwrap();
            assert_eq!(
                (&*parts.title, &*parts.text, &*parts.footer),
                (title, text, footer)
            );
        }
        let discord = discord("http://a", BTreeMap::new());
        let mut message = discord.message(&incident());
        message.sound = false;
        let drawn = discord
            .templates
            .preview(&incident(), Some("only"))
            .unwrap();
        assert_eq!(message.body(&drawn, false)["embeds"], json!([]));
        assert_eq!(message.body(&drawn, false)["flags"], Value::Null);
        assert_eq!(message.body(&drawn, true)["flags"], SILENT);
    }

    #[tokio::test]
    async fn a_template_that_discord_refuses_does_not_lose_the_alert() {
        let server = MockServer::start().await;
        Mock::given(body_partial_json(json!({"content": "mine"})))
            .respond_with(refused(400, INVALID_FORM))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(sent("34", "5"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(sent("34", "5"))
            .expect(1)
            .mount(&server)
            .await;
        let source = Some("mine\ntext");
        let discord = with(&server.uri(), BTreeMap::new(), Severity::Info, source);
        assert_eq!(discord.send(&incident()).await.unwrap(), "/34");
        discord.edit("/34", &incident()).await.unwrap();
        let problem = discord.problem().unwrap();
        assert!(problem.contains("template for outage: Discord answered 400"));
    }
}
