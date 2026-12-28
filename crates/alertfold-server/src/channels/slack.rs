//! A channel of Slack, with the token of an app of the workspace.
//!
//! Messages are pieces that say if they are text or a link, and not text with
//! marks: what comes from an alert cannot give format or mention anybody.

use std::{collections::BTreeMap, time::Duration};

use alertfold_sdk::{Link, Nature};
use async_trait::async_trait;
use reqwest::{StatusCode, header::RETRY_AFTER};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use super::{Channel, ChannelError};
use crate::{
    incident::{Group, Incident, Status},
    settings::{Secret, SlackConfig},
    web,
};

/// What Slack recommends. A longer one may arrive as several.
const MAX_TEXT: usize = 4_000;
/// It does not say how much a block takes, so it is less than that.
const MAX_MESSAGE: usize = 3_500;
const MAX_SUMMARY: usize = 2_000;
const MAX_LINE: usize = 300;
const LONGEST_WAIT: u64 = 15 * 60;

pub struct Slack {
    http: reqwest::Client,
    api_url: String,
    token: Secret,
    channel: String,
    channels: BTreeMap<Nature, String>,
}

#[derive(Default)]
struct Message(Vec<Piece>);

struct Piece {
    text: String,
    bold: bool,
    url: Option<String>,
}

enum Refusal {
    /// Its name for what is wrong, such as `not_in_channel`.
    Said(String),
    Channel(ChannelError),
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Answer {
    ok: bool,
    error: String,
    channel: String,
    ts: String,
}

impl Slack {
    pub fn new(http: reqwest::Client, config: &SlackConfig) -> Result<Self, String> {
        if !config.token.expose().starts_with("xoxb-") {
            return Err("`token` is not the one of a bot, which starts with xoxb-".to_owned());
        }
        Ok(Self {
            http,
            api_url: config.api_url.trim_end_matches('/').to_owned(),
            token: config.token.clone(),
            channel: config.channel.clone(),
            channels: config.channels.clone(),
        })
    }

    async fn call(&self, method: &str, body: &Value) -> Result<Answer, Refusal> {
        let request = self
            .http
            .post(format!("{}/{method}", self.api_url))
            .bearer_auth(self.token.expose())
            .json(body);
        let response = request.send().await.map_err(ChannelError::from)?;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            let wait = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|seconds| seconds.to_str().ok()?.parse::<u64>().ok());
            let wait = wait.unwrap_or(1).clamp(1, LONGEST_WAIT);
            return Err(ChannelError::Wait(Duration::from_secs(wait)).into());
        }
        // What it refuses comes with a 200.
        let answer: Answer = response.json().await.map_err(|_| {
            ChannelError::Failed(format!("Slack answered {status} and no valid JSON"))
        })?;
        if answer.ok {
            Ok(answer)
        } else {
            Err(Refusal::Said(answer.error))
        }
    }

    /// An alert in the wrong place is better than none.
    async fn deliver(&self, nature: Nature, message: &Message) -> Result<String, ChannelError> {
        if let Some(own) = self.channels.get(&nature) {
            match self.post(own, message).await {
                Err(Refusal::Said(why)) if is_about_the_channel(&why) => {
                    let why = explain(&why);
                    warn!(%nature, channel = own, "goes to the other channel: {why}");
                }
                result => return Ok(result?),
            }
        }
        Ok(self.post(&self.channel, message).await?)
    }

    async fn post(&self, channel: &str, message: &Message) -> Result<String, Refusal> {
        let mut body = message.body(channel);
        // Or each link would show what is in it.
        body["unfurl_links"] = false.into();
        body["unfurl_media"] = false.into();
        let sent = self.call("chat.postMessage", &body).await?;
        if sent.channel.is_empty() || sent.ts.is_empty() {
            let why = "Slack did not say which message it sent".to_owned();
            return Err(ChannelError::Failed(why).into());
        }
        // The number of the channel: to change it, its name is of no use.
        Ok(format!("{}/{}", sent.channel, sent.ts))
    }

    async fn change(&self, name: &str, message: &Message) -> Result<(), ChannelError> {
        let (channel, ts) = name.split_once('/').ok_or(ChannelError::Gone)?;
        let mut body = message.body(channel);
        body["ts"] = ts.into();
        match self.call("chat.update", &body).await {
            Err(Refusal::Said(why)) if is_gone(&why) => Err(ChannelError::Gone),
            result => Ok(result.map(|_| ())?),
        }
    }
}

#[async_trait]
impl Channel for Slack {
    fn can_edit(&self) -> bool {
        true
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        self.deliver(incident.nature, &message(incident)).await
    }

    async fn edit(&self, name: &str, incident: &Incident) -> Result<(), ChannelError> {
        self.change(name, &message(incident)).await
    }

    async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
        self.deliver(group.nature, &group_message(group)).await
    }

    async fn edit_group(&self, name: &str, group: &Group) -> Result<(), ChannelError> {
        self.change(name, &group_message(group)).await
    }

    async fn delete(&self, name: &str) -> Result<(), ChannelError> {
        let (channel, ts) = name.split_once('/').ok_or(ChannelError::Gone)?;
        let body = json!({"channel": channel, "ts": ts});
        match self.call("chat.delete", &body).await {
            Err(Refusal::Said(why)) if is_gone(&why) => Err(ChannelError::Gone),
            result => Ok(result.map(|_| ())?),
        }
    }

    fn preview(&self, incident: &Incident, _: Option<&str>) -> Result<String, String> {
        Ok(message(incident).plain())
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
            Refusal::Said(why) => Self::Failed(explain(&why)),
            Refusal::Channel(error) => error,
        }
    }
}

fn is_about_the_channel(why: &str) -> bool {
    ["channel_not_found", "not_in_channel", "is_archived"].contains(&why)
}

/// The message is not there, or it cannot change any more.
fn is_gone(why: &str) -> bool {
    is_about_the_channel(why)
        || [
            "message_not_found",
            "cant_update_message",
            "cant_delete_message",
            "edit_window_closed",
        ]
        .contains(&why)
}

fn explain(why: &str) -> String {
    let what_to_do = match why {
        "not_in_channel" => ": invite the app to the channel",
        "channel_not_found" => {
            ": there is no such channel, or it is private and the app is not in it"
        }
        "is_archived" => ": the channel is archived",
        "missing_scope" => ": the app needs the permission chat:write",
        "invalid_auth" | "account_inactive" | "token_revoked" => ": the token is no longer good",
        _ => "",
    };
    let why = if why.is_empty() { "nothing" } else { why };
    format!("Slack said {why}{what_to_do}")
}

impl Message {
    fn text(&mut self, text: impl Into<String>) {
        self.add(text.into(), false, None);
    }

    fn bold(&mut self, text: impl Into<String>) {
        self.add(text.into(), true, None);
    }

    fn link(&mut self, title: &str, url: &str) {
        self.add(cut(title, MAX_LINE), false, Some(url.to_owned()));
    }

    /// Slack refuses pieces without text.
    fn add(&mut self, text: String, bold: bool, url: Option<String>) {
        if !text.is_empty() {
            self.0.push(Piece { text, bold, url });
        }
    }

    /// Without the addresses of the links.
    fn length(&self) -> usize {
        self.0.iter().map(|piece| piece.text.chars().count()).sum()
    }

    fn plain(&self) -> String {
        self.0.iter().map(|piece| piece.text.as_str()).collect()
    }

    fn body(&self, channel: &str) -> Value {
        let element = |piece: &Piece| {
            let mut element = match &piece.url {
                Some(url) => json!({"type": "link", "url": url, "text": piece.text}),
                None => json!({"type": "text", "text": piece.text}),
            };
            if piece.bold {
                element["style"] = json!({"bold": true});
            }
            element
        };
        let elements: Vec<Value> = self.0.iter().map(element).collect();
        json!({
            "channel": channel,
            // For notifications, and for who has the screen read aloud.
            "text": escape(&self.plain()),
            "blocks": [{
                "type": "rich_text",
                "elements": [{"type": "rich_text_section", "elements": elements}],
            }],
        })
    }
}

fn message(incident: &Incident) -> Message {
    let mut message = Message::default();
    message.text(format!("{} ", incident.icon()));
    message.bold(cut(&incident.title, MAX_LINE));
    if let Some(continuation) = incident.continuation() {
        message.text(format!("\n{continuation}"));
    }
    if let Some(quiet) = incident.quiet() {
        message.text(format!("\nClosed: no news of it for {quiet}"));
    }
    if let Some(duration) = incident.duration() {
        message.text(format!("\nResolved after {duration}"));
    }
    if let Some(recurrence) = incident.recurrence() {
        message.text(format!("\n🔁 {recurrence}"));
    }
    if let Some(still_open) = incident.still_open() {
        message.text(format!("\n⏰ {still_open}"));
    }
    if !incident.summary.is_empty() {
        message.text(format!("\n{}", cut(&incident.summary, MAX_SUMMARY)));
    }
    message.text(match &incident.service {
        Some(service) => format!("\n{} · {}", cut(service, MAX_LINE), incident.source),
        None => format!("\n{}", incident.source),
    });
    if incident.status == Status::Open {
        if let Some(who) = &incident.acknowledged_by {
            message.text(format!("\n✋ {who} is on it"));
        }
        if let Some(silence) = &incident.silenced {
            message.text(format!("\n🔕 {silence}"));
        }
    }
    // The last one is the page of the alert, which matters most.
    let mut left = MAX_MESSAGE.saturating_sub(message.length());
    let fits = |link: &&Link| {
        let length = link.title.chars().count().min(MAX_LINE) + 3;
        let fits = length <= left;
        left = left.saturating_sub(length);
        fits
    };
    let mut links: Vec<&Link> = incident.links.iter().rev().take_while(fits).collect();
    links.reverse();
    for (index, link) in links.into_iter().enumerate() {
        message.text(if index == 0 { "\n" } else { " · " });
        message.link(&link.title, &link.url);
    }
    message
}

fn group_message(group: &Group) -> Message {
    let mut message = Message::default();
    let icon = group.incidents.first().map_or("", Incident::icon);
    message.text(format!("{icon} "));
    message.bold(format!("{}: {}", web::title(group.nature), group.state()));
    let mut named = 0;
    for incident in group.listed() {
        let mut line = Message::default();
        line.text(format!("\n{} ", incident.icon()));
        match group.url(incident) {
            Some(url) => line.link(&incident.title, &url),
            None => line.text(cut(&incident.title, MAX_LINE)),
        }
        if let Some(service) = &incident.service {
            line.text(format!(" · {}", cut(service, MAX_LINE)));
        }
        if let Some(recurrence) = incident.recurrence() {
            line.text(format!(" 🔁 {recurrence}"));
        }
        if let Some(still_open) = incident.still_open() {
            line.text(format!(" ⏰ {still_open}"));
        }
        if incident.status == Status::Open {
            if let Some(who) = &incident.acknowledged_by {
                line.text(format!(" ✋ {who}"));
            }
            if incident.silenced.is_some() {
                line.text(" 🔕");
            }
        }
        // With room to say how many more there are.
        if message.length() + line.length() > MAX_MESSAGE - 50 {
            break;
        }
        message.0.append(&mut line.0);
        named += 1;
    }
    let more = group.incidents.len() - named;
    if more > 0 {
        message.text(format!("\nand {more} more"));
    }
    message
}

/// For the text that does have marks. What it adds counts too.
fn escape(text: &str) -> String {
    let mut out = String::new();
    let mut left = MAX_TEXT;
    for c in text.chars() {
        let mut buffer = [0; 4];
        let written = match c {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            c => c.encode_utf8(&mut buffer),
        };
        let Some(rest) = left.checked_sub(written.chars().count()) else {
            break;
        };
        left = rest;
        out += written;
    }
    out
}

fn cut(text: &str, most: usize) -> String {
    match text.char_indices().nth(most) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::Severity;
    use jiff::Timestamp;
    use wiremock::{
        Mock, MockServer, Request, ResponseTemplate,
        matchers::{any, body_partial_json},
    };

    use super::*;
    use crate::channels::http_client;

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
            title: "The shop is <!channel> *down*".into(),
            summary: "It answered 502".into(),
            service: Some("app-1".into()),
            labels: BTreeMap::new(),
            links: vec![
                link("Logs", "https://logs.example.com/?a=1&b=2"),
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

    fn slack(url: &str, token: &str) -> Result<Slack, String> {
        let config = SlackConfig {
            token: token.into(),
            channel: "#alerts".into(),
            channels: [(Nature::Security, "C0SEC".into())].into(),
            api_url: format!("{url}/api/"),
        };
        Slack::new(http_client().unwrap(), &config)
    }

    fn ok() -> ResponseTemplate {
        let body = json!({"ok": true, "channel": "C0OPS", "ts": "17.0001"});
        ResponseTemplate::new(200).set_body_json(body)
    }

    fn refused(why: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({"ok": false, "error": why}))
    }

    async fn server(answer: ResponseTemplate) -> (MockServer, Slack) {
        let server = MockServer::start().await;
        Mock::given(any()).respond_with(answer).mount(&server).await;
        let slack = slack(&server.uri(), "xoxb-secret").unwrap();
        (server, slack)
    }

    fn body(request: &Request) -> Value {
        request.body_json().unwrap()
    }

    #[tokio::test]
    async fn a_problem_is_a_message_that_changes() {
        let (server, slack) = server(ok()).await;
        let name = slack.send(&incident()).await.unwrap();
        assert_eq!(name, "C0OPS/17.0001");
        slack.edit(&name, &resolved()).await.unwrap();
        slack.delete(&name).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let paths: Vec<_> = requests.iter().map(|r| r.url.path()).collect();
        assert_eq!(
            paths,
            [
                "/api/chat.postMessage",
                "/api/chat.update",
                "/api/chat.delete"
            ]
        );
        assert_eq!(requests[0].headers["authorization"], "Bearer xoxb-secret");
        let text = |text: &str| json!({"type": "text", "text": text});
        assert_eq!(
            body(&requests[0]),
            json!({
                "channel": "#alerts",
                "text": "🔴 The shop is &lt;!channel&gt; *down*\nIt answered 502\n\
                         app-1 · gatus\nLogs · Alertfold",
                "unfurl_links": false,
                "unfurl_media": false,
                "blocks": [{"type": "rich_text", "elements": [{
                    "type": "rich_text_section",
                    "elements": [
                        text("🔴 "),
                        {"type": "text", "text": "The shop is <!channel> *down*",
                         "style": {"bold": true}},
                        text("\nIt answered 502"),
                        text("\napp-1 · gatus"),
                        text("\n"),
                        {"type": "link", "text": "Logs",
                         "url": "https://logs.example.com/?a=1&b=2"},
                        text(" · "),
                        {"type": "link", "text": "Alertfold",
                         "url": "https://alerts.example.com/alerts/7"},
                    ],
                }]}],
            })
        );
        let changed = body(&requests[1]);
        assert_eq!(
            (&changed["channel"], &changed["ts"]),
            (&json!("C0OPS"), &json!("17.0001"))
        );
        assert!(
            changed["text"]
                .as_str()
                .unwrap()
                .contains("Resolved after 1m")
        );
    }

    #[tokio::test]
    async fn without_the_channel_of_its_nature_it_goes_to_the_other() {
        let server = MockServer::start().await;
        Mock::given(body_partial_json(json!({"channel": "C0SEC"})))
            .respond_with(refused("not_in_channel"))
            .mount(&server)
            .await;
        Mock::given(body_partial_json(json!({"channel": "#alerts"})))
            .respond_with(ok())
            .mount(&server)
            .await;
        let slack = slack(&server.uri(), "xoxb-secret").unwrap();
        let mut incident = incident();
        incident.nature = Nature::Security;
        assert_eq!(slack.send(&incident).await.unwrap(), "C0OPS/17.0001");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn what_cannot_change_is_sent_again() {
        for why in ["message_not_found", "edit_window_closed", "is_archived"] {
            let (_server, slack) = server(refused(why)).await;
            let result = slack.edit("C0OPS/17.0001", &incident()).await;
            assert_eq!(result, Err(ChannelError::Gone), "{why}");
        }
        let slack = slack("http://127.0.0.1:1", "xoxb-secret").unwrap();
        assert_eq!(slack.edit("", &incident()).await, Err(ChannelError::Gone));
    }

    #[tokio::test]
    async fn says_what_to_do_and_waits_when_asked() {
        let (_server, slack) = server(refused("not_in_channel")).await;
        let failed = slack.send(&incident()).await;
        let why = "Slack said not_in_channel: invite the app to the channel";
        assert_eq!(failed, Err(ChannelError::Failed(why.into())));

        let busy = ResponseTemplate::new(429).insert_header("retry-after", "30");
        let (_server, slack) = server(busy).await;
        let wait = ChannelError::Wait(Duration::from_secs(30));
        assert_eq!(slack.send(&incident()).await, Err(wait));
    }

    #[test]
    fn only_the_token_of_a_bot_is_taken() {
        for wrong in ["", "xapp-1", "https://hooks.slack.com/services/T/B/x"] {
            let why = slack("http://a.example", wrong).err().unwrap();
            assert!(why.contains("xoxb-"), "{why}");
        }
    }

    #[test]
    fn everything_fits() {
        let mut long = incident();
        long.title = "ñ".repeat(300);
        long.summary = "🔥".repeat(8_000);
        long.service = Some("🔥".repeat(300));
        let page = long.links.pop().unwrap();
        long.links = (0..9)
            .map(|_| Link {
                title: "ñ".repeat(300),
                url: page.url.clone(),
            })
            .collect();
        long.links.push(page);
        let one = message(&long);
        assert!(one.length() <= MAX_MESSAGE, "{}", one.length());
        assert!(one.plain().ends_with(" · Alertfold"));

        long.summary = "<&>".repeat(2_000);
        let marks = message(&long).body("C0OPS");
        let text = marks["text"].as_str().unwrap();
        assert!(text.chars().count() <= MAX_TEXT && text.ends_with(';'));

        let many = group_message(&group(vec![long; 50]));
        assert!(many.length() <= MAX_MESSAGE);
        assert!(many.plain().ends_with(" more"));
    }

    #[test]
    fn several_share_a_message() {
        let mut mine = incident();
        mine.title = "The shop is down".into();
        mine.acknowledged_by = Some("Mira".into());
        let mut over = resolved();
        over.title = "The API is down".into();
        let message = group_message(&group(vec![mine, over]));
        assert_eq!(
            message.plain(),
            "🔴 Outages: 1 open, 1 resolved\n🔴 The shop is down · app-1 ✋ Mira\n\
             ✅ The API is down · app-1"
        );
        let links = message.0.iter().filter(|piece| piece.url.is_some());
        assert_eq!(links.count(), 2);
    }
}
