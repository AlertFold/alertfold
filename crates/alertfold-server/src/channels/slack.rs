//! A channel of Slack, with the token of an app of the workspace.
//!
//! Messages are pieces that say if they are text or a link, and not text with
//! marks: what comes from an alert cannot give format or mention anybody.

use std::{collections::BTreeMap, time::Duration};

use alertfold_sdk::Nature;
use async_trait::async_trait;
use reqwest::{StatusCode, header::RETRY_AFTER};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use super::{
    Channel, ChannelError, Given,
    markup::{Node, Rules, WEB, plain},
    recipients::{Recipients, of_each},
    standard,
    template::{Dialect, Drawn, Format, Templates, Told, Wrong},
};
use crate::{
    incident::{Group, Incident},
    settings::{Secret, SlackConfig, own},
    store::StoreError,
};

/// What Slack recommends. A longer one may arrive as several.
const MAX_TEXT: usize = 4_000;
/// It does not say how much a block takes, so it is less than that.
const MAX_MESSAGE: usize = 3_500;
const LONGEST_WAIT: u64 = 15 * 60;

pub static DIALECT: Dialect = Dialect {
    rules: Rules {
        name: "Slack",
        tags: &["b", "i", "s", "code", "a"],
        also: |_| false,
        addresses: WEB,
    },
    key: "template",
    table: "slack",
    format: Format::Message,
    titled: false,
    standard: standard::SLACK,
    standard_group: standard::LINKED_GROUP,
    summary: 2_000,
    check: |drawn| {
        // Without the addresses of the links.
        let length = plain(&drawn.text_nodes).chars().count();
        if length > MAX_MESSAGE {
            return Err(Wrong::too_long(length, MAX_MESSAGE, "Slack"));
        }
        Ok(())
    },
};

pub struct Slack {
    http: reqwest::Client,
    api_url: String,
    token: Secret,
    channel: String,
    channels: BTreeMap<Nature, String>,
    templates: Templates,
}

struct Message(Vec<Piece>);

/// `style` has the names that Slack gives to its formats.
struct Piece {
    text: String,
    style: Vec<&'static str>,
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
    pub fn new(http: reqwest::Client, config: &SlackConfig, name: &str) -> Result<Self, String> {
        if !config.token.expose().starts_with("xoxb-") {
            return Err("`token` is not the one of a bot, which starts with xoxb-".to_owned());
        }
        Ok(Self {
            http,
            api_url: config.api_url.trim_end_matches('/').to_owned(),
            token: config.token.clone(),
            channel: config.channel.clone(),
            channels: config.channels.clone(),
            templates: Templates::new(&DIALECT, name, own!(config)),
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

    /// Sends or changes a message, with the standard one if Slack does not take it.
    async fn say(
        &self,
        method: &str,
        told: &Told,
        body: impl Fn(Message) -> Value,
    ) -> Result<Answer, Refusal> {
        let said = self.call(method, &body(Message::new(&told.message))).await;
        match said {
            Err(Refusal::Said(why)) if is_about_the_text(&why) => {
                match self.templates.refused(told, &explain(&why)) {
                    Some(standard) => self.call(method, &body(Message::new(standard))).await,
                    None => Err(Refusal::Said(why)),
                }
            }
            result => result,
        }
    }

    /// An alert in the wrong place is better than none.
    async fn deliver(&self, nature: Nature, message: &Told) -> Result<String, ChannelError> {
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

    async fn post(&self, channel: &str, message: &Told) -> Result<String, Refusal> {
        let body = |message: Message| {
            let mut body = message.body(channel);
            // Or each link would show what is in it.
            body["unfurl_links"] = false.into();
            body["unfurl_media"] = false.into();
            body
        };
        let sent = self.say("chat.postMessage", message, body).await?;
        if sent.channel.is_empty() || sent.ts.is_empty() {
            let why = "Slack did not say which message it sent".to_owned();
            return Err(ChannelError::Failed(why).into());
        }
        // The number of the channel: to change it, its name is of no use.
        Ok(format!("{}/{}", sent.channel, sent.ts))
    }

    async fn change(&self, name: &str, message: &Told) -> Result<(), ChannelError> {
        let (channel, ts) = name.split_once('/').ok_or(ChannelError::Gone)?;
        let body = |message: Message| {
            let mut body = message.body(channel);
            body["ts"] = ts.into();
            body
        };
        match self.say("chat.update", message, body).await {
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

    async fn recipients(&self) -> Result<Recipients, StoreError> {
        Ok(of_each(|nature| {
            let channel = self.channels.get(&nature).unwrap_or(&self.channel);
            vec![format!("slack {channel}")]
        }))
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        self.deliver(incident.nature, &self.templates.message(incident))
            .await
    }

    async fn edit(&self, name: &str, incident: &Incident) -> Result<(), ChannelError> {
        self.change(name, &self.templates.message(incident)).await
    }

    async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
        self.deliver(group.nature, &self.templates.group_message(group))
            .await
    }

    async fn edit_group(&self, name: &str, group: &Group) -> Result<(), ChannelError> {
        self.change(name, &self.templates.group_message(group))
            .await
    }

    async fn delete(&self, name: &str) -> Result<(), ChannelError> {
        let (channel, ts) = name.split_once('/').ok_or(ChannelError::Gone)?;
        let body = json!({"channel": channel, "ts": ts});
        match self.call("chat.delete", &body).await {
            Err(Refusal::Said(why)) if is_gone(&why) => Err(ChannelError::Gone),
            result => Ok(result.map(|_| ())?),
        }
    }

    fn templates(&self) -> Option<&Templates> {
        Some(&self.templates)
    }

    async fn send_test(&self, incident: &Incident, given: Given<'_>) -> Result<(), ChannelError> {
        let drawn = self.templates.preview(incident, given.template);
        let mut drawn = drawn.map_err(ChannelError::Failed)?;
        drawn.text_nodes.insert(0, Node::Text("🧪 Test\n".into()));
        let told = Told::only(drawn);
        self.deliver(incident.nature, &told).await.map(|_| ())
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

fn is_about_the_text(why: &str) -> bool {
    [
        "invalid_blocks",
        "msg_too_long",
        "msg_blocks_too_long",
        "no_text",
    ]
    .contains(&why)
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
    fn new(drawn: &Drawn) -> Self {
        let mut message = Self(Vec::new());
        message.add(&drawn.text_nodes, &[], None);
        message
    }

    /// Slack refuses pieces without text.
    fn add(&mut self, nodes: &[Node], style: &[&'static str], url: Option<&str>) {
        for node in nodes {
            match node {
                Node::Text(text) if text.is_empty() => {}
                Node::Text(text) => self.0.push(Piece {
                    text: text.clone(),
                    style: style.to_vec(),
                    url: url.map(str::to_owned),
                }),
                Node::Tag {
                    name,
                    url: own,
                    inside,
                } => {
                    let mut style = style.to_vec();
                    style.extend(match name.as_str() {
                        "b" => Some("bold"),
                        "i" => Some("italic"),
                        "s" => Some("strike"),
                        "code" => Some("code"),
                        _ => None,
                    });
                    self.add(inside, &style, own.as_deref().or(url));
                }
            }
        }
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
            for style in &piece.style {
                element["style"][style] = true.into();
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

#[cfg(test)]
mod tests {
    use alertfold_sdk::Severity;
    use jiff::Timestamp;
    use wiremock::{
        Mock, MockServer, Request, ResponseTemplate,
        matchers::{any, body_partial_json},
    };

    use super::*;
    use crate::{channels::http_client, incident::Status};
    use alertfold_sdk::Link;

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
        with_template(url, token, None)
    }

    fn message(incident: &Incident) -> Message {
        let slack = slack("http://a.example", "xoxb-secret").unwrap();
        Message::new(&slack.templates.message(incident).message)
    }

    fn group_message(group: &Group) -> Message {
        let slack = slack("http://a.example", "xoxb-secret").unwrap();
        Message::new(&slack.templates.group_message(group).message)
    }

    fn with_template(url: &str, token: &str, template: Option<&str>) -> Result<Slack, String> {
        let config = SlackConfig {
            token: token.into(),
            channel: "#alerts".into(),
            channels: [(Nature::Security, "C0SEC".into())].into(),
            api_url: format!("{url}/api/"),
            template: template.map(|source| source.to_owned().try_into().unwrap()),
            templates: BTreeMap::new(),
            group_template: None,
            group_templates: BTreeMap::new(),
        };
        Slack::new(http_client().unwrap(), &config, "team")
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
                        text("\nIt answered 502\napp-1 · gatus\n"),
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
        let length = |message: &Message| message.plain().chars().count();
        assert!(length(&one) <= MAX_MESSAGE, "{}", length(&one));
        assert!(one.plain().ends_with(" · Alertfold"));

        long.summary = "<&>".repeat(2_000);
        let marks = message(&long).body("C0OPS");
        let text = marks["text"].as_str().unwrap();
        assert!(text.chars().count() <= MAX_TEXT && text.ends_with(';'));

        let many = group_message(&group(vec![long; 50]));
        assert!(length(&many) <= MAX_MESSAGE);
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

    #[tokio::test]
    async fn a_template_gives_format_and_the_alert_cannot() {
        let (server, _) = server(ok()).await;
        let source = "<b>{{ title }} <i>now</i></b> &lt;!here&gt; <code>{{ service }}</code>\
                      <s>x</s><a href=\"{{ links[0].url }}\"><b>Logs</b></a>";
        let slack = with_template(&server.uri(), "xoxb-secret", Some(source)).unwrap();
        slack.send(&incident()).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        let piece =
            |text: &str, style: Value| json!({"type": "text", "text": text, "style": style});
        assert_eq!(
            body(&requests[0])["blocks"][0]["elements"][0]["elements"],
            json!([
                piece("The shop is <!channel> *down* ", json!({"bold": true})),
                piece("now", json!({"bold": true, "italic": true})),
                {"type": "text", "text": " <!here> "},
                piece("app-1", json!({"code": true})),
                piece("x", json!({"strike": true})),
                {"type": "link", "url": "https://logs.example.com/?a=1&b=2", "text": "Logs",
                 "style": {"bold": true}},
            ])
        );
        assert_eq!(slack.problem(), None);
    }

    #[tokio::test]
    async fn a_template_that_slack_refuses_does_not_lose_the_alert() {
        let server = MockServer::start().await;
        Mock::given(body_partial_json(json!({"text": "mine"})))
            .respond_with(refused("invalid_blocks"))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(any())
            .respond_with(ok())
            .expect(2)
            .mount(&server)
            .await;
        let slack = with_template(&server.uri(), "xoxb-secret", Some("mine")).unwrap();
        slack.send(&incident()).await.unwrap();
        let problem = slack.problem().unwrap();
        assert!(problem.contains("template for outage: Slack said invalid_blocks"));
        // Whoever tries it wants to know.
        let given = Given {
            template: Some("mine"),
            subject: None,
        };
        let marked = json!({"text": "🧪 Test\nmine"});
        Mock::given(body_partial_json(marked))
            .respond_with(refused("invalid_blocks"))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        assert!(slack.send_test(&incident(), given).await.is_err());
        slack.edit("C0OPS/17.0001", &incident()).await.unwrap();
    }
}
