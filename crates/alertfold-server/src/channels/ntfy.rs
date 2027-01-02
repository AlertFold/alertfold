//! Notifications through [ntfy](https://ntfy.sh), or a server of one's own.
//!
//! To change one is to publish another with the same sequence id, which the
//! Android app and the web put in its place. The iPhone shows both, so it can be
//! turned off.

use std::{collections::BTreeMap, time::Duration};

use alertfold_sdk::{Nature, Severity};
use async_trait::async_trait;
use reqwest::{RequestBuilder, Response, StatusCode, header::RETRY_AFTER};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    Channel, ChannelError, Given,
    markup::{Rules, plain},
    recipients::{Recipients, of_each},
    standard,
    template::{Dialect, Drawn, Format, Templates, Wrong},
};
use crate::{
    incident::{Group, Incident, Status},
    settings::{NtfyConfig, Secret, own},
    store::StoreError,
};

/// In bytes. A longer message arrives as a file, and a longer title is refused.
const MAX_MESSAGE: usize = 4_096;
const MAX_TITLE: usize = 1_000;
/// More are refused.
const MAX_BUTTONS: usize = 3;
const MAX_REASON: usize = 300;
const LONGEST_WAIT: u64 = 15 * 60;
/// What ntfy calls having no messages left today.
const NONE_LEFT_TODAY: u64 = 42_908;

/// No sound and no vibration.
const QUIET: u8 = 2;

pub static DIALECT: Dialect = Dialect {
    rules: Rules {
        name: "ntfy",
        tags: &[],
        also: |_| false,
        addresses: &[],
    },
    key: "template",
    table: "ntfy",
    format: Format::Message,
    titled: true,
    standard: standard::NTFY,
    standard_group: standard::NTFY_GROUP,
    summary: 2_500,
    check: |drawn| {
        let length = plain(&drawn.text_nodes).len();
        if length > MAX_MESSAGE {
            return Err(Wrong::TooLong(format!(
                "the message has {length} bytes, and ntfy takes {MAX_MESSAGE}"
            )));
        }
        Ok(())
    },
};

pub struct Ntfy {
    http: reqwest::Client,
    url: String,
    topic: String,
    topics: BTreeMap<Nature, String>,
    token: Option<Secret>,
    updates: bool,
    templates: Templates,
}

struct Message {
    nature: Nature,
    title: String,
    text: String,
    priority: u8,
    /// What opens when it is touched.
    click: Option<String>,
    buttons: Vec<Value>,
}

#[derive(Deserialize)]
struct Published {
    id: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Problem {
    code: u64,
    error: String,
}

impl Ntfy {
    pub fn new(http: reqwest::Client, config: &NtfyConfig, name: &str) -> Self {
        Self {
            http,
            url: config.url.trim_end_matches('/').to_owned(),
            topic: config.topic.clone(),
            topics: config.topics.clone(),
            token: config.token.clone(),
            updates: config.updates,
            templates: Templates::new(&DIALECT, name, own!(config)),
        }
    }

    fn message(&self, incident: &Incident) -> Message {
        message(incident, &self.templates.message(incident).message)
    }

    fn group_message(&self, group: &Group) -> Message {
        let drawn = self.templates.group_message(group).message;
        let over = group.count(Status::Resolved) == group.incidents.len();
        Message {
            nature: group.nature,
            title: cut(&plain(&drawn.title_nodes), MAX_TITLE),
            text: drawn.body(),
            priority: if over { QUIET } else { priority(group.news) },
            click: group.page.clone(),
            buttons: Vec::new(),
        }
    }

    /// What names the message has its topic, which can be another one later.
    async fn publish(&self, message: &Message) -> Result<String, ChannelError> {
        let topic = self.topics.get(&message.nature).unwrap_or(&self.topic);
        let body = body(topic, message);
        let answer = self.call(self.http.post(&self.url).json(&body)).await?;
        let published: Published = answer.json().await.map_err(|_| {
            ChannelError::Failed("ntfy did not say which message it sent".to_owned())
        })?;
        Ok(format!("{topic}/{}", published.id))
    }

    async fn change(&self, name: &str, message: Message) -> Result<(), ChannelError> {
        let (topic, id) = name.split_once('/').ok_or(ChannelError::Gone)?;
        // It is another notification, and what has to be noticed is never a change.
        let message = Message {
            priority: QUIET,
            ..message
        };
        let mut body = body(topic, &message);
        body["sequence_id"] = id.into();
        self.call(self.http.post(&self.url).json(&body)).await?;
        Ok(())
    }

    async fn call(&self, mut request: RequestBuilder) -> Result<Response, ChannelError> {
        if let Some(token) = &self.token {
            request = request.bearer_auth(token.expose());
        }
        let response = request.send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let wait = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|seconds| seconds.to_str().ok()?.parse::<u64>().ok());
        let body = response.bytes().await.unwrap_or_default();
        let problem: Problem = serde_json::from_slice(&body).unwrap_or_default();
        if status == StatusCode::TOO_MANY_REQUESTS && problem.code != NONE_LEFT_TODAY {
            // It gives back one request every 5 seconds.
            let wait = wait.unwrap_or(5).clamp(1, LONGEST_WAIT);
            return Err(ChannelError::Wait(Duration::from_secs(wait)));
        }
        let reason: String = problem.error.chars().take(MAX_REASON).collect();
        let reason = if reason.is_empty() {
            reason
        } else {
            format!(": {reason}")
        };
        Err(ChannelError::Failed(format!(
            "ntfy answered {status}{reason}"
        )))
    }
}

#[async_trait]
impl Channel for Ntfy {
    fn can_edit(&self) -> bool {
        self.updates
    }

    async fn recipients(&self) -> Result<Recipients, StoreError> {
        Ok(of_each(|nature| {
            let topic = self.topics.get(&nature).unwrap_or(&self.topic);
            vec![format!("ntfy {}/{topic}", self.url)]
        }))
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        self.publish(&self.message(incident)).await
    }

    async fn edit(&self, name: &str, incident: &Incident) -> Result<(), ChannelError> {
        self.change(name, self.message(incident)).await
    }

    async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
        self.publish(&self.group_message(group)).await
    }

    async fn edit_group(&self, name: &str, group: &Group) -> Result<(), ChannelError> {
        self.change(name, self.group_message(group)).await
    }

    async fn delete(&self, name: &str) -> Result<(), ChannelError> {
        if !name.contains('/') {
            return Err(ChannelError::Gone);
        }
        let request = self.http.delete(format!("{}/{name}", self.url));
        self.call(request).await.map(|_| ())
    }

    fn templates(&self) -> Option<&Templates> {
        Some(&self.templates)
    }

    async fn send_test(&self, incident: &Incident, given: Given<'_>) -> Result<(), ChannelError> {
        let drawn = self.templates.preview(incident, given.template);
        let mut message = message(incident, &drawn.map_err(ChannelError::Failed)?);
        message.title = cut(&format!("🧪 Test: {}", message.title), MAX_TITLE);
        self.publish(&message).await.map(|_| ())
    }
}

fn body(topic: &str, message: &Message) -> Value {
    let mut body = json!({
        "topic": topic,
        "title": message.title,
        "message": message.text,
        "priority": message.priority,
        "actions": message.buttons,
    });
    if let Some(click) = &message.click {
        body["click"] = click.as_str().into();
    }
    body
}

fn message(incident: &Incident, drawn: &Drawn) -> Message {
    // The last one is its page, if it is known where that is.
    let (click, others) = match incident.links.split_last() {
        Some((page, others)) => (Some(page.url.clone()), others),
        None => (None, [].as_slice()),
    };
    let button = |link: &alertfold_sdk::Link| json!({"action": "view", "label": link.title, "url": link.url});
    Message {
        nature: incident.nature,
        title: cut(&plain(&drawn.title_nodes), MAX_TITLE),
        text: drawn.body(),
        priority: match incident.status {
            Status::Resolved => QUIET,
            Status::Open | Status::Notice => priority(incident.severity),
        },
        click,
        buttons: others.iter().take(MAX_BUTTONS).map(button).collect(),
    }
}

/// From 1 to 5, and 3 is the usual one.
fn priority(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 5,
        Severity::Warning => 3,
        Severity::Info => QUIET,
    }
}

/// To so many bytes at most.
fn cut(text: &str, most: usize) -> String {
    const END: &str = "…";
    if text.len() <= most {
        return text.to_owned();
    }
    let ends = text.char_indices().map(|(at, _)| at);
    let end = ends.take_while(|at| at + END.len() <= most).last();
    format!("{}{END}", &text[..end.unwrap_or(0)])
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::Link;
    use jiff::Timestamp;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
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
            title: "Shop is <down>".into(),
            summary: "It answered 502".into(),
            service: Some("shop".into()),
            labels: BTreeMap::new(),
            links: vec![
                link("Logs", "https://logs.example.com"),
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

    fn message(incident: &Incident) -> Message {
        ntfy("http://a").message(incident)
    }

    fn group_message(group: &Group) -> Message {
        ntfy("http://a").group_message(group)
    }

    fn ntfy(url: &str) -> Ntfy {
        let config = NtfyConfig {
            url: format!("{url}/"),
            topic: "alerts".into(),
            topics: [(Nature::Security, "guard".into())].into(),
            token: Some("tk_secret".into()),
            updates: true,
            template: None,
            templates: BTreeMap::new(),
            group_template: None,
            group_templates: BTreeMap::new(),
        };
        Ntfy::new(http_client().unwrap(), &config, "phone")
    }

    async fn server(answer: ResponseTemplate) -> (MockServer, Ntfy) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(answer)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/alerts/abc"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let ntfy = ntfy(&server.uri());
        (server, ntfy)
    }

    fn published() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({"id": "abc", "event": "message"}))
    }

    #[tokio::test]
    async fn a_change_takes_the_place_of_the_message_without_a_sound() {
        let (server, ntfy) = server(published()).await;
        let name = ntfy.send(&incident()).await.unwrap();
        assert_eq!(name, "alerts/abc");
        ntfy.edit(&name, &resolved()).await.unwrap();
        ntfy.delete(&name).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        for request in &requests {
            assert_eq!(request.headers["authorization"], "Bearer tk_secret");
        }
        let first: Value = requests[0].body_json().unwrap();
        assert_eq!(
            first,
            json!({
                "topic": "alerts",
                "title": "🔴 Shop is <down>",
                "message": "It answered 502\nshop · gatus",
                "priority": 5,
                "click": "https://alerts.example.com/alerts/7",
                "actions": [
                    {"action": "view", "label": "Logs", "url": "https://logs.example.com"},
                ],
            })
        );
        let second: Value = requests[1].body_json().unwrap();
        assert_eq!(second["sequence_id"], "abc");
        assert_eq!(second["priority"], 2);
        assert_eq!(second["title"], "✅ Shop is <down>");
        assert!(
            second["message"]
                .as_str()
                .unwrap()
                .starts_with("Resolved after 1m\n")
        );
    }

    #[tokio::test]
    async fn a_nature_can_have_its_topic_and_a_message_stays_in_its_own() {
        let (server, ntfy) = server(published()).await;
        let mut incident = incident();
        incident.nature = Nature::Security;
        assert_eq!(ntfy.send(&incident).await.unwrap(), "guard/abc");
        ntfy.edit("alerts/abc", &incident).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        let topic = |at: usize| requests[at].body_json::<Value>().unwrap()["topic"].clone();
        assert_eq!((topic(0), topic(1)), (json!("guard"), json!("alerts")));
    }

    #[tokio::test]
    async fn a_message_sent_another_way_is_gone() {
        let ntfy = ntfy("http://127.0.0.1:1");
        assert_eq!(ntfy.edit("", &incident()).await, Err(ChannelError::Gone));
        assert_eq!(ntfy.delete("").await, Err(ChannelError::Gone));
    }

    #[tokio::test]
    async fn waits_only_if_waiting_helps() {
        let refuse = |status, code: u64| {
            ResponseTemplate::new(status)
                .insert_header("retry-after", "3")
                .set_body_json(json!({"code": code, "http": status, "error": "because"}))
        };
        let (_server, ntfy) = server(refuse(429, 42_901)).await;
        let wait = ChannelError::Wait(Duration::from_secs(3));
        assert_eq!(ntfy.send(&incident()).await, Err(wait));
        for (status, code) in [(429, NONE_LEFT_TODAY), (403, 40_301)] {
            let (_server, ntfy) = server(refuse(status, code)).await;
            let Err(ChannelError::Failed(why)) = ntfy.send(&incident()).await else {
                panic!("{status} is not a failure")
            };
            assert!(why.contains(&status.to_string()) && why.ends_with(": because"));
        }
    }

    #[test]
    fn everything_fits() {
        let mut long = incident();
        long.title = "ñ".repeat(300 * 2);
        long.summary = "🔥".repeat(8_000);
        long.service = Some("🔥".repeat(300));
        long.links = vec![long.links[0].clone(); 10];
        let one = message(&long);
        assert!(one.title.len() <= MAX_TITLE && one.text.len() <= MAX_MESSAGE);
        assert!(one.title.ends_with('…') && one.text.ends_with("🔥 · gatus"));
        assert_eq!(one.buttons.len(), MAX_BUTTONS);

        let many = group_message(&group(vec![long; 50]));
        assert!(many.text.len() <= MAX_MESSAGE);
        assert!(many.text.ends_with(" more"), "{}", many.text);
    }

    #[tokio::test]
    async fn a_test_says_that_it_is_one() {
        let (server, ntfy) = server(published()).await;
        let given = Given {
            template: Some("{{ title }}\n1 &lt; {{ count }} {{ summary }}"),
            subject: None,
        };
        ntfy.send_test(&incident(), given).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        let sent: Value = requests[0].body_json().unwrap();
        assert_eq!(sent["title"], "🧪 Test: Shop is <down>");
        assert_eq!(sent["message"], "1 < 1 It answered 502");
        // ntfy would write "triggered" where there is no text.
        let given = Given {
            template: Some("{{ title }}"),
            subject: None,
        };
        ntfy.send_test(&incident(), given).await.unwrap();
        let requests = server.received_requests().await.unwrap();
        let sent: Value = requests[1].body_json().unwrap();
        assert_eq!(sent["message"], "Shop is <down>");
        let given = Given {
            template: Some("{{ title }}\n<b>x</b>"),
            subject: None,
        };
        assert!(ntfy.send_test(&incident(), given).await.is_err());
    }

    #[test]
    fn several_share_a_message() {
        let mut mine = incident();
        mine.acknowledged_by = Some("Mira".into());
        let message = group_message(&group(vec![mine, resolved()]));
        assert_eq!(message.title, "🔴 Outages: 1 open, 1 resolved");
        assert_eq!(
            message.text,
            "🔴 Shop is <down> · shop ✋ Mira\n✅ Shop is <down> · shop"
        );
        assert_eq!(message.priority, 5);
        assert_eq!(group_message(&group(vec![resolved()])).priority, QUIET);
    }

    #[test]
    fn one_that_ended_and_came_back_does_not_say_that_it_is_over() {
        let mut incident = incident();
        incident.status = Status::Resolved;
        incident.severity = Severity::Warning;
        incident.resolved_at = Some(incident.last_seen);
        for (returned_as, icon, first) in [
            (None, "✅", "Resolved after 1m"),
            (
                Some(Severity::Critical),
                "⏫",
                "Escalated: it came back as critical",
            ),
            (
                Some(Severity::Warning),
                "🔁",
                "Continued: it came back as warning",
            ),
            (
                Some(Severity::Info),
                "🔁",
                "Continued: it came back as info",
            ),
        ] {
            incident.returned_as = returned_as;
            assert_eq!(incident.icon(), icon);
            assert_eq!(message(&incident).text.lines().next(), Some(first));
        }
        // It did not end.
        incident.status = Status::Open;
        assert_eq!(incident.continuation(), None);
    }
}
