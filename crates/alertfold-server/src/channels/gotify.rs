//! Notifications through a [Gotify](https://gotify.net) server.
//!
//! It cannot change a message, and the token of an application can only send, so
//! what was sent stays as it is.

use std::collections::BTreeMap;

use alertfold_sdk::{Nature, Severity};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Channel, ChannelError};
use crate::{
    incident::{Group, Incident, Status},
    settings::{GotifyConfig, Secret},
    web,
};

/// In characters. Gotify has no limits, but a phone has to show it.
const MAX_LINE: usize = 300;
const MAX_SUMMARY: usize = 2_500;
const MAX_REASON: usize = 300;

/// The Android app makes no sound up to 3.
const QUIET: u8 = 2;

pub struct Gotify {
    http: reqwest::Client,
    url: String,
    token: Secret,
    tokens: BTreeMap<Nature, Secret>,
}

struct Message {
    nature: Nature,
    title: String,
    text: String,
    priority: u8,
    /// What opens when the notification is touched.
    click: Option<String>,
}

#[derive(Deserialize)]
struct Sent {
    id: u64,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Problem {
    #[serde(rename = "errorDescription")]
    description: String,
}

impl Gotify {
    pub fn new(http: reqwest::Client, config: &GotifyConfig) -> Self {
        Self {
            http,
            url: format!("{}/message", config.url.trim_end_matches('/')),
            token: config.token.clone(),
            tokens: config.tokens.clone(),
        }
    }

    async fn publish(&self, message: &Message) -> Result<String, ChannelError> {
        // The token says which application it is from.
        let token = self.tokens.get(&message.nature).unwrap_or(&self.token);
        let request = self.http.post(&self.url).json(&body(message));
        let response = request
            .header("X-Gotify-Key", token.expose())
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.bytes().await.unwrap_or_default();
            let problem: Problem = serde_json::from_slice(&body).unwrap_or_default();
            let reason = if problem.description.is_empty() {
                String::new()
            } else {
                format!(": {}", cut(&problem.description, MAX_REASON))
            };
            return Err(ChannelError::Failed(format!(
                "Gotify answered {status}{reason}"
            )));
        }
        // Something else at that address, such as a login page, can say yes too.
        let sent: Sent = response.json().await.map_err(|_| {
            ChannelError::Failed("what answered at `url` does not look like Gotify".to_owned())
        })?;
        Ok(sent.id.to_string())
    }
}

#[async_trait]
impl Channel for Gotify {
    fn can_edit(&self) -> bool {
        false
    }

    async fn send(&self, incident: &Incident) -> Result<String, ChannelError> {
        self.publish(&message(incident)).await
    }

    async fn edit(&self, _: &str, _: &Incident) -> Result<(), ChannelError> {
        Err(ChannelError::Gone)
    }

    async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
        self.publish(&group_message(group)).await
    }

    fn preview(&self, incident: &Incident, _: Option<&str>) -> Result<String, String> {
        let message = message(incident);
        Ok(format!("{}\n\n{}", message.title, message.text))
    }
}

fn body(message: &Message) -> Value {
    // As plain text: Markdown could load pictures that an alert names.
    let mut extras = json!({"client::display": {"contentType": "text/plain"}});
    if let Some(url) = &message.click {
        extras["client::notification"] = json!({"click": {"url": url}});
    }
    json!({
        "title": message.title,
        "message": message.text,
        "priority": message.priority,
        "extras": extras,
    })
}

fn message(incident: &Incident) -> Message {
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
        lines.push(cut(&incident.summary, MAX_SUMMARY));
    }
    lines.push(match &incident.service {
        Some(service) => format!("{} · {}", cut(service, MAX_LINE), incident.source),
        None => incident.source.clone(),
    });
    if incident.status == Status::Open
        && let Some(who) = &incident.acknowledged_by
    {
        lines.push(format!("✋ {who} is on it"));
    }
    // Only a notification can be touched, so they are all in the text too.
    for link in &incident.links {
        lines.push(format!("{}: {}", cut(&link.title, MAX_LINE), link.url));
    }
    Message {
        nature: incident.nature,
        title: format!("{} {}", incident.icon(), cut(&incident.title, MAX_LINE)),
        text: lines.join("\n"),
        priority: match incident.status {
            Status::Resolved => QUIET,
            Status::Open | Status::Notice => priority(incident.severity),
        },
        // The last one is its page, if it is known where that is.
        click: incident.links.last().map(|link| link.url.clone()),
    }
}

fn group_message(group: &Group) -> Message {
    let mut lines = Vec::new();
    for incident in group.listed() {
        let mut line = format!("{} {}", incident.icon(), cut(&incident.title, MAX_LINE));
        if let Some(service) = &incident.service {
            line += &format!(" · {}", cut(service, MAX_LINE));
        }
        if let Some(recurrence) = incident.recurrence() {
            line += &format!(" 🔁 {recurrence}");
        }
        if let Some(still_open) = incident.still_open() {
            line += &format!(" ⏰ {still_open}");
        }
        if incident.status == Status::Open {
            if let Some(who) = &incident.acknowledged_by {
                line += &format!(" ✋ {who}");
            }
            if incident.silenced.is_some() {
                line += " 🔕";
            }
        }
        lines.push(line);
    }
    let more = group.incidents.len() - lines.len();
    if more > 0 {
        lines.push(format!("and {more} more"));
    }
    if let Some(page) = &group.page {
        lines.push(format!("Alertfold: {page}"));
    }
    let icon = group.incidents.first().map_or("", Incident::icon);
    let over = group.count(Status::Resolved) == group.incidents.len();
    Message {
        nature: group.nature,
        title: format!("{icon} {}: {}", web::title(group.nature), group.state()),
        text: lines.join("\n"),
        priority: if over { QUIET } else { priority(group.news) },
        click: group.page.clone(),
    }
}

/// The Android app makes a sound from 4, and shows it over other apps from 8.
fn priority(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 8,
        Severity::Warning => 5,
        Severity::Info => QUIET,
    }
}

/// To so many characters at most.
fn cut(text: &str, most: usize) -> String {
    if text.chars().count() <= most {
        return text.to_owned();
    }
    let start: String = text.chars().take(most - 1).collect();
    format!("{start}…")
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
            list: 2,
            page: Some("https://alerts.example.com".into()),
        }
    }

    /// In a folder of its address, as behind a proxy.
    async fn server(answer: ResponseTemplate) -> (MockServer, Gotify) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/gotify/message"))
            .respond_with(answer)
            .mount(&server)
            .await;
        let config = GotifyConfig {
            url: format!("{}/gotify/", server.uri()),
            token: "A-all".into(),
            tokens: [(Nature::Security, "A-security".into())].into(),
        };
        (server, Gotify::new(http_client().unwrap(), &config))
    }

    #[tokio::test]
    async fn sends_with_the_token_of_the_nature() {
        let answer = ResponseTemplate::new(200).set_body_json(json!({"id": 25, "appid": 5}));
        let (server, gotify) = server(answer).await;
        assert_eq!(gotify.send(&incident()).await.unwrap(), "25");
        let mut security = incident();
        security.nature = Nature::Security;
        gotify.send(&security).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[0].headers["x-gotify-key"], "A-all");
        assert_eq!(requests[1].headers["x-gotify-key"], "A-security");
        let body: Value = requests[0].body_json().unwrap();
        assert_eq!(
            body,
            json!({
                "title": "🔴 Shop is <down>",
                "message": "It answered 502\nshop · gatus\nLogs: https://logs.example.com\n\
                            Alertfold: https://alerts.example.com/alerts/7",
                "priority": 8,
                "extras": {
                    "client::display": {"contentType": "text/plain"},
                    "client::notification": {
                        "click": {"url": "https://alerts.example.com/alerts/7"},
                    },
                },
            })
        );
    }

    #[tokio::test]
    async fn says_what_went_wrong() {
        let refused = ResponseTemplate::new(401).set_body_json(json!({
            "error": "Unauthorized", "errorCode": 401, "errorDescription": "because",
        }));
        let login = ResponseTemplate::new(200).set_body_string("<html>Sign in</html>");
        for (answer, expected) in [(refused, "401 Unauthorized: because"), (login, "`url`")] {
            let (_server, gotify) = server(answer).await;
            let Err(ChannelError::Failed(why)) = gotify.send(&incident()).await else {
                panic!("it is not a failure")
            };
            assert!(why.contains(expected), "{why}");
        }
    }

    #[test]
    fn the_end_makes_no_sound() {
        let message = message(&resolved());
        assert_eq!(message.title, "✅ Shop is <down>");
        assert!(message.text.starts_with("Resolved after 1m\n"));
        assert_eq!(message.priority, QUIET);
        assert_eq!(group_message(&group(vec![resolved()])).priority, QUIET);
    }

    #[test]
    fn several_share_a_message() {
        let mut mine = incident();
        mine.acknowledged_by = Some("Mira".into());
        let message = group_message(&group(vec![mine, resolved(), resolved()]));
        assert_eq!(message.title, "🔴 Outages: 1 open, 2 resolved");
        assert_eq!(
            message.text,
            "🔴 Shop is <down> · shop ✋ Mira\n✅ Shop is <down> · shop\nand 1 more\n\
             Alertfold: https://alerts.example.com"
        );
        assert_eq!(message.priority, 8);
    }

    #[test]
    fn long_texts_are_cut() {
        assert_eq!(cut("ñandú", 5), "ñandú");
        assert_eq!(cut("ñandúes", 5), "ñand…");
    }
}
