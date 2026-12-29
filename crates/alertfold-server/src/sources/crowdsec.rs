//! CrowdSec's `http` notifications: a list of its alerts, as `toJson` writes
//! them. A field without a value may be `null`.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use super::SourceError;
use crate::incident::Incident;

#[derive(Deserialize)]
struct Alert {
    scenario: String,
    uuid: Option<String>,
    start_at: Option<String>,
    events_count: Option<u32>,
    simulated: Option<bool>,
    source: Option<Origin>,
    decisions: Option<Vec<Decision>>,
    events: Option<Vec<Seen>>,
    /// What the `contexts` of CrowdSec add to the alert.
    meta: Option<Vec<Meta>>,
}

#[derive(Default, Deserialize)]
struct Origin {
    scope: Option<String>,
    value: Option<String>,
    /// The country, in two letters.
    cn: Option<String>,
    as_name: Option<String>,
    /// Only if it knows them.
    latitude: Option<f64>,
    longitude: Option<f64>,
}

/// Where an address is, in tenths of a degree: nobody knows it better than that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Spot {
    latitude: i16,
    longitude: i16,
}

impl Spot {
    fn new(latitude: f64, longitude: f64) -> Option<Self> {
        // In the sea, south of Ghana, is what has no place.
        let known = (latitude, longitude) != (0.0, 0.0);
        let real = (-90.0..=90.0).contains(&latitude) && (-180.0..=180.0).contains(&longitude);
        let tenths = |degrees: f64| (degrees * 10.0).round() as i16;
        (known && real).then(|| Self {
            latitude: tenths(latitude),
            longitude: tenths(longitude),
        })
    }

    fn read(text: &str) -> Option<Self> {
        let (latitude, longitude) = text.split_once(", ")?;
        Self::new(latitude.parse().ok()?, longitude.parse().ok()?)
    }

    /// The latitude and the longitude.
    pub fn degrees(self) -> [f64; 2] {
        [self.latitude, self.longitude].map(|tenths| f64::from(tenths) / 10.0)
    }
}

impl std::fmt::Display for Spot {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let [latitude, longitude] = self.degrees();
        write!(f, "{latitude}, {longitude}")
    }
}

#[derive(Deserialize)]
struct Decision {
    #[serde(rename = "type")]
    kind: String,
    value: String,
    duration: Option<String>,
}

#[derive(Deserialize)]
struct Seen {
    meta: Option<Vec<Meta>>,
}

#[derive(Deserialize)]
struct Meta {
    key: Option<String>,
    value: Option<String>,
}

pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    let alerts: Vec<Alert> = serde_json::from_slice(body)?;
    Ok(alerts
        .into_iter()
        .map(|alert| Event::Notice(alert.details(default.unwrap_or(Nature::Security))))
        .collect())
}

impl Alert {
    fn details(self, nature: Nature) -> Details {
        let site = self.seen("target_fqdn");
        // What was attacked: the website, or else the kind of service.
        let service = site.clone().or_else(|| self.seen("service"));
        let source = self.source.unwrap_or_default();
        let value = source.value.unwrap_or_default().trim().to_owned();
        let decisions = self.decisions.unwrap_or_default();
        // A list that is imported is one alert with all its addresses.
        let targets: BTreeSet<_> = decisions.iter().map(|d| d.value.as_str()).collect();
        let (who, was) = match (targets.len(), targets.first()) {
            (0 | 1, target) => match target.copied().unwrap_or(&value) {
                "" => ("Somebody".to_owned(), "was"),
                target => (target.to_owned(), "was"),
            },
            (several, _) => (format!("{several} addresses"), "were"),
        };
        let decision = decisions.first();
        let done = match decision.map(|decision| decision.kind.as_str()) {
            None => "not blocked".to_owned(),
            Some("ban") => "banned".to_owned(),
            Some(other) => format!("given {other}"),
        };
        // Only what nobody stopped may need somebody.
        let (was, severity, outcome) = match (decision, self.simulated) {
            (None, _) => (was, Severity::Warning, Outcome::Allowed),
            (Some(_), Some(true)) => ("would have been", Severity::Info, Outcome::Simulated),
            (Some(_), _) => (was, Severity::Info, Outcome::Blocked),
        };
        let rule = rule(&self.scenario);

        let mut lines = Vec::new();
        let mut known = vec![("outcome", outcome.as_str().to_owned())];
        if let Some(count @ 1..) = self.events_count {
            lines.push(format!("Events: {count}"));
            known.push(("events", count.to_string()));
        }
        if let Some(duration) = decision.and_then(|decision| decision.duration.clone()) {
            lines.push(format!("Duration: {duration}"));
            known.push(("duration", duration));
        }
        for (name, value) in [("country", &source.cn), ("network", &source.as_name)] {
            if let Some(value) = value.as_ref().filter(|value| !value.is_empty()) {
                known.push((name, value.clone()));
            }
        }
        if let (Some(latitude), Some(longitude)) = (source.latitude, source.longitude)
            && let Some(spot) = Spot::new(latitude, longitude)
        {
            known.push(("coordinates", spot.to_string()));
        }
        let from: Vec<_> = [source.cn, source.as_name]
            .into_iter()
            .flatten()
            .filter(|text| !text.is_empty())
            .collect();
        if !from.is_empty() {
            lines.push(format!("From: {}", from.join(", ")));
        }
        let meta = self.meta.unwrap_or_default();
        // As `docs/sources.md` says to call it.
        let servers = meta
            .iter()
            .filter(|meta| meta.key.as_deref() == Some("server"));
        let servers: Vec<_> = servers
            .filter_map(|meta| meta.value.as_deref())
            .flat_map(texts)
            .collect();
        let context = context(meta);
        lines.extend(
            context
                .iter()
                .map(|(name, value)| format!("{name}: {value}")),
        );

        // Every profile that matches sends the alert again, with the same uuid.
        let key = self.uuid.filter(|id| !id.is_empty()).unwrap_or_else(|| {
            let start = self.start_at.unwrap_or_default();
            format!("{}/{value}/{start}", self.scenario)
        });
        // Without the address of who did it, nothing says that it is an attack, and it would
        // be related to what fails on the same server or website.
        // It is not of only one if others were banned with it.
        let several = targets.len() > 1;
        let address = source
            .scope
            .is_some_and(|scope| scope.eq_ignore_ascii_case("ip"))
            && value.parse::<IpAddr>().is_ok();
        let mut details =
            Details::new(key, nature, severity, format!("{who} {was} {done}: {rule}"))
                .summary(lines.join("\n"));
        for (name, value) in context {
            details = details.label(name, value);
        }
        // The page reads these, so they are not of the context.
        details = details.label("scenario", &self.scenario);
        for (name, value) in known {
            details = details.label(name, value);
        }
        if let Some(service) = service {
            details = details.service(service);
        }
        if let Some(site) = site.filter(|_| address && !several) {
            details = details.about(SubjectKind::Site, site);
        }
        if address {
            details = details
                .link("CrowdSec", format!("https://app.crowdsec.net/cti/{value}"))
                .label("ip", &value);
        }
        if address && !several {
            details = details.about(SubjectKind::Address, value);
            for server in servers {
                details = details.about(SubjectKind::Server, server);
            }
        }
        details.clamp()
    }

    /// What its events say of something.
    fn seen(&self, name: &str) -> Option<String> {
        let events = self.events.iter().flatten();
        events
            .filter_map(|event| event.meta.as_ref())
            .flatten()
            .find(|meta| meta.key.as_deref() == Some(name))
            .and_then(|meta| meta.value.clone())
            .filter(|value| !value.is_empty())
    }
}

/// What CrowdSec did about an attack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// A ban, a captcha or any other decision.
    Blocked,
    /// It would have been, but its rule is being tried.
    Simulated,
    /// It was only seen.
    Allowed,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Simulated => "simulated",
            Self::Allowed => "allowed",
        }
    }
}

/// Who saw an attack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum Tool {
    Crowdsec,
    Fail2ban,
}

impl Tool {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Crowdsec => "crowdsec",
            Self::Fail2ban => "fail2ban",
        }
    }
}

/// How long an address is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Length {
    Of(SignedDuration),
    ForGood,
}

/// Where an address is blocked.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Place {
    /// CrowdSec tells all its servers.
    Everywhere,
    /// fail2ban only does it in its own.
    On(String),
    /// In its own too, but it did not say which one that is.
    Somewhere,
}

/// What an incident of CrowdSec or fail2ban tells about an attack.
#[derive(Debug, PartialEq, Eq)]
pub struct Attack {
    pub tool: Tool,
    /// An address or a range. Not for a list that was imported.
    pub address: Option<String>,
    pub rule: String,
    pub country: Option<String>,
    pub network: Option<String>,
    pub spot: Option<Spot>,
    /// The website, or the service and its server.
    pub target: Option<String>,
    pub outcome: Outcome,
    pub events: Option<u32>,
    /// None if it did not say it, and then nobody knows if it goes on.
    pub duration: Option<Length>,
    pub place: Place,
}

impl Attack {
    pub fn read(incident: &Incident) -> Self {
        let label = |name: &str| incident.labels.get(name).cloned();
        // Before there were labels for these, only the message had them.
        let old = !incident.labels.contains_key("outcome");
        let line = |name: &str| {
            let mut lines = incident.summary.lines().filter(|_| old);
            lines.find_map(|line| Some(line.strip_prefix(name)?.strip_prefix(": ")?.to_owned()))
        };
        let (country, network) = match line("From") {
            None => (None, None),
            Some(from) => match from.split_once(", ") {
                Some((country, network)) if country.len() == 2 => {
                    (Some(country.to_owned()), Some(network.to_owned()))
                }
                _ if from.len() == 2 => (Some(from), None),
                _ => (None, Some(from)),
            },
        };
        let outcome = match label("outcome").as_deref() {
            Some("simulated") => Outcome::Simulated,
            Some("allowed") => Outcome::Allowed,
            Some(_) => Outcome::Blocked,
            None if incident.severity > Severity::Info => Outcome::Allowed,
            None if incident.title.contains(" would have been ") => Outcome::Simulated,
            None => Outcome::Blocked,
        };
        // The title begins with who it was, which may be a range.
        let who = incident.title.split(' ').next().unwrap_or_default();
        let is_address = |text: &&str| {
            let ip = text.split('/').next().unwrap_or_default();
            ip.parse::<IpAddr>().is_ok()
        };
        // Many tools name only the kind of service, the same in every server.
        let target = match (&incident.service, label("server")) {
            (Some(service), Some(server)) if !service.contains('.') => {
                Some(format!("{service} on {server}"))
            }
            (service, _) => service.clone(),
        };
        Self {
            tool: Tool::Crowdsec,
            address: Some(who)
                .filter(is_address)
                .map(str::to_owned)
                .or_else(|| label("ip")),
            rule: rule(&label("scenario").unwrap_or_default()).to_owned(),
            country: label("country").or(country),
            network: label("network").or(network),
            spot: label("coordinates").and_then(|text| Spot::read(&text)),
            target,
            outcome,
            events: label("events")
                .or_else(|| line("Events"))
                .and_then(|count| count.parse().ok()),
            duration: label("duration")
                .or_else(|| line("Duration"))
                .and_then(|duration| duration.parse().ok())
                .map(Length::Of),
            place: Place::Everywhere,
        }
    }
}

/// "crowdsecurity/ssh-bf" is "ssh-bf". The ones of `cscli` are a sentence.
pub fn rule(scenario: &str) -> &str {
    match scenario.split_once('/') {
        Some((_, name)) if !name.is_empty() && !scenario.contains(' ') => name,
        _ => scenario,
    }
}

/// Each value is a list of texts, written as JSON inside a text. An empty one may be
/// "null".
fn texts(value: &str) -> Vec<String> {
    match serde_json::from_str::<Option<Vec<String>>>(value) {
        Ok(texts) => texts.unwrap_or_default(),
        Err(_) => vec![value.to_owned()],
    }
}

fn context(meta: Vec<Meta>) -> BTreeMap<String, String> {
    meta.into_iter()
        .filter_map(|meta| Some((meta.key?, meta.value?)))
        .map(|(name, value)| (name, texts(&value).join(", ")))
        .filter(|(name, value)| !name.is_empty() && !value.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use serde_json::{Value, json};

    use super::*;
    use crate::incident::Status;

    fn alert() -> Value {
        json!({
            "uuid": "0b5c", "scenario": "crowdsecurity/ssh-bf", "scenario_hash": "",
            "scenario_version": "", "message": "Ip 198.51.100.23 performed ...",
            "events_count": 6, "capacity": 5, "leakspeed": "10s", "simulated": false,
            "start_at": "2026-01-01T00:00:00Z", "stop_at": "2026-01-01T00:00:09Z",
            "labels": null, "remediation": true,
            "source": {"scope": "Ip", "value": "198.51.100.23", "ip": "198.51.100.23",
                       "cn": "FR", "as_name": "Example SAS", "as_number": "64500"},
            "decisions": [{"type": "ban", "value": "198.51.100.23", "scope": "Ip",
                           "duration": "4h", "origin": "crowdsec",
                           "scenario": "crowdsecurity/ssh-bf"}],
            "events": [{"timestamp": "", "meta": [{"key": "service", "value": "ssh"}]}],
            "meta": [{"key": "server", "value": "[\"app-1\",\"app-2\"]"}],
        })
    }

    fn told(alert: Value) -> Details {
        let body = json!([alert]).to_string();
        match parse(body.as_bytes(), None).unwrap().remove(0) {
            Event::Notice(details) => details,
            other => panic!("{other:?}"),
        }
    }

    fn with(changes: Value) -> Details {
        let mut alert = alert();
        for (name, value) in changes.as_object().unwrap() {
            alert[name] = value.clone();
        }
        told(alert)
    }

    #[test]
    fn reads_a_ban() {
        let details = told(alert());
        assert_eq!(details.title, "198.51.100.23 was banned: ssh-bf");
        assert_eq!(
            details.summary,
            "Events: 6\nDuration: 4h\nFrom: FR, Example SAS\nserver: app-1, app-2"
        );
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Security, Severity::Info)
        );
        assert_eq!(details.key, "0b5c");
        assert_eq!(details.service.as_deref(), Some("ssh"));
        let labels: Vec<_> = details.labels.iter().map(|(n, v)| (&**n, &**v)).collect();
        assert_eq!(
            labels,
            [
                ("country", "FR"),
                ("duration", "4h"),
                ("events", "6"),
                ("ip", "198.51.100.23"),
                ("network", "Example SAS"),
                ("outcome", "blocked"),
                ("scenario", "crowdsecurity/ssh-bf"),
                ("server", "app-1, app-2"),
            ]
        );
        assert_eq!(
            details.links[0].url,
            "https://app.crowdsec.net/cti/198.51.100.23"
        );
    }

    #[test]
    fn keeps_where_it_is_from() {
        let coordinates = |latitude: Value, longitude: Value| {
            let source = json!({"scope": "Ip", "value": "198.51.100.23",
                                "latitude": latitude, "longitude": longitude});
            let details = with(json!({"source": source}));
            details.labels.get("coordinates").cloned()
        };
        let kept = coordinates(json!(48.8582), json!(-2.3387)).unwrap();
        assert_eq!(kept, "48.9, -2.3");
        assert_eq!(Spot::read(&kept).unwrap().degrees(), [48.9, -2.3]);
        for (latitude, longitude) in [
            (json!(0), json!(0)),
            (json!(91), json!(0)),
            (json!(null), json!(2)),
        ] {
            assert_eq!(coordinates(latitude, longitude), None);
        }
        assert_eq!(Spot::read("somewhere"), None);
    }

    #[test]
    fn says_what_was_done() {
        let decision = |kind: &str, value: &str| json!({"type": kind, "value": value});
        for (changes, title, severity) in [
            (
                json!({"simulated": true}),
                "198.51.100.23 would have been banned: ssh-bf",
                Severity::Info,
            ),
            (
                json!({"decisions": null}),
                "198.51.100.23 was not blocked: ssh-bf",
                Severity::Warning,
            ),
            (
                json!({"decisions": null, "simulated": true}),
                "198.51.100.23 was not blocked: ssh-bf",
                Severity::Warning,
            ),
            (
                json!({"decisions": [decision("captcha", "198.51.100.23")]}),
                "198.51.100.23 was given captcha: ssh-bf",
                Severity::Info,
            ),
            (
                json!({"decisions": [decision("ban", "198.51.100.0/24")]}),
                "198.51.100.0/24 was banned: ssh-bf",
                Severity::Info,
            ),
            (
                json!({"decisions": [decision("ban", "198.51.100.23"), decision("ban", "198.51.100.40")],
                       "scenario": "import a/b.txt: 2 IPs", "source": {"scope": "", "value": ""}}),
                "2 addresses were banned: import a/b.txt: 2 IPs",
                Severity::Info,
            ),
        ] {
            let details = with(changes);
            assert_eq!(
                (details.title.as_str(), details.severity),
                (title, severity)
            );
        }
    }

    #[test]
    fn it_is_about_each_server() {
        let source = json!({"scope": "Ip", "value": " 198.51.100.23 "});
        let details = with(json!({"source": source}));
        let about: Vec<_> = details.about.iter().map(|one| &*one.value).collect();
        assert_eq!(about, ["198.51.100.23", "app-1", "app-2"]);
        assert_eq!(details.labels["server"], "app-1, app-2");
        assert_eq!(details.labels["ip"], "198.51.100.23");
        assert!(details.links[0].url.ends_with("/198.51.100.23"));

        let details = with(json!({"meta": [{"key": "server", "value": "null"}]}));
        assert_eq!(details.about.len(), 1);
        assert!(!details.labels.contains_key("server"));
        assert!(!details.summary.contains("null"));
    }

    #[test]
    fn without_an_address_it_is_about_nothing() {
        let events = json!([{"meta": [{"key": "target_fqdn", "value": "shop.example.com"}]}]);
        let meta = json!([{"key": "server", "value": "[\"app-1\"]"}]);
        for (scope, value, expected) in [
            ("Ip", "198.51.100.23", 3),
            ("Range", "198.51.100.0/24", 0),
            ("Country", "FR", 0),
            ("", "", 0),
        ] {
            let source = json!({"scope": scope, "value": value});
            let details = with(json!({"events": events, "meta": meta, "source": source}));
            assert_eq!(details.about.len(), expected, "{scope}");
            assert_eq!(details.labels["server"], "app-1");
            assert_eq!(details.service.as_deref(), Some("shop.example.com"));
        }
    }

    #[test]
    fn a_list_of_addresses_is_not_about_one() {
        let events = json!([{"meta": [{"key": "target_fqdn", "value": "shop.example.com"}]}]);
        let ban = |value: &str| json!({"type": "ban", "value": value, "scope": "Ip"});
        for (others, expected) in [
            (vec![ban("198.51.100.23"), ban("198.51.100.40")], 0),
            (vec![ban("198.51.100.23"), ban("198.51.100.23")], 4),
        ] {
            let details = with(json!({"events": events, "decisions": others}));
            assert_eq!(details.about.len(), expected);
            assert_eq!(details.labels["ip"], "198.51.100.23");
        }
    }

    #[test]
    fn the_service_is_the_website_if_there_is_one() {
        let events = json!([{"meta": [{"key": "service", "value": "http"}]},
                            {"meta": [{"key": "target_fqdn", "value": "shop.example.com"}]}]);
        let details = with(json!({"events": events}));
        assert_eq!(details.service.as_deref(), Some("shop.example.com"));
    }

    #[test]
    fn without_a_uuid_each_attack_is_another() {
        let first = with(json!({"uuid": ""}));
        let second = with(json!({"uuid": null, "start_at": "2026-01-02T00:00:00Z"}));
        assert_eq!(
            first.key,
            "crowdsecurity/ssh-bf/198.51.100.23/2026-01-01T00:00:00Z"
        );
        assert_ne!(first.key, second.key);
    }

    fn kept(details: Details) -> Incident {
        Incident {
            id: 1,
            source: "crowdsec".into(),
            status: Status::Notice,
            nature: details.nature,
            severity: details.severity,
            title: details.title,
            summary: details.summary,
            service: details.service,
            labels: details.labels,
            links: details.links,
            about: Vec::new(),
            count: 1,
            episode: 1,
            reminder: None,
            recurring_since: Timestamp::UNIX_EPOCH,
            returned_as: None,
            first_seen: Timestamp::UNIX_EPOCH,
            last_seen: Timestamp::UNIX_EPOCH,
            resolved_at: None,
            acknowledged_by: None,
            silenced: None,
        }
    }

    /// Those kept before the labels were there have to say the same.
    #[test]
    fn an_attack_is_read_from_its_incident_with_or_without_labels() {
        let decision = json!([{"type": "ban", "value": "198.51.100.0/24", "duration": "3h59m49s"}]);
        for (changes, address, outcome) in [
            (json!({}), "198.51.100.23", Outcome::Blocked),
            (
                json!({"simulated": true}),
                "198.51.100.23",
                Outcome::Simulated,
            ),
            (
                json!({"decisions": null}),
                "198.51.100.23",
                Outcome::Allowed,
            ),
            (
                json!({"decisions": decision}),
                "198.51.100.0/24",
                Outcome::Blocked,
            ),
        ] {
            let new = kept(with(changes));
            let mut old = new.clone();
            old.labels
                .retain(|name, _| ["ip", "scenario", "server"].contains(&&**name));
            let attack = Attack::read(&new);
            assert_eq!(attack, Attack::read(&old));
            assert_eq!(attack.address.as_deref(), Some(address));
            assert_eq!((attack.outcome, attack.events), (outcome, Some(6)));
            assert_eq!(attack.country.as_deref(), Some("FR"));
            assert_eq!(attack.network.as_deref(), Some("Example SAS"));
            assert_eq!(attack.target.as_deref(), Some("ssh on app-1, app-2"));
            assert_eq!(attack.duration.is_some(), outcome != Outcome::Allowed);
        }
    }

    #[test]
    fn an_attack_may_say_little() {
        let attack = Attack::read(&kept(told(json!({"scenario": "import a: 2 IPs"}))));
        assert_eq!((attack.address, attack.duration), (None, None));
        assert_eq!((attack.country, attack.target), (None, None));
        assert_eq!(attack.rule, "import a: 2 IPs");
    }

    #[test]
    fn needs_little_and_refuses_the_rest() {
        assert_eq!(
            told(json!({"scenario": "a/b"})).title,
            "Somebody was not blocked: b"
        );
        assert_eq!(parse(b"[]", None), Ok(vec![]));
        for body in ["{}", "[{}]", "<HTTP_body>"] {
            assert!(parse(body.as_bytes(), None).is_err(), "{body}");
        }
    }
}
