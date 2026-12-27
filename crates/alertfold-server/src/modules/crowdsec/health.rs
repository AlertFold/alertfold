//! Whether CrowdSec does its work: if it reads the logs, if it understands them and
//! if somebody blocks what it decides. Its metrics only count since it started, so
//! they are read every minute to know what is going on now.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{extract::State, response::Response};
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use tokio::sync::watch;
use tracing::warn;

use crate::{api, app::App, sources::crowdsec::rule};

const EVERY: Duration = Duration::from_secs(60);
const MAX_BODY: usize = 8 * 1024 * 1024;
/// How long each point of the history is, in seconds, and how many: a day.
const SLOT: i64 = 600;
const SLOTS: usize = 144;
/// A server asks every few seconds what to block.
const SILENT: SignedDuration = SignedDuration::from_mins(10);
/// A server that is gone for this long was removed.
const REMOVED: SignedDuration = SignedDuration::from_hours(24);
const NOT_READING: SignedDuration = SignedDuration::from_mins(30);
/// With fewer lines than these, that none is understood means nothing.
const ENOUGH_LINES: u64 = 100;

/// One CrowdSec, and what it said.
pub struct Engine {
    pub source: String,
    url: String,
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    since: Option<Timestamp>,
    checked_at: Option<Timestamp>,
    error: Option<String>,
    last: Option<Reading>,
    /// When something was last read.
    read_at: Option<Timestamp>,
    servers: BTreeMap<String, Server>,
    history: VecDeque<Point>,
}

/// What the metrics said once.
#[derive(Debug, Default, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Reading {
    version: Option<String>,
    #[cfg_attr(test, ts(type = "string | null"))]
    started_at: Option<Timestamp>,
    /// Since it started, those with the most lines first.
    logs: Vec<Logs>,
    /// Lines from who is in a list of allowed ones, since it started.
    #[cfg_attr(test, ts(type = "number"))]
    ignored: u64,
    rules: Vec<Rule>,
    /// By where they come from, those with the most first.
    blocks: Vec<Blocks>,
    /// How many times each server asked what to block.
    #[serde(skip)]
    asked: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Logs {
    /// "syslog", "traefik" and so on.
    name: String,
    #[cfg_attr(test, ts(type = "number"))]
    read: u64,
    #[cfg_attr(test, ts(type = "number"))]
    understood: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Rule {
    name: String,
    /// Addresses that may end up breaking it.
    #[cfg_attr(test, ts(type = "number"))]
    watching: u64,
    /// The alerts that CrowdSec keeps.
    #[cfg_attr(test, ts(type = "number"))]
    alerts: u64,
    /// Those that Alertfold keeps.
    told: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Blocks {
    origin: String,
    #[cfg_attr(test, ts(type = "number"))]
    count: u64,
}

/// One that asks what to block, and blocks it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Server {
    name: String,
    #[cfg_attr(test, ts(type = "string"))]
    known_since: Timestamp,
    /// Unknown until it asks again.
    #[cfg_attr(test, ts(type = "string | null"))]
    asked_at: Option<Timestamp>,
    silent: bool,
}

/// Lines in ten minutes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Point {
    #[cfg_attr(test, ts(type = "string"))]
    at: Timestamp,
    #[cfg_attr(test, ts(type = "number"))]
    read: u64,
    #[cfg_attr(test, ts(type = "number"))]
    understood: u64,
}

/// Something that somebody should look at, the worst first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Problem {
    Unreachable {
        error: String,
    },
    /// No line for a while.
    NotReading {
        #[cfg_attr(test, ts(type = "string"))]
        since: Timestamp,
    },
    /// Nobody asks what to block.
    NoServers,
    SilentServer {
        name: String,
        #[cfg_attr(test, ts(type = "string"))]
        since: Timestamp,
    },
    NotUnderstood {
        logs: String,
    },
    /// Alertfold does not know of its alerts.
    Untold {
        rule: String,
        #[cfg_attr(test, ts(type = "number"))]
        alerts: u64,
    },
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct EngineHealth {
    source: String,
    #[cfg_attr(test, ts(type = "string | null"))]
    checked_at: Option<Timestamp>,
    problems: Vec<Problem>,
    /// The last one that could be read.
    reading: Option<Reading>,
    servers: Vec<Server>,
    history: Vec<Point>,
}

/// Those whose source says where the metrics are.
pub async fn page(State(app): State<Arc<App>>) -> Response {
    let read = async {
        let mut found = Vec::new();
        for engine in &app.engines {
            let names = vec![engine.source.clone()];
            let mut told: HashMap<String, usize> = HashMap::new();
            for incident in app.store.since(names, Timestamp::UNIX_EPOCH).await? {
                if let Some(scenario) = incident.labels.get("scenario") {
                    *told.entry(rule(scenario).to_owned()).or_default() += 1;
                }
            }
            found.push(engine.health(&told, Timestamp::now()));
        }
        Ok(Some(found))
    };
    api::answer(read.await)
}

impl Engine {
    pub fn new(source: String, url: String) -> Self {
        Self {
            source,
            url,
            seen: Mutex::default(),
        }
    }

    pub async fn run(self: Arc<Self>, http: reqwest::Client, mut stop: watch::Receiver<bool>) {
        while !*stop.borrow() {
            let read = self.read(&http).await;
            if let Err(error) = &read {
                warn!(source = self.source, error, "cannot read the metrics");
            }
            self.lock().take(read, Timestamp::now());
            tokio::select! {
                () = tokio::time::sleep(EVERY) => {}
                _ = stop.changed() => {}
            }
        }
    }

    async fn read(&self, http: &reqwest::Client) -> Result<Reading, String> {
        // Without the address, which may have a password.
        let failed = |error: reqwest::Error| {
            let error = error.without_url();
            let cause = std::error::Error::source(&error).map(|cause| format!(": {cause}"));
            format!("{error}{}", cause.unwrap_or_default())
        };
        let request = http.get(&self.url).send().await;
        let mut response = request
            .and_then(reqwest::Response::error_for_status)
            .map_err(failed)?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BODY {
                return Err("it answered too much".to_owned());
            }
        }
        Reading::parse(&String::from_utf8_lossy(&body))
            .ok_or_else(|| "what it answered are not the metrics of CrowdSec".to_owned())
    }

    /// As if its metrics had said this, for the demo.
    pub fn take(&self, metrics: &str, now: Timestamp) {
        let reading = Reading::parse(metrics).ok_or_else(|| "not of CrowdSec".to_owned());
        self.lock().take(reading, now);
    }

    fn health(&self, told: &HashMap<String, usize>, now: Timestamp) -> EngineHealth {
        self.lock().health(&self.source, told, now)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Seen {
    fn take(&mut self, read: Result<Reading, String>, now: Timestamp) {
        self.since.get_or_insert(now);
        self.checked_at = Some(now);
        let reading = match read {
            Ok(reading) => reading,
            Err(error) => {
                self.error = Some(error);
                return;
            }
        };
        self.error = None;
        for (name, count) in &reading.asked {
            let before = self.last.as_ref().and_then(|last| last.asked.get(name));
            let server = self.servers.entry(name.clone()).or_insert_with(|| Server {
                name: name.clone(),
                known_since: now,
                asked_at: None,
                silent: false,
            });
            if before.is_some_and(|before| before != count) {
                server.asked_at = Some(now);
            }
        }
        self.servers
            .retain(|_, server| now.duration_since(server.heard()) < REMOVED);

        if let Some(last) = &self.last {
            let (read, understood) = reading.lines();
            let (read_before, understood_before) = last.lines();
            // If it is less, it started again.
            let read = read.checked_sub(read_before).unwrap_or(read);
            let understood = understood
                .checked_sub(understood_before)
                .unwrap_or(understood);
            if read > 0 {
                self.read_at = Some(now);
            }
            let slot = now.as_second().div_euclid(SLOT) * SLOT;
            let at = Timestamp::from_second(slot).unwrap_or(now);
            match self.history.back_mut().filter(|point| point.at == at) {
                Some(point) => {
                    point.read += read;
                    point.understood += understood;
                }
                None => self.history.push_back(Point {
                    at,
                    read,
                    understood,
                }),
            }
            while self.history.len() > SLOTS {
                self.history.pop_front();
            }
        }
        self.last = Some(reading);
    }

    fn health(&self, source: &str, told: &HashMap<String, usize>, now: Timestamp) -> EngineHealth {
        let mut reading = self.last.clone();
        for rule in reading.iter_mut().flat_map(|reading| &mut reading.rules) {
            rule.told = told.get(&rule.name).copied().unwrap_or_default();
        }
        let mut servers: Vec<_> = self.servers.values().cloned().collect();
        let mut problems = Vec::new();
        if let Some(error) = &self.error {
            // Nothing is known of the rest.
            let error = error.clone();
            problems.push(Problem::Unreachable { error });
        } else if let (Some(reading), Some(since)) = (&reading, self.since) {
            let since = self.read_at.unwrap_or(since);
            if now.duration_since(since) > NOT_READING {
                problems.push(Problem::NotReading { since });
            }
            if servers.is_empty() {
                problems.push(Problem::NoServers);
            }
            for server in &mut servers {
                let since = server.heard();
                server.silent = now.duration_since(since) > SILENT;
                if server.silent {
                    let name = server.name.clone();
                    problems.push(Problem::SilentServer { name, since });
                }
            }
            for logs in &reading.logs {
                if logs.understood == 0 && logs.read >= ENOUGH_LINES {
                    let logs = logs.name.clone();
                    problems.push(Problem::NotUnderstood { logs });
                }
            }
            for rule in &reading.rules {
                if rule.told == 0 && rule.alerts > 0 {
                    problems.push(Problem::Untold {
                        rule: rule.name.clone(),
                        alerts: rule.alerts,
                    });
                }
            }
        }
        EngineHealth {
            source: source.to_owned(),
            checked_at: self.checked_at,
            problems,
            reading,
            servers,
            history: self.history.iter().cloned().collect(),
        }
    }
}

impl Server {
    fn heard(&self) -> Timestamp {
        self.asked_at.unwrap_or(self.known_since)
    }
}

impl Reading {
    /// None if it does not say that it is CrowdSec.
    fn parse(text: &str) -> Option<Self> {
        let mut reading = Self::default();
        let mut logs: BTreeMap<String, Logs> = BTreeMap::new();
        let mut rules: BTreeMap<String, Rule> = BTreeMap::new();
        let mut blocks: BTreeMap<String, u64> = BTreeMap::new();
        for sample in text.lines().filter_map(Sample::parse) {
            let label = |name: &str| sample.labels.get(name).cloned().unwrap_or_default();
            let count = sample.count();
            match sample.name {
                "cs_info" => reading.version = Some(label("version")),
                "process_start_time_seconds" => {
                    reading.started_at = Timestamp::from_second(count.try_into().ok()?).ok();
                }
                "cs_parser_hits_ok_total" | "cs_parser_hits_ko_total" => {
                    let name = label("acquis_type");
                    let entry = logs.entry(name.clone()).or_insert(Logs {
                        name,
                        read: 0,
                        understood: 0,
                    });
                    entry.read += count;
                    if sample.name == "cs_parser_hits_ok_total" {
                        entry.understood += count;
                    }
                }
                "cs_node_wl_hits_ok_total" => reading.ignored += count,
                "cs_buckets" | "cs_alerts" => {
                    let watching = sample.name == "cs_buckets";
                    let scenario = label(if watching { "name" } else { "reason" });
                    // A decision made by hand is not of a rule, and says what it did.
                    if scenario.contains(' ') || scenario.is_empty() {
                        continue;
                    }
                    let name = rule(&scenario).to_owned();
                    let entry = rules.entry(name.clone()).or_insert_with(|| Rule {
                        name,
                        ..Rule::default()
                    });
                    if watching {
                        entry.watching += count;
                    } else {
                        entry.alerts += count;
                    }
                }
                "cs_active_decisions" => *blocks.entry(label("origin")).or_default() += count,
                "cs_lapi_bouncer_requests_total" => {
                    *reading.asked.entry(label("bouncer")).or_default() += count;
                }
                _ => {}
            }
        }
        reading.version.as_ref()?;
        reading.logs = logs.into_values().collect();
        reading
            .logs
            .sort_by_key(|logs| std::cmp::Reverse(logs.read));
        reading.rules = rules.into_values().collect();
        reading
            .rules
            .sort_by_key(|rule| std::cmp::Reverse((rule.alerts, rule.watching)));
        let blocks = blocks.into_iter();
        reading.blocks = blocks
            .map(|(origin, count)| Blocks { origin, count })
            .collect();
        reading
            .blocks
            .sort_by_key(|blocks| std::cmp::Reverse(blocks.count));
        Some(reading)
    }

    /// Read and understood.
    fn lines(&self) -> (u64, u64) {
        let logs = self.logs.iter();
        logs.fold((0, 0), |(read, understood), logs| {
            (read + logs.read, understood + logs.understood)
        })
    }
}

/// A line of the format of Prometheus.
struct Sample<'a> {
    name: &'a str,
    labels: BTreeMap<&'a str, String>,
    value: f64,
}

impl<'a> Sample<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let line = line.trim();
        if line.starts_with('#') {
            return None;
        }
        let end = line.find(['{', ' '])?;
        let (name, mut rest) = line.split_at(end);
        let mut labels = BTreeMap::new();
        if let Some(inside) = rest.strip_prefix('{') {
            rest = inside;
            loop {
                rest = rest.trim_start_matches([',', ' ']);
                if let Some(after) = rest.strip_prefix('}') {
                    rest = after;
                    break;
                }
                let (label, after) = rest.split_once("=\"")?;
                let (value, after) = quoted(after)?;
                labels.insert(label, value);
                rest = after;
            }
        }
        let value = rest.split_whitespace().next()?.parse().ok()?;
        Some(Self {
            name,
            labels,
            value,
        })
    }

    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "it counts things, and `as` keeps to the limits"
    )]
    fn count(&self) -> u64 {
        self.value as u64
    }
}

/// The text until its closing quote, and what is after it.
fn quoted(text: &str) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut chars = text.char_indices();
    while let Some((at, char)) = chars.next() {
        match char {
            '"' => return Some((value, &text[at + 1..])),
            '\\' => match chars.next()?.1 {
                'n' => value.push('\n'),
                other => value.push(other),
            },
            other => value.push(other),
        }
    }
    None
}

/// For the pages.
#[cfg(test)]
pub fn types(config: &ts_rs::Config) -> [String; 8] {
    use ts_rs::TS;
    [
        Logs::decl(config),
        Rule::decl(config),
        Blocks::decl(config),
        Reading::decl(config),
        Server::decl(config),
        Point::decl(config),
        Problem::decl(config),
        EngineHealth::decl(config),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From CrowdSec 1.8.3.
    const METRICS: &str = include_str!("metrics.txt");

    fn at(minute: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + minute * 60).unwrap()
    }

    fn reading(lines: u64, asked: u64) -> Reading {
        let mut reading = Reading::parse(METRICS).unwrap();
        reading.logs[0].read = lines;
        reading.logs[0].understood = lines / 2;
        reading.asked.insert("edge-1".into(), asked);
        reading
    }

    fn told() -> HashMap<String, usize> {
        let rules = ["ssh-bf", "ssh-bf_user-enum", "ssh-slow-bf"];
        rules.map(|rule| (rule.to_owned(), 1)).into()
    }

    #[test]
    fn reads_what_crowdsec_answers() {
        let reading = Reading::parse(METRICS).unwrap();
        assert!(reading.version.unwrap().starts_with("v1.8.3"));
        assert!(reading.started_at.is_some());
        let logs = Logs {
            name: "syslog".into(),
            read: 53,
            understood: 52,
        };
        assert_eq!(reading.logs, [logs]);
        let rules: Vec<_> = reading
            .rules
            .iter()
            .map(|rule| (&*rule.name, rule.alerts, rule.watching))
            .collect();
        assert_eq!(rules.len(), 6);
        assert!(rules.contains(&("ssh-bf", 2, 0)) && rules.contains(&("ssh-time-based-bf", 0, 2)));
        let blocks = Blocks {
            origin: "crowdsec".into(),
            count: 6,
        };
        assert_eq!(reading.blocks, [blocks]);
        assert_eq!((reading.asked["edge-1"], reading.ignored), (1, 12));
    }

    #[test]
    fn only_takes_the_metrics_of_crowdsec() {
        assert_eq!(Reading::parse("<html>Sign in</html>"), None);
        assert_eq!(Reading::parse("go_goroutines 5\n"), None);
        let sample = Sample::parse(r#"a{b="x\"}, y",c="\\"} 1.6e+04 1700000000"#).unwrap();
        assert_eq!(
            (&*sample.labels["b"], &*sample.labels["c"]),
            ("x\"}, y", "\\")
        );
        assert_eq!(sample.count(), 16_000);
        for line in ["", "a", "a{b=\"", "a{b} 1", "a x"] {
            assert!(Sample::parse(line).is_none(), "{line}");
        }
    }

    #[test]
    fn a_server_that_stops_asking_is_a_problem() {
        let mut seen = Seen::default();
        for minute in 0_i64..=5 {
            let asked = minute.unsigned_abs();
            seen.take(Ok(reading(100 * asked, asked)), at(minute));
        }
        let well = seen.health("cs", &told(), at(6));
        assert_eq!(well.problems, []);
        assert_eq!(well.servers[0].asked_at, Some(at(5)));

        // It still counts lines, but nobody asks.
        for minute in 6_i64..=20 {
            seen.take(Ok(reading(100 * minute.unsigned_abs(), 5)), at(minute));
        }
        let health = seen.health("cs", &told(), at(20));
        let silent = Problem::SilentServer {
            name: "edge-1".into(),
            since: at(5),
        };
        assert_eq!(health.problems, [silent]);
        assert!(health.servers[0].silent);
    }

    #[test]
    fn the_history_is_what_was_read_in_each_part() {
        let mut seen = Seen::default();
        // 1_800_000_000 is the start of a part. At the third it started again.
        for (minute, lines) in [(0, 1000), (1, 1100), (2, 40), (12, 60)] {
            seen.take(Ok(reading(lines, 1)), at(minute));
        }
        let read: Vec<_> = seen.history.iter().map(|p| (p.at, p.read)).collect();
        assert_eq!(read, [(at(0), 140), (at(10), 20)]);
        for minute in 13..2_000 {
            seen.take(Ok(reading(60, 1)), at(minute));
        }
        assert_eq!(seen.history.len(), SLOTS);
        let health = seen.health("cs", &told(), at(2_000));
        assert_eq!(health.problems[0], Problem::NotReading { since: at(12) });
    }

    #[test]
    fn says_what_does_not_get_to_alertfold_and_what_is_not_understood() {
        let mut seen = Seen::default();
        let mut one = reading(500, 1);
        one.logs[0].understood = 0;
        seen.take(Ok(one), at(0));
        let mut told = told();
        told.remove("ssh-slow-bf");
        let health = seen.health("cs", &told, at(0));
        let expected = [
            Problem::NotUnderstood {
                logs: "syslog".into(),
            },
            Problem::Untold {
                rule: "ssh-slow-bf".into(),
                alerts: 2,
            },
        ];
        assert_eq!(health.problems, expected);
    }

    #[test]
    fn what_was_known_stays_while_it_does_not_answer() {
        let mut seen = Seen::default();
        seen.take(Ok(reading(10, 1)), at(0));
        seen.take(Err("timeout".into()), at(1));
        let health = seen.health("cs", &told(), at(1));
        let error = "timeout".into();
        assert_eq!(health.problems, [Problem::Unreachable { error }]);
        assert!(health.reading.is_some());
    }
}
