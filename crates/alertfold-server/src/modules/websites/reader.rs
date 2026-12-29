//! Asks a tool what it knows of the websites that it checks. It may be several copies of
//! the same program, each with its own history: all of them are asked, and what they say
//! is kept together.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
};

use jiff::Timestamp;
use reqwest::{StatusCode, Url};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{sync::watch, task::JoinSet};
use tracing::warn;

use crate::{
    channels::{http_builder, http_client},
    checks::{AHEAD, KEPT, Reading},
    settings::{Copies, Read, name_of},
    sources::gatus::{Endpoint, certificates},
    store::Store,
};

const MAX_BODY: usize = 16 * 1024 * 1024;
/// How many checks of each website are asked for each time. If some are missing, they are
/// asked for apart.
const FEW: usize = 20;
/// How many are asked for at once then, and how many times: two weeks of one each minute.
const MANY: usize = 500;
const MAX_PAGES: usize = 40;
/// When it is known from when they are missing, all of them are needed: the days that each one
/// is kept, even with one each second.
const ALL_PAGES: usize = 400;
/// How many times a website waits for a history that cannot be read. A new one, for that of
/// all its copies: once some checks are kept, the old ones that come later are not.
const MAX_WAITS: u32 = 5;

/// A source that is read.
pub struct Reader {
    pub source: String,
    pub settings: Read,
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    read_at: Option<Timestamp>,
    /// When all of them last did.
    whole_at: Option<Timestamp>,
    /// How many copies there were the last time.
    copies: usize,
    problems: BTreeMap<String, Problem>,
}

/// Something that could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(rename = "ReadProblem"))]
pub struct Problem {
    /// Its address, or none if there is no copy at all.
    pub copy: Option<String>,
    pub error: String,
    #[cfg_attr(test, ts(type = "string"))]
    pub since: Timestamp,
}

/// How a source is doing.
pub struct State {
    /// When one of its copies last answered.
    pub read_at: Option<Timestamp>,
    /// When all of them last did. What was not said then is no longer checked.
    pub whole_at: Option<Timestamp>,
    pub copies: usize,
    pub problems: Vec<Problem>,
}

/// One of the programs that answer for a source.
#[derive(Clone)]
struct Copy {
    name: String,
    /// Without a slash at the end.
    base: String,
    http: reqwest::Client,
    sign_in: Option<(String, String)>,
}

/// Why something could not be read.
struct Failed {
    error: String,
    /// None if there was no answer at all.
    status: Option<StatusCode>,
}

impl From<Failed> for String {
    fn from(failed: Failed) -> Self {
        failed.error
    }
}

/// Until when each certificate is good, by the key of its website.
type Certificates = HashMap<String, Timestamp>;

/// By website and copy.
type Known = HashMap<(String, String), Timestamp>;

/// What stays from one time to the next.
struct Memory {
    /// The last check that is kept, with all those before it.
    known: Known,
    /// How many times each website has waited for a history.
    waits: HashMap<String, u32>,
    /// What each copy last said of them, for when it cannot be asked.
    certificates: HashMap<String, Certificates>,
    clients: HashMap<SocketAddr, reqwest::Client>,
    plain: reqwest::Client,
}

impl Reader {
    pub fn new(source: String, settings: Read) -> Self {
        Self {
            source,
            settings,
            seen: Mutex::default(),
        }
    }

    /// What people call where it checks from.
    pub fn place(&self) -> &str {
        self.settings.place.as_deref().unwrap_or(&self.source)
    }

    pub fn state(&self) -> State {
        let seen = self.lock();
        State {
            read_at: seen.read_at,
            whole_at: seen.whole_at,
            copies: seen.copies,
            problems: seen.problems.values().cloned().collect(),
        }
    }

    pub async fn run(self: Arc<Self>, store: Arc<dyn Store>, mut stop: watch::Receiver<bool>) {
        let mut memory = None;
        while !*stop.borrow() {
            tokio::select! {
                () = self.read(&store, &mut memory) => {}
                _ = stop.changed() => break,
            }
            tokio::select! {
                () = tokio::time::sleep(self.settings.every.duration()) => {}
                _ = stop.changed() => {}
            }
        }
    }

    /// As if this had been said, for the demo.
    pub fn take(&self, copies: usize, now: Timestamp) {
        self.settle(copies, copies, true, BTreeMap::new(), now);
    }

    async fn read(&self, store: &Arc<dyn Store>, memory: &mut Option<Memory>) {
        let now = Timestamp::now();
        let memory = match memory {
            Some(memory) => memory,
            None => match Memory::new(&self.source, &**store).await {
                Ok(new) => memory.insert(new),
                Err(error) => {
                    self.settle(0, 0, false, BTreeMap::from([(String::new(), error)]), now);
                    return;
                }
            },
        };
        let mut problems = BTreeMap::new();
        let copies = match self.copies(memory).await {
            Ok(copies) => copies,
            Err(error) => {
                self.settle(0, 0, false, BTreeMap::from([(String::new(), error)]), now);
                return;
            }
        };
        let mut asked = JoinSet::new();
        for copy in &copies {
            let copy = copy.clone();
            asked.spawn(async move {
                let said = copy.websites(now).await;
                (copy, said)
            });
        }
        // Always in the same order, and not as they answer: two addresses may be of the same one,
        // and each check is of the first that says it.
        let mut answers = BTreeMap::new();
        while let Some(done) = asked.join_next().await {
            if let Ok((copy, said)) = done {
                answers.insert(copy.name.clone(), (copy, said));
            }
        }
        let mut answered = 0;
        // One that has just started may not know its websites yet.
        let mut is_all = true;
        // Together, because the first time that a website is seen all its history is taken.
        let mut sites: BTreeMap<String, Vec<(Copy, Endpoint, Option<Timestamp>)>> = BTreeMap::new();
        for (copy, said) in answers.into_values() {
            match said {
                Ok((said, certificates)) => {
                    answered += 1;
                    is_all &= !said.is_empty();
                    let last = memory.certificates.entry(copy.name.clone()).or_default();
                    if let Some(certificates) = certificates {
                        *last = certificates;
                    }
                    for endpoint in said {
                        let certificate = last.get(&endpoint.key).copied();
                        let all = sites.entry(endpoint.key.clone()).or_default();
                        all.push((copy.clone(), endpoint, certificate));
                    }
                }
                Err(error) => {
                    problems.insert(copy.name, error);
                }
            }
        }
        let known_sites: BTreeSet<_> = memory.known.keys().map(|(site, _)| site.clone()).collect();
        let mut readings = Vec::new();
        let mut new = Known::new();
        let mut silent = BTreeSet::new();
        let ahead = now.checked_add(AHEAD).unwrap_or(Timestamp::MAX);
        let kept = now.checked_sub(KEPT).ok();
        // Those that are gone, and not only for a moment, are forgotten.
        if answered == copies.len() && is_all {
            memory.waits.retain(|site, _| sites.contains_key(site));
        }
        memory.known.retain(|(site, name), last| {
            let mut said = sites.get(site).into_iter().flatten();
            Some(*last) >= kept || said.any(|(copy, ..)| copy.name == *name)
        });
        memory
            .certificates
            .retain(|name, _| copies.iter().any(|copy| copy.name == *name));
        for (site, all) in sites {
            let is_known = known_sites.contains(&site);
            let mut is_whole = true;
            let waits = memory.waits.get(&site).copied().unwrap_or_default();
            for (copy, endpoint, certificate) in all {
                let which = (site.clone(), copy.name.clone());
                // Nothing older is taken once some of its checks are kept.
                let from = memory.known.get(&which).copied();
                let from = from.max(kept.filter(|_| is_known || waits >= MAX_WAITS));
                // Once it does not answer, the others do not wait for it again for each website.
                let more = if copy.has_all(&endpoint, from) {
                    Some(Vec::new())
                } else if silent.contains(&copy.name) {
                    None
                } else {
                    let more = copy.before(&endpoint, from).await;
                    let failed = |failed: Failed| {
                        let mut error = failed.error;
                        if failed.status.is_some() {
                            error = format!("the history of {site}: {error}");
                        } else {
                            silent.insert(copy.name.clone());
                        }
                        problems.entry(copy.name.clone()).or_insert(error);
                    };
                    more.map_err(failed).ok()
                };
                let is_missing = more.is_none();
                let mut reading = endpoint.read(&copy.name);
                if is_missing {
                    is_whole = false;
                    // Not even the last ones, or nobody would know that some are missing.
                    // But it still checks the website, and this is not for ever.
                    if waits < MAX_WAITS {
                        leave_out(&mut reading);
                    } else if from.is_some() {
                        // Also if it starts again before it can.
                        reading.missing.push((copy.name.clone(), from));
                    }
                }
                let old = more
                    .into_iter()
                    .flatten()
                    .flat_map(|more| more.read(&copy.name).checks);
                // The last ones are in both.
                let said: BTreeSet<_> = reading.checks.iter().map(|check| check.at).collect();
                reading
                    .checks
                    .extend(old.filter(|check| !said.contains(&check.at)));
                reading.certificate_until = certificate;
                if reading.checks.iter().any(|check| check.at > ahead) {
                    // Those that seem to be from now are old.
                    leave_out(&mut reading);
                    let error = "its clock is ahead, and its checks are not kept";
                    problems
                        .entry(copy.name.clone())
                        .or_insert_with(|| error.to_owned());
                } else if !is_missing {
                    reading.missing.push((copy.name.clone(), None));
                }
                // What is missing is asked for again, also when it no longer waits.
                let last = reading.checks.iter().map(|check| check.at).max();
                if let Some(last) = last.filter(|_| !is_missing) {
                    new.insert(which, last);
                }
                // The checks of all the copies have to be there before any is old.
                match readings.last_mut() {
                    Some(last) if is_same(last, &reading) => join(last, reading),
                    _ => readings.push(reading),
                }
            }
            if is_whole {
                memory.waits.remove(&site);
            } else {
                memory.waits.insert(site.clone(), MAX_WAITS.min(waits + 1));
                if !is_known && waits < MAX_WAITS {
                    new.retain(|(of, _), _| *of != site);
                    if let Some(reading) = readings.last_mut() {
                        leave_out(reading);
                    }
                }
            }
            if readings.iter().map(|one| one.checks.len()).sum::<usize>() >= MANY {
                let kept = self.keep(&**store, &mut readings, &mut new, memory, now);
                if let Err(error) = kept.await {
                    problems.insert(String::new(), error);
                    self.settle(copies.len(), 0, false, problems, now);
                    return;
                }
            }
        }
        let kept = self.keep(&**store, &mut readings, &mut new, memory, now);
        if let Err(error) = kept.await {
            problems.insert(String::new(), error);
            answered = 0;
        }
        self.settle(copies.len(), answered, is_all, problems, now);
    }

    /// Some at a time, so that the alerts do not have to wait for all of them.
    async fn keep(
        &self,
        store: &dyn Store,
        readings: &mut Vec<Reading>,
        new: &mut Known,
        memory: &mut Memory,
        now: Timestamp,
    ) -> Result<(), String> {
        let readings = std::mem::take(readings);
        let kept = store.keep_checks(&self.source, readings, now).await;
        kept.map_err(|error| format!("cannot keep the checks: {error}"))?;
        memory.known.extend(new.drain());
        Ok(())
    }

    async fn copies(&self, memory: &mut Memory) -> Result<Vec<Copy>, String> {
        let settings = &self.settings;
        let sign_in = settings.username.clone().zip(settings.password.as_ref());
        let sign_in = sign_in.map(|(name, password)| (name, password.expose().to_owned()));
        let copy = |name: String, url: &str, http: reqwest::Client| Copy {
            name,
            base: url.trim_end_matches('/').to_owned(),
            http,
            sign_in: sign_in.clone(),
        };
        if settings.copies == Copies::One {
            let all = settings
                .addresses()
                .map(|url| copy(name_of(url).to_owned(), url, memory.plain.clone()));
            return Ok(all.collect());
        }
        let Some(url) = &settings.url else {
            return Ok(Vec::new());
        };
        let parsed = Url::parse(url).map_err(|error| error.to_string())?;
        let host = parsed.host_str().unwrap_or_default();
        let host = host.trim_matches(['[', ']']);
        let port = parsed.port_or_known_default().unwrap_or(80);
        let found = tokio::net::lookup_host((host, port)).await;
        let found = found.map_err(|error| format!("cannot look up its name: {error}"))?;
        let found: BTreeSet<SocketAddr> = found.collect();
        if found.is_empty() {
            return Err("its name has no address".to_owned());
        }
        memory.clients.retain(|address, _| found.contains(address));
        let mut copies = Vec::new();
        for address in found {
            let client = match memory.clients.get(&address) {
                Some(client) => client.clone(),
                None => {
                    // The name is still what it is asked for, and what its certificate says.
                    let client = http_builder().resolve(host, address).build();
                    let client = client.map_err(|error| error.to_string())?;
                    memory.clients.insert(address, client.clone());
                    client
                }
            };
            copies.push(copy(address.ip().to_string(), url, client));
        }
        Ok(copies)
    }

    fn settle(
        &self,
        copies: usize,
        answered: usize,
        is_all: bool,
        problems: BTreeMap<String, String>,
        now: Timestamp,
    ) {
        let mut seen = self.lock();
        for (copy, error) in &problems {
            if !seen.problems.contains_key(copy) {
                warn!(
                    source = self.source,
                    copy, error, "cannot read the websites"
                );
            }
        }
        let since = |copy: &String| seen.problems.get(copy).map_or(now, |before| before.since);
        let problems = problems.into_iter().map(|(copy, error)| {
            let problem = Problem {
                error,
                since: since(&copy),
                copy: Some(copy.clone()).filter(|copy| !copy.is_empty()),
            };
            (copy, problem)
        });
        let problems = problems.collect();
        seen.problems = problems;
        seen.copies = copies;
        if answered > 0 {
            seen.read_at = Some(now);
            if is_all && answered == copies {
                seen.whole_at = Some(now);
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Memory {
    async fn new(source: &str, store: &dyn Store) -> Result<Self, String> {
        let known = store.last_checks(source).await;
        let known = known.map_err(|error| error.to_string())?.into_iter();
        Ok(Self {
            known: known.map(|(site, copy, at)| ((site, copy), at)).collect(),
            waits: HashMap::new(),
            certificates: HashMap::new(),
            clients: HashMap::new(),
            plain: http_client().map_err(|error| error.to_string())?,
        })
    }
}

/// Whether its checks go back to `from`.
fn reaches(some: &Endpoint, from: Option<Timestamp>) -> bool {
    some.oldest()
        .is_none_or(|oldest| from.is_some_and(|from| oldest <= from))
}

fn is_same(one: &Reading, other: &Reading) -> bool {
    one.site == other.site
}

/// What another copy says of the same website.
fn join(one: &mut Reading, other: Reading) {
    let until = [one.certificate_until, other.certificate_until];
    one.certificate_until = until.into_iter().flatten().min();
    one.conditions.extend(other.conditions);
    one.checks.extend(other.checks);
    one.missing.extend(other.missing);
}

/// What it met is of checks that are not kept either.
fn leave_out(reading: &mut Reading) {
    reading.checks.clear();
    reading.conditions.clear();
}

/// And not only for now.
fn is_refusal(status: StatusCode) -> bool {
    let for_now = [StatusCode::REQUEST_TIMEOUT, StatusCode::TOO_MANY_REQUESTS];
    status.is_client_error() && !for_now.contains(&status)
}

impl Copy {
    /// Each website with its last checks, and their certificates if it could be asked.
    async fn websites(
        &self,
        now: Timestamp,
    ) -> Result<(Vec<Endpoint>, Option<Certificates>), String> {
        let path = format!("/api/v1/endpoints/statuses?page=1&pageSize={FEW}");
        let all: Vec<Endpoint> = self.json(&path).await?;
        // It may not have metrics, and it is not a problem.
        let until = match self.get("/metrics").await {
            Ok(metrics) => Some(certificates(&String::from_utf8_lossy(&metrics), now)),
            // It has none, or not for us.
            Err(failed) if failed.status.is_some_and(is_refusal) => Some(HashMap::new()),
            Err(_) => None,
        };
        Ok((all, until))
    }

    /// Whether there is nothing before what was said that is not known.
    fn has_all(&self, endpoint: &Endpoint, from: Option<Timestamp>) -> bool {
        endpoint.count() < FEW || reaches(endpoint, from)
    }

    /// The checks that there were between `from` and those of `endpoint`, or all that
    /// there were.
    async fn before(
        &self,
        endpoint: &Endpoint,
        from: Option<Timestamp>,
    ) -> Result<Vec<Endpoint>, Failed> {
        let mut found = Vec::new();
        let key: String = form_urlencoded::byte_serialize(endpoint.key.as_bytes()).collect();
        // In a path, `+` is not a space.
        let key = key.replace('+', "%20");
        let pages = if from.is_some() { ALL_PAGES } else { MAX_PAGES };
        for page in 1..=pages {
            let path = format!("/api/v1/endpoints/{key}/statuses?page={page}&pageSize={MANY}");
            let some: Endpoint = self.json(&path).await?;
            let is_last = some.count() < MANY || reaches(&some, from);
            found.push(some);
            if is_last {
                return Ok(found);
            }
        }
        match from {
            // Of a new one, what there was before is not needed.
            None => Ok(found),
            Some(_) => Err(Failed {
                error: "it has too many checks".to_owned(),
                status: Some(StatusCode::OK),
            }),
        }
    }

    async fn json<T: DeserializeOwned>(&self, path: &str) -> Result<T, Failed> {
        let body = self.get(path).await?;
        serde_json::from_slice(&body).map_err(|_| Failed {
            error: "what it answered is not from Gatus".to_owned(),
            status: Some(StatusCode::OK),
        })
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, Failed> {
        // Without the address, which is already known.
        let failed = |error: reqwest::Error| {
            let error = error.without_url();
            let cause = std::error::Error::source(&error).map(|cause| format!(": {cause}"));
            Failed {
                status: error.status(),
                error: format!("{error}{}", cause.unwrap_or_default()),
            }
        };
        let mut request = self.http.get(format!("{}{path}", self.base));
        if let Some((name, password)) = &self.sign_in {
            request = request.basic_auth(name, Some(password));
        }
        let response = request.send().await;
        let mut response = response
            .and_then(reqwest::Response::error_for_status)
            .map_err(failed)?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BODY {
                return Err(Failed {
                    error: "it answered too much".to_owned(),
                    status: Some(response.status()),
                });
            }
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::any};

    use super::*;
    use crate::{settings::Every, store::Sqlite};

    /// It says these checks of a website, but not its history if it `fails`.
    async fn gatus(checks: i64, fails: bool) -> MockServer {
        let server = MockServer::start().await;
        // The same ones each time that it is asked, however long the test takes.
        let now = Timestamp::now().as_second();
        let answer = move |request: &Request| {
            let results = (0..checks).map(|ago| {
                let at = Timestamp::from_second(now - ago * 60).unwrap();
                json!({"timestamp": at, "duration": 1_000_000, "success": true})
            });
            let results: Vec<_> = results.collect();
            let site = json!({"name": "Shop", "key": "_shop", "results": results});
            match request.url.path() {
                "/api/v1/endpoints/statuses" => ResponseTemplate::new(200).set_body_json([site]),
                "/metrics" => ResponseTemplate::new(404),
                _ if fails => ResponseTemplate::new(500),
                _ => ResponseTemplate::new(200).set_body_json(site),
            }
        };
        Mock::given(any()).respond_with(answer).mount(&server).await;
        server
    }

    fn reader(urls: Vec<String>) -> Reader {
        let settings = Read {
            url: None,
            urls,
            copies: Copies::One,
            place: None,
            every: Every::default(),
            username: None,
            password: None,
            allow_http: false,
            open: None,
        };
        Reader::new("near".to_owned(), settings)
    }

    fn store() -> Arc<dyn Store> {
        Arc::new(Sqlite::in_memory().unwrap())
    }

    /// What it says of these websites, with checks from some minutes ago.
    fn say(sites: &[(&str, std::ops::Range<i64>)]) -> ResponseTemplate {
        let now = Timestamp::now().as_second();
        let sites = sites.iter().map(|(key, ago)| {
            let results = ago.clone().map(|ago| {
                let at = Timestamp::from_second(now - ago * 60).unwrap();
                json!({"timestamp": at, "duration": 1_000_000, "success": true})
            });
            json!({"name": key, "key": key, "results": results.collect::<Vec<_>>()})
        });
        ResponseTemplate::new(200).set_body_json(sites.collect::<Vec<_>>())
    }

    #[tokio::test]
    async fn a_history_that_cannot_be_read_is_only_of_its_website() {
        let server = MockServer::start().await;
        let answer = |request: &Request| match request.url.path() {
            "/api/v1/endpoints/statuses" => say(&[("a", 0..20), ("b", 0..20)]),
            "/api/v1/endpoints/b/statuses" => {
                let checks = (0..30).map(|ago| {
                    let at = Timestamp::from_second(Timestamp::now().as_second() - ago * 60);
                    json!({"timestamp": at.unwrap(), "duration": 1, "success": true})
                });
                let checks: Vec<_> = checks.collect();
                let site = json!({"name": "b", "key": "b", "results": checks});
                ResponseTemplate::new(200).set_body_json(site)
            }
            _ => ResponseTemplate::new(404),
        };
        Mock::given(any()).respond_with(answer).mount(&server).await;
        let (reader, store) = (reader(vec![server.uri()]), store());
        reader.read(&store, &mut None).await;
        let sites = store.sites().await.unwrap();
        assert!(sites[0].last.is_none() && sites[1].last.is_some());
        let error = &reader.state().problems[0].error;
        assert!(error.contains("the history of a:"), "{error}");
    }

    #[tokio::test]
    async fn a_clock_that_is_ahead_is_a_problem_and_loses_nothing_later() {
        let server = MockServer::start().await;
        let wrong = Mock::given(any()).respond_with(say(&[("a", -15..3)]));
        let wrong = wrong.mount_as_scoped(&server).await;
        let (reader, store) = (reader(vec![server.uri()]), store());
        let mut memory = None;
        reader.read(&store, &mut memory).await;
        assert!(reader.state().problems[0].error.contains("clock"));
        assert!(store.sites().await.unwrap()[0].last.is_none());
        drop(wrong);
        Mock::given(any())
            .respond_with(say(&[("a", 0..5)]))
            .mount(&server)
            .await;
        reader.read(&store, &mut memory).await;
        assert!(reader.state().problems.is_empty());
        assert!(store.sites().await.unwrap()[0].last.is_some());
    }

    #[tokio::test]
    async fn a_clock_that_is_ahead_does_not_say_that_nothing_is_missing() {
        let bad = gatus(FEW as i64, true).await;
        let (reader, store) = (reader(vec![bad.uri()]), store());
        let mut memory = None;
        for _ in 0..=MAX_WAITS {
            reader.read(&store, &mut memory).await;
        }
        let since = store.last_checks("near").await.unwrap();
        assert!(since[0].2 < Timestamp::now() - jiff::SignedDuration::from_hours(47));
        // All that it says is there, but its clock is wrong.
        bad.reset().await;
        let wrong = Mock::given(any()).respond_with(say(&[("_shop", -15..3)]));
        wrong.mount(&bad).await;
        reader.read(&store, &mut memory).await;
        assert!(reader.state().problems[0].error.contains("clock"));
        assert_eq!(store.last_checks("near").await.unwrap(), since);
    }

    #[tokio::test]
    async fn what_is_not_said_for_a_moment_is_not_forgotten() {
        let server = MockServer::start().await;
        let metrics = "gatus_results_certificate_expiration_seconds{key=\"a\"} 864000\n";
        let answer = move |request: &Request| match request.url.path() {
            "/metrics" => ResponseTemplate::new(200).set_body_string(metrics),
            _ => say(&[("a", 0..5)]),
        };
        let first = Mock::given(any()).respond_with(answer);
        let first = first.mount_as_scoped(&server).await;
        let (reader, store) = (reader(vec![server.uri()]), store());
        let mut memory = None;
        reader.read(&store, &mut memory).await;
        let whole_at = reader.state().whole_at;
        assert!(whole_at.is_some());
        drop(first);

        let answer = |request: &Request| match request.url.path() {
            "/metrics" => ResponseTemplate::new(503),
            _ => say(&[("a", 0..5)]),
        };
        let second = Mock::given(any()).respond_with(answer);
        let second = second.mount_as_scoped(&server).await;
        reader.read(&store, &mut memory).await;
        assert!(store.sites().await.unwrap()[0].certificate_until.is_some());
        drop(second);

        // Now it does not want to say it.
        let answer = |request: &Request| match request.url.path() {
            "/metrics" => ResponseTemplate::new(403),
            _ => say(&[("a", 0..5)]),
        };
        let third = Mock::given(any()).respond_with(answer);
        let third = third.mount_as_scoped(&server).await;
        reader.read(&store, &mut memory).await;
        assert!(store.sites().await.unwrap()[0].certificate_until.is_none());
        drop(third);

        // It has just started, and has checked nothing.
        let whole_at = reader.state().whole_at;
        Mock::given(any())
            .respond_with(say(&[]))
            .mount(&server)
            .await;
        reader.read(&store, &mut memory).await;
        assert_eq!(reader.state().whole_at, whole_at);
        assert!(reader.state().read_at > whole_at);
    }

    #[tokio::test]
    async fn a_history_that_was_missing_is_taken_when_it_is_back() {
        let bad = gatus(FEW as i64, true).await;
        let (reader, store) = (reader(vec![bad.uri()]), store());
        let mut memory = None;
        let checks = async || {
            let from = Timestamp::now() - KEPT;
            let parts = store.site_parts(None, from, 24, 3).await.unwrap();
            parts.checks.values().map(|one| one.checks).sum::<i64>()
        };
        for _ in 0..MAX_WAITS + 3 {
            reader.read(&store, &mut memory).await;
        }
        // It no longer waits, but it still says that something is missing.
        assert_eq!(checks().await, FEW as i64);
        assert!(
            reader.state().problems[0]
                .error
                .contains("the history of _shop")
        );
        // It starts again before the history is back.
        reader.read(&store, &mut None).await;
        memory = None;
        bad.reset().await;
        let now = Timestamp::now().as_second();
        let answer = move |request: &Request| {
            let results = (0..100).map(|ago| {
                let at = Timestamp::from_second(now - ago * 60).unwrap();
                json!({"timestamp": at, "duration": 1_000_000, "success": true})
            });
            let results: Vec<_> = results.collect();
            let site = |results| json!({"name": "Shop", "key": "_shop", "results": results});
            match request.url.path() {
                "/api/v1/endpoints/statuses" => {
                    ResponseTemplate::new(200).set_body_json([site(&results[..FEW])])
                }
                "/metrics" => ResponseTemplate::new(404),
                _ => ResponseTemplate::new(200).set_body_json(site(&results[..])),
            }
        };
        Mock::given(any()).respond_with(answer).mount(&bad).await;
        reader.read(&store, &mut memory).await;
        assert!(reader.state().problems.is_empty());
        assert!(checks().await >= 100);
        assert!(memory.unwrap().waits.is_empty());
    }

    #[tokio::test]
    async fn all_that_is_missing_is_taken_however_often_it_checks() {
        let server = MockServer::start().await;
        let now = Timestamp::now().as_second();
        let answer = move |request: &Request| {
            let mut query = request.url.query_pairs();
            let page = query.find(|(name, _)| name == "page").unwrap().1;
            let skip = (page.parse::<i64>().unwrap() - 1) * MANY as i64;
            let results: Vec<_> = (skip..skip + MANY as i64)
                .map(|ago| Timestamp::from_second(now - ago).unwrap())
                .map(|at| json!({"timestamp": at, "duration": 1, "success": true}))
                .collect();
            let site = json!({"name": "Shop", "key": "_shop", "results": results});
            ResponseTemplate::new(200).set_body_json(site)
        };
        Mock::given(any()).respond_with(answer).mount(&server).await;
        let copy = Copy {
            name: "a".to_owned(),
            base: server.uri(),
            http: http_client().unwrap(),
            sign_in: None,
        };
        let shop: Endpoint = copy
            .json("/api/v1/endpoints/_shop/statuses?page=1")
            .await
            .map_err(String::from)
            .unwrap();
        // One each second, for a bit longer than what is taken of a new one.
        let many = (MAX_PAGES * MANY) as i64;
        let from = Timestamp::from_second(now - many - 100).unwrap();
        for (from, count) in [(Some(from), many + MANY as i64), (None, many)] {
            let found = copy.before(&shop, from).await.map_err(String::from);
            let found = found.unwrap().iter().map(Endpoint::count).sum::<usize>();
            assert_eq!(found as i64, count);
        }
    }

    #[tokio::test]
    async fn what_is_gone_is_forgotten() {
        let server = MockServer::start().await;
        let answer = say(&[("a", 0..5)]);
        Mock::given(any()).respond_with(answer).mount(&server).await;
        let (reader, store) = (reader(vec![server.uri()]), store());
        let mut memory = Memory::new("near", &*store).await.unwrap();
        let ago = |hours: i64| Timestamp::now() - jiff::SignedDuration::from_hours(hours);
        for (copy, hours) in [("old", 50), ("late", 1)] {
            let which = ("a".to_owned(), copy.to_owned());
            memory.known.insert(which, ago(hours));
        }
        memory.waits.insert("b".to_owned(), 2);
        memory.certificates.insert("old".to_owned(), HashMap::new());
        let mut memory = Some(memory);
        reader.read(&store, &mut memory).await;
        let memory = memory.unwrap();
        let copies: BTreeSet<_> = memory.known.keys().map(|(_, copy)| copy.as_str()).collect();
        assert_eq!(copies.len(), 2);
        assert!(copies.contains("late") && !copies.contains("old"));
        assert!(memory.waits.is_empty() && !memory.certificates.contains_key("old"));
    }

    #[tokio::test]
    async fn a_new_website_does_not_wait_for_ever() {
        let (good, bad) = (gatus(5, false).await, gatus(FEW as i64, true).await);
        let (reader, store) = (reader(vec![good.uri(), bad.uri()]), store());
        let mut memory = None;
        for _ in 0..MAX_WAITS {
            reader.read(&store, &mut memory).await;
            let sites = store.sites().await.unwrap();
            assert_eq!((sites.len(), &sites[0].last), (1, &None));
        }
        reader.read(&store, &mut memory).await;
        let sites = store.sites().await.unwrap();
        assert!(sites[0].last.as_ref().is_some_and(|last| last.ok));
        assert_eq!(reader.state().problems.len(), 1);
    }
}
