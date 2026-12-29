//! Asks a tool what it knows of the websites that it checks. It may be several copies of
//! the same program, each with its own history: all of them are asked, and what they say
//! is kept together.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
};

use jiff::Timestamp;
use reqwest::Url;
use serde::{Serialize, de::DeserializeOwned};
use tokio::{sync::watch, task::JoinSet};
use tracing::warn;

use crate::{
    channels::{http_builder, http_client},
    checks::{KEPT, Reading},
    settings::{Copies, Read},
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
/// How many times a new website waits for the history of all its copies: once some checks
/// are kept, the old ones that come later are not.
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

/// By website and copy.
type Known = HashMap<(String, String), Timestamp>;

/// What stays from one time to the next.
struct Memory {
    /// The last check that is kept, with all those before it.
    known: Known,
    /// How many times each new website has waited for a history.
    waits: HashMap<String, u32>,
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
        self.settle(copies, copies, BTreeMap::new(), now);
    }

    async fn read(&self, store: &Arc<dyn Store>, memory: &mut Option<Memory>) {
        let now = Timestamp::now();
        let memory = match memory {
            Some(memory) => memory,
            None => match Memory::new(&self.source, &**store).await {
                Ok(new) => memory.insert(new),
                Err(error) => {
                    self.settle(0, 0, BTreeMap::from([(String::new(), error)]), now);
                    return;
                }
            },
        };
        let mut problems = BTreeMap::new();
        let copies = match self.copies(memory).await {
            Ok(copies) => copies,
            Err(error) => {
                self.settle(0, 0, BTreeMap::from([(String::new(), error)]), now);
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
        let mut answered = 0;
        // Together, because the first time that a website is seen all its history is taken.
        let mut sites: BTreeMap<String, Vec<(Copy, Endpoint, Option<Timestamp>)>> = BTreeMap::new();
        while let Some(done) = asked.join_next().await {
            let Ok((copy, said)) = done else { continue };
            match said {
                Ok(said) => {
                    answered += 1;
                    for (endpoint, certificate) in said {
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
        for (site, all) in sites {
            let is_known = known_sites.contains(&site);
            let mut is_whole = true;
            for (copy, endpoint, certificate) in all {
                let which = (site.clone(), copy.name.clone());
                let from = memory.known.get(&which).copied().or_else(|| {
                    let kept = now.checked_sub(KEPT).ok();
                    kept.filter(|_| is_known)
                });
                // Once it fails, the others do not wait for it again for each website.
                let more = if copy.has_all(&endpoint, from) {
                    Some(Vec::new())
                } else if problems.contains_key(&copy.name) {
                    None
                } else {
                    let more = copy.before(&endpoint, from).await;
                    more.map_err(|error| problems.insert(copy.name.clone(), error))
                        .ok()
                };
                let is_missing = more.is_none();
                let mut reading = endpoint.read(&copy.name);
                if is_missing {
                    // Not even the last ones, or nobody would know that some are missing.
                    // But it still checks the website.
                    reading.checks.clear();
                    is_whole = false;
                }
                let old = more
                    .into_iter()
                    .flatten()
                    .flat_map(|more| more.read(&copy.name).checks);
                reading.checks.extend(old);
                reading.certificate_until = certificate;
                if let Some(last) = reading.checks.iter().map(|check| check.at).max() {
                    new.insert(which, last);
                }
                // The checks of all the copies have to be there before any is old.
                match readings.last_mut() {
                    Some(last) if is_same(last, &reading) => join(last, reading),
                    _ => readings.push(reading),
                }
            }
            if is_known || is_whole {
                memory.waits.remove(&site);
            } else {
                let waits = memory.waits.entry(site.clone()).or_default();
                *waits += 1;
                if *waits <= MAX_WAITS {
                    new.retain(|(of, _), _| *of != site);
                    if let Some(reading) = readings.last_mut() {
                        reading.checks.clear();
                    }
                }
            }
            if readings.iter().map(|one| one.checks.len()).sum::<usize>() >= MANY {
                let kept = self.keep(&**store, &mut readings, &mut new, memory, now);
                if let Err(error) = kept.await {
                    problems.insert(String::new(), error);
                    self.settle(copies.len(), 0, problems, now);
                    return;
                }
            }
        }
        let kept = self.keep(&**store, &mut readings, &mut new, memory, now);
        if let Err(error) = kept.await {
            problems.insert(String::new(), error);
            answered = 0;
        }
        self.settle(copies.len(), answered, problems, now);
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
            let all = settings.addresses().map(|url| {
                let name = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
                copy(
                    name.trim_end_matches('/').to_owned(),
                    url,
                    memory.plain.clone(),
                )
            });
            return Ok(all.collect());
        }
        let Some(url) = &settings.url else {
            return Ok(Vec::new());
        };
        let parsed = Url::parse(url).map_err(|error| error.to_string())?;
        let host = parsed.host_str().unwrap_or_default().to_owned();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let found = tokio::net::lookup_host((host.trim_matches(['[', ']']), port)).await;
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
                    let client = http_builder().resolve(&host, address).build();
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
            if answered == copies {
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
    let is_newer = |a: &Reading, b: &Reading| {
        let last = |reading: &Reading| reading.checks.iter().map(|check| check.at).max();
        last(a) > last(b)
    };
    if is_newer(&other, one) {
        one.conditions = other.conditions;
    }
    let until = [one.certificate_until, other.certificate_until];
    one.certificate_until = until.into_iter().flatten().min();
    one.checks.extend(other.checks);
}

impl Copy {
    /// Each website with its last checks, and until when its certificate is good.
    async fn websites(&self, now: Timestamp) -> Result<Vec<(Endpoint, Option<Timestamp>)>, String> {
        let path = format!("/api/v1/endpoints/statuses?page=1&pageSize={FEW}");
        let all: Vec<Endpoint> = self.json(&path).await?;
        // It may not have metrics, and it is not a problem.
        let metrics = self.get("/metrics").await.unwrap_or_default();
        let mut until = certificates(&String::from_utf8_lossy(&metrics), now);
        let all = all.into_iter().map(|endpoint| {
            let until = until.remove(&endpoint.key);
            (endpoint, until)
        });
        Ok(all.collect())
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
    ) -> Result<Vec<Endpoint>, String> {
        let mut found = Vec::new();
        let key: String = form_urlencoded::byte_serialize(endpoint.key.as_bytes()).collect();
        for page in 1..=MAX_PAGES {
            let path = format!("/api/v1/endpoints/{key}/statuses?page={page}&pageSize={MANY}");
            let some: Endpoint = self.json(&path).await?;
            let is_last = some.count() < MANY || reaches(&some, from);
            found.push(some);
            if is_last {
                break;
            }
        }
        Ok(found)
    }

    async fn json<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let body = self.get(path).await?;
        serde_json::from_slice(&body).map_err(|_| "what it answered is not from Gatus".to_owned())
    }

    async fn get(&self, path: &str) -> Result<Vec<u8>, String> {
        // Without the address, which is already known.
        let failed = |error: reqwest::Error| {
            let error = error.without_url();
            let cause = std::error::Error::source(&error).map(|cause| format!(": {cause}"));
            format!("{error}{}", cause.unwrap_or_default())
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
                return Err("it answered too much".to_owned());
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
        let answer = move |request: &Request| {
            let now = Timestamp::now().as_second();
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

    #[tokio::test]
    async fn a_new_website_does_not_wait_for_ever() {
        let (good, bad) = (gatus(5, false).await, gatus(FEW as i64, true).await);
        let settings = Read {
            url: None,
            urls: vec![good.uri(), bad.uri()],
            copies: Copies::One,
            place: None,
            every: Every::default(),
            username: None,
            password: None,
            allow_http: false,
            open: None,
        };
        let reader = Reader::new("near".to_owned(), settings);
        let store: Arc<dyn Store> = Arc::new(Sqlite::in_memory().unwrap());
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
