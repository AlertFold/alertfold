//! What runs and what it is made of: what each tool says of the same image or
//! repository is together, with what can be done about it first.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};

use alertfold_sdk::{Details, Severity, Subject, SubjectKind};
use axum::{extract::State, response::Response};
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;

use crate::{
    api,
    app::App,
    incident::{Incident, Status},
    settings::SourceKind,
    sources::{self, watchtower::Step},
    store::{self, Store},
    subjects::Known,
};

const KINDS: &[SourceKind] = &[
    SourceKind::Trivy,
    SourceKind::Github,
    SourceKind::Diun,
    SourceKind::Watchtower,
];
/// Nobody says that an update was made by hand, so it does not wait for longer.
const DAYS: u32 = 30;
/// Each run of Watchtower says again what waits. If it does not for longer than this,
/// and most run every day or every week, somebody made it.
const DAYS_WITHOUT_REPEATING: u32 = 8;
/// Diun may see an image some time after Watchtower installed it. If it is another
/// one, the next run of Watchtower installs it too.
const LATE: SignedDuration = SignedDuration::from_hours(24);
const MAX_FLAWS: usize = 12;
const MAX_UPDATED: usize = 12;

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Software {
    /// How far back the updates go.
    days: u32,
    /// Those with something to do first, and then the worst.
    things: Vec<Thing>,
    /// The vulnerabilities that several of them have. Not all, if there are many.
    flaws: Vec<Flaw>,
    flaws_total: usize,
    /// Whether an alert has so many that it does not name them all.
    flaws_cut: bool,
    /// The latest updates that were made.
    updated: Vec<Item>,
}

/// An image or a repository.
#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Thing {
    subject: Subject,
    /// Where it runs, if somebody says so.
    servers: Vec<String>,
    /// The repository of an image, or the images of a repository.
    made: Vec<String>,
    /// What is open, the worst first.
    problems: Vec<Item>,
    /// The versions that wait for somebody, the latest first.
    updates: Vec<Item>,
    /// Whether there is something to do. If not, nobody has fixed it yet.
    to_do: bool,
    /// Whether nobody is on it yet.
    needs_somebody: bool,
}

/// What a tool said.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Item {
    #[cfg_attr(test, ts(type = "number"))]
    id: i64,
    source: String,
    title: String,
    severity: Severity,
    #[cfg_attr(test, ts(type = "string"))]
    at: Timestamp,
    server: Option<String>,
    acknowledged_by: Option<String>,
    silenced: bool,
    /// Not if nobody has fixed it yet.
    fixable: bool,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Flaw {
    name: String,
    things: Vec<Subject>,
    /// In some of them, at least.
    fixable: bool,
}

pub async fn page(State(app): State<Arc<App>>) -> Response {
    let sources = app.settings.sources.iter();
    let kinds: HashMap<_, _> = sources
        .filter(|source| KINDS.contains(&source.kind))
        .map(|source| (source.name.clone(), source.kind))
        .collect();
    let now = Timestamp::now();
    let found = read(&*app.store, &kinds, now).await;
    api::answer(found.map(|incidents| Some(sum_up(&incidents, &kinds, now))))
}

async fn read(
    store: &(impl Store + ?Sized),
    kinds: &HashMap<String, SourceKind>,
    now: Timestamp,
) -> store::Result<Vec<Incident>> {
    let of = |wanted: fn(SourceKind) -> bool| {
        let names = kinds.iter().filter(|(_, kind)| wanted(**kind));
        names.map(|(name, _)| name.clone()).collect::<Vec<_>>()
    };
    let others = of(|kind| kind != SourceKind::Watchtower);
    let mut found = store.current(others, api::before(now, DAYS)).await?;
    // Only it says where an image runs, and that is so until it says something else.
    let watchtower = of(|kind| kind == SourceKind::Watchtower);
    if !watchtower.is_empty() {
        found.extend(store.since(watchtower, Timestamp::UNIX_EPOCH).await?);
    }
    Ok(found)
}

#[cfg(test)]
pub fn types(config: &ts_rs::Config) -> Vec<String> {
    use ts_rs::TS;
    vec![
        Item::decl(config),
        Thing::decl(config),
        Flaw::decl(config),
        Software::decl(config),
    ]
}

impl Thing {
    fn new(subject: Subject) -> Self {
        Self {
            subject,
            servers: Vec::new(),
            made: Vec::new(),
            problems: Vec::new(),
            updates: Vec::new(),
            to_do: false,
            needs_somebody: false,
        }
    }

    /// Of those with something to do.
    fn worst(&self, which: impl Fn(&Item) -> bool) -> Option<Severity> {
        let all = self.problems.iter().chain(&self.updates);
        let some = all.filter(|item| item.fixable && which(item));
        some.map(|item| item.severity).max()
    }
}

impl Item {
    fn needs_somebody(&self) -> bool {
        self.acknowledged_by.is_none() && !self.silenced
    }

    fn new(incident: &Incident, kind: SourceKind) -> Self {
        Self {
            id: incident.id,
            source: incident.source.clone(),
            title: incident.title.clone(),
            severity: incident.severity,
            at: incident.first_seen,
            server: of_kind(incident, SubjectKind::Server).next().cloned(),
            acknowledged_by: incident.acknowledged_by.clone(),
            silenced: incident.silenced.is_some(),
            fixable: match kind {
                SourceKind::Trivy => sources::trivy::has_fix(incident),
                SourceKind::Github => sources::github::has_fix(incident),
                _ => true,
            },
        }
    }
}

fn of_kind(incident: &Incident, kind: SubjectKind) -> impl Iterator<Item = &String> {
    let about = incident.about.iter();
    about
        .filter(move |subject| subject.kind == kind)
        .map(|subject| &subject.value)
}

/// "17" and "-alpine" of "v17.2-alpine3.22", or the tag itself if it has no version.
fn line(tag: &str) -> (&str, &str) {
    let (version, variant) = version_and_variant(tag);
    match version {
        "" => (tag, ""),
        _ => (version.split('.').next().unwrap_or_default(), variant),
    }
}

/// "17.2" and "-alpine" of "v17.2-alpine3.22".
fn version_and_variant(tag: &str) -> (&str, &str) {
    let tag = tag.strip_prefix('v').unwrap_or(tag);
    let (version, variant) = tag.split_at(tag.find('-').unwrap_or(tag.len()));
    let is_version = version.starts_with(|c: char| c.is_ascii_digit());
    let variant = variant.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if is_version {
        (version, variant)
    } else {
        ("", variant)
    }
}

/// Whether who has the last image of a tag has this version: "17" has "17.2", and
/// "latest" has them all.
fn has(tag: &str, version: &str) -> bool {
    let (mine, my_variant) = version_and_variant(tag);
    let (other, variant) = version_and_variant(version);
    let rest = other.strip_prefix(mine);
    tag == version
        || tag == "latest"
        || !mine.is_empty()
            && my_variant == variant
            && rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// The one that is used if none is said.
fn tag(image: &str) -> &str {
    match sources::name_and_tag(image).1 {
        "" => "latest",
        tag => tag,
    }
}

/// Which updates take the place of each other: the last one is enough.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Update<'a> {
    /// What runs in a server.
    Of(Option<&'a String>, Option<&'a String>),
    /// Another image with the same tag.
    Changed(&'a str),
    /// Another version of the same line.
    New((&'a str, &'a str)),
}

impl<'a> Update<'a> {
    fn new(incident: &'a Incident, kind: SourceKind) -> Self {
        if kind == SourceKind::Watchtower {
            let server = of_kind(incident, SubjectKind::Server).next();
            return Self::Of(server, incident.service.as_ref());
        }
        // Diun does not know where it runs.
        let tag = tag(incident.service.as_deref().unwrap_or_default());
        if sources::diun::is_new(incident) {
            Self::New(line(tag))
        } else {
            Self::Changed(tag)
        }
    }

    /// Whether what Watchtower did, about the same image, is what `incident` waits for.
    fn is_done_by(&self, incident: &Incident, done: &'a Incident) -> bool {
        if let Self::Of(..) = self {
            return *self == Self::new(done, SourceKind::Watchtower)
                && done.last_seen >= incident.last_seen;
        }
        let new = tag(incident.service.as_deref().unwrap_or_default());
        let installed = tag(sources::watchtower::image(done));
        let is_it = match self {
            Self::Changed(_) => installed == new,
            _ => has(installed, new),
        };
        is_it
            && done
                .last_seen
                .saturating_add(LATE)
                .is_ok_and(|at| at >= incident.last_seen)
    }
}

/// The image or the repository that has the problem.
fn thing(incident: &Incident, kind: SourceKind) -> Option<Subject> {
    // The one of an image may also say where its code is.
    for kind in [SubjectKind::Image, SubjectKind::Repository] {
        if let Some(value) = of_kind(incident, kind).next().cloned() {
            return Some(Subject { kind, value });
        }
    }
    // Those from before Alertfold kept what they are about. If it is known, it is of
    // neither, such as the vulnerabilities of a folder.
    if !incident.about.is_empty() {
        return None;
    }
    let kind = match kind {
        SourceKind::Trivy | SourceKind::Diun => SubjectKind::Image,
        SourceKind::Github => SubjectKind::Repository,
        _ => return None,
    };
    let value = incident.service.clone()?;
    Known::default().settle(vec![Subject { kind, value }]).pop()
}

/// From what they said, the latest first.
fn sum_up(incidents: &[Incident], kinds: &HashMap<String, SourceKind>, now: Timestamp) -> Software {
    let from = api::before(now, DAYS);
    let repeated = api::before(now, DAYS_WITHOUT_REPEATING);
    let mut things = BTreeMap::<Subject, Thing>::new();
    let mut servers = BTreeMap::<Subject, BTreeSet<String>>::new();
    let mut made = BTreeMap::<Subject, BTreeSet<String>>::new();
    let mut flaws = Flaws::default();
    let mut waiting = Vec::new();
    let mut done = Vec::new();
    for incident in incidents {
        let Some(&kind) = kinds.get(&incident.source) else {
            continue;
        };
        let Some(subject) = thing(incident, kind) else {
            continue;
        };
        let is_open = incident.status == Status::Open;
        let is_recent = incident.last_seen >= from;
        let on = servers.entry(subject.clone()).or_default();
        on.extend(of_kind(incident, SubjectKind::Server).cloned());
        if kind == SourceKind::Github {
            flaws.learn(incident);
        }
        if subject.kind == SubjectKind::Image && (is_open || is_recent) {
            for repository in of_kind(incident, SubjectKind::Repository) {
                let code = Subject {
                    kind: SubjectKind::Repository,
                    value: repository.clone(),
                };
                let image = subject.value.clone();
                made.entry(code).or_default().insert(image);
                let its = made.entry(subject.clone()).or_default();
                its.insert(repository.clone());
            }
        }
        if is_open {
            let item = Item::new(incident, kind);
            flaws.add(incident, &subject, item.fixable);
            let thing = things.entry(subject.clone());
            let thing = thing.or_insert_with(|| Thing::new(subject));
            thing.problems.push(item);
        } else if incident.status == Status::Notice && is_recent {
            match (kind, sources::watchtower::step(incident)) {
                (SourceKind::Diun, _) => waiting.push((subject, incident, kind)),
                (SourceKind::Watchtower, Some(Step::Waits)) if incident.last_seen >= repeated => {
                    waiting.push((subject, incident, kind));
                }
                (SourceKind::Watchtower, Some(Step::Done)) => done.push((subject, incident)),
                _ => {}
            }
        }
    }

    waiting.sort_by_key(|(_, incident, _)| Reverse((incident.last_seen, incident.id)));
    let mut told = BTreeSet::new();
    for (subject, incident, kind) in waiting {
        let update = Update::new(incident, kind);
        let is_done = done
            .iter()
            .any(|(other, done)| *other == subject && update.is_done_by(incident, done));
        // Only the last version matters.
        if !told.insert((subject.clone(), update)) || is_done {
            continue;
        }
        let thing = things.entry(subject.clone());
        let thing = thing.or_insert_with(|| Thing::new(subject));
        thing.updates.push(Item::new(incident, kind));
    }

    let mut things: Vec<_> = things.into_values().collect();
    for thing in &mut things {
        let its = |all: &mut BTreeMap<_, BTreeSet<_>>| {
            let its = all.remove(&thing.subject).unwrap_or_default();
            its.into_iter().collect()
        };
        (thing.servers, thing.made) = (its(&mut servers), its(&mut made));
        thing.problems.sort_by_key(|item| {
            Reverse((item.fixable, item.needs_somebody(), item.severity, item.at))
        });
        thing.to_do = thing.worst(|_| true).is_some();
        thing.needs_somebody = thing.worst(Item::needs_somebody).is_some();
    }
    // The names are already in order.
    things.sort_by_key(|thing| {
        let worst = (thing.worst(Item::needs_somebody), thing.worst(|_| true));
        let has_problem = thing.problems.iter().any(|item| item.fixable);
        Reverse((worst, has_problem))
    });

    done.sort_by_key(|(_, incident)| Reverse((incident.last_seen, incident.id)));
    let updated = done.into_iter().take(MAX_UPDATED);
    let updated = updated.map(|(_, incident)| Item {
        // It may have waited before.
        at: incident.last_seen,
        ..Item::new(incident, SourceKind::Watchtower)
    });
    let flaws_cut = flaws.is_cut;
    let (flaws, flaws_total) = flaws.shared();
    Software {
        days: DAYS,
        things,
        flaws,
        flaws_total,
        flaws_cut,
        updated: updated.collect(),
    }
}

#[derive(Default)]
struct Flaws<'a> {
    found: BTreeMap<&'a str, (BTreeSet<Subject>, bool)>,
    /// GitHub says the two names that a vulnerability may have: others only say one.
    names: HashMap<&'a str, &'a str>,
    is_cut: bool,
}

impl<'a> Flaws<'a> {
    /// From an alert of GitHub, also if it ended: an image may still have it.
    fn learn(&mut self, incident: &'a Incident) {
        let all: Vec<_> = of_kind(incident, SubjectKind::Advisory).collect();
        if let [one, other] = all[..] {
            let is_cve = |name: &str| name.starts_with("CVE-");
            match (is_cve(one), is_cve(other)) {
                (true, false) => self.names.insert(other, one),
                (false, true) => self.names.insert(one, other),
                _ => None,
            };
        }
    }

    fn add(&mut self, incident: &'a Incident, thing: &Subject, fixable: bool) {
        self.is_cut |= incident.about.len() >= Details::MAX_ABOUT;
        for name in of_kind(incident, SubjectKind::Advisory) {
            let (things, is_fixable) = self.found.entry(name).or_default();
            things.insert(thing.clone());
            *is_fixable |= fixable;
        }
    }

    /// Those of more than one, and how many there are.
    fn shared(self) -> (Vec<Flaw>, usize) {
        let mut found = BTreeMap::<&str, (BTreeSet<Subject>, bool)>::new();
        for (name, (things, fixable)) in self.found {
            let name = self.names.get(name).copied().unwrap_or(name);
            let (all, is_fixable) = found.entry(name).or_default();
            all.extend(things);
            *is_fixable |= fixable;
        }
        let mut shared: Vec<_> = found
            .into_iter()
            .filter(|(_, (things, _))| things.len() > 1)
            .map(|(name, (things, fixable))| Flaw {
                name: name.to_owned(),
                things: things.into_iter().collect(),
                fixable,
            })
            .collect();
        shared.sort_by_key(|flaw| Reverse((flaw.fixable, flaw.things.len())));
        let total = shared.len();
        shared.truncate(MAX_FLAWS);
        (shared, total)
    }
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::{Details, Event, Nature};
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        sources::{diun, github, trivy, watchtower},
        store::{Action, Routed, Sqlite, Target},
    };

    const HOUR: i64 = 3600;

    struct Tools(Sqlite);

    impl Tools {
        fn new() -> Self {
            Self(Sqlite::in_memory().unwrap())
        }

        async fn tell(&self, source: &str, hour: i64, events: Vec<Event>) {
            let known = Known::default();
            let events = events.into_iter().map(|event| Routed {
                copy: None,
                hosts: known.hosts_of(&event),
                event: known.read(event),
                destinations: Vec::new(),
            });
            let ingest = self.0.ingest(source, events.collect(), at(hour));
            ingest.await.unwrap();
        }

        async fn trivy(&self, hour: i64, image: &str, flaws: &[(&str, &str)]) {
            let flaws = flaws.iter().map(|(id, fixed)| {
                json!({"VulnerabilityID": id, "PkgName": "openssl", "FixedVersion": fixed,
                       "Severity": "HIGH", "PrimaryURL": "https://avd.aquasec.com/nvd"})
            });
            let labels = json!({"org.opencontainers.image.source": "https://github.com/acme/shop"});
            let body = json!({
                "ArtifactName": image, "ArtifactType": "container_image",
                "Metadata": {"ImageConfig": {"config": {"Labels": labels}}},
                "Results": [{"Vulnerabilities": flaws.collect::<Vec<_>>()}],
            });
            let events = trivy::parse(body.to_string().as_bytes(), None).unwrap();
            self.tell("trivy", hour, events).await;
        }

        async fn dependabot(&self, hour: i64, number: u64, cve: Option<&str>, fixed: bool) {
            let fixed = fixed.then(|| json!({"identifier": "3.0.9"}));
            let body = json!({
                "action": "created",
                "alert": {
                    "number": number, "html_url": "https://github.com/acme/shop/security",
                    "dependency": {"package": {"name": "openssl"}, "manifest_path": "Cargo.lock"},
                    "security_advisory": {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": cve,
                                          "summary": "It can be read", "severity": "high"},
                    "security_vulnerability": {"first_patched_version": fixed},
                },
                "repository": {"full_name": "acme/shop", "default_branch": "main"},
            });
            let body = body.to_string();
            let events = github::parse(Some("dependabot_alert"), body.as_bytes(), None).unwrap();
            self.tell("github", hour, events).await;
        }

        async fn diun(&self, hour: i64, image: &str) {
            let body =
                json!({"status": "new", "image": image, "digest": format!("sha256:{image}")});
            let events = diun::parse(body.to_string().as_bytes(), None).unwrap();
            self.tell("diun", hour, events).await;
        }

        async fn rebuilt(&self, hour: i64, image: &str) {
            let digest = format!("sha256:{hour}");
            let body = json!({"status": "update", "image": image, "digest": digest});
            let events = diun::parse(body.to_string().as_bytes(), None).unwrap();
            self.tell("diun", hour, events).await;
        }

        async fn updates(&self, hour: i64) -> Vec<String> {
            let page = self.page(hour).await;
            let things = page["things"].as_array().unwrap().iter();
            let updates = things.flat_map(|thing| all(&thing["updates"], "/title"));
            updates.map(str::to_owned).collect()
        }

        /// `how` is the list of its report where the container is.
        async fn watchtower(&self, hour: i64, host: &str, how: &str, name: &str, id: &str) {
            let (name, tag) = name.split_once(':').unwrap_or((name, "latest"));
            let mut report = json!({"updated": [], "failed": [], "stale": [], "fresh": []});
            report[how] = json!([{
                "name": name, "imageName": format!("acme/{name}:{tag}"), "latestImageId": id,
                "error": if how == "failed" { "no space left" } else { "" },
            }]);
            let body = json!({"host": host, "entries": [], "report": report});
            let events = watchtower::parse(body.to_string().as_bytes(), None).unwrap();
            self.tell("watchtower", hour, events).await;
        }

        async fn page(&self, hour: i64) -> Value {
            let kinds: HashMap<_, _> = [
                ("trivy", SourceKind::Trivy),
                ("github", SourceKind::Github),
                ("diun", SourceKind::Diun),
                ("watchtower", SourceKind::Watchtower),
            ]
            .map(|(name, kind)| (name.to_owned(), kind))
            .into();
            let found = read(&self.0, &kinds, at(hour)).await.unwrap();
            serde_json::to_value(sum_up(&found, &kinds, at(hour))).unwrap()
        }
    }

    fn at(hour: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + hour * HOUR).unwrap()
    }

    /// The names of the things, or what is said of each one.
    fn all<'a>(list: &'a Value, path: &str) -> Vec<&'a str> {
        let list = list.as_array().unwrap().iter();
        list.map(|one| one.pointer(path).unwrap().as_str().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn what_each_tool_says_of_an_image_is_together() {
        let tools = Tools::new();
        let flaws = [("CVE-2099-1", "3.0.9"), ("CVE-2099-2", "")];
        tools.trivy(0, "docker.io/acme/shop:1.0", &flaws).await;
        tools.diun(1, "acme/shop:1.1").await;
        tools.watchtower(2, "app-1", "failed", "shop", "b").await;
        tools.dependabot(3, 1, Some("CVE-2099-1"), true).await;
        let page = tools.page(4).await;

        assert_eq!(
            all(&page["things"], "/subject/kind"),
            ["image", "repository"]
        );
        let image = &page["things"][0];
        assert_eq!(image["subject"]["value"], "acme/shop");
        assert_eq!(image["servers"], json!(["app-1"]));
        assert_eq!(image["made"], json!(["acme/shop"]));
        assert_eq!(
            all(&image["problems"], "/title"),
            [
                "shop could not be updated",
                "acme/shop 1.0: 1 high vulnerability with a fix",
                // It is last, because nobody can do anything.
                "acme/shop 1.0: 1 high vulnerability without a fix yet",
            ]
        );
        assert_eq!(
            all(&image["updates"], "/title"),
            ["acme/shop 1.1 is available"]
        );
        assert_eq!(page["things"][1]["made"], json!(["acme/shop"]));
        // Trivy only knows one of its names, and GitHub the two of them.
        assert_eq!(all(&page["flaws"], "/name"), ["CVE-2099-1"]);
        assert_eq!(page["flaws"][0]["fixable"], true);
    }

    #[tokio::test]
    async fn a_vulnerability_with_two_names_is_one() {
        let tools = Tools::new();
        tools
            .trivy(0, "acme/shop:1.0", &[("GHSA-AAAA-BBBB-CCCC", "")])
            .await;
        tools.trivy(0, "acme/api:1.0", &[("CVE-2099-1", "")]).await;
        tools.dependabot(0, 1, Some("CVE-2099-1"), false).await;
        let page = tools.page(1).await;
        assert_eq!(all(&page["flaws"], "/name"), ["CVE-2099-1"]);
        assert_eq!(page["flaws"][0]["things"].as_array().unwrap().len(), 3);
        assert_eq!(page["flaws"][0]["fixable"], false);
        assert_eq!(page["flaws_total"], 1);
    }

    #[tokio::test]
    async fn an_update_waits_until_it_is_made() {
        let tools = Tools::new();
        let waiting = async |hour| {
            let page = tools.page(hour).await;
            let things = page["things"].as_array().unwrap().iter();
            let updates = things.flat_map(|thing| thing["updates"].as_array().unwrap());
            let updates = updates.map(|item| {
                let server = item["server"].as_str().unwrap_or("-");
                format!("{server}: {}", item["title"].as_str().unwrap())
            });
            updates.collect::<Vec<_>>()
        };
        tools.diun(0, "acme/shop:1.1").await;
        tools.diun(1, "acme/shop:1.2").await;
        for host in ["app-1", "app-2"] {
            tools.watchtower(2, host, "stale", "shop", "b").await;
        }
        let both = [
            "app-2: shop can be updated",
            "app-1: shop can be updated",
            "-: acme/shop 1.2 is available",
        ];
        assert_eq!(waiting(3).await, both);
        // The same image that waited, and later a newer one.
        tools.watchtower(4, "app-1", "updated", "shop", "b").await;
        assert_eq!(waiting(5).await, both[..1]);
        assert_eq!(all(&tools.page(5).await["updated"], "/server"), ["app-1"]);
        tools.watchtower(6, "app-1", "stale", "shop", "c").await;
        assert_eq!(waiting(7).await, [both[1], both[0]]);
        // Somebody may have made them by hand.
        assert!(waiting(6 + 24 * i64::from(DAYS) + 1).await.is_empty());
    }

    #[tokio::test]
    async fn each_tag_has_its_updates() {
        let tools = Tools::new();
        for tag in ["15", "17"] {
            tools.rebuilt(0, &format!("acme/db:{tag}")).await;
        }
        for (hour, tag) in [(1, "15.8"), (2, "15.9"), (3, "17.2"), (4, "17.2-alpine")] {
            tools.diun(hour, &format!("acme/db:{tag}")).await;
        }
        let of_17 = [
            "acme/db 17.2-alpine is available",
            "acme/db 17.2 is available",
        ];
        let before = [&of_17[..], &["acme/db 15.9 is available"]].concat();
        let changed = ["acme/db 17 has changed", "acme/db 15 has changed"];
        assert_eq!(tools.updates(5).await, [&before[..], &changed].concat());
        // It has the last one of 15, and nothing of 17.
        tools.watchtower(6, "app-1", "updated", "db:15", "b").await;
        let left = [&of_17[..], &changed[..1]].concat();
        assert_eq!(tools.updates(7).await, left);
    }

    #[test]
    fn a_tag_has_the_versions_of_its_line() {
        for (tag, version) in [
            ("latest", "1.2"),
            ("1", "1.2.3"),
            ("v1.2", "1.2.3"),
            ("1.2-alpine", "1.2.3-alpine3.22"),
            ("nightly", "nightly"),
        ] {
            assert!(has(tag, version), "{tag} {version}");
        }
        for (tag, version) in [
            ("1", "10.2"),
            ("1.2", "1.3"),
            ("1", "1.2-alpine"),
            ("nightly", "1.2"),
            ("1", "nightly"),
        ] {
            assert!(!has(tag, version), "{tag} {version}");
        }
    }

    #[tokio::test]
    async fn diun_may_see_an_update_after_it_was_made() {
        let tools = Tools::new();
        tools.watchtower(0, "app-1", "updated", "shop", "b").await;
        tools.rebuilt(3, "acme/shop:latest").await;
        assert!(tools.updates(4).await.is_empty());
        // That one is another.
        tools.rebuilt(30, "acme/shop:latest").await;
        assert_eq!(tools.updates(31).await, ["acme/shop latest has changed"]);
    }

    #[tokio::test]
    async fn what_watchtower_no_longer_repeats_was_made() {
        let tools = Tools::new();
        for day in 0..20 {
            tools
                .watchtower(24 * day, "app-1", "stale", "shop", "b")
                .await;
        }
        let last = 24 * 19;
        assert_eq!(tools.updates(last + 24 * 7).await.len(), 1);
        assert!(tools.updates(last + 24 * 9).await.is_empty());
    }

    #[tokio::test]
    async fn what_somebody_is_on_does_not_need_anybody() {
        let tools = Tools::new();
        tools.trivy(0, "a/shop:1", &[("CVE-2099-1", "2")]).await;
        let page = tools.page(1).await;
        assert_eq!(page["things"][0]["needs_somebody"], true);
        let id = page["things"][0]["problems"][0]["id"].as_i64().unwrap();
        let who = tools.0.act(
            None,
            Target::Incident(id),
            Action::Acknowledge,
            "Ana",
            at(1),
        );
        who.await.unwrap();
        tools.diun(2, "b/api:2").await;
        let page = tools.page(3).await;
        assert_eq!(all(&page["things"], "/subject/value"), ["b/api", "a/shop"]);
        assert_eq!(page["things"][1]["to_do"], true);
        assert_eq!(page["things"][1]["needs_somebody"], false);
    }

    #[tokio::test]
    async fn a_repository_that_trivy_looked_at_is_the_one_of_github() {
        let tools = Tools::new();
        let body = json!({
            "ArtifactName": "https://github.com/acme/shop", "ArtifactType": "repository",
            "Results": [{"Vulnerabilities": [
                {"VulnerabilityID": "CVE-2099-7", "PkgName": "a", "FixedVersion": "2", "Severity": "HIGH"},
                {"VulnerabilityID": "GHSA-dddd-eeee-ffff", "PkgName": "b", "FixedVersion": "2",
                 "Severity": "HIGH"}]}],
        });
        let events = trivy::parse(body.to_string().as_bytes(), None).unwrap();
        tools.tell("trivy", 0, events).await;
        tools.dependabot(0, 1, Some("CVE-2099-1"), true).await;
        // They are two, and not the names of one.
        for (image, flaw) in [
            ("acme/a:1", "CVE-2099-7"),
            ("acme/b:1", "GHSA-dddd-eeee-ffff"),
        ] {
            tools.trivy(0, image, &[(flaw, "2")]).await;
        }
        let page = tools.page(1).await;
        let repositories = page["things"].as_array().unwrap().iter();
        let repositories: Vec<_> = repositories
            .filter(|thing| thing["subject"]["kind"] == "repository")
            .collect();
        assert_eq!(repositories.len(), 1);
        assert_eq!(repositories[0]["problems"].as_array().unwrap().len(), 2);
        assert_eq!(page["flaws_total"], 2);
    }

    #[tokio::test]
    async fn where_it_runs_is_known_after_the_updates_are_old() {
        let tools = Tools::new();
        tools.watchtower(0, "app-1", "updated", "shop", "b").await;
        let later = 24 * i64::from(DAYS) + 48;
        tools
            .trivy(later, "acme/shop:1", &[("CVE-2099-1", "2")])
            .await;
        let page = tools.page(later + 1).await;
        assert_eq!(page["things"][0]["servers"], json!(["app-1"]));
        assert_eq!(page["updated"], json!([]));
    }

    #[tokio::test]
    async fn the_two_names_are_known_after_the_alert_ends() {
        let tools = Tools::new();
        tools.dependabot(0, 1, Some("CVE-2099-1"), true).await;
        let key = "acme/shop/dependabot/1";
        tools.tell("github", 1, vec![Event::resolved(key)]).await;
        tools
            .trivy(2, "acme/shop:1", &[("GHSA-aaaa-bbbb-cccc", "2")])
            .await;
        tools.trivy(2, "acme/api:1", &[("CVE-2099-1", "2")]).await;
        let page = tools.page(3).await;
        assert_eq!(all(&page["things"], "/subject/kind"), ["image", "image"]);
        assert_eq!(all(&page["flaws"], "/name"), ["CVE-2099-1"]);
        assert_eq!(page["flaws_cut"], false);
    }

    #[tokio::test]
    async fn says_if_an_alert_does_not_name_them_all() {
        let tools = Tools::new();
        let names: Vec<_> = (0..180).map(|n| format!("CVE-2099-{n:04}")).collect();
        let flaws: Vec<_> = names.iter().map(|name| (&**name, "")).collect();
        tools.trivy(0, "acme/shop:1", &flaws).await;
        assert_eq!(tools.page(1).await["flaws_cut"], true);
    }

    #[tokio::test]
    async fn what_nobody_can_fix_is_last() {
        let tools = Tools::new();
        tools.trivy(0, "a/known:1", &[("CVE-2099-1", "")]).await;
        tools.diun(0, "b/newer:2").await;
        tools.trivy(0, "c/fixed:1", &[("CVE-2099-2", "2")]).await;
        // Fixed since then.
        tools.trivy(0, "d/gone:1", &[("CVE-2099-3", "2")]).await;
        tools.trivy(1, "d/gone:2", &[]).await;
        let page = tools.page(2).await;
        let names = all(&page["things"], "/subject/value");
        assert_eq!(names, ["c/fixed", "b/newer", "a/known"]);
        assert_eq!(page["things"][1]["to_do"], true);
        assert_eq!(page["things"][2]["to_do"], false);
    }

    #[tokio::test]
    async fn what_is_not_an_image_nor_a_repository_is_not_here() {
        let tools = Tools::new();
        let body = json!({
            "ArtifactName": "/srv/app", "ArtifactType": "filesystem",
            "Results": [{"Vulnerabilities": [
                {"VulnerabilityID": "CVE-2099-1", "PkgName": "openssl", "FixedVersion": "3.0.9",
                 "Severity": "HIGH"}]}],
        });
        let events = trivy::parse(body.to_string().as_bytes(), None).unwrap();
        tools.tell("trivy", 0, events).await;
        assert_eq!(tools.page(1).await["things"], json!([]));
    }

    #[tokio::test]
    async fn what_is_open_is_here_however_old_it_is() {
        let tools = Tools::new();
        tools
            .trivy(0, "acme/shop:1.0", &[("CVE-2099-1", "2")])
            .await;
        let page = tools.page(24 * i64::from(DAYS) + 1).await;
        assert_eq!(all(&page["things"], "/subject/value"), ["acme/shop"]);
    }

    #[tokio::test]
    async fn a_long_name_does_not_hide_that_there_is_no_fix() {
        let tools = Tools::new();
        let image = format!("registry.example.com/{}:1.0", "shop/".repeat(52) + "web");
        tools.trivy(0, &image, &[("CVE-2099-1", "")]).await;
        assert_eq!(tools.page(1).await["things"][0]["to_do"], false);
    }

    #[tokio::test]
    async fn an_alert_from_before_goes_by_its_service() {
        let tools = Tools::new();
        let old = Details::new("x", Nature::Vulnerability, Severity::Warning, "Old")
            .service("docker.io/library/nginx:1.30");
        tools.tell("trivy", 0, vec![Event::Firing(old)]).await;
        // It is about no image.
        let started = json!({"host": "app-1", "entries": [{"level": "info", "message": "Hi"}]});
        let started = watchtower::parse(started.to_string().as_bytes(), None).unwrap();
        tools.tell("watchtower", 0, started).await;
        let page = tools.page(1).await;
        assert_eq!(all(&page["things"], "/subject/value"), ["nginx"]);
    }
}
