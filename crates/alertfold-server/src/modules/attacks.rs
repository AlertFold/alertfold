//! Who attacks, what and how, and what CrowdSec and fail2ban did about it.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};

use axum::{
    extract::{Query, State},
    response::Response,
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{
    api,
    app::App,
    incident::Incident,
    settings::SourceKind,
    sources::{
        crowdsec::{self, Attack, Length, Outcome, Place, Spot, Tool},
        fail2ban,
    },
};

pub mod watch;

const MAX_ROWS: usize = 200;
/// What `cscli notifications test` sends. Nobody attacked.
const EXAMPLE: &str = "test alert";
/// This many addresses that are neighbors are one attacker.
const MANY_NEIGHBORS: usize = 3;
const MAX_FINDINGS: usize = 5;
/// The hours that the lights of the map can be of. The first one without too many is used.
const LIT_HOURS: [u32; 5] = [24, 12, 6, 3, 1];
const MANY_LIT: usize = 300;

#[derive(Default, Deserialize)]
pub struct Search {
    days: u32,
    tool: Option<Tool>,
    outcome: Option<Outcome>,
    rule: Option<String>,
    target: Option<String>,
    country: Option<String>,
    network: Option<String>,
    /// An address, or all those of a range.
    address: Option<String>,
    /// Only the addresses that are blocked now, whatever the days.
    #[serde(default)]
    blocked: bool,
    /// How many rows, and after how many.
    limit: Option<usize>,
    #[serde(default)]
    skip: usize,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct AttacksPage {
    #[cfg_attr(test, ts(type = "string"))]
    from: Timestamp,
    #[cfg_attr(test, ts(type = "string"))]
    to: Timestamp,
    /// The first attack that is kept, whatever the days and the filter.
    #[cfg_attr(test, ts(type = "string | null"))]
    known_since: Option<Timestamp>,
    counts: Counts,
    /// Different addresses.
    addresses: usize,
    /// Addresses whose block has not ended, if nobody ended it before.
    blocked_now: usize,
    findings: Vec<Finding>,
    /// Only those with something, in order.
    hours: Vec<Hour>,
    // The ones with the most attacks first.
    tools: Vec<Share>,
    rules: Vec<Share>,
    targets: Vec<Share>,
    countries: Vec<Share>,
    networks: Vec<Share>,
    lights: Lights,
    /// Not all of them, if there are many.
    attackers: Vec<Attacker>,
    /// The latest ones.
    attacks: Vec<AttackRow>,
}

/// For a small chart.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct AttackHours {
    #[cfg_attr(test, ts(type = "string"))]
    to: Timestamp,
    counts: Counts,
    blocked_now: usize,
    /// Only those with something, in order.
    hours: Vec<Hour>,
}

/// Some of the attacks, the latest first.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct AttackList {
    /// Of all of them.
    counts: Counts,
    /// Who it is, if only those of an address or a range are asked for.
    from: Option<AttackedFrom>,
    rows: Vec<AttackRow>,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct AttackedFrom {
    /// The one with the most attacks, if it is a range.
    attacker: Attacker,
    addresses: usize,
    blocked_now: usize,
    /// The ones with the most attacks first.
    networks: Vec<String>,
    #[cfg_attr(test, ts(type = "string"))]
    last: Timestamp,
}

/// Some of those that attack, the ones with the most attacks first.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct AttackerList {
    #[cfg_attr(test, ts(type = "string | null"))]
    known_since: Option<Timestamp>,
    /// All of them.
    addresses: usize,
    blocked_now: usize,
    rows: Vec<Attacker>,
}

/// What the numbers mean, and that somebody may do something about.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Finding {
    /// Neighbors that attack: the whole range could be blocked.
    Neighbors {
        range: String,
        network: Option<String>,
        addresses: usize,
        attacks: usize,
    },
    /// They attacked again after their block ended: it could be longer.
    Returned { addresses: Vec<String> },
    /// Both tools caught them.
    Both { addresses: Vec<String> },
    /// They were banned on one server after another, which do not tell each other.
    SeveralServers { addresses: Vec<String> },
    /// A rule in simulation, that would have blocked those that no other of CrowdSec did.
    OnlySimulated { rule: String, addresses: usize },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Counts {
    blocked: usize,
    simulated: usize,
    allowed: usize,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Hour {
    #[cfg_attr(test, ts(type = "string"))]
    at: Timestamp,
    counts: Counts,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Share {
    name: String,
    counts: Counts,
}

/// The newest attacks, whatever the days, by where they come from.
#[derive(Debug, PartialEq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Lights {
    /// Of how many hours they are. The more attacks, the fewer.
    hours: u32,
    /// Those with the most attacks first.
    places: Vec<Light>,
}

#[derive(Debug, PartialEq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Light {
    /// The latitude and the longitude. Without them, only the country is known.
    at: Option<[f64; 2]>,
    country: Option<String>,
    attacks: usize,
    #[cfg_attr(test, ts(type = "string"))]
    last: Timestamp,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Attacker {
    address: String,
    country: Option<String>,
    network: Option<String>,
    counts: Counts,
    /// Who saw it.
    tools: Vec<Tool>,
    /// The most used first.
    rules: Vec<String>,
    targets: Vec<String>,
    #[cfg_attr(test, ts(type = "string"))]
    last: Timestamp,
    /// Only if it has not ended.
    #[cfg_attr(test, ts(type = "string | null"))]
    blocked_until: Option<Timestamp>,
    /// There is no end then.
    blocked_for_good: bool,
    /// The only servers that block it, by name. None if all of them do.
    blocked_on: Vec<String>,
    /// Only one server blocks it, and it did not say which one it is.
    blocked_somewhere: bool,
    /// It was blocked, but nobody said for how long, and nothing else blocks it now.
    block_unknown: bool,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct AttackRow {
    #[cfg_attr(test, ts(type = "number"))]
    id: i64,
    #[cfg_attr(test, ts(type = "string"))]
    at: Timestamp,
    /// Instead of the address, if there is none.
    title: String,
    tool: Tool,
    address: Option<String>,
    country: Option<String>,
    network: Option<String>,
    rule: String,
    target: Option<String>,
    outcome: Outcome,
    events: Option<u32>,
}

struct Found {
    id: i64,
    at: Timestamp,
    title: String,
    attack: Attack,
}

impl Counts {
    fn add(&mut self, outcome: Outcome) {
        *match outcome {
            Outcome::Blocked => &mut self.blocked,
            Outcome::Simulated => &mut self.simulated,
            Outcome::Allowed => &mut self.allowed,
        } += 1;
    }

    fn total(self) -> usize {
        self.blocked + self.simulated + self.allowed
    }
}

impl Found {
    fn blocked_until(&self, now: Timestamp) -> Option<Timestamp> {
        if self.attack.outcome != Outcome::Blocked {
            return None;
        }
        let until = match self.attack.duration? {
            Length::Of(duration) => self.at.checked_add(duration).ok()?,
            Length::ForGood => Timestamp::MAX,
        };
        (until > now).then_some(until)
    }
}

impl Search {
    fn matches(&self, attack: &Attack) -> bool {
        let is = |asked: &Option<String>, found: Option<&String>| {
            asked.as_ref().is_none_or(|asked| Some(asked) == found)
        };
        self.outcome.is_none_or(|outcome| outcome == attack.outcome)
            && self.tool.is_none_or(|tool| tool == attack.tool)
            && is(&self.rule, Some(&attack.rule))
            && is(&self.target, attack.target.as_ref())
            && is(&self.country, attack.country.as_ref())
            && is(&self.network, attack.network.as_ref())
            && (is(&self.address, attack.address.as_ref())
                || self.address.is_some()
                    && self.address == attack.address.as_deref().and_then(range))
    }
}

pub async fn page(State(app): State<Arc<App>>, Query(search): Query<Search>) -> Response {
    look(&app, search, sum_up).await
}

pub async fn hours(State(app): State<Arc<App>>, Query(search): Query<Search>) -> Response {
    let hours = |look: &Look| AttackHours {
        to: look.now,
        counts: look.counts(),
        blocked_now: look.blocked.len(),
        hours: look.hours(),
    };
    look(&app, search, hours).await
}

pub async fn list(State(app): State<Arc<App>>, Query(search): Query<Search>) -> Response {
    look(&app, search, list_attacks).await
}

pub async fn addresses(State(app): State<Arc<App>>, Query(search): Query<Search>) -> Response {
    look(&app, search, list_attackers).await
}

async fn look<T: Serialize>(
    app: &App,
    mut search: Search,
    tell: impl FnOnce(&Look) -> T,
) -> Response {
    search.address = search.address.map(plain);
    let now = Timestamp::now();
    let sources = app.settings.sources.iter();
    let tools: HashMap<_, _> = sources
        .filter_map(|source| Some((source.name.clone(), tool(source.kind)?)))
        .collect();
    let names = tools.keys().cloned().collect();
    // All of them: a block may be longer than the days asked for.
    let mut found = Vec::new();
    let read = super::each(&*app.store, names, |incident| {
        found.extend(Found::of(incident, &tools));
    });
    let read = read.await;
    api::answer(read.map(|()| {
        let known = Known::new(found, &search, now);
        Some(tell(&Look::new(&known, &search, now)))
    }))
}

pub fn tool(kind: SourceKind) -> Option<Tool> {
    match kind {
        SourceKind::Crowdsec => Some(Tool::Crowdsec),
        SourceKind::Fail2ban => Some(Tool::Fail2ban),
        _ => None,
    }
}

/// What type of attack it is, from the labels of CrowdSec or fail2ban. They call each
/// thing in many ways, and one that is about the same has to count as the same.
pub fn kind(labels: &BTreeMap<String, String>) -> Option<String> {
    let name = labels
        .get("scenario")
        .map(|scenario| crowdsec::rule(scenario));
    let name = name.or(labels.get("jail").map(String::as_str))?;
    let lower = name.to_lowercase();
    let has = |some: &[&str]| some.iter().any(|one| lower.contains(one));
    Some(if has(&["ssh"]) {
        "SSH".to_owned()
    } else if has(&["postfix", "dovecot", "exim", "sasl", "smtp", "imap"]) {
        "Mail".to_owned()
    } else if has(&[
        "http",
        "nginx",
        "apache",
        "traefik",
        "caddy",
        "wordpress",
        "php",
        "cve-",
    ]) {
        "Web".to_owned()
    } else {
        name.to_owned()
    })
}

/// An address as everybody writes it: each tool may do it in another way.
fn plain(address: String) -> String {
    match address.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical().to_string(),
        Err(_) => address,
    }
}

impl Found {
    /// None if it is not an attack.
    fn of(incident: Incident, tools: &HashMap<String, Tool>) -> Option<Self> {
        let tool = *tools.get(&incident.source)?;
        Some(Self::read(incident, tool)).filter(|found| found.attack.rule != EXAMPLE)
    }

    fn read(incident: Incident, tool: Tool) -> Self {
        let mut attack = match tool {
            Tool::Crowdsec => Attack::read(&incident),
            Tool::Fail2ban => fail2ban::attack(&incident),
        };
        attack.address = attack.address.map(plain);
        Self {
            id: incident.id,
            at: incident.first_seen,
            attack,
            title: incident.title,
        }
    }
}

/// Says of the attacks that only fail2ban saw where they are from, if CrowdSec knows it.
fn say_where_from(found: &mut [Found]) {
    let mut known = HashMap::new();
    for Found { attack, .. } in &*found {
        if let Some(address) = &attack.address
            && (attack.country.is_some() || attack.network.is_some() || attack.spot.is_some())
        {
            // The first one is the latest.
            let from = || (attack.country.clone(), attack.network.clone(), attack.spot);
            known.entry(address.clone()).or_insert_with(from);
        }
    }
    for Found { attack, .. } in found {
        if attack.tool == Tool::Fail2ban
            && let Some(from) = attack.address.as_ref().and_then(|one| known.get(one))
        {
            (attack.country, attack.network, attack.spot) = from.clone();
        }
    }
}

/// How an address is blocked now: until when, in each place.
#[derive(Default)]
struct Block<'a> {
    everywhere: Option<Timestamp>,
    on: BTreeSet<&'a str>,
    /// In the one that ends the last.
    on_until: Option<Timestamp>,
    somewhere: Option<Timestamp>,
}

impl<'a> Block<'a> {
    fn add(&mut self, until: Timestamp, place: &'a Place) {
        let end = match place {
            Place::Everywhere => &mut self.everywhere,
            Place::On(server) => {
                self.on.insert(server);
                &mut self.on_until
            }
            Place::Somewhere => &mut self.somewhere,
        };
        *end = (*end).max(Some(until));
    }

    /// That of all the servers is what matters. Then, those with a name.
    fn until(&self) -> Option<Timestamp> {
        self.everywhere.or(self.on_until).or(self.somewhere)
    }

    fn only_on(&self) -> Vec<String> {
        let on = self.on.iter().filter(|_| self.everywhere.is_none());
        on.map(|&server| server.to_owned()).collect()
    }

    fn only_somewhere(&self) -> bool {
        self.everywhere.is_none() && self.on.is_empty() && self.somewhere.is_some()
    }
}

/// The attacks that match, whatever the days, the latest first.
struct Known {
    found: Vec<Found>,
    /// The first attack that is kept, whatever the filter.
    since: Option<Timestamp>,
    /// What CrowdSec blocks now, whatever the filter.
    everywhere: HashSet<String>,
}

impl Known {
    fn new(mut found: Vec<Found>, search: &Search, now: Timestamp) -> Self {
        // All that is below needs the latest first.
        found.sort_unstable_by_key(|one| std::cmp::Reverse((one.at, one.id)));
        say_where_from(&mut found);
        let since = found.last().map(|found| found.at);
        let everywhere = found
            .iter()
            .filter(|one| one.attack.place == Place::Everywhere && one.blocked_until(now).is_some())
            .filter_map(|one| one.attack.address.clone())
            .collect();
        found.retain(|one| search.matches(&one.attack));
        Self {
            found,
            since,
            everywhere,
        }
    }
}

/// What a page looks at. It tells only what it is asked for.
struct Look<'a> {
    known: &'a Known,
    search: &'a Search,
    now: Timestamp,
    from: Timestamp,
    /// Those of the days, or of the addresses that are blocked now.
    recent: Vec<&'a Found>,
    blocked: HashMap<&'a str, Block<'a>>,
}

impl<'a> Look<'a> {
    fn new(known: &'a Known, search: &'a Search, now: Timestamp) -> Self {
        let from = api::before(now, search.days);
        let mut blocked: HashMap<&str, Block> = HashMap::new();
        for one in &known.found {
            if let (Some(address), Some(until)) = (&one.attack.address, one.blocked_until(now)) {
                let block = blocked.entry(address).or_default();
                block.add(until, &one.attack.place);
            }
        }
        let is_blocked = |one: &&Found| {
            let address = one.attack.address.as_deref();
            address.is_some_and(|address| blocked.contains_key(address))
        };
        let recent = if search.blocked {
            known.found.iter().filter(is_blocked).collect()
        } else {
            known.found.iter().filter(|one| one.at >= from).collect()
        };
        Self {
            known,
            search,
            now,
            from,
            recent,
            blocked,
        }
    }

    fn limit(&self) -> usize {
        self.search.limit.unwrap_or(MAX_ROWS).min(MAX_ROWS)
    }

    fn counts(&self) -> Counts {
        let mut counts = Counts::default();
        for one in &self.recent {
            counts.add(one.attack.outcome);
        }
        counts
    }

    fn hours(&self) -> Vec<Hour> {
        let mut hours: BTreeMap<i64, Counts> = BTreeMap::new();
        for one in &self.recent {
            let hour = one.at.as_second().div_euclid(3600) * 3600;
            hours.entry(hour).or_default().add(one.attack.outcome);
        }
        hours
            .into_iter()
            .filter_map(|(at, counts)| {
                let at = Timestamp::from_second(at).ok()?;
                Some(Hour { at, counts })
            })
            .collect()
    }

    /// The latest ones first.
    fn attacks(&self, skip: usize) -> Vec<AttackRow> {
        let some = self.recent.iter().skip(skip).take(self.limit());
        some.map(|one| AttackRow {
            id: one.id,
            at: one.at,
            title: one.title.clone(),
            tool: one.attack.tool,
            address: one.attack.address.clone(),
            country: one.attack.country.clone(),
            network: one.attack.network.clone(),
            rule: one.attack.rule.clone(),
            target: one.attack.target.clone(),
            outcome: one.attack.outcome,
            events: one.attack.events,
        })
        .collect()
    }

    /// How many addresses there are, and some of them, those with the most attacks first.
    fn attackers(&self, skip: usize) -> (usize, Vec<Attacker>) {
        // The latest first too.
        let mut own: HashMap<&str, Vec<&Found>> = HashMap::new();
        for &one in &self.recent {
            if let Some(address) = &one.attack.address {
                own.entry(address).or_default().push(one);
            }
        }
        let addresses = own.len();
        let mut own: Vec<_> = own.into_iter().collect();
        own.sort_unstable_by(|(a, of_a), (b, of_b)| {
            let order = of_b.len().cmp(&of_a.len());
            order.then(of_b[0].at.cmp(&of_a[0].at)).then(a.cmp(b))
        });
        let some = own.into_iter().skip(skip).take(self.limit());
        let some: Vec<_> = some.collect();
        let unknown: HashSet<_> = self
            .known
            .found
            .iter()
            .map(|one| &one.attack)
            .filter(|attack| attack.outcome == Outcome::Blocked && attack.duration.is_none())
            .filter_map(|attack| attack.address.as_deref())
            .collect();
        let attacker = |(address, own): (&str, Vec<&Found>)| {
            let block = self.blocked.get(address);
            let until = block.and_then(Block::until);
            let names = |shares: Vec<Share>| shares.into_iter().map(|share| share.name).collect();
            let mut counts = Counts::default();
            for one in &own {
                counts.add(one.attack.outcome);
            }
            let tools: BTreeSet<_> = own.iter().map(|one| one.attack.tool).collect();
            // The latest knows best where it is.
            let latest = own[0];
            Attacker {
                address: address.to_owned(),
                country: latest.attack.country.clone(),
                network: latest.attack.network.clone(),
                counts,
                tools: tools.into_iter().collect(),
                rules: names(shares(&own, |attack| Some(&attack.rule))),
                targets: names(shares(&own, |attack| attack.target.as_deref())),
                last: latest.at,
                blocked_until: until.filter(|until| *until < Timestamp::MAX),
                blocked_for_good: until == Some(Timestamp::MAX),
                blocked_on: block.map(Block::only_on).unwrap_or_default(),
                blocked_somewhere: block.is_some_and(Block::only_somewhere),
                block_unknown: block.is_none() && unknown.contains(address),
            }
        };
        (addresses, some.into_iter().map(attacker).collect())
    }
}

fn sum_up(look: &Look) -> AttacksPage {
    let (known, recent) = (look.known, &look.recent);
    let (addresses, attackers) = look.attackers(0);
    AttacksPage {
        from: look.from,
        to: look.now,
        known_since: known.since,
        counts: look.counts(),
        addresses,
        blocked_now: look.blocked.len(),
        findings: findings(&known.found, recent, &known.everywhere, look.from),
        hours: look.hours(),
        rules: shares(recent, |attack| Some(&attack.rule)),
        tools: shares(recent, |attack| Some(attack.tool.as_str())),
        targets: shares(recent, |attack| attack.target.as_deref()),
        countries: shares(recent, |attack| attack.country.as_deref()),
        networks: shares(recent, |attack| attack.network.as_deref()),
        lights: lights(&known.found, look.now),
        attackers,
        attacks: look.attacks(0),
    }
}

fn list_attacks(look: &Look) -> AttackList {
    let from = look.search.address.as_ref().and_then(|_| {
        let (addresses, attackers) = look.attackers(0);
        let networks = shares(&look.recent, |attack| attack.network.as_deref());
        Some(AttackedFrom {
            attacker: attackers.into_iter().next()?,
            addresses,
            blocked_now: look.blocked.len(),
            networks: networks.into_iter().map(|share| share.name).collect(),
            last: look.recent.first()?.at,
        })
    });
    AttackList {
        counts: look.counts(),
        from,
        rows: look.attacks(look.search.skip),
    }
}

fn list_attackers(look: &Look) -> AttackerList {
    let (addresses, rows) = look.attackers(look.search.skip);
    AttackerList {
        known_since: look.known.since,
        addresses,
        blocked_now: look.blocked.len(),
        rows,
    }
}

/// `found` is the latest first.
fn lights(found: &[Found], now: Timestamp) -> Lights {
    let known = |one: &&Found| one.attack.spot.is_some() || one.attack.country.is_some();
    let located: Vec<_> = found.iter().filter(known).collect();
    let within = |hours: u32| {
        let from = now - SignedDuration::from_hours(hours.into());
        located.iter().take_while(move |one| one.at >= from)
    };
    let few = |hours: &u32| within(*hours).count() <= MANY_LIT;
    let hours = LIT_HOURS.into_iter().find(few).unwrap_or(1);
    let mut places: BTreeMap<(Option<Spot>, Option<&str>), Light> = BTreeMap::new();
    for one in within(hours) {
        let (spot, country) = (one.attack.spot, &one.attack.country);
        let place = places
            .entry((spot, country.as_deref()))
            .or_insert_with(|| Light {
                at: spot.map(Spot::degrees),
                country: country.clone(),
                attacks: 0,
                last: one.at,
            });
        place.attacks += 1;
    }
    let mut places: Vec<_> = places.into_values().collect();
    places.sort_by_key(|light| std::cmp::Reverse((light.attacks, light.last)));
    // The latest one stays, or the page would say that another one is.
    if let Some(latest) = (0..places.len()).max_by_key(|&index| places[index].last)
        && latest >= MAX_ROWS
    {
        places.swap(latest, MAX_ROWS - 1);
    }
    places.truncate(MAX_ROWS);
    Lights { hours, places }
}

/// "198.51.100.0/24" for all of its addresses. Of IPv6, whoever has one has a /64.
fn range(address: &str) -> Option<String> {
    match address.parse().ok()? {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            let first = std::net::Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0);
            Some(format!("{first}/64"))
        }
    }
}

/// What there is of each address.
type Groups<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

/// `all` and `recent` are the latest first. `everywhere` are the addresses that
/// CrowdSec blocks now.
fn findings(
    all: &[Found],
    recent: &[&Found],
    everywhere: &HashSet<String>,
    from: Timestamp,
) -> Vec<Finding> {
    let mut found = Vec::new();

    let (mut tools, mut servers) = (Groups::new(), Groups::new());
    for one in recent {
        let Some(address) = &one.attack.address else {
            continue;
        };
        let tool = one.attack.tool.as_str();
        tools.entry(address).or_default().insert(tool);
        // CrowdSec tells the rest.
        if let Place::On(server) = &one.attack.place
            && !everywhere.contains(address)
        {
            servers.entry(address).or_default().insert(server);
        }
    }
    let several = |groups: Groups| {
        let several = groups.into_iter().filter(|(_, group)| group.len() > 1);
        let addresses: Vec<_> = several.map(|(address, _)| address.to_owned()).collect();
        (!addresses.is_empty()).then_some(addresses)
    };
    found.extend(several(tools).map(|addresses| Finding::Both { addresses }));
    found.extend(several(servers).map(|addresses| Finding::SeveralServers { addresses }));

    let mut ranges: BTreeMap<String, Vec<(&str, &Attack)>> = BTreeMap::new();
    for one in recent {
        if let Some(address) = one.attack.address.as_deref()
            && let Some(range) = range(address)
        {
            ranges
                .entry(range)
                .or_default()
                .push((address, &one.attack));
        }
    }
    let mut neighbors: Vec<_> = ranges
        .into_iter()
        .filter_map(|(range, attacks)| {
            let addresses: BTreeSet<_> = attacks.iter().map(|(address, _)| address).collect();
            (addresses.len() >= MANY_NEIGHBORS).then(|| Finding::Neighbors {
                range,
                network: attacks
                    .iter()
                    .find_map(|(_, attack)| attack.network.clone()),
                addresses: addresses.len(),
                attacks: attacks.len(),
            })
        })
        .collect();
    neighbors.sort_by_key(|finding| match finding {
        Finding::Neighbors { attacks, .. } => std::cmp::Reverse(*attacks),
        _ => std::cmp::Reverse(0),
    });
    neighbors.truncate(MAX_FINDINGS);
    found.extend(neighbors);

    // Only what was blocked where it came back says that the block was short.
    let mut blocked: HashMap<(&str, &Place), Timestamp> = HashMap::new();
    let all_of_them = Place::Everywhere;
    let mut returned = BTreeSet::new();
    for one in all.iter().rev() {
        let Some(address) = one.attack.address.as_deref() else {
            continue;
        };
        let place = &one.attack.place;
        let there = blocked.get(&(address, place));
        // Two that did not say their server may not be the same one.
        let there = there.filter(|_| *place != Place::Somewhere);
        let until = there.max(blocked.get(&(address, &all_of_them)));
        if one.at >= from && until.is_some_and(|until| *until < one.at) {
            returned.insert(address.to_owned());
        }
        // Whether it is over now or not.
        if let Some(until) = one.blocked_until(Timestamp::MIN) {
            let last = blocked.entry((address, place)).or_insert(until);
            *last = until.max(*last);
        }
    }
    if !returned.is_empty() {
        let addresses = returned.into_iter().collect();
        found.push(Finding::Returned { addresses });
    }

    // fail2ban may have done it on another server, which says nothing of this one.
    let stopped: BTreeSet<_> = recent
        .iter()
        .filter(|one| one.attack.place == Place::Everywhere)
        .filter(|one| one.attack.outcome == Outcome::Blocked)
        .filter_map(|one| one.attack.address.as_deref())
        .collect();
    let mut simulated: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for one in recent {
        if one.attack.outcome == Outcome::Simulated
            && let Some(address) = one.attack.address.as_deref()
            && !stopped.contains(address)
        {
            let rule = simulated.entry(&one.attack.rule).or_default();
            rule.insert(address);
        }
    }
    let mut simulated: Vec<_> = simulated.into_iter().collect();
    simulated.sort_by_key(|(_, addresses)| std::cmp::Reverse(addresses.len()));
    let simulated = simulated.into_iter().take(MAX_FINDINGS);
    found.extend(simulated.map(|(rule, addresses)| Finding::OnlySimulated {
        rule: rule.to_owned(),
        addresses: addresses.len(),
    }));
    found
}

fn shares(found: &[&Found], name: impl Fn(&Attack) -> Option<&str>) -> Vec<Share> {
    let mut counts: BTreeMap<&str, Counts> = BTreeMap::new();
    for one in found {
        if let Some(name) = name(&one.attack) {
            counts.entry(name).or_default().add(one.attack.outcome);
        }
    }
    let mut shares: Vec<_> = counts
        .into_iter()
        .map(|(name, counts)| Share {
            name: name.to_owned(),
            counts,
        })
        .collect();
    // Those with as many stay in the order of their names.
    shares.sort_by_key(|share| std::cmp::Reverse(share.counts.total()));
    shares.truncate(MAX_ROWS);
    shares
}

/// For the pages.
#[cfg(test)]
pub fn types(config: &ts_rs::Config) -> [String; 15] {
    use ts_rs::TS;
    [
        Tool::decl(config),
        Outcome::decl(config),
        Counts::decl(config),
        Finding::decl(config),
        Hour::decl(config),
        Share::decl(config),
        Light::decl(config),
        Lights::decl(config),
        Attacker::decl(config),
        AttackRow::decl(config),
        AttacksPage::decl(config),
        AttackHours::decl(config),
        AttackList::decl(config),
        AttackedFrom::decl(config),
        AttackerList::decl(config),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incident::Status;
    use alertfold_sdk::{Nature, Severity};

    fn now() -> Timestamp {
        Timestamp::from_second(1_800_000_000).unwrap()
    }

    /// Some hours ago.
    fn attack(id: i64, hours: i64, address: &str, labels: &[(&str, &str)]) -> Incident {
        let at = now() - SignedDuration::from_hours(hours);
        let known = [
            ("scenario", "crowdsecurity/ssh-bf"),
            ("outcome", "blocked"),
            ("duration", "4h"),
        ];
        let labels = known.iter().chain(labels);
        Incident {
            id,
            source: "crowdsec".into(),
            status: Status::Notice,
            nature: Nature::Security,
            severity: Severity::Info,
            title: format!("{address} was banned: ssh-bf"),
            summary: String::new(),
            service: Some("ssh".into()),
            labels: labels.map(|&(n, v)| (n.into(), v.into())).collect(),
            links: vec![],
            about: Vec::new(),
            count: 1,
            episode: 1,
            reminder: None,
            recurring_since: at,
            returned_as: None,
            first_seen: at,
            last_seen: at,
            resolved_at: None,
            acknowledged_by: None,
            silenced: None,
        }
    }

    fn some() -> Vec<Incident> {
        vec![
            attack(5, 1, "198.51.100.1", &[("country", "FR")]),
            attack(4, 2, "198.51.100.2", &[("outcome", "simulated")]),
            attack(3, 5, "198.51.100.1", &[("scenario", "a/web-scan")]),
            attack(2, 6, "2 addresses", &[]),
            attack(1, 48, "198.51.100.3", &[("duration", "168h")]),
        ]
    }

    /// One of fail2ban, that was some hours ago.
    fn ban(id: i64, hours: i64, address: &str, host: &str, length: &str) -> Incident {
        let mut ban = attack(id, hours, address, &[]);
        ban.source = "fail2ban".into();
        ban.title = format!("{address} was banned: sshd on {host}");
        ban.summary = format!("Failures: 5\nDuration: {length}\nDuration: 9d 0h");
        ban.service = Some("sshd".into());
        let labels = [("ip", address), ("jail", "sshd"), ("host", host)];
        let labels = labels.iter().filter(|(_, value)| !value.is_empty());
        ban.labels = labels.map(|&(n, v)| (n.into(), v.into())).collect();
        ban
    }

    fn sum_up(incidents: Vec<Incident>, search: &Search, now: Timestamp) -> AttacksPage {
        look(incidents, search, now, super::sum_up)
    }

    fn look<T>(
        incidents: Vec<Incident>,
        search: &Search,
        now: Timestamp,
        tell: impl FnOnce(&Look) -> T,
    ) -> T {
        let tools = [Tool::Crowdsec, Tool::Fail2ban];
        let tools = tools.map(|tool| (tool.as_str().to_owned(), tool)).into();
        let found = incidents.into_iter();
        let found = found.filter_map(|incident| Found::of(incident, &tools));
        let known = Known::new(found.collect(), search, now);
        tell(&Look::new(&known, search, now))
    }

    #[test]
    fn the_newest_attacks_are_lights() {
        let paris = [("country", "FR"), ("coordinates", "48.9, 2.3")];
        let told = vec![
            // fail2ban does not say where it is, and CrowdSec does.
            ban(6, 1, "198.51.100.1", "edge-1", "10m"),
            attack(5, 2, "198.51.100.1", &paris),
            attack(4, 3, "198.51.100.2", &[("country", "FR")]),
            attack(3, 4, "198.51.100.3", &[]),
            attack(2, 30, "198.51.100.4", &paris),
        ];
        // The days are of the rest of the page.
        for days in [1, 90] {
            let search = Search {
                days,
                ..Search::default()
            };
            let lights = sum_up(told.clone(), &search, now()).lights;
            let light = |at, attacks, hours| Light {
                at,
                country: Some("FR".into()),
                attacks,
                last: now() - SignedDuration::from_hours(hours),
            };
            let places = vec![light(Some([48.9, 2.3]), 2, 1), light(None, 1, 3)];
            assert_eq!(lights, Lights { hours: 24, places });
        }
    }

    #[test]
    fn many_attacks_are_lights_for_less_time() {
        let hours = |each: i64| {
            let told = (0..24).flat_map(|hour| {
                (0..each).map(move |_| attack(1, hour, "198.51.100.1", &[("country", "FR")]))
            });
            found(told.collect(), None).lights.hours
        };
        assert_eq!([1, 20, 40, 60, 200, 900].map(hours), [24, 12, 6, 3, 1, 1]);
    }

    #[test]
    fn the_latest_light_is_never_left_out() {
        // The first one has only one attack, and all the others two.
        let others = (1..=MAX_ROWS + 20).flat_map(|n| [n, n]);
        let mut told: Vec<_> = std::iter::once(0)
            .chain(others)
            .map(|n| {
                let spot = format!("{}, 1", n as f64 / 10.0);
                attack(1, 1, "198.51.100.1", &[("coordinates", &spot)])
            })
            .collect();
        told[0].first_seen = now();
        let places = found(told, None).lights.places;
        assert_eq!(places.len(), MAX_ROWS);
        assert!(places.iter().any(|light| light.last == now()));
    }

    fn both() -> Vec<Incident> {
        vec![
            ban(6, 1, "2001:DB8::1", "edge-1", "10m"),
            ban(5, 2, "198.51.100.1", "edge-2", "1d 0h"),
            ban(4, 3, "198.51.100.1", "edge-1", "for good"),
            attack(1, 3, "198.51.100.2", &[]),
            ban(3, 4, "198.51.100.2", "edge-1", "1d 0h"),
            attack(
                2,
                6,
                "2001:db8::1",
                &[("country", "FR"), ("network", "Example SAS")],
            ),
        ]
    }

    #[test]
    fn joins_what_both_tools_say() {
        let search = Search {
            days: 1,
            ..Search::default()
        };
        let found = sum_up(both(), &search, now());
        let tools: Vec<_> = found
            .tools
            .iter()
            .map(|t| (&*t.name, t.counts.total()))
            .collect();
        assert_eq!(tools, [("fail2ban", 4), ("crowdsec", 2)]);
        let of = |address: &str| {
            found
                .attackers
                .iter()
                .find(|a| a.address == address)
                .unwrap()
        };
        let six = of("2001:db8::1");
        assert_eq!(six.tools, [Tool::Crowdsec, Tool::Fail2ban]);
        // CrowdSec knows where it is from, and fail2ban not.
        assert_eq!(found.attacks[0].id, 6);
        assert_eq!(found.attacks[0].country.as_deref(), Some("FR"));
        assert_eq!(found.attacks[0].events, Some(5));
        assert_eq!(found.countries[0].counts.total(), 2);
        assert_eq!(six.rules, ["ssh-bf", "sshd"]);
        assert_eq!(found.targets[0].name, "ssh on edge-1");
        assert_eq!(
            found.findings,
            [
                Finding::Both {
                    addresses: vec!["198.51.100.2".into(), "2001:db8::1".into()]
                },
                Finding::SeveralServers {
                    addresses: vec!["198.51.100.1".into()]
                },
                Finding::Returned {
                    addresses: vec!["2001:db8::1".into()]
                },
            ]
        );
        let only = Search {
            tool: Some(Tool::Fail2ban),
            ..search
        };
        assert_eq!(sum_up(both(), &only, now()).counts.total(), 4);
    }

    /// For the last day.
    fn found(incidents: Vec<Incident>, tool: Option<Tool>) -> AttacksPage {
        let days = 1;
        let search = Search {
            days,
            tool,
            ..Search::default()
        };
        sum_up(incidents, &search, now())
    }

    #[test]
    fn those_that_crowdsec_blocks_now_are_not_open_anywhere() {
        let several = |hours: i64, length: &str, tool: Option<Tool>| {
            let mut told = both();
            told.push(attack(0, hours, "198.51.100.1", &[("duration", length)]));
            let found = found(told, tool).findings;
            let is = |one: &Finding| matches!(one, Finding::SeveralServers { .. });
            found.iter().any(is)
        };
        assert!(!several(7, "8h", None));
        // It is over.
        assert!(several(7, "4h", None));
        // It goes on, although it is from before those days or not in the filter.
        assert!(!several(48, "168h", None));
        assert!(!several(7, "8h", Some(Tool::Fail2ban)));
    }

    #[test]
    fn a_ban_on_a_server_says_nothing_of_the_others() {
        let returned = |incidents| {
            let found = found(incidents, None).findings;
            found
                .iter()
                .any(|one| matches!(one, Finding::Returned { .. }))
        };
        let one = "198.51.100.1";
        let first = |length| ban(1, 5, one, "edge-1", length);
        assert!(returned(vec![
            ban(2, 1, one, "edge-1", "1h 0m"),
            first("10m")
        ]));
        assert!(!returned(vec![
            ban(2, 1, one, "edge-2", "1h 0m"),
            first("10m")
        ]));
        assert!(!returned(vec![attack(2, 1, one, &[]), first("10m")]));
        // The longer one of another server does not hide it.
        assert!(returned(vec![
            ban(3, 1, one, "edge-1", "1h 0m"),
            ban(2, 4, one, "edge-2", "9d 0h"),
            first("10m"),
        ]));
        // Who knows if it is the same server.
        assert!(!returned(vec![
            ban(2, 1, one, "", "1h 0m"),
            ban(1, 5, one, "", "10m")
        ]));

        let simulated = attack(2, 1, one, &[("outcome", "simulated")]);
        let found = found(vec![simulated, first("1d 0h")], None).findings;
        let is = |one: &Finding| matches!(one, Finding::OnlySimulated { .. });
        assert!(found.iter().any(is));
    }

    #[test]
    fn does_not_know_what_was_not_told() {
        let one = "198.51.100.1";
        let of = |incidents| found(incidents, None).attackers.remove(0);
        let nameless = |hours, length| ban(9, hours, one, "", length);
        let alone = of(vec![nameless(1, "1d 0h")]);
        assert!(alone.blocked_until.is_some() && alone.blocked_somewhere);
        // The server with a name is told with its own end.
        let known = of(vec![
            nameless(1, "for good"),
            ban(1, 2, one, "edge-1", "1d 0h"),
        ]);
        let until = now() + SignedDuration::from_hours(22);
        assert_eq!(known.blocked_until, Some(until));
        assert_eq!(known.blocked_on, ["edge-1"]);
        assert!(!known.blocked_somewhere && !known.blocked_for_good);

        let mut endless = ban(1, 1, one, "edge-1", "");
        endless.labels.insert("bantime".into(), "unknown".into());
        let unknown = of(vec![endless.clone()]);
        assert!(unknown.block_unknown && unknown.blocked_until.is_none());
        let known = of(vec![ban(2, 1, one, "edge-1", "1d 0h"), endless]);
        assert!(!known.block_unknown && known.blocked_until.is_some());
        assert!(!of(vec![ban(1, 5, one, "edge-1", "10m")]).block_unknown);
    }

    #[test]
    fn says_where_it_is_blocked() {
        let found = sum_up(
            both(),
            &Search {
                days: 1,
                ..Search::default()
            },
            now(),
        );
        let of = |address: &str| {
            let one = found
                .attackers
                .iter()
                .find(|a| a.address == address)
                .unwrap();
            (
                one.blocked_until,
                one.blocked_for_good,
                one.blocked_on.join(" "),
            )
        };
        let hours = |hours| Some(now() + SignedDuration::from_hours(hours));
        assert_eq!(of("198.51.100.1"), (None, true, "edge-1 edge-2".into()));
        // fail2ban does it for longer, but CrowdSec does it everywhere.
        assert_eq!(of("198.51.100.2"), (hours(1), false, String::new()));
        assert_eq!(of("2001:db8::1"), (None, false, String::new()));
        assert_eq!(found.blocked_now, 2);
    }

    fn day(more: Search) -> AttacksPage {
        sum_up(some(), &Search { days: 1, ..more }, now())
    }

    #[test]
    fn sums_up_the_days_asked_for() {
        let found = day(Search::default());
        let counts = Counts {
            blocked: 3,
            simulated: 1,
            allowed: 0,
        };
        assert_eq!((found.counts, found.addresses), (counts, 2));
        assert_eq!(found.hours.len(), 4);
        let rules: Vec<_> = found
            .rules
            .iter()
            .map(|r| (&*r.name, r.counts.total()))
            .collect();
        assert_eq!(rules, [("ssh-bf", 3), ("web-scan", 1)]);
        let ids: Vec<_> = found.attacks.iter().map(|attack| attack.id).collect();
        assert_eq!(ids, [5, 4, 3, 2]);

        let first = &found.attackers[0];
        assert_eq!((&*first.address, first.counts.total()), ("198.51.100.1", 2));
        assert_eq!(first.rules, ["ssh-bf", "web-scan"]);
        assert_eq!(first.country.as_deref(), Some("FR"));
    }

    #[test]
    fn a_page_has_only_its_rows_and_says_how_many_there_are() {
        let search = |skip| Search {
            days: 1,
            limit: Some(3),
            skip,
            ..Search::default()
        };
        let list = |skip| look(some(), &search(skip), now(), list_attacks);
        let ids = |skip| list(skip).rows.iter().map(|one| one.id).collect::<Vec<_>>();
        assert_eq!([ids(0), ids(3), ids(6)], [vec![5, 4, 3], vec![2], vec![]]);
        assert_eq!(list(3).counts.total(), 4);
        assert!(list(0).from.is_none());

        let addresses = |skip| {
            let search = Search {
                limit: Some(1),
                ..search(skip)
            };
            look(some(), &search, now(), list_attackers)
        };
        let (first, second) = (addresses(0), addresses(1));
        assert_eq!(first.rows[0].address, "198.51.100.1");
        assert_eq!(second.rows[0].address, "198.51.100.2");
        assert_eq!((first.addresses, second.addresses), (2, 2));
        assert!(addresses(2).rows.is_empty());
    }

    #[test]
    fn the_list_of_an_address_says_who_it_is_in_every_page() {
        let search = Search {
            days: 1,
            address: Some("198.51.100.0/24".into()),
            limit: Some(1),
            skip: 2,
            ..Search::default()
        };
        let found = look(some(), &search, now(), list_attacks);
        assert_eq!(found.rows[0].id, 3);
        let from = found.from.unwrap();
        assert_eq!(from.attacker.address, "198.51.100.1");
        assert_eq!(from.attacker.counts.total(), 2);
        assert_eq!((from.addresses, from.blocked_now), (2, 2));
        assert_eq!(from.last, now() - SignedDuration::from_hours(1));
    }

    #[test]
    fn a_block_goes_on_until_it_ends() {
        let found = day(Search::default());
        // The one of two days ago is for a week, and a simulated one blocks nobody.
        assert_eq!(found.blocked_now, 2);
        let until: Vec<_> = found.attackers.iter().map(|a| a.blocked_until).collect();
        assert_eq!(until, [Some(now() + SignedDuration::from_hours(3)), None]);
    }

    #[test]
    fn those_blocked_now_are_there_whatever_the_days() {
        let long = [("duration", "168h")];
        let incidents = vec![
            attack(2, 1, "198.51.100.1", &[]),
            attack(1, 20, "198.51.100.2", &[]),
            attack(0, 50, "198.51.100.3", &long),
        ];
        let search = Search {
            days: 1,
            blocked: true,
            ..Search::default()
        };
        let found = sum_up(incidents, &search, now());
        let addresses: Vec<_> = found.attackers.iter().map(|a| &*a.address).collect();
        assert_eq!(addresses, ["198.51.100.1", "198.51.100.3"]);
        assert_eq!(found.blocked_now, 2);
    }

    #[test]
    fn says_what_the_numbers_mean() {
        let simulated = [("outcome", "simulated"), ("scenario", "a/probing")];
        let incidents = vec![
            attack(6, 1, "198.51.100.9", &simulated),
            attack(5, 1, "198.51.100.1", &simulated),
            attack(4, 2, "2001:db8::5", &simulated),
            attack(3, 3, "198.51.100.1", &[("network", "Example SAS")]),
            attack(2, 9, "198.51.100.2", &[]),
            attack(1, 30, "198.51.100.1", &[]),
            attack(0, 90, "198.51.100.200", &[("scenario", "test alert")]),
        ];
        let search = Search {
            days: 1,
            ..Search::default()
        };
        let found = sum_up(incidents, &search, now());
        assert_eq!(
            found.findings,
            [
                Finding::Neighbors {
                    range: "198.51.100.0/24".into(),
                    network: Some("Example SAS".into()),
                    addresses: 3,
                    attacks: 4,
                },
                // Its block of 30 hours ago was for 4.
                Finding::Returned {
                    addresses: vec!["198.51.100.1".into()]
                },
                Finding::OnlySimulated {
                    rule: "probing".into(),
                    addresses: 2,
                },
            ]
        );
        // The example does not count.
        let first = now() - SignedDuration::from_hours(30);
        assert_eq!(found.known_since, Some(first));
        assert_eq!(range("2001:db8:1:2:3::9").unwrap(), "2001:db8:1:2::/64");
        assert_eq!(range("198.51.100.0/24"), None);
    }

    #[test]
    fn everything_is_filtered() {
        let total = |search| day(search).counts.total();
        let some = |text: &str| Some(text.to_owned());
        let any = Search::default;
        for (search, expected) in [
            (
                Search {
                    rule: some("web-scan"),
                    ..any()
                },
                1,
            ),
            (
                Search {
                    country: some("FR"),
                    ..any()
                },
                1,
            ),
            (
                Search {
                    network: some("Nobody"),
                    ..any()
                },
                0,
            ),
            (
                Search {
                    target: some("ssh"),
                    ..any()
                },
                4,
            ),
            (
                Search {
                    address: some("198.51.100.1"),
                    ..any()
                },
                2,
            ),
            (
                Search {
                    address: some("198.51.100.0/24"),
                    ..any()
                },
                3,
            ),
            (
                Search {
                    outcome: Some(Outcome::Simulated),
                    ..any()
                },
                1,
            ),
            (
                Search {
                    address: some("198.51.100.1"),
                    rule: some("ssh-bf"),
                    ..any()
                },
                1,
            ),
        ] {
            assert_eq!(total(search), expected);
        }
    }
}
