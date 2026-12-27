//! Who attacks, what and how, and what CrowdSec did about it.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use axum::{
    extract::{Query, State},
    response::Response,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    api,
    app::App,
    incident::Incident,
    settings::SourceKind,
    sources::crowdsec::{Attack, Outcome},
};

const MAX_ROWS: usize = 200;
/// To know who is still blocked, whatever the days asked for.
const LONG_BLOCK: u32 = 30;

#[derive(Default, Deserialize)]
pub struct Search {
    days: u32,
    outcome: Option<Outcome>,
    rule: Option<String>,
    target: Option<String>,
    country: Option<String>,
    network: Option<String>,
    address: Option<String>,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Crowdsec {
    #[cfg_attr(test, ts(type = "string"))]
    from: Timestamp,
    #[cfg_attr(test, ts(type = "string"))]
    to: Timestamp,
    counts: Counts,
    /// Different addresses.
    addresses: usize,
    /// Addresses whose block has not ended, if nobody ended it before.
    blocked_now: usize,
    /// Only those with something, in order.
    hours: Vec<Hour>,
    // The ones with the most attacks first.
    rules: Vec<Share>,
    targets: Vec<Share>,
    countries: Vec<Share>,
    networks: Vec<Share>,
    /// Not all of them, if there are many.
    attackers: Vec<Attacker>,
    /// The latest ones.
    attacks: Vec<AttackRow>,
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

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
struct Attacker {
    address: String,
    country: Option<String>,
    network: Option<String>,
    counts: Counts,
    /// The most used first.
    rules: Vec<String>,
    targets: Vec<String>,
    #[cfg_attr(test, ts(type = "string"))]
    last: Timestamp,
    /// Only if it has not ended.
    #[cfg_attr(test, ts(type = "string | null"))]
    blocked_until: Option<Timestamp>,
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
        let duration = self
            .attack
            .duration
            .filter(|_| self.attack.outcome == Outcome::Blocked)?;
        let until = self.at.checked_add(duration).ok()?;
        (until > now).then_some(until)
    }
}

impl Search {
    fn matches(&self, attack: &Attack) -> bool {
        let is = |asked: &Option<String>, found: Option<&String>| {
            asked.as_ref().is_none_or(|asked| Some(asked) == found)
        };
        self.outcome.is_none_or(|outcome| outcome == attack.outcome)
            && is(&self.rule, Some(&attack.rule))
            && is(&self.target, attack.target.as_ref())
            && is(&self.country, attack.country.as_ref())
            && is(&self.network, attack.network.as_ref())
            && is(&self.address, attack.address.as_ref())
    }
}

pub async fn page(State(app): State<Arc<App>>, Query(search): Query<Search>) -> Response {
    let now = Timestamp::now();
    let sources = app.settings.sources.iter();
    let sources = sources.filter(|source| source.kind == SourceKind::Crowdsec);
    let names = sources.map(|source| source.name.clone()).collect();
    let from = api::before(now, search.days.max(LONG_BLOCK));
    let found = app.store.since(names, from).await;
    api::answer(found.map(|incidents| Some(sum_up(incidents, &search, now))))
}

/// From the attacks, the latest first.
fn sum_up(incidents: Vec<Incident>, search: &Search, now: Timestamp) -> Crowdsec {
    let from = api::before(now, search.days);
    let found: Vec<_> = incidents
        .into_iter()
        .map(|incident| Found {
            id: incident.id,
            at: incident.first_seen,
            attack: Attack::read(&incident),
            title: incident.title,
        })
        .filter(|found| search.matches(&found.attack))
        .collect();
    let mut blocked: HashMap<&str, Timestamp> = HashMap::new();
    for one in &found {
        if let (Some(address), Some(until)) = (&one.attack.address, one.blocked_until(now)) {
            let latest = blocked.entry(address).or_insert(until);
            *latest = until.max(*latest);
        }
    }

    let recent: Vec<_> = found.iter().filter(|found| found.at >= from).collect();
    let mut counts = Counts::default();
    let mut hours: BTreeMap<i64, Counts> = BTreeMap::new();
    let mut attackers: HashMap<&str, Attacker> = HashMap::new();
    for one in &recent {
        let attack = &one.attack;
        counts.add(attack.outcome);
        let hour = one.at.as_second().div_euclid(3600) * 3600;
        hours.entry(hour).or_default().add(attack.outcome);
        let Some(address) = &attack.address else {
            continue;
        };
        // The first one is the latest, which knows best where it is.
        let attacker = attackers.entry(address).or_insert_with(|| Attacker {
            address: address.clone(),
            country: attack.country.clone(),
            network: attack.network.clone(),
            counts: Counts::default(),
            rules: Vec::new(),
            targets: Vec::new(),
            last: one.at,
            blocked_until: blocked.get(&**address).copied(),
        });
        attacker.counts.add(attack.outcome);
    }
    let addresses = attackers.len();
    let mut attackers: Vec<_> = attackers.into_values().collect();
    attackers.sort_by(|a, b| {
        let order = b.counts.total().cmp(&a.counts.total());
        order
            .then(b.last.cmp(&a.last))
            .then(a.address.cmp(&b.address))
    });
    attackers.truncate(MAX_ROWS);
    for attacker in &mut attackers {
        let mine = |one: &&&Found| one.attack.address.as_ref() == Some(&attacker.address);
        let own: Vec<_> = recent.iter().filter(mine).copied().collect();
        let names = |shares: Vec<Share>| shares.into_iter().map(|share| share.name).collect();
        attacker.rules = names(shares(&own, |attack| Some(&attack.rule)));
        attacker.targets = names(shares(&own, |attack| attack.target.as_ref()));
    }

    Crowdsec {
        from,
        to: now,
        counts,
        addresses,
        blocked_now: blocked.len(),
        hours: hours
            .into_iter()
            .filter_map(|(at, counts)| {
                let at = Timestamp::from_second(at).ok()?;
                Some(Hour { at, counts })
            })
            .collect(),
        rules: shares(&recent, |attack| Some(&attack.rule)),
        targets: shares(&recent, |attack| attack.target.as_ref()),
        countries: shares(&recent, |attack| attack.country.as_ref()),
        networks: shares(&recent, |attack| attack.network.as_ref()),
        attackers,
        attacks: recent
            .iter()
            .take(MAX_ROWS)
            .map(|one| AttackRow {
                id: one.id,
                at: one.at,
                title: one.title.clone(),
                address: one.attack.address.clone(),
                country: one.attack.country.clone(),
                network: one.attack.network.clone(),
                rule: one.attack.rule.clone(),
                target: one.attack.target.clone(),
                outcome: one.attack.outcome,
                events: one.attack.events,
            })
            .collect(),
    }
}

fn shares(found: &[&Found], name: impl Fn(&Attack) -> Option<&String>) -> Vec<Share> {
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
pub fn types(config: &ts_rs::Config) -> [String; 7] {
    use ts_rs::TS;
    [
        Outcome::decl(config),
        Counts::decl(config),
        Hour::decl(config),
        Share::decl(config),
        Attacker::decl(config),
        AttackRow::decl(config),
        Crowdsec::decl(config),
    ]
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::{Nature, Severity};
    use jiff::SignedDuration;

    use super::*;
    use crate::incident::Status;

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
            count: 1,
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

    fn day(more: Search) -> Crowdsec {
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
    fn a_block_goes_on_until_it_ends() {
        let found = day(Search::default());
        // The one of two days ago is for a week, and a simulated one blocks nobody.
        assert_eq!(found.blocked_now, 2);
        let until: Vec<_> = found.attackers.iter().map(|a| a.blocked_until).collect();
        assert_eq!(until, [Some(now() + SignedDuration::from_hours(3)), None]);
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
