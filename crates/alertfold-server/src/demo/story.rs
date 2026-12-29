//! What happens in Acme, an invented company with a shop. It is always the same story,
//! so an alert has the same address in every round.

use alertfold_sdk::{
    Details, Event, Nature,
    Severity::{self, Critical, Info, Warning},
    Subject, SubjectKind,
};
use jiff::SignedDuration;

use crate::store::Action;

const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// Less than what Alertfold keeps, or it would be deleted at once.
const DAYS: i64 = 88;
const ATTACK_DAYS: i64 = 30;
const ATTACKS: usize = 1_300;
const BANS: usize = 160;

pub struct Step {
    /// From the start of the round: what is before zero has already happened.
    pub at: SignedDuration,
    pub source: &'static str,
    pub what: What,
}

pub enum What {
    Tells(Event),
    /// Somebody does something about the open alert with this title.
    Does {
        title: String,
        action: Action,
        who: &'static str,
    },
    /// The source has stopped repeating its alerts.
    GoesQuiet,
    /// CrowdSec is asked how it is doing.
    Metrics,
}

/// Something that goes wrong again and again.
struct Habit {
    source: &'static str,
    service: &'static str,
    nature: Nature,
    severity: Severity,
    title: &'static str,
    summary: &'static str,
    /// In all the days there are.
    times: usize,
    /// How long it usually lasts, in minutes.
    minutes: i64,
}

const HABITS: &[Habit] = &[
    Habit {
        source: "gatus",
        service: "shop",
        nature: Nature::Degradation,
        severity: Warning,
        title: "The shop is slow",
        summary: "It takes 3.4 seconds to answer, and the limit is 2",
        times: 64,
        minutes: 14,
    },
    Habit {
        source: "gatus",
        service: "api",
        nature: Nature::Outage,
        severity: Critical,
        title: "The API is down",
        summary: "api.example.com answered 502 to the last 5 checks",
        times: 23,
        minutes: 11,
    },
    Habit {
        source: "gatus",
        service: "shop",
        nature: Nature::Outage,
        severity: Critical,
        title: "The checkout is down",
        summary: "shop.example.com/checkout does not answer in 10 seconds",
        times: 9,
        minutes: 24,
    },
    Habit {
        source: "prometheus",
        service: "db-1",
        nature: Nature::Degradation,
        severity: Warning,
        title: "The replica of db-1 is behind",
        summary: "It is 48 seconds late, and the limit is 30",
        times: 38,
        minutes: 9,
    },
    Habit {
        source: "prometheus",
        service: "app-3",
        nature: Nature::Degradation,
        severity: Warning,
        title: "app-3 uses 93% of its memory",
        summary: "7.4 of 8 GB. What uses the most is image-resizer",
        times: 41,
        minutes: 52,
    },
    Habit {
        source: "prometheus",
        service: "queue",
        nature: Nature::Degradation,
        severity: Info,
        title: "The queue of emails is long",
        summary: "1,840 emails wait to be sent",
        times: 47,
        minutes: 33,
    },
    Habit {
        source: "prometheus",
        service: "edge-2",
        nature: Nature::Outage,
        severity: Critical,
        title: "edge-2 does not answer",
        summary: "Prometheus has not reached it for 3 minutes",
        times: 7,
        minutes: 18,
    },
    Habit {
        source: "beszel",
        service: "app-2",
        nature: Nature::Outage,
        severity: Warning,
        title: "The connection to app-2 is down",
        summary: "The agent of Beszel does not answer",
        times: 52,
        minutes: 6,
    },
    Habit {
        source: "beszel",
        service: "app-1",
        nature: Nature::Degradation,
        severity: Warning,
        title: "The CPU of app-1 is above 90%",
        summary: "An average of 94% in 10 minutes",
        times: 44,
        minutes: 21,
    },
    Habit {
        source: "healthchecks",
        service: "search-index",
        nature: Nature::Task,
        severity: Warning,
        title: "The search index is late",
        summary: "It is made every hour, and the last one was 2 hours ago",
        times: 27,
        minutes: 46,
    },
    Habit {
        source: "cron",
        service: "sync-invoices",
        nature: Nature::Task,
        severity: Warning,
        title: "sync-invoices failed",
        summary: "The other side answered 429: too many requests",
        times: 31,
        minutes: 60,
    },
    Habit {
        source: "cron",
        service: "backup-db-1",
        nature: Nature::Task,
        severity: Critical,
        title: "backup-db-1 failed",
        summary: "There is no space left on backup-1",
        times: 4,
        minutes: 190,
    },
    Habit {
        source: "logins",
        service: "edge-1",
        nature: Nature::Security,
        severity: Warning,
        title: "Many failed logins in edge-1",
        summary: "212 in 10 minutes, from 9 addresses",
        times: 19,
        minutes: 38,
    },
    Habit {
        source: "github",
        service: "acme/shop",
        nature: Nature::Task,
        severity: Warning,
        title: "The tests of acme/shop fail in main",
        summary: "checkout.spec.ts: expected 200, received 500",
        times: 26,
        minutes: 41,
    },
];

/// What happens once: where, what it is about, what, how severe, and more.
type News = (
    &'static str,
    &'static str,
    Nature,
    Severity,
    &'static str,
    &'static str,
);

const NEWS: &[News] = &[
    (
        "diun",
        "app-1",
        Nature::Update,
        Info,
        "acme/shop 4.18.0 is out",
        "app-1 has 4.17.2",
    ),
    (
        "diun",
        "db-1",
        Nature::Update,
        Info,
        "postgres 18.4 is out",
        "db-1 has 18.3",
    ),
    (
        "diun",
        "edge-1",
        Nature::Update,
        Info,
        "traefik 3.9.1 is out",
        "edge-1 has 3.9.0",
    ),
    (
        "diun",
        "app-3",
        Nature::Update,
        Info,
        "valkey 9.1.0 is out",
        "app-3 has 9.0.3",
    ),
    (
        "diun",
        "app-2",
        Nature::Update,
        Info,
        "grafana 13.2.0 is out",
        "app-2 has 13.1.4",
    ),
    (
        "trivy",
        "acme/shop",
        Nature::Vulnerability,
        Critical,
        "acme/shop 4.17.2 has CVE-2099-31337",
        "In openssl. Fixed in 3.0.99",
    ),
    (
        "trivy",
        "acme/images",
        Nature::Vulnerability,
        Warning,
        "acme/images 2.3.0 has 3 known flaws",
        "CVE-2099-1041, CVE-2099-1187 and CVE-2099-2210, in libwebp",
    ),
    (
        "trivy",
        "nginx",
        Nature::Vulnerability,
        Warning,
        "nginx 1.31 has a known flaw",
        "CVE-2099-0420. There is no fix yet",
    ),
    (
        "github",
        "acme/shop",
        Nature::Vulnerability,
        Warning,
        "A package of acme/shop has a known flaw",
        "image-tools below 5.2.1 can be made to use all the memory",
    ),
    (
        "healthchecks",
        "backup-1",
        Nature::Task,
        Info,
        "The backup of db-1 can be restored",
        "It was tried on backup-1: 42 GB in 12 minutes",
    ),
    (
        "cron",
        "backup-media",
        Nature::Task,
        Info,
        "backup-media is done",
        "318 GB, of which 2.1 GB are new",
    ),
];

pub const RULES: &[&str] = &[
    "crowdsecurity/ssh-bf",
    "crowdsecurity/http-probing",
    "crowdsecurity/http-cve",
    "crowdsecurity/http-crawl-non_statics",
    "crowdsecurity/http-bad-user-agent",
    "crowdsecurity/http-admin-interface-probing",
    "crowdsecurity/nginx-req-limit-exceeded",
];
/// The rule that is only being tried.
const TRIED: &str = "crowdsecurity/http-crawl-non_statics";
const TARGETS: &[&str] = &[
    "shop.example.com",
    "api.example.com",
    "alerts.example.com",
    "wiki.example.com",
];
/// Where attacks come from.
const NETWORKS: &[(&str, &str, [&str; 3])] = &[
    (
        "NL",
        "Example Hosting B.V.",
        ["52.4, 4.9", "51.9, 4.5", "52.1, 5.1"],
    ),
    (
        "US",
        "Example Servers Inc.",
        ["39.0, -77.5", "37.4, -122.1", "41.9, -87.6"],
    ),
    (
        "CN",
        "Example Networks",
        ["39.9, 116.4", "31.2, 121.5", "23.1, 113.3"],
    ),
    (
        "DE",
        "Example VPS GmbH",
        ["50.1, 8.7", "52.5, 13.4", "49.5, 11.1"],
    ),
    (
        "BR",
        "Example Telecom",
        ["-23.5, -46.6", "-22.9, -43.2", "-3.7, -38.5"],
    ),
    (
        "SG",
        "Example Servers Inc.",
        ["1.4, 103.8", "1.4, 103.8", "1.4, 103.8"],
    ),
    (
        "VN",
        "Example Broadband",
        ["21.0, 105.8", "10.8, 106.6", "16.1, 108.2"],
    ),
    (
        "IN",
        "Example Broadband",
        ["19.1, 72.9", "28.6, 77.2", "13.0, 77.6"],
    ),
    (
        "FR",
        "Example Serveurs",
        ["48.9, 2.4", "50.7, 3.2", "43.3, 5.4"],
    ),
    (
        "RU",
        "Example Networks",
        ["55.8, 37.6", "59.9, 30.3", "55.0, 82.9"],
    ),
];
/// Some come back again and again.
const REGULARS: usize = 14;
const PEOPLE: &[&str] = &["Mira", "Teo", "Ines", "Jonas"];

/// Numbers that look random and are always the same.
struct Dice(u64);

impl Dice {
    /// From 0 to 1, without it.
    fn roll(&mut self) -> f64 {
        self.0 = self.0 * 16_807 % 2_147_483_647;
        self.0 as f64 / 2_147_483_647.0
    }

    fn below(&mut self, end: usize) -> usize {
        (self.roll() * end as f64) as usize
    }

    fn chance(&mut self, of: f64) -> bool {
        self.roll() < of
    }
}

struct Story {
    steps: Vec<Step>,
    dice: Dice,
}

/// In order.
pub fn all() -> Vec<Step> {
    let mut story = Story {
        steps: Vec::new(),
        dice: Dice(20_260_101),
    };
    for habit in HABITS {
        story.habit(habit);
    }
    story.news();
    story.attacks();
    story.bans();
    story.open();
    story.software();
    story.while_they_look();
    let mut steps = story.steps;
    steps.sort_by_key(|step| step.at);
    steps
}

impl Story {
    /// `at` is in seconds.
    fn add(&mut self, at: i64, source: &'static str, mut what: What) {
        if let What::Tells(Event::Firing(details) | Event::Notice(details)) = &mut what {
            details.about = about(source, details);
        }
        let at = SignedDuration::from_secs(at);
        self.steps.push(Step { at, source, what });
    }

    fn fires(&mut self, at: i64, source: &'static str, details: &Details) {
        self.add(at, source, What::Tells(Event::Firing(details.clone())));
    }

    fn does(&mut self, at: i64, source: &'static str, details: &Details, action: Action) {
        let who = PEOPLE[self.dice.below(PEOPLE.len())];
        let title = details.title.clone();
        self.add(at, source, What::Does { title, action, who });
    }

    fn habit(&mut self, habit: &Habit) {
        // Each one ends before the next begins, and all of them before the last hours,
        // which are told apart.
        let room = (DAYS * DAY - 9 * HOUR) / habit.times as i64;
        for n in 0..habit.times as i64 {
            let last = (0.3 + 2.2 * self.dice.roll().powi(3)) * (habit.minutes * MINUTE) as f64;
            let last = (last as i64).min(room * 3 / 4);
            let begins = (self.dice.roll() * (room - last) as f64) as i64;
            let begins = -DAYS * DAY + n * room + begins;
            let ends = begins + last;
            let (nature, key) = (habit.nature, key(habit.title));
            let mut details = Details::new(key, nature, habit.severity, habit.title)
                .summary(habit.summary)
                .service(habit.service)
                .label("team", if n % 3 == 0 { "platform" } else { "shop" });
            if habit.source == "prometheus" {
                details = details.link("Graph", "https://prometheus.example.com/graph");
            }
            // Some of the critical ones were not when they began.
            if habit.severity == Critical && self.dice.chance(0.4) {
                let mut mild = details.clone();
                mild.severity = Warning;
                self.fires(begins, habit.source, &mild);
                self.fires(begins + last / 4, habit.source, &details);
            } else {
                self.fires(begins, habit.source, &details);
            }
            for repeat in 1..=self.dice.below(5) as i64 {
                self.fires(
                    begins + last / 4 + last * repeat / 8,
                    habit.source,
                    &details,
                );
            }
            if habit.severity != Info && last > 5 * MINUTE && self.dice.chance(0.45) {
                let at = begins + last * 2 / 5;
                self.does(at, habit.source, &details, Action::Acknowledge);
            }
            // It says when something begins, and not always when it ends.
            if habit.source == "logins" && n % 4 == 0 {
                self.add(ends, habit.source, What::GoesQuiet);
            } else {
                let over = Event::resolved(details.key);
                self.add(ends, habit.source, What::Tells(over));
            }
        }
    }

    fn news(&mut self) {
        for n in 0..260 {
            let at = -(self.dice.roll() * (DAYS * DAY) as f64) as i64 - 50 * MINUTE;
            let news = NEWS[self.dice.below(NEWS.len())];
            self.happens(at, n, news);
        }
    }

    /// `n` tells it from the others: the same one is not told twice.
    fn happens(&mut self, at: i64, n: usize, news: News) {
        let (source, service, nature, severity, title, summary) = news;
        let details = Details::new(format!("news-{n}"), nature, severity, title)
            .summary(summary)
            .service(service);
        self.add(at, source, What::Tells(Event::Notice(details)));
    }

    fn attacks(&mut self) {
        for n in 0..ATTACKS {
            // More of them lately.
            let ago = self.dice.roll().powf(1.4) * (ATTACK_DAYS * DAY) as f64;
            self.attack(-(ago as i64) - MINUTE, n);
        }
    }

    /// Of fail2ban, that sees some of the same ones.
    fn bans(&mut self) {
        // The rest of the story stays as it is.
        let mut dice = Dice(20_260_202);
        for n in 0..BANS {
            let ago = dice.roll().powf(1.4) * (DAYS * DAY) as f64;
            let at = -(ago as i64) - MINUTE;
            let ip = if dice.chance(0.4) {
                format!("198.51.100.{}", 17 + dice.below(9) * 3)
            } else {
                format!("198.18.{}.{}", dice.below(250), 1 + dice.below(254))
            };
            let host = ["edge-1", "edge-2"][dice.below(2)];
            let (jail, length, bantime) = match dice.below(10) {
                0 => ("recidive", "for good", "-1"),
                1..4 => ("nginx-http-auth", "1h 0m", "3600"),
                _ => ("sshd", "1d 0h", "86400"),
            };
            let failures = 3 + dice.below(9);
            let title = format!("{ip} was banned: {jail} on {host}");
            let details = Details::new(format!("ban-{n}"), Nature::Security, Info, title)
                .summary(format!("Failures: {failures}\nDuration: {length}"))
                .service(jail)
                .label("ip", ip)
                .label("jail", jail)
                .label("failures", failures.to_string())
                .label("bantime", bantime)
                .label("host", host);
            self.add(at, "fail2ban", What::Tells(Event::Notice(details)));
        }
    }

    fn attack(&mut self, at: i64, n: usize) {
        // All the addresses are of ranges that nobody can have.
        let (ip, from) = if self.dice.chance(0.3) {
            let who = (self.dice.roll().powi(2) * REGULARS as f64) as usize;
            match who {
                0..9 => (format!("198.51.100.{}", 17 + who * 3), 0),
                _ => (format!("203.0.113.{}", 40 + who * 11), who % 4 + 1),
            }
        } else {
            let from = (self.dice.roll().powi(2) * NETWORKS.len() as f64) as usize;
            let (net, host) = (self.dice.below(25), 1 + self.dice.below(254));
            (format!("198.18.{}.{host}", from * 25 + net), from)
        };
        let (country, network, cities) = NETWORKS[from];
        // The same one each time for an address.
        let city = cities[ip.bytes().map(usize::from).sum::<usize>() % cities.len()];
        let rule = RULES[(self.dice.roll().powf(1.7) * RULES.len() as f64) as usize];
        let (outcome, was, severity) = if rule == TRIED {
            ("simulated", "would have been banned", Info)
        } else if self.dice.chance(0.07) {
            ("allowed", "was not blocked", Warning)
        } else {
            ("blocked", "was banned", Info)
        };
        let name = rule.split('/').next_back().unwrap_or(rule);
        let events = 5 + self.dice.below(70);
        let mut summary = format!("Events: {events}\n");
        let title = format!("{ip} {was}: {name}");
        let mut details = Details::new(format!("attack-{n}"), Nature::Security, severity, title)
            .label("scenario", rule)
            .label("outcome", outcome)
            .label("events", events.to_string())
            .label("country", country)
            .label("network", network)
            .label("coordinates", city)
            .label("ip", &ip);
        if outcome != "allowed" {
            let duration = if self.dice.chance(0.2) { "24h" } else { "4h" };
            summary.push_str(&format!("Duration: {duration}\n"));
            details = details.label("duration", duration);
        }
        summary.push_str(&format!("From: {country}, {network}"));
        details = if name.starts_with("ssh") {
            let server = ["edge-1", "edge-2"][self.dice.below(2)];
            details.service("ssh").label("server", server)
        } else {
            let target = (self.dice.roll().powi(2) * TARGETS.len() as f64) as usize;
            details.service(TARGETS[target])
        };
        let details = details.summary(summary);
        self.add(at, "crowdsec", What::Tells(Event::Notice(details)));
    }

    /// What is going on when somebody comes, and does not end.
    fn open(&mut self) {
        let api = Details::new("api-now", Nature::Outage, Critical, "The API is down")
            .summary(
                "api.example.com answered 502 to the last checks.\n\
                 The shop works, but nobody can pay.",
            )
            .service("api")
            .label("group", "shop")
            .label("endpoint", "api")
            .link("Open in Gatus", "https://status.example.com/api");
        let mut slow = api.clone();
        (slow.severity, slow.title) = (Warning, "The API is slow".to_owned());
        self.fires(-23 * MINUTE, "gatus", &slow);
        self.repeats("gatus", &api, -18 * MINUTE, MINUTE);

        // Another tool sees why.
        let cpu = "The CPU of app-1 is above 90%";
        let cpu = Details::new("cpu-now", Nature::Degradation, Warning, cpu)
            .summary("An average of 97% in 10 minutes")
            .service("app-1");
        self.fires(-26 * MINUTE, "beszel", &cpu);

        let disk = |used: u32, severity| {
            let title = format!("The disk of db-1 is {used}% full");
            Details::new("disk-now", Nature::Degradation, severity, title)
                .summary("/var/lib/postgresql has 6.1 GB left, and loses 1.2 GB each hour.")
                .service("db-1")
                .label("alertname", "DiskAlmostFull")
                .label("instance", "db-1.example.com")
                .label("mountpoint", "/var/lib/postgresql")
                .label("team", "platform")
                .link("Graph", "https://prometheus.example.com/graph")
                .link("Runbook", "https://wiki.example.com/disk")
        };
        for (hours, used) in [(7, 86), (6, 88), (5, 91), (4, 93)] {
            self.fires(-hours * HOUR, "prometheus", &disk(used, Warning));
        }
        let full = disk(97, Critical);
        self.repeats("prometheus", &full, -3 * HOUR, 5 * MINUTE);
        self.does(
            -3 * HOUR + 4 * MINUTE,
            "prometheus",
            &full,
            Action::Acknowledge,
        );

        let memory = "app-3 uses 95% of its memory";
        let memory = Details::new("memory-now", Nature::Degradation, Warning, memory)
            .summary("7.6 of 8 GB. What uses the most is image-resizer")
            .service("app-3")
            .label("team", "shop")
            .link("Graph", "https://prometheus.example.com/graph");
        self.repeats("prometheus", &memory, -52 * MINUTE, 5 * MINUTE);

        let media = Details::new("backup-media", Nature::Task, Warning, "backup-media failed")
            .summary("rsync ended with 23: some files could not be read")
            .service("backup-media");
        self.fires(-6 * HOUR, "cron", &media);

        let restore = "The backup of db-1 has not been tried";
        let restore = Details::new("restore-now", Nature::Task, Warning, restore)
            .summary("It is restored every Sunday to know that it works, and this week it was not")
            .service("backup-1");
        self.repeats("healthchecks", &restore, -14 * HOUR, HOUR);
        let silence = Action::Silence(Some(20 * HOUR));
        self.does(-13 * HOUR, "healthchecks", &restore, silence);

        let certificate = "The certificate of wiki.example.com ends in 12 days";
        let certificate = Details::new("certificate-now", Nature::Task, Info, certificate)
            .summary("It renews by itself 30 days before, so something is wrong")
            .service("wiki")
            .link("Open in Gatus", "https://status.example.com/wiki");
        self.repeats("gatus", &certificate, -2 * DAY, 3 * HOUR);

        // From Lisbon it works.
        let media = "media does not answer from Singapore";
        let media = Details::new("media-now", Nature::Outage, Warning, media)
            .summary("media.example.com does not answer in 10 seconds")
            .service("media")
            .label("group", "shop")
            .label("probe", "singapore")
            .link("Open in Gatus", "https://status.example.com/media");
        self.repeats("gatus-singapore", &media, -42 * MINUTE, 5 * MINUTE);
    }

    /// Several tools say something of the same images.
    fn software(&mut self) {
        let shop = "acme/shop 4.17.2: 4.18.0 fixes 2 high vulnerabilities";
        let shop = Details::new("shop-flaws", Nature::Vulnerability, Warning, shop)
            .summary("CVE-2099-31337 in openssl\nCVE-2099-1041 in libwebp")
            .service("acme/shop:4.17.2");
        self.fires(-31 * HOUR, "trivy", &shop);
        let nginx = "nginx 1.31: 1 medium vulnerability without a fix yet";
        let nginx = Details::new("nginx-flaws", Nature::Vulnerability, Info, nginx)
            .summary("CVE-2099-0420 in nginx")
            .service("nginx:1.31");
        self.fires(-4 * DAY, "trivy", &nginx);
        let package = "acme/shop: high vulnerability in openssl";
        let package = Details::new("shop-package", Nature::Vulnerability, Warning, package)
            .summary("CVE-2099-31337 can stop it from answering\nFixed in 3.0.99")
            .service("acme/shop");
        self.fires(-30 * HOUR, "github", &package);

        for (at, container, host, what) in [
            (-3 * DAY, "api", "app-1", "was updated to 2.9.1"),
            (-3 * DAY + MINUTE, "api", "app-2", "was updated to 2.9.1"),
            (-28 * HOUR, "shop", "app-1", "can be updated to 4.18.0"),
            (-27 * HOUR, "mailer", "app-3", "was updated to 1.8.0"),
        ] {
            let key = format!("{host}/{container}/{at}");
            let title = format!("{container} {what}");
            let details = Details::new(key, Nature::Update, Info, title)
                .service(container)
                .label("host", host);
            self.add(at, "watchtower", What::Tells(Event::Notice(details)));
        }
    }

    /// It is told every so often, also while somebody looks.
    fn repeats(&mut self, source: &'static str, details: &Details, from: i64, every: i64) {
        let mut at = from;
        while at < 30 * MINUTE {
            self.fires(at, source, details);
            at += every;
        }
    }

    /// Something new every few minutes, for the page not to be a picture.
    fn while_they_look(&mut self) {
        for minute in 1..30 {
            self.add(minute * MINUTE - 20, "crowdsec", What::Metrics);
        }
        let mut n = ATTACKS;
        let mut at = 25;
        while at < 30 * MINUTE {
            self.attack(at, n);
            n += 1;
            at += 40 + self.dice.below(100) as i64;
        }
        for (minute, news) in [(4, 5), (11, 0), (17, 10), (24, 6)] {
            self.happens(minute * MINUTE + 10, 1_000 + minute as usize, NEWS[news]);
        }
        // Which one, when it begins and how long it lasts, in minutes.
        for (habit, begins, lasts) in [(7, 2, 5), (0, 8, 7), (3, 13, 4), (2, 19, 6), (12, 21, 8)] {
            let habit = &HABITS[habit];
            let (nature, title) = (habit.nature, habit.title);
            let details = Details::new(key(title), nature, habit.severity, title)
                .summary(habit.summary)
                .service(habit.service);
            for minute in begins..begins + lasts {
                self.fires(minute * MINUTE + 5, habit.source, &details);
            }
            let over = What::Tells(Event::resolved(key(title)));
            self.add((begins + lasts) * MINUTE + 5, habit.source, over);
        }
    }
}

/// What the real tools would say that it is about.
fn about(source: &str, details: &Details) -> Vec<Subject> {
    let service = details.service.as_deref().unwrap_or_default();
    let site = match service {
        "shop" | "api" | "wiki" | "media" => format!("{service}.example.com"),
        _ => service.to_owned(),
    };
    let server = details
        .labels
        .get("server")
        .or(details.labels.get("instance"))
        .or(details.labels.get("host"));
    let server = server.map_or(service, |server| server);
    let mut about = Vec::new();
    let mut add = |kind, value: &str| {
        let value = value.to_owned();
        about.push(Subject { kind, value });
    };
    if let Some(ip) = details.labels.get("ip") {
        add(SubjectKind::Address, ip);
    }
    // Watchtower only knows the container.
    if site.ends_with(".example.com") && source != "watchtower" {
        add(SubjectKind::Site, &site);
    }
    let named = |prefix| server.starts_with(prefix);
    if ["app-", "db-", "edge-", "backup-1"].into_iter().any(named) && source != "diun" {
        add(SubjectKind::Server, server);
    }
    match source {
        "github" => add(SubjectKind::Repository, service),
        "trivy" => {
            let image = service.split(':').next().unwrap_or_default();
            add(SubjectKind::Image, image);
            if image.contains('/') {
                add(SubjectKind::Repository, image);
            }
        }
        "watchtower" => add(SubjectKind::Image, &format!("acme/{service}")),
        "diun" => add(
            SubjectKind::Image,
            details.title.split(' ').next().unwrap_or_default(),
        ),
        _ => {}
    }
    if ["github", "trivy"].contains(&source) {
        let words = [&*details.title, &*details.summary].join(" ");
        for word in words.split(|c: char| !c.is_alphanumeric() && c != '-') {
            if word.starts_with("CVE-") {
                add(SubjectKind::Advisory, word);
            }
        }
    }
    about
}

fn key(title: &str) -> String {
    title.to_lowercase().replace(' ', "-")
}
