//! Whatever happens and in any order, what each destination hears of attacks is true. The
//! stories are always the same for each seed. To try others:
//! `SEED=100 STORIES=200 cargo test -p alertfold --lib any_story`.

use std::collections::HashSet;

use super::*;

const DAY: i64 = 24 * 60;
const NAMES: [&str; 2] = ["chat", "email"];

/// How a destination hears of attacks.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Hears {
    Daily,
    Surges,
    /// It does not group.
    Each,
}

impl Hears {
    fn grouping(self) -> &'static str {
        match self {
            Self::Daily => BALANCED,
            Self::Surges => "[destinations.grouping]\npreset = \"quiet\"",
            Self::Each => "",
        }
    }
}

/// What the configuration says now.
#[derive(Debug, Clone, Copy)]
struct Setup {
    hears: [Hears; 2],
    /// Which destinations each source may reach: `[source][destination]`.
    allowed: [[bool; 2]; 2],
}

impl Setup {
    async fn start(&self, store: Arc<dyn Store>) -> Story {
        let sources = self.allowed.map(|allowed| {
            let names = NAMES.iter().zip(allowed).filter(|(_, allowed)| *allowed);
            let names: Vec<_> = names.map(|(name, _)| format!("{name:?}")).collect();
            format!("allowed_destinations = [{}]", names.join(", "))
        });
        let groupings = self.hears.map(Hears::grouping);
        Story::on_each(store, [&sources[0], &sources[1]], groupings).await
    }

    /// Whether it hears of surges, and of some source.
    fn hears_surges(&self, which: usize) -> bool {
        self.hears[which] != Hears::Each && self.allowed.iter().any(|source| source[which])
    }

    /// Whether one that heard of a day or a surge may hear of it again after changing to
    /// this.
    fn starts_again(&self, before: &Self, which: usize) -> bool {
        let heard = |setup: &Self, source: usize| setup.allowed[source][which];
        self.hears[which] != before.hears[which]
            || (0..2).any(|source| heard(before, source) && !heard(self, source))
            || (0..2).all(|source| !heard(before, source))
    }
}

struct Hit {
    source: usize,
    minute: i64,
    address: String,
    blocked: bool,
}

/// What came out of one destination.
#[derive(Default)]
struct Heard {
    /// How many the last message about each day says.
    days: HashMap<i64, String>,
    /// The days that it has a message about, since it may hear of them again.
    has: HashSet<i64>,
    surge: Option<i64>,
    /// What it was last told of a surge, and whether that was a new message.
    surge_is: Option<(Status, bool)>,
    /// Since when a surge may be told again before its time.
    changed: Option<i64>,
}

struct Message {
    new: bool,
    title: String,
    summary: String,
    status: Status,
}

struct Teller {
    dice: u64,
    minute: i64,
    setup: Setup,
    story: Story,
    hits: Vec<Hit>,
    heard: [Heard; 2],
    /// The first day whose summary is still to be told for good.
    first: Option<i64>,
    chat_was_slow: bool,
    log: Vec<String>,
}

impl Teller {
    async fn new(seed: u64) -> Self {
        let setup = Setup {
            hears: [Hears::Daily; 2],
            allowed: [[true; 2]; 2],
        };
        let mut teller = Self {
            dice: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            minute: 0,
            setup,
            story: setup.start(Arc::new(Sqlite::in_memory().unwrap())).await,
            hits: Vec::new(),
            heard: Default::default(),
            first: None,
            chat_was_slow: false,
            log: Vec::new(),
        };
        teller.minute = teller.roll(1_400);
        teller
    }

    /// From 0 to one less than `sides`.
    fn roll(&mut self, sides: i64) -> i64 {
        self.dice ^= self.dice << 13;
        self.dice ^= self.dice >> 7;
        self.dice ^= self.dice << 17;
        ((self.dice >> 11) % sides as u64) as i64
    }

    fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.roll(all.len() as i64) as usize]
    }

    fn note(&mut self, what: String) {
        self.log.push(format!("{}: {what}", self.minute));
    }

    fn wait(&mut self) {
        self.minute += match self.roll(10) {
            0 => DAY + self.roll(2_000),
            1 | 2 => 2 + self.roll(700),
            // Around midnight.
            3 => {
                let midnight = (self.minute / DAY + 1) * DAY;
                (midnight + self.roll(3) - 1 - self.minute).max(2)
            }
            _ => 2 + self.roll(12),
        };
    }

    async fn something_happens(&mut self) {
        match self.roll(8) {
            0 => self.restart().await,
            1 => self.correct().await,
            2 | 3 => {
                let many = 15 + self.roll(40);
                self.attack(many).await;
            }
            _ => {
                let few = self.roll(4);
                self.attack(few).await;
            }
        }
    }

    /// Maybe with another configuration.
    async fn restart(&mut self) {
        let before = self.setup;
        match self.roll(3) {
            0 => {
                let hears = self.one_of(&[Hears::Daily, Hears::Surges, Hears::Each]);
                self.setup.hears[self.one_of(&[0, 1])] = hears;
            }
            1 => {
                let (source, which) = (self.one_of(&[0, 1]), self.one_of(&[0, 1]));
                self.setup.allowed[source][which] ^= true;
            }
            _ => {}
        }
        self.note(format!("starts again with {:?}", self.setup));
        for (which, heard) in self.heard.iter_mut().enumerate() {
            if self.setup.starts_again(&before, which) {
                heard.changed = Some(self.minute);
                heard.has.clear();
            }
        }
        self.story = self.setup.start(Arc::clone(&self.story.app.store)).await;
        // What was waiting is sent at once, before it looks at anything.
        if self.roll(2) == 0 {
            for which in 0..NAMES.len() {
                self.send(which).await;
            }
        }
    }

    /// CrowdSec says something else of a recent one.
    async fn correct(&mut self) {
        let recent = |hit: &Hit| hit.source == 0 && self.minute - hit.minute < 600;
        let recent: Vec<_> = (0..self.hits.len())
            .filter(|&index| recent(&self.hits[index]))
            .collect();
        if recent.is_empty() {
            return;
        }
        let index = self.one_of(&recent);
        let hit = &mut self.hits[index];
        hit.blocked = !hit.blocked;
        // The same key as the first time.
        self.story.attacks = index;
        let attack = (self.story).attack(self.minute, &hit.address, "ssh-bf", hit.blocked);
        attack.await;
        let (minute, blocked) = (hit.minute, hit.blocked);
        self.note(format!("the one of {minute} was blocked: {blocked}"));
    }

    async fn attack(&mut self, many: i64) {
        let from = self.one_of(&[&[0][..], &[1], &[0, 1]]);
        // Some are written late.
        let minute = self.minute - i64::from(self.roll(4) == 0);
        self.note(format!("{many} attacks from {from:?} at {minute}"));
        for _ in 0..many {
            let count = self.hits.len();
            let address = format!("10.0.{}.{}", count / 256, count % 256);
            let source = self.one_of(from);
            // What fail2ban says is always a ban.
            let blocked = source == 1 || self.roll(8) > 0;
            self.story.attacks = count;
            if source == 0 {
                let attack = self.story.attack(minute, &address, "ssh-bf", blocked);
                attack.await;
            } else {
                self.story.ban(minute, &address).await;
            }
            self.hits.push(Hit {
                source,
                minute,
                address,
                blocked,
            });
        }
    }

    async fn look(&mut self) {
        self.story.watch_at(self.minute).await;
        self.note("looks".to_owned());
        self.first.get_or_insert(self.minute / DAY);
        // The chat does not send anything for a while.
        let slow = self.roll(5) == 0;
        for which in 0..NAMES.len() {
            if which == 0 && slow {
                self.note("the chat is slow".to_owned());
                continue;
            }
            let new_days = self.send(which).await;
            if self.setup.hears[which] == Hears::Daily {
                self.check_days(which, &new_days);
            }
        }
        self.chat_was_slow = slow;
        self.first = self.first.max(Some(self.over_until()));
    }

    /// The days before this one are over. What came in the last minute may not be all.
    fn over_until(&self) -> i64 {
        (self.minute - 1) / DAY
    }

    /// Sends all that waits for a destination. Returns the days that are a new message.
    async fn send(&mut self, which: usize) -> Vec<i64> {
        if which == 0 && std::mem::take(&mut self.chat_was_slow) {
            self.heard[0].changed = Some(self.minute);
        }
        let messages = self.waiting(which).await;
        self.check(which, &messages)
    }

    async fn waiting(&self, which: usize) -> Vec<Message> {
        let (store, name) = (&self.story.app.store, NAMES[which]);
        let mut messages = Vec::new();
        for _ in 0..2_000 {
            let next = store.next_pending(name, Arc::default(), at(self.minute));
            let Some(Next::One(one)) = next.await.unwrap() else {
                return messages;
            };
            let told = store.delivered(name, &one, vec!["m".into()]);
            told.await.unwrap();
            messages.push(Message {
                new: one.told.is_none(),
                title: one.incident.title.clone(),
                summary: one.incident.summary.clone(),
                status: one.incident.status,
            });
        }
        self.wrong(which, "it never ends")
    }

    fn wrong(&self, which: usize, what: &str) -> ! {
        panic!("{}: {what}\n{}", NAMES[which], self.log.join("\n"))
    }

    fn check(&mut self, which: usize, messages: &[Message]) -> Vec<i64> {
        let mut new_days = Vec::new();
        for message in messages {
            if let Some(text) = message.title.strip_prefix("Attacks blocked on Jan ") {
                if self.setup.hears[which] != Hears::Daily {
                    self.wrong(which, "a summary that it did not ask for");
                }
                let (day, text) = text.split_once(": ").unwrap();
                // The first day of the story.
                let day = day.parse::<i64>().unwrap() - 16;
                let many = text.split(' ').next().unwrap().to_owned();
                self.heard[which].days.insert(day, many);
                if message.new {
                    // What changes later is told in the message that it has.
                    if !self.heard[which].has.insert(day) {
                        self.wrong(which, &format!("day {day} is a new message again"));
                    }
                    new_days.push(day);
                }
            } else if message.title == SURGE {
                self.check_surge(which, message);
            }
        }
        new_days
    }

    fn check_surge(&mut self, which: usize, message: &Message) {
        if self.setup.hears[which] == Hears::Each {
            self.wrong(which, "a surge that it did not ask for");
        }
        // Only fail2ban says this server.
        if message.summary.contains("edge-1") && !self.setup.allowed[1][which] {
            self.wrong(which, "a surge with what it may not hear");
        }
        self.heard[which].surge_is = Some((message.status, message.new));
        if !message.new || message.status != Status::Open {
            return;
        }
        let ago = |then: Option<i64>| then.map_or(i64::MAX, |then| self.minute - then);
        let heard = &self.heard[which];
        if ago(heard.surge) < 15 && ago(heard.changed) > 90 {
            self.wrong(which, "the same surge twice in a moment");
        }
        self.heard[which].surge = Some(self.minute);
    }

    async fn calm(&mut self) {
        for _ in 0..3 {
            self.minute += 70;
            self.story.watch_at(self.minute).await;
        }
        if self.story.surge().await.is_some() {
            self.wrong(0, "a surge that does not end");
        }
    }

    /// So many at once that everybody has to hear of it, and then of its end.
    async fn surge(&mut self) {
        // What is usual is known after a day, which has 96 times 15 minutes. So even if all
        // came in one day, these are more than 4 times as many as usual.
        let many = 20 + self.hits.len() / 20;
        self.note(format!("{many} attacks from each source"));
        for n in 0..many {
            let (a, b) = (n / 256, n % 256);
            let address = format!("10.1.{a}.{b}");
            self.story.attacks = self.hits.len() + n;
            let attack = self.story.attack(self.minute, &address, "ssh-bf", true);
            attack.await;
            let address = format!("10.2.{a}.{b}");
            self.story.ban(self.minute, &address).await;
        }
        self.story.watch_at(self.minute).await;
        for which in 0..NAMES.len() {
            self.send(which).await;
            let heard = self.heard[which].surge == Some(self.minute);
            if heard != self.setup.hears_surges(which) {
                self.wrong(which, &format!("there is a surge, and it heard: {heard}"));
            }
        }
        self.calm().await;
        for which in 0..NAMES.len() {
            self.send(which).await;
        }
        // The chat changes the message that it has. The email cannot, and the end is not
        // worth another.
        let ends = [(Status::Resolved, false), (Status::Open, true)];
        for (which, end) in ends.into_iter().enumerate() {
            let says = self.heard[which].surge_is;
            if self.setup.hears_surges(which) && says != Some(end) {
                self.wrong(
                    which,
                    &format!("the surge ended, and it was last told {says:?}"),
                );
            }
        }
    }

    /// Each day says as many as were blocked, of those that it may hear of.
    fn check_days(&self, which: usize, new: &[i64]) {
        let (first, today) = (self.first.unwrap_or_default(), self.minute / DAY);
        let blocked = |day: i64| {
            let hits = self.hits.iter().filter(|hit| {
                hit.blocked && hit.minute / DAY == day && self.setup.allowed[hit.source][which]
            });
            hits.count()
        };
        for day in first..=today {
            let over = day < self.over_until();
            // In the first minute of a day, nobody is told of the day before.
            if !over && day < today {
                continue;
            }
            // The email hears of a day once it is over.
            if which == 1 && !over {
                if new.contains(&day) {
                    self.wrong(which, &format!("day {day} too soon"));
                }
                continue;
            }
            let (many, says) = (blocked(day), self.heard[which].days.get(&day));
            if many > 0 && says != Some(&many.to_string()) {
                self.wrong(which, &format!("day {day} says {says:?} and not {many}"));
            }
        }
        // In the chat it is a message that changes.
        if which == 1 && new.iter().any(|&day| day < first || blocked(day) == 0) {
            self.wrong(which, "a day that was over, or that had none");
        }
    }
}

async fn tell(seed: u64) {
    let mut teller = Teller::new(seed).await;
    for _ in 0..60 {
        teller.wait();
        // The month has to be the same.
        if teller.minute > 14 * DAY {
            break;
        }
        teller.something_happens().await;
        if teller.roll(6) > 0 {
            teller.look().await;
        }
    }
    teller.calm().await;
    teller.surge().await;
}

#[tokio::test]
async fn whatever_happens_what_is_told_is_true() {
    let number = |name: &str, usual| {
        let text = std::env::var(name).ok();
        text.map_or(usual, |text| text.parse::<u64>().unwrap())
    };
    let first = number("SEED", 1);
    for seed in first..first + number("STORIES", 16) {
        // Only seen if it fails.
        println!("SEED={seed}");
        tell(seed).await;
    }
}
