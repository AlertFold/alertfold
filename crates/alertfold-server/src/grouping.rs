//! When alerts share a message instead of having one each. Only alerts of the
//! same nature do: it decides the topic, the template and who gets it.

use std::collections::BTreeMap;

use alertfold_sdk::{Nature, Severity, Subject, SubjectKind};
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{incident::Incident, modules::attacks, subjects::Known};

/// More would not fit in a message.
const MAX_LIST: u32 = 50;
const MAX_ALERTS: u32 = 500;

/// As it is written. What is missing is as for every nature, or the default.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupingConfig {
    pub enabled: Option<bool>,
    pub preset: Option<Preset>,
    pub by: Option<Vec<By>>,
    pub window_seconds: Option<u32>,
    pub max_minutes: Option<u32>,
    pub max_alerts: Option<u32>,
    pub wait_seconds: Option<u32>,
    pub skip_brief: Option<bool>,
    pub update_seconds: Option<u32>,
    pub tell_from: Option<From>,
    pub alone_from: Option<From>,
    pub list: Option<u32>,
    pub quiet_after: Option<u32>,
    pub grow_at: Option<Vec<u32>>,
    pub remind_after: Option<Vec<u32>>,
    pub remind_from: Option<From>,
    pub attacks: Option<Attacks>,
    pub wait_for_server: Option<bool>,
    /// What is different for some natures.
    #[serde(default)]
    pub natures: BTreeMap<Nature, GroupingConfig>,
}

/// How much noise to make. It gives a value to what is not written, but only to what
/// changes how often something is heard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Loud,
    Balanced,
    Quiet,
}

/// How to tell of the attacks that CrowdSec and fail2ban see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Attacks {
    /// As any other alert.
    Each,
    /// What was blocked in a message a day, and an alert if there are many more than usual.
    Daily,
    /// Only the alert, and what nobody blocked.
    Surges,
}

/// What alerts need to have in common, besides their nature.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum By {
    Source,
    Service,
    Severity,
    /// The type of attack. What is not one goes together.
    Attack,
    Label(String),
    /// What it is about, whatever each tool calls it.
    Subject(SubjectKind),
}

/// From which severity, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct From(Option<Severity>);

/// What to do with the alerts of a nature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub by: Vec<By>,
    /// An alert joins if the last one did less than this ago.
    pub window_seconds: u32,
    /// After this, a new alert starts another message.
    pub max_minutes: u32,
    pub max_alerts: u32,
    /// How long the first one waits for others.
    pub wait_seconds: u32,
    /// Whether to leave out what ended before the message had to be sent.
    pub skip_brief: bool,
    /// The message changes at most this often.
    pub update_seconds: u32,
    /// An alert this severe is told again to everybody when it joins, and does
    /// not wait.
    pub tell_from: From,
    /// An alert this severe never shares its message.
    pub alone_from: From,
    /// How many the message names.
    pub list: u32,
    /// One that comes back more times in a row than this makes no sound. Never with 0.
    pub quiet_after: u32,
    /// With this many open, the message is told again to everybody.
    pub grow_at: Vec<u32>,
    /// After these minutes open, one that nobody is on is told again. Then, each time
    /// that the last of them goes by.
    pub remind_after: Vec<u32>,
    /// From which severity.
    pub remind_from: From,
    pub attacks: Attacks,
    /// Whether what fails in a server that is down waits until it is back.
    pub wait_for_server: bool,
}

/// By nature. The ones that are not here have a message for each alert.
pub type Grouping = BTreeMap<Nature, Rules>;

impl TryFrom<String> for By {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        match text.as_str() {
            "source" => Ok(Self::Source),
            "service" => Ok(Self::Service),
            "severity" => Ok(Self::Severity),
            "attack" => Ok(Self::Attack),
            // An alert may be about many of them, and hardly ever the same ones.
            "advisory" => Err("cannot group by advisory".to_owned()),
            _ => match (text.strip_prefix("labels."), text.parse()) {
                (Some(label), _) if !label.is_empty() => Ok(Self::Label(label.to_owned())),
                (_, Ok(kind)) => Ok(Self::Subject(kind)),
                _ => Err(format!(
                    "cannot group by {text:?}: use source, service, severity, attack, server, \
                     site, image, repository, address or labels.NAME"
                )),
            },
        }
    }
}

impl TryFrom<String> for From {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        if text == "never" {
            return Ok(Self(None));
        }
        text.parse()
            .map(|severity| Self(Some(severity)))
            .map_err(|_| format!("{text:?} is not critical, warning, info or never"))
    }
}

impl From {
    pub fn includes(self, severity: Severity) -> bool {
        self.0.is_some_and(|from| severity >= from)
    }
}

impl Rules {
    /// An email cannot change after it is sent, so there are fewer.
    pub fn standard(can_edit: bool) -> Self {
        Self {
            by: Vec::new(),
            window_seconds: 120,
            max_minutes: 15,
            max_alerts: 50,
            wait_seconds: 0,
            skip_brief: false,
            update_seconds: if can_edit { 10 } else { 60 },
            tell_from: From(Some(Severity::Critical)),
            alone_from: From(None),
            list: 15,
            quiet_after: 3,
            grow_at: vec![5, 15, 40],
            remind_after: vec![60, 240, 1_440],
            remind_from: From(Some(Severity::Critical)),
            attacks: Attacks::Daily,
            wait_for_server: false,
        }
    }

    /// None of them makes a critical alert wait, nor hides that a problem comes back,
    /// spreads or gets worse: they only change how often it is said.
    fn preset(self, preset: Preset, can_edit: bool) -> Self {
        let standard = Self {
            by: self.by,
            max_alerts: self.max_alerts,
            alone_from: self.alone_from,
            list: self.list,
            wait_for_server: self.wait_for_server,
            ..Self::standard(can_edit)
        };
        match preset {
            Preset::Balanced => standard,
            Preset::Loud => Self {
                tell_from: From(Some(Severity::Warning)),
                quiet_after: 0,
                // Each day at the end, because some warnings are open for weeks.
                remind_after: vec![30, 60, 240, 1_440],
                remind_from: From(Some(Severity::Warning)),
                attacks: Attacks::Each,
                ..standard
            },
            Preset::Quiet => Self {
                window_seconds: 600,
                max_minutes: 60,
                wait_seconds: 60,
                skip_brief: true,
                update_seconds: if can_edit { 30 } else { 300 },
                quiet_after: 2,
                grow_at: vec![10, 40],
                remind_after: vec![240, 1_440],
                attacks: Attacks::Surges,
                ..standard
            },
        }
    }

    fn change(self, config: &GroupingConfig, can_edit: bool) -> Self {
        let config = config.clone();
        let this = match config.preset {
            Some(preset) => self.preset(preset, can_edit),
            None => self,
        };
        this.with(config)
    }

    fn with(self, config: GroupingConfig) -> Self {
        Self {
            by: config.by.unwrap_or(self.by),
            window_seconds: config.window_seconds.unwrap_or(self.window_seconds),
            max_minutes: config.max_minutes.unwrap_or(self.max_minutes),
            max_alerts: config.max_alerts.unwrap_or(self.max_alerts),
            wait_seconds: config.wait_seconds.unwrap_or(self.wait_seconds),
            skip_brief: config.skip_brief.unwrap_or(self.skip_brief),
            update_seconds: config.update_seconds.unwrap_or(self.update_seconds),
            tell_from: config.tell_from.unwrap_or(self.tell_from),
            alone_from: config.alone_from.unwrap_or(self.alone_from),
            list: config.list.unwrap_or(self.list),
            quiet_after: config.quiet_after.unwrap_or(self.quiet_after),
            grow_at: config.grow_at.unwrap_or(self.grow_at),
            remind_after: config.remind_after.unwrap_or(self.remind_after),
            remind_from: config.remind_from.unwrap_or(self.remind_from),
            attacks: config.attacks.unwrap_or(self.attacks),
            wait_for_server: config.wait_for_server.unwrap_or(self.wait_for_server),
        }
    }

    /// Whether it came back so many times that the next ones make no sound.
    pub fn unstable(&self, episode: i64) -> bool {
        self.quiet_after > 0 && episode >= i64::from(self.quiet_after)
    }

    /// Whether so many more are open that it has to be told again.
    pub fn grew(&self, before: u32, now: u32) -> bool {
        let mut steps = self.grow_at.iter();
        steps.any(|&step| before < step && step <= now)
    }

    /// Whether two keys are of the same, apart from how severe it is: a problem may come
    /// back more or less severe, but in another server it is another one.
    pub fn alike(&self, one: &str, other: &str) -> bool {
        // What they have in common, and which alert it is if it goes alone.
        let read = |key| match serde_json::from_str(key).ok()? {
            Value::Array(values) => Some((values, Value::Null)),
            Value::Object(mut own) => match own.remove("by")? {
                Value::Array(values) => Some((values, Value::Object(own))),
                _ => None,
            },
            _ => None,
        };
        let (Some((a, one)), Some((b, other))) = (read(one), read(other)) else {
            return false;
        };
        one == other
            && a.len() == b.len()
            && a.len() == self.by.len()
            && self
                .by
                .iter()
                .zip(a.iter().zip(&b))
                .all(|(by, (a, b))| matches!(by, By::Severity) || a == b)
    }

    /// Whether to tell again what is this severe, if nobody is on it.
    pub fn reminds(&self, severity: Severity) -> bool {
        !self.remind_after.is_empty() && self.remind_from.includes(severity)
    }

    /// When to tell again what is open since then, if it has to be.
    pub fn remind_at(&self, since: Timestamp, now: Timestamp) -> Option<Timestamp> {
        let last = i64::from(*self.remind_after.iter().max()?);
        let open = now.duration_since(since).as_mins().max(0);
        let steps = self.remind_after.iter().map(|&step| i64::from(step));
        let next = steps.filter(|&step| step > open).min();
        let next = next.unwrap_or_else(|| (open / last + 1) * last);
        since.checked_add(SignedDuration::from_mins(next)).ok()
    }

    /// The second of two keys, with the severity of the first: a message keeps the one
    /// that it began with.
    pub fn as_severe_as(&self, old: &str, new: &str) -> String {
        let both = (serde_json::from_str(old), serde_json::from_str(new));
        let (Ok(mut old), Ok(mut key)) = both else {
            return new.to_owned();
        };
        if let (Some(old), Some(new)) = (values(&mut old), values(&mut key))
            && old.len() == self.by.len()
            && new.len() == self.by.len()
        {
            for (by, (old, new)) in self.by.iter().zip(old.iter().zip(new)) {
                if matches!(by, By::Severity) {
                    new.clone_from(old);
                }
            }
        }
        key.to_string()
    }

    /// What an alert has of what they need in common.
    pub fn key(&self, incident: &Incident) -> Key {
        let mut values = Vec::new();
        let mut known = true;
        for by in &self.by {
            values.push(match by {
                By::Source => json!(incident.source),
                By::Service => json!(incident.service),
                By::Severity => json!(incident.severity),
                By::Attack => json!(attacks::kind(&incident.labels)),
                By::Label(name) => json!(incident.labels.get(name)),
                By::Subject(kind) => {
                    let about = incident.about.iter().filter(|s| s.kind == *kind);
                    let mut about: Vec<_> = about.map(|subject| &subject.value).collect();
                    known &= !about.is_empty();
                    about.sort();
                    // A website may have the name of a server, if the rules change.
                    json!({ kind.as_str(): about })
                }
            });
        }
        let values = json!(values).to_string();
        if known {
            Key::Shared(values)
        } else {
            Key::Alone(values)
        }
    }
}

/// What they have in common, in a key.
fn values(key: &mut Value) -> Option<&mut Vec<Value>> {
    match key {
        Value::Object(own) => own.get_mut("by")?.as_array_mut(),
        key => key.as_array_mut(),
    }
}

/// The same key with the names of now. None if it does not change.
pub fn renamed(old: &str, known: &Known) -> Option<String> {
    let mut key: Value = serde_json::from_str(old).ok()?;
    let by = values(&mut key)?;
    // Each kind that the rules name, and all that it says of them.
    let mut kinds = Vec::new();
    let mut about = Vec::new();
    for (at, value) in by.iter().enumerate() {
        for (kind, all) in value.as_object().into_iter().flatten() {
            let kind: SubjectKind = kind.parse().ok()?;
            let all = all.as_array()?.iter().filter_map(Value::as_str);
            about.extend(all.map(|value| Subject {
                kind,
                value: value.to_owned(),
            }));
            kinds.push((at, kind));
        }
    }
    let about = known.settle(about);
    let mut complete = true;
    for (at, kind) in kinds {
        let all = about.iter().filter(|subject| subject.kind == kind);
        let all: Vec<_> = all.map(|subject| &subject.value).collect();
        complete &= !all.is_empty();
        by[at] = json!({ kind.as_str(): all });
    }
    // Now it may be known all that it is about, so others can join. If it was and is not,
    // because it would be about too much, nothing says who else is like it.
    match (complete, key.is_object()) {
        (true, true) => key = key["by"].take(),
        (false, false) => return None,
        _ => {}
    }
    let new = key.to_string();
    (new != old).then_some(new)
}

/// What an alert has in common with others, as JSON.
pub enum Key {
    Shared(String),
    /// It is not known all that it is about, so it goes with no other.
    Alone(String),
}

impl GroupingConfig {
    pub fn rules(&self, can_edit: bool) -> Grouping {
        let none = Self::default();
        Nature::ALL
            .iter()
            .filter_map(|&nature| {
                let own = self.natures.get(&nature).unwrap_or(&none);
                let enabled = own.enabled.or(self.enabled).unwrap_or(true);
                let mut rules = Rules::standard(can_edit)
                    .change(self, can_edit)
                    .change(own, can_edit);
                let chosen = own.by.is_some() || self.by.is_some();
                if nature == Nature::Security && rules.attacks != Attacks::Each && !chosen {
                    rules.by = vec![By::Attack];
                }
                enabled.then_some((nature, rules))
            })
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        for (nature, own) in &self.natures {
            if !own.natures.is_empty() {
                return Err(format!("`natures.{nature}` cannot have other natures"));
            }
        }
        let standard = Rules::standard(true).max_alerts;
        for config in std::iter::once(self).chain(self.natures.values()) {
            for (name, value, least, most) in [
                ("window_seconds", config.window_seconds, 1, 86_400),
                ("max_minutes", config.max_minutes, 1, 10_080),
                ("max_alerts", config.max_alerts, 2, MAX_ALERTS),
                ("wait_seconds", config.wait_seconds, 0, 3_600),
                ("update_seconds", config.update_seconds, 0, 3_600),
                ("list", config.list, 1, MAX_LIST),
                ("quiet_after", config.quiet_after, 0, 1_000),
            ] {
                if value.is_some_and(|value| !(least..=most).contains(&value)) {
                    return Err(format!("`{name}` goes from {least} to {most}"));
                }
            }
            let mut steps = config.grow_at.iter().flatten();
            if steps.any(|step| !(2..=MAX_ALERTS).contains(step)) {
                return Err(format!("each of `grow_at` goes from 2 to {MAX_ALERTS}"));
            }
            let mut minutes = config.remind_after.iter().flatten();
            // Sooner than the least, it would come too soon after the first message.
            if minutes.any(|minutes| !(30..=43_200).contains(minutes)) {
                return Err("each of `remind_after` goes from 30 to 43200".to_owned());
            }
            // The default ones may be more than what fits, but not what somebody asks for.
            let most = config.max_alerts.or(self.max_alerts).unwrap_or(standard);
            let mut steps = config.grow_at.iter().flatten();
            if let Some(step) = steps.find(|step| **step > most) {
                return Err(format!(
                    "`grow_at` has {step}, but a group has at most {most} alerts: see `max_alerts`"
                ));
            }
            if config.quiet_after == Some(1) {
                return Err("`quiet_after` is 0, for never, or at least 2".to_owned());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> GroupingConfig {
        toml::from_str(text).unwrap()
    }

    #[test]
    fn a_key_gets_the_names_of_now() {
        let sites: Vec<_> = (0..100).map(|n| format!("s{n}.example.com")).collect();
        let mut servers: Vec<_> = sites
            .iter()
            .enumerate()
            .map(|(n, site)| crate::settings::Server {
                name: format!("web-{n}"),
                aliases: Vec::new(),
                sites: vec![site.clone()],
            })
            .collect();
        servers[0].aliases = vec!["10.20.0.31".into()];
        let known = Known::new(&servers).unwrap();
        let too_many = json!([{ "server": ["db-1"] }, { "site": sites }]).to_string();
        for (old, new) in [
            (
                r#"[{"server":["10.20.0.31"]},"warning"]"#,
                Some(r#"[{"server":["web-0"]},"warning"]"#),
            ),
            (r#"[{"server":["db-1"]}]"#, None),
            // Its website says which server it is.
            (
                r#"{"by":[{"server":[]},{"site":["s1.example.com"]}],"key":"k","source":"s"}"#,
                Some(r#"[{"server":["web-1"]},{"site":["s1.example.com"]}]"#),
            ),
            // There is no place for its websites.
            (&too_many, None),
            ("", None),
        ] {
            assert_eq!(renamed(old, &known).as_deref(), new, "{old}");
        }
    }

    #[test]
    fn each_nature_changes_only_what_it_says() {
        let config = config(
            "by = [\"service\", \"labels.team\"]\nlist = 5\n\
             [natures.outage]\nlist = 9\ntell_from = \"never\"\n\
             [natures.update]\nenabled = false",
        );
        let rules = config.rules(true);
        assert!(!rules.contains_key(&Nature::Update));
        assert_eq!(rules[&Nature::Task].list, 5);
        let outage = &rules[&Nature::Outage];
        assert_eq!((outage.list, outage.by.len()), (9, 2));
        assert!(!outage.tell_from.includes(Severity::Critical));
        assert!(rules[&Nature::Task].tell_from.includes(Severity::Critical));
    }

    #[test]
    fn a_preset_only_gives_what_is_not_written() {
        let config = config(
            "preset = \"quiet\"\nby = [\"server\"]\nwait_seconds = 5\n\
             [natures.task]\nwindow_seconds = 60\n\
             [natures.security]\npreset = \"loud\"\nlist = 3",
        );
        config.validate().unwrap();
        let rules = config.rules(true);
        let outage = &rules[&Nature::Outage];
        assert_eq!((outage.wait_seconds, outage.quiet_after), (5, 2));
        let task = &rules[&Nature::Task];
        assert_eq!((task.window_seconds, task.wait_seconds), (60, 5));
        // That of a nature begins again, except for what is not about noise.
        let security = &rules[&Nature::Security];
        assert_eq!((security.wait_seconds, security.quiet_after), (0, 0));
        assert_eq!((security.list, &security.by), (3, &outage.by));
    }

    #[test]
    fn a_preset_keeps_what_is_not_about_noise() {
        let config = config(
            "max_alerts = 100\nlist = 5\nalone_from = \"critical\"\nwait_seconds = 9\n\
             [natures.task]\npreset = \"loud\"\ngrow_at = [70]",
        );
        config.validate().unwrap();
        let task = &config.rules(true)[&Nature::Task];
        assert_eq!((task.max_alerts, task.list, task.wait_seconds), (100, 5, 0));
        assert!(task.alone_from.includes(Severity::Critical));
    }

    #[test]
    fn balanced_is_the_default() {
        for can_edit in [true, false] {
            let balanced = config("preset = \"balanced\"").rules(can_edit);
            assert_eq!(balanced, config("").rules(can_edit));
        }
    }

    #[test]
    fn a_preset_is_as_valid_as_what_somebody_writes() {
        for preset in [Preset::Loud, Preset::Balanced, Preset::Quiet] {
            for can_edit in [true, false] {
                let rules = Rules::standard(can_edit).preset(preset, can_edit);
                let written = GroupingConfig {
                    window_seconds: Some(rules.window_seconds),
                    max_minutes: Some(rules.max_minutes),
                    max_alerts: Some(rules.max_alerts),
                    wait_seconds: Some(rules.wait_seconds),
                    update_seconds: Some(rules.update_seconds),
                    list: Some(rules.list),
                    quiet_after: Some(rules.quiet_after),
                    grow_at: Some(rules.grow_at),
                    remind_after: Some(rules.remind_after),
                    ..GroupingConfig::default()
                };
                written.validate().unwrap();
            }
        }
    }

    #[test]
    fn reminders_are_further_apart_each_time() {
        let at = |minutes: i64| Timestamp::from_second(minutes * 60).unwrap();
        let next = |text: &str, now| {
            let rules = config(text).rules(true)[&Nature::Task].clone();
            rules.remind_at(at(0), at(now))
        };
        for (now, then) in [(0, 60), (59, 60), (60, 240), (240, 1_440), (1_440, 2_880)] {
            assert_eq!(next("", now), Some(at(then)), "{now}");
        }
        assert_eq!(next("remind_after = [90, 30]", 30), Some(at(90)));
        assert_eq!(next("remind_after = []", 0), None);
        for text in ["remind_after = [29]", "remind_after = [43201]"] {
            assert!(config(text).validate().is_err(), "{text}");
        }
    }

    #[test]
    fn it_grows_when_it_passes_a_step() {
        let rules = &config("grow_at = [15, 5]").rules(true)[&Nature::Task];
        for (before, now, grew) in [
            (1, 4, false),
            (4, 5, true),
            (5, 14, false),
            (5, 5, false),
            (1, 30, true),
            (15, 5, false),
            (15, 100, false),
        ] {
            assert_eq!(rules.grew(before, now), grew, "{before} {now}");
        }
        assert!(!config("grow_at = []").rules(true)[&Nature::Task].grew(1, 100));
    }

    #[test]
    fn a_group_can_be_smaller_than_when_it_grows_by_default() {
        for text in [
            "max_alerts = 10",
            "grow_at = [100]\nmax_alerts = 100",
            "grow_at = [30]\nnatures.task.max_alerts = 10",
        ] {
            config(text).validate().unwrap();
        }
    }

    #[test]
    fn can_be_only_for_some_natures() {
        let rules = config("enabled = false\nnatures.update.enabled = true").rules(true);
        assert_eq!(rules.keys().collect::<Vec<_>>(), [&Nature::Update]);
    }

    #[test]
    fn mistakes_are_refused() {
        for (text, expected) in [
            ("list = 0", "`list` goes from 1"),
            ("natures.task.max_alerts = 1", "`max_alerts` goes from 2"),
            ("quiet_after = 1", "at least 2"),
            ("grow_at = [5, 1]", "`grow_at` goes from 2"),
            ("grow_at = [51]", "at most 50 alerts"),
            (
                "max_alerts = 60\nnatures.task.grow_at = [70]",
                "at most 60 alerts",
            ),
            ("natures.task.natures.task.list = 2", "other natures"),
        ] {
            let error = config(text).validate().unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
        for (text, expected) in [
            ("by = [\"team\"]", "labels.NAME"),
            ("by = [\"labels.\"]", "labels.NAME"),
            ("by = [\"advisory\"]", "by advisory"),
            ("tell_from = \"high\"", "or never"),
            ("lits = 1", "unknown field"),
            ("preset = \"silent\"", "`loud`, `balanced`"),
        ] {
            let error = toml::from_str::<GroupingConfig>(text).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }
}
