use std::{collections::BTreeMap, fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// Something a source tells Alertfold. In JSON, `status` says which one it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum Event {
    /// A problem that lasts until a `Resolved` event with the same key.
    Firing(Details),
    /// Something that happened once and has no end, such as a new release.
    /// Sending the same key again does not notify again.
    Notice(Details),
    /// The problem with this key is over.
    Resolved { key: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Details {
    /// What identifies the problem within its source.
    pub key: String,
    pub nature: Nature,
    pub severity: Severity,
    pub title: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<Link>,
    /// The things that it is about, to find what other tools say of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub about: Vec<Subject>,
}

/// Something that several tools may talk about, such as a server.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct Subject {
    pub kind: SubjectKind,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct Link {
    pub title: String,
    /// `http` or `https` only.
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Invalid(pub(crate) String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown value {0:?}")]
pub struct UnknownValue(String);

macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "ts", derive(ts_rs::TS))]
        pub enum $name { $($(#[$vmeta])* #[serde(rename = $text)] $variant),+ }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = UnknownValue;

            fn from_str(text: &str) -> Result<Self, UnknownValue> {
                match text {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(UnknownValue(text.to_owned())),
                }
            }
        }
    };
}

text_enum! {
    /// What kind of thing happened. It decides where the alert goes.
    Nature {
        /// Something does not answer.
        Outage = "outage",
        /// It works, but badly or not for long.
        Degradation = "degradation",
        /// Somebody did, or could do, something they should not.
        Security = "security",
        /// A known flaw in something that is running.
        Vulnerability = "vulnerability",
        /// A new version, or a pending patch or restart.
        Update = "update",
        /// Backups, syncs, renewals and other scheduled work.
        Task = "task",
    }
}

text_enum! {
    /// What a [`Subject`] is.
    SubjectKind {
        /// The name or the address of a machine.
        Server = "server",
        /// The domain of a website, or its URL.
        Site = "site",
        /// A container image. Its version does not matter.
        Image = "image",
        /// Where some code is, such as "acme/shop".
        Repository = "repository",
        /// The IP address that somebody attacks from.
        Address = "address",
        /// A known vulnerability, by its CVE or GHSA.
        Advisory = "advisory",
    }
}

text_enum! {
    /// How much it matters, from least to most.
    Severity {
        Info = "info",
        Warning = "warning",
        Critical = "critical",
    }
}

const MAX_KEY: usize = 512;
const MAX_TITLE: usize = 300;
const MAX_SUMMARY: usize = 8_000;
const MAX_LABELS: usize = 64;
const MAX_LABEL: usize = 1_000;
const MAX_LINKS: usize = 10;
const MAX_URL: usize = 2_000;
const MAX_SUBJECT: usize = 300;

impl Event {
    pub fn resolved(key: impl Into<String>) -> Self {
        Self::Resolved { key: key.into() }
    }

    pub fn key(&self) -> &str {
        match self {
            Self::Firing(details) | Self::Notice(details) => &details.key,
            Self::Resolved { key } => key,
        }
    }

    /// The limits the server applies.
    pub fn validate(&self) -> Result<(), Invalid> {
        length("key", self.key(), 1, MAX_KEY)?;
        match self {
            Self::Firing(details) | Self::Notice(details) => details.validate(),
            Self::Resolved { .. } => Ok(()),
        }
    }
}

impl Details {
    /// The most things that it can be about.
    pub const MAX_ABOUT: usize = 100;

    pub fn new(
        key: impl Into<String>,
        nature: Nature,
        severity: Severity,
        title: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            nature,
            severity,
            title: title.into(),
            summary: String::new(),
            service: None,
            labels: BTreeMap::new(),
            links: Vec::new(),
            about: Vec::new(),
        }
    }

    pub fn summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = summary.into();
        self
    }

    pub fn service(mut self, service: impl Into<String>) -> Self {
        self.service = Some(service.into());
        self
    }

    pub fn label(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.insert(name.into(), value.into());
        self
    }

    pub fn link(mut self, title: impl Into<String>, url: impl Into<String>) -> Self {
        self.links.push(Link {
            title: title.into(),
            url: url.into(),
        });
        self
    }

    pub fn about(mut self, kind: SubjectKind, value: impl Into<String>) -> Self {
        self.about.push(Subject {
            kind,
            value: value.into(),
        });
        self
    }

    /// Cuts whatever is over a limit and drops links that are not web links.
    /// For translating other tools' alerts, where a shorter alert beats a lost
    /// one. The key is left alone: cutting it could join two problems.
    pub fn clamp(mut self) -> Self {
        if self.title.trim().is_empty() {
            self.title = "Untitled alert".to_owned();
        }
        cut(&mut self.title, MAX_TITLE);
        cut(&mut self.summary, MAX_SUMMARY);
        if let Some(service) = &mut self.service {
            cut(service, MAX_TITLE);
        }
        self.labels = std::mem::take(&mut self.labels)
            .into_iter()
            .filter(|(name, _)| name.chars().count() <= MAX_LABEL)
            .take(MAX_LABELS)
            .map(|(name, mut value)| {
                cut(&mut value, MAX_LABEL);
                (name, value)
            })
            .collect();
        self.links.retain(|link| link.validate().is_ok());
        self.links.truncate(MAX_LINKS);
        for subject in &mut self.about {
            subject.shorten();
        }
        // Half a name would be another name.
        self.about.retain(|subject| subject.validate().is_ok());
        self.about.truncate(Self::MAX_ABOUT);
        self
    }

    fn validate(&self) -> Result<(), Invalid> {
        length("title", self.title.trim(), 1, MAX_TITLE)?;
        length("summary", &self.summary, 0, MAX_SUMMARY)?;
        length(
            "service",
            self.service.as_deref().unwrap_or_default(),
            0,
            MAX_TITLE,
        )?;
        if self.labels.len() > MAX_LABELS {
            return Err(Invalid(format!("more than {MAX_LABELS} labels")));
        }
        for (name, value) in &self.labels {
            length("label name", name, 1, MAX_LABEL)?;
            length("label value", value, 0, MAX_LABEL)?;
        }
        if self.links.len() > MAX_LINKS {
            return Err(Invalid(format!("more than {MAX_LINKS} links")));
        }
        self.links.iter().try_for_each(Link::validate)?;
        if self.about.len() > Self::MAX_ABOUT {
            let most = Self::MAX_ABOUT;
            return Err(Invalid(format!("about more than {most} things")));
        }
        self.about.iter().try_for_each(Subject::validate)
    }
}

impl Subject {
    /// Leaves out what a long address has besides the name.
    fn shorten(&mut self) {
        if self.value.chars().count() <= MAX_SUBJECT {
            return;
        }
        let text = self.value.trim();
        let (scheme, rest) = match text.find("://") {
            // Another one may be in what comes after a path.
            Some(at) if !text[..at].contains(['/', '?', '#', ':']) => text.split_at(at + 3),
            _ => ("", text),
        };
        let ends: &[char] = match self.kind {
            SubjectKind::Server | SubjectKind::Site => &['/', '?', '#'],
            SubjectKind::Repository => &['?', '#'],
            _ => return,
        };
        let mut name = rest.split(ends).next().unwrap_or_default();
        // Nor who signs in, which goes before the site.
        if self.kind != SubjectKind::Repository || !scheme.is_empty() {
            let site = name.split('/').next().unwrap_or_default();
            name = &name[site.rfind('@').map_or(0, |at| at + 1)..];
        }
        let site = name.split('/').next().unwrap_or_default();
        // Here it is known which part is the name, and what comes after is one of its files.
        if self.kind == SubjectKind::Repository
            && site.eq_ignore_ascii_case("github.com")
            && let Some((end, _)) = name.match_indices('/').nth(2)
        {
            name = &name[..end];
        }
        self.value = format!("{scheme}{name}");
    }

    fn validate(&self) -> Result<(), Invalid> {
        length("about value", self.value.trim(), 1, MAX_SUBJECT)
    }
}

impl Link {
    fn validate(&self) -> Result<(), Invalid> {
        length("link title", &self.title, 1, MAX_TITLE)?;
        length("link url", &self.url, 1, MAX_URL)?;
        // A `javascript:` link would run in the browser of whoever clicks it.
        if self.url.starts_with("https://") || self.url.starts_with("http://") {
            Ok(())
        } else {
            Err(Invalid(
                "link url must start with http:// or https://".to_owned(),
            ))
        }
    }
}

fn length(name: &str, text: &str, min: usize, max: usize) -> Result<(), Invalid> {
    let count = text.chars().count();
    if count < min {
        Err(Invalid(format!("{name} is empty")))
    } else if count > max {
        Err(Invalid(format!("{name} is longer than {max} characters")))
    } else {
        Ok(())
    }
}

fn cut(text: &mut String, max: usize) {
    if text.chars().count() > max {
        *text = text.chars().take(max - 1).chain(['…']).collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn details() -> Details {
        Details::new("db", Nature::Outage, Severity::Critical, "Database down")
    }

    #[test]
    fn the_json_is_flat() {
        let event = Event::Firing(details().service("db-1"));
        let json = serde_json::json!({
            "status": "firing", "key": "db", "nature": "outage", "severity": "critical",
            "title": "Database down", "summary": "", "service": "db-1",
        });
        assert_eq!(serde_json::to_value(&event).unwrap(), json);
        assert_eq!(serde_json::from_value::<Event>(json).unwrap(), event);
    }

    #[test]
    fn a_resolved_event_only_needs_its_key() {
        let event: Event = serde_json::from_str(r#"{"status":"resolved","key":"db"}"#).unwrap();
        assert_eq!(event, Event::resolved("db"));
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::Info < Severity::Warning && Severity::Warning < Severity::Critical);
    }

    #[test]
    fn limits_are_checked() {
        let bad = [
            Event::resolved(""),
            Event::Firing(Details {
                title: " ".into(),
                ..details()
            }),
            Event::Firing(details().summary("x".repeat(MAX_SUMMARY + 1))),
            Event::Notice(details().link("Run", "javascript:alert(1)")),
            Event::Firing(details().about(SubjectKind::Server, " ")),
        ];
        for event in bad {
            assert!(event.validate().is_err(), "{event:?}");
        }
        assert!(
            Event::Firing(details().link("Graph", "https://example.com"))
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn what_a_long_address_is_about_is_not_lost() {
        let long = "x".repeat(MAX_SUBJECT);
        for (kind, value, expected) in [
            (
                SubjectKind::Site,
                format!("https://user:pass@shop.example.com:8443/{long}?q={long}"),
                Some("https://shop.example.com:8443"),
            ),
            (
                SubjectKind::Site,
                format!("shop.example.com?q={long}"),
                Some("shop.example.com"),
            ),
            (
                SubjectKind::Server,
                format!("tcp://db-1:5432/{long}"),
                Some("tcp://db-1:5432"),
            ),
            (
                SubjectKind::Repository,
                format!("https://github.com/acme/shop?q={long}"),
                Some("https://github.com/acme/shop"),
            ),
            (
                SubjectKind::Repository,
                format!("https://user:{long}@git.example.com/acme/shop.git"),
                Some("https://git.example.com/acme/shop.git"),
            ),
            (
                SubjectKind::Repository,
                format!("https://user@GitHub.com/acme/shop/blob/main/{long}"),
                Some("https://GitHub.com/acme/shop"),
            ),
            (
                SubjectKind::Repository,
                format!("https://git.example.com/acme/{long}"),
                None,
            ),
            // Half a name would be another one.
            (
                SubjectKind::Site,
                format!("https://{long}x.example.com/"),
                None,
            ),
            (SubjectKind::Image, format!("acme/{long}"), None),
        ] {
            let about = details().about(kind, value).clamp().about;
            let about = about.first().map(|subject| &*subject.value);
            assert_eq!(about, expected);
        }
        // The rest is as it was.
        let short = "https://shop.example.com/health?q=1";
        let about = details().about(SubjectKind::Site, short).clamp().about;
        assert_eq!(about[0].value, short);
    }

    #[test]
    fn a_clamped_event_is_valid() {
        let mut wild = details()
            .summary("ñ".repeat(MAX_SUMMARY * 2))
            .label("long", "x".repeat(MAX_LABEL * 2))
            .link("Run", "javascript:alert(1)")
            .link("Graph", "https://example.com")
            .about(SubjectKind::Server, "x".repeat(MAX_SUBJECT + 1))
            .about(SubjectKind::Server, "db-1");
        wild.title = String::new();
        let clamped = wild.clamp();
        assert_eq!(clamped.links.len(), 1);
        assert_eq!(clamped.about.len(), 1);
        assert_eq!(clamped.summary.chars().count(), MAX_SUMMARY);
        Event::Firing(clamped).validate().unwrap();
    }

    #[test]
    fn what_a_long_address_leads_to_is_not_its_site() {
        let next = format!("https://other.example.com/{}", "x".repeat(MAX_SUBJECT));
        for (text, site) in [
            (
                format!("shop.example.com/login?next={next}"),
                "shop.example.com",
            ),
            (
                format!("https://shop.example.com/{next}"),
                "https://shop.example.com",
            ),
        ] {
            let details = details().about(SubjectKind::Site, text).clamp();
            assert_eq!(details.about[0].value, site);
        }
    }
}
