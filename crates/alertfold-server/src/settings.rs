//! What to do with the alerts: where they come from and where they go.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    time::Duration,
};

use alertfold_sdk::{Details, Nature, Severity, SubjectKind};
use jiff::SignedDuration;
use lettre::message::Mailbox;
use serde::{Deserialize, Serialize};

use crate::{
    channels::template::{GroupTemplate, JsonTemplate, Template},
    grouping::GroupingConfig,
    subjects::{Known, is_server},
};

/// `S` is what a secret is: where to find it while it is only text in a file,
/// and then the secret itself. The rest only takes the second, so all of
/// them are read in one place, when it starts.
#[derive(Debug)]
pub struct Settings<S = Secret> {
    /// Where people open the page. With it, each message links to its alert.
    pub page: Option<String>,
    /// Closed incidents older than this are deleted.
    pub retention_days: u32,
    /// Each source has to send to its own path, and not to the one of all.
    pub per_source_only: bool,
    pub sources: Vec<Source<S>>,
    pub destinations: Vec<Destination<S>>,
    /// Without any, every incident goes to every destination.
    pub routes: Vec<Route>,
    /// Only to draw them in the map.
    pub places: Vec<Place>,
    /// The other names of some servers, and what runs on them.
    pub servers: Vec<Server>,
    /// What the pages show.
    pub pages: Pages,
    /// Everything is invented and nothing may leave. Not in the file: see `demo`.
    pub demo: bool,
}

/// Each page is there if a source has something for it, unless it is off here.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Pages {
    pub websites: bool,
    /// A certificate that ends sooner is shown as a problem.
    pub certificate_warning: Silence,
}

impl Default for Pages {
    fn default() -> Self {
        Self {
            websites: true,
            certificate_warning: Silence {
                count: 14,
                unit: 'd',
            },
        }
    }
}

/// Where some servers are.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct Place {
    /// What people call it, such as "Lisbon".
    pub name: String,
    pub latitude: f64,
    pub longitude: f64,
    pub servers: Vec<String>,
}

/// What no tool knows about a server.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub name: String,
    /// How else the tools call it: another name, or an address.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// The domains of the websites that are only there.
    #[serde(default)]
    pub sites: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source<S = Secret> {
    pub name: String,
    pub kind: SourceKind,
    pub token: S,
    /// For alerts that do not say their nature. The default depends on the kind.
    pub nature: Option<Nature>,
    /// The only natures this source may send.
    pub allowed_natures: Option<Vec<Nature>>,
    /// Emit an info notice alongside resolving a routine job success.
    /// Supported for `proxmox`, `pbs`, `jobs`, and `healthchecks`.
    #[serde(default)]
    pub success_notices: bool,
    /// The only destinations its incidents may reach, whatever the routes say.
    pub allowed_destinations: Option<Vec<String>>,
    /// Closes an alert that the source has not repeated for this long, if it is
    /// still sending others. Only for one that repeats what is going on.
    pub stale_after_hours: Option<u32>,
    /// Where CrowdSec has its metrics, to know how it is doing.
    pub metrics_url: Option<String>,
    /// Where to read all that it knows, for the pages. Without it, it only sends alerts.
    pub read: Option<Read<S>>,
    /// The jobs that report to it. Only for `kind = "jobs"`.
    #[serde(default = "Vec::new")]
    pub jobs: Vec<Job>,
    /// Domains to probe with `alertfold check-tls`. Only for `kind = "tls"`.
    #[serde(default = "Vec::new")]
    pub checks: Vec<TlsCheck>,
}

/// A TLS endpoint probed by `alertfold check-tls`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsCheck {
    pub domain: String,
    #[serde(default = "default_tls_port")]
    pub port: u16,
    #[serde(default = "default_tls_warn_days")]
    pub warn_days: i64,
    #[serde(default = "default_tls_provider")]
    pub provider: String,
}

impl TlsCheck {
    /// The name as it is dialed and reported, without the dots at its end.
    pub fn host(&self) -> String {
        let name = self.domain.trim().trim_end_matches('.');
        name.to_ascii_lowercase()
    }
}

const fn default_tls_port() -> u16 {
    443
}

const fn default_tls_warn_days() -> i64 {
    14
}

fn default_tls_provider() -> String {
    "check-tls".to_owned()
}

/// A tool that answers with what it knows, in one address or in several.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Read<S = Secret> {
    pub url: Option<String>,
    /// Several copies of the same, each with its own history.
    #[serde(default = "Vec::new")]
    pub urls: Vec<String>,
    #[serde(default)]
    pub copies: Copies,
    /// Where it checks from, for people. Without it, the name of the source.
    pub place: Option<String>,
    #[serde(default)]
    pub every: Every,
    pub username: Option<String>,
    pub password: Option<S>,
    /// Whether the password may go without encryption, as in a private network.
    #[serde(default)]
    pub allow_http: bool,
    /// Where people open it.
    pub open: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Copies {
    /// One for each address that is written.
    #[default]
    One,
    /// One for each address that the name has, which can change.
    Dns,
}

/// Such as "30s" or "5m".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Every(Duration);

impl Every {
    pub fn duration(self) -> Duration {
        self.0
    }
}

impl Default for Every {
    fn default() -> Self {
        Self(Duration::from_secs(60))
    }
}

impl TryFrom<String> for Every {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        [('s', 1), ('m', 60)]
            .into_iter()
            .find_map(|(unit, size)| {
                let count: u64 = text.strip_suffix(unit)?.parse().ok()?;
                let seconds = count.checked_mul(size)?;
                // With less it is a burden, and with more the pages would be old.
                (10..=3600)
                    .contains(&seconds)
                    .then(|| Self(Duration::from_secs(seconds)))
            })
            .ok_or_else(|| format!("{text:?} is not a time from \"10s\" to \"60m\""))
    }
}

impl<S> Read<S> {
    pub fn addresses(&self) -> impl Iterator<Item = &String> {
        self.url.iter().chain(&self.urls)
    }

    fn validate(&self) -> Result<(), String> {
        if self.url.is_some() != self.urls.is_empty() {
            return Err("needs either `url` or `urls`".to_owned());
        }
        for url in self.addresses().chain(&self.open) {
            let parsed = reqwest::Url::parse(url);
            let Some(url) = parsed
                .ok()
                .filter(|url| matches!(url.scheme(), "http" | "https"))
            else {
                return Err("its addresses have to start with http:// or https://".to_owned());
            };
            if !url.username().is_empty() || url.password().is_some() {
                return Err("use `username` and `password`, and not the address".to_owned());
            }
            if url.query().is_some() || url.fragment().is_some() {
                return Err("its addresses cannot have ? or #".to_owned());
            }
        }
        let names: BTreeSet<_> = self.addresses().map(|url| name_of(url)).collect();
        // Also if it is written in another way.
        let places = self.addresses().filter_map(|url| {
            let url = reqwest::Url::parse(url).ok()?;
            let path = url.path().trim_end_matches('/').to_owned();
            Some((
                url.host_str()?.to_owned(),
                url.port_or_known_default(),
                path,
            ))
        });
        let places: BTreeSet<_> = places.collect();
        if names.len().min(places.len()) < self.addresses().count() {
            return Err("`urls` has the same address twice".to_owned());
        }
        if self.copies == Copies::Dns && self.url.is_none() {
            return Err("`copies = \"dns\"` needs one `url`".to_owned());
        }
        if self.username.is_some() != self.password.is_some() {
            return Err("needs both `username` and `password`, or neither".to_owned());
        }
        // They were parsed above, and a scheme may be in capitals.
        let is_open =
            |url: &String| reqwest::Url::parse(url).is_ok_and(|url| url.scheme() == "http");
        if self.password.is_some() && !self.allow_http && self.addresses().any(is_open) {
            return Err(
                "would send the password in the clear: use https://, or `allow_http = true` \
                 in a private network"
                    .to_owned(),
            );
        }
        if self
            .place
            .as_ref()
            .is_some_and(|place| place.trim().is_empty())
        {
            return Err("`place` is empty".to_owned());
        }
        Ok(())
    }

    fn try_map<T, E>(self, read: impl FnOnce(S) -> Result<T, E>) -> Result<Read<T>, E> {
        Ok(Read {
            url: self.url,
            urls: self.urls,
            copies: self.copies,
            place: self.place,
            every: self.every,
            username: self.username,
            password: self.password.map(read).transpose()?,
            allow_http: self.allow_http,
            open: self.open,
        })
    }
}

/// What a copy is called: its address without how to speak with it.
pub fn name_of(url: &str) -> &str {
    let name = url.split_once("://").map_or(url, |(_, rest)| rest);
    name.trim_end_matches('/')
}

/// Something that has to report every so often.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub name: String,
    /// The longest time without a report.
    pub max_silence: Silence,
    #[serde(default = "default_job_severity")]
    pub severity: Severity,
    /// Where it runs.
    pub server: Option<String>,
}

impl Job {
    /// The same details, about its server too.
    pub fn runs_on(&self, details: Details) -> Details {
        match &self.server {
            Some(server) => details.about(SubjectKind::Server, server),
            None => details,
        }
    }
}

/// Such as "90m", "26h" or "8d".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Silence {
    count: u32,
    unit: char,
}

impl Silence {
    pub fn duration(self) -> SignedDuration {
        let minutes = match self.unit {
            'd' => 24 * 60,
            'h' => 60,
            _ => 1,
        };
        SignedDuration::from_mins(i64::from(self.count) * minutes)
    }
}

impl TryFrom<String> for Silence {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        ['m', 'h', 'd']
            .into_iter()
            .find_map(|unit| {
                let count = text.strip_suffix(unit)?.parse().ok()?;
                (count > 0).then_some(Self { count, unit })
            })
            .ok_or_else(|| format!("{text:?} is not a time such as \"90m\", \"26h\" or \"8d\""))
    }
}

impl fmt::Display for Silence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.count, self.unit)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// Alertfold's own format, for scripts and plugins.
    Events,
    Alertmanager,
    Gatus,
    Diun,
    Watchtower,
    Trivy,
    Crowdsec,
    Fail2ban,
    Beszel,
    Healthchecks,
    UptimeKuma,
    /// Each one says when it ends, and Alertfold when it does not.
    Jobs,
    /// Its token is the secret of the webhook.
    Github,
    /// TLS certificate alerts from hooks, managed KMS/edge push adapters, or CT watchers.
    Tls,
    /// Proxmox VE notification webhook.
    Proxmox,
    /// Proxmox Backup Server notification webhook.
    Pbs,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination<S = Secret> {
    pub name: String,
    pub telegram: Option<TelegramConfig<S>>,
    pub webhook: Option<WebhookConfig<S>>,
    pub email: Option<EmailConfig<S>>,
    pub ntfy: Option<NtfyConfig<S>>,
    pub gotify: Option<GotifyConfig<S>>,
    pub discord: Option<DiscordConfig<S>>,
    pub slack: Option<SlackConfig<S>>,
    /// Without it, each alert has a message of its own.
    pub grouping: Option<GroupingConfig>,
}

/// The templates of a channel, which are the same settings in all of them.
macro_rules! own {
    ($config:expr) => {
        $crate::channels::template::Own {
            template: $config.template.clone(),
            templates: $config.templates.clone(),
            group_template: $config.group_template.clone(),
            group_templates: $config.group_templates.clone(),
        }
    };
}
pub(crate) use own;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramConfig<S = Secret> {
    pub token: S,
    /// Without it, Alertfold gives a link that connects the chat it is opened
    /// from.
    pub chat_id: Option<i64>,
    /// The public address of Alertfold, for Telegram to send there what people
    /// write to the bot. Without it, Alertfold asks for it.
    pub webhook_url: Option<String>,
    /// Buttons to acknowledge and silence an alert. They need Alertfold to read
    /// what the bot gets, which only one program can do. By default, only
    /// without a `chat_id`, because then it reads it anyway.
    pub buttons: Option<bool>,
    /// Create one topic per nature. In a group, the bot needs the right to
    /// manage topics.
    #[serde(default = "yes")]
    pub create_topics: bool,
    /// Topics that already exist, by nature.
    #[serde(default)]
    pub topics: BTreeMap<Nature, i64>,
    /// Anything less severe arrives without a sound.
    #[serde(default = "default_sound_from")]
    pub sound_from: Severity,
    /// What the messages say. Without it, the standard one.
    pub template: Option<Template>,
    /// For some natures, instead of `template`.
    #[serde(default)]
    pub templates: BTreeMap<Nature, Template>,
    /// What the messages about several alerts say.
    pub group_template: Option<GroupTemplate>,
    #[serde(default)]
    pub group_templates: BTreeMap<Nature, GroupTemplate>,
    #[serde(default = "default_telegram_api")]
    pub api_url: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig<S = Secret> {
    pub url: String,
    /// Signs each request, so the receiver can tell it is from here.
    pub secret: Option<S>,
    /// The JSON to send. Without it, the alert.
    pub template: Option<JsonTemplate>,
    /// For some natures, instead of `template`.
    #[serde(default)]
    pub templates: BTreeMap<Nature, JsonTemplate>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NtfyConfig<S = Secret> {
    #[serde(default = "default_ntfy_url")]
    pub url: String,
    pub topic: String,
    /// For some natures, instead of `topic`.
    #[serde(default)]
    pub topics: BTreeMap<Nature, String>,
    /// Only if the server asks for one.
    pub token: Option<S>,
    /// Change the notification there is. The iPhone cannot, and shows another one
    /// for each change.
    #[serde(default = "yes")]
    pub updates: bool,
    /// What the messages say. Without it, the standard one.
    pub template: Option<Template>,
    /// For some natures, instead of `template`.
    #[serde(default)]
    pub templates: BTreeMap<Nature, Template>,
    /// What the messages about several alerts say.
    pub group_template: Option<GroupTemplate>,
    #[serde(default)]
    pub group_templates: BTreeMap<Nature, GroupTemplate>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GotifyConfig<S = Secret> {
    pub url: String,
    /// The one of an application, not of a client.
    pub token: S,
    /// Those of other applications, for some natures, instead of `token`.
    #[serde(default = "BTreeMap::new")]
    pub tokens: BTreeMap<Nature, S>,
    /// What the messages say. Without it, the standard one.
    pub template: Option<Template>,
    /// For some natures, instead of `template`.
    #[serde(default)]
    pub templates: BTreeMap<Nature, Template>,
    /// What the messages about several alerts say.
    pub group_template: Option<GroupTemplate>,
    #[serde(default)]
    pub group_templates: BTreeMap<Nature, GroupTemplate>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscordConfig<S = Secret> {
    /// Whoever has it can write in the channel.
    pub webhook_url: S,
    /// Threads that already exist, by nature. In a forum they are created.
    #[serde(default)]
    pub threads: BTreeMap<Nature, u64>,
    /// Anything less severe arrives without a sound.
    #[serde(default = "default_sound_from")]
    pub sound_from: Severity,
    /// What the messages say. Without it, the standard one.
    pub template: Option<Template>,
    /// For some natures, instead of `template`.
    #[serde(default)]
    pub templates: BTreeMap<Nature, Template>,
    /// What the messages about several alerts say.
    pub group_template: Option<GroupTemplate>,
    #[serde(default)]
    pub group_templates: BTreeMap<Nature, GroupTemplate>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig<S = Secret> {
    /// The one of the bot of an app, with the permission `chat:write`.
    pub token: S,
    /// Its number, or its name.
    pub channel: String,
    /// For some natures, instead of `channel`.
    #[serde(default)]
    pub channels: BTreeMap<Nature, String>,
    #[serde(default = "default_slack_api")]
    pub api_url: String,
    /// What the messages say. Without it, the standard one.
    pub template: Option<Template>,
    /// For some natures, instead of `template`.
    #[serde(default)]
    pub templates: BTreeMap<Nature, Template>,
    /// What the messages about several alerts say.
    pub group_template: Option<GroupTemplate>,
    #[serde(default)]
    pub group_templates: BTreeMap<Nature, GroupTemplate>,
}

/// Exactly one of `smtp` or `resend` has to be set.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig<S = Secret> {
    /// "alerts@example.com" or "Alertfold <alerts@example.com>".
    pub from: Mailbox,
    /// These and the ones in `cc` see each other.
    #[serde(default)]
    pub to: Vec<Mailbox>,
    #[serde(default)]
    pub cc: Vec<Mailbox>,
    /// Nobody sees these.
    #[serde(default)]
    pub bcc: Vec<Mailbox>,
    /// Who gets the answers, if it is not `from`.
    #[serde(default)]
    pub reply_to: Vec<Mailbox>,
    /// What is different for some natures.
    #[serde(default)]
    pub natures: BTreeMap<Nature, EmailChanges>,
    pub smtp: Option<SmtpConfig<S>>,
    pub resend: Option<ResendConfig<S>>,
    /// What the subjects say. Without it, the nature and the title.
    pub subject: Option<Template>,
    /// For some natures, instead of `subject`.
    #[serde(default)]
    pub subjects: BTreeMap<Nature, Template>,
    /// What the messages say. Without it, the standard one.
    pub template: Option<Template>,
    /// For some natures, instead of `template`.
    #[serde(default)]
    pub templates: BTreeMap<Nature, Template>,
    /// What the messages about several alerts say.
    pub group_template: Option<GroupTemplate>,
    #[serde(default)]
    pub group_templates: BTreeMap<Nature, GroupTemplate>,
}

/// What is not here is as for the rest, and an empty list is nobody.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailChanges {
    pub from: Option<Mailbox>,
    pub to: Option<Vec<Mailbox>>,
    pub cc: Option<Vec<Mailbox>>,
    pub bcc: Option<Vec<Mailbox>>,
    pub reply_to: Option<Vec<Mailbox>>,
}

/// Who an email is from and who gets it.
#[derive(Debug, Clone, PartialEq)]
pub struct People {
    pub from: Mailbox,
    pub to: Vec<Mailbox>,
    pub cc: Vec<Mailbox>,
    /// Never in what the others get.
    pub bcc: Vec<Mailbox>,
    pub reply_to: Vec<Mailbox>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig<S = Secret> {
    pub host: String,
    /// The default depends on `security`.
    pub port: Option<u16>,
    #[serde(default)]
    pub security: Security,
    pub username: Option<String>,
    pub password: Option<S>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    /// Starts in the clear and changes to TLS, or sends nothing. Port 587.
    #[default]
    Starttls,
    /// TLS from the start. Port 465.
    Tls,
    /// Only for a server on the same machine or network. Port 25.
    None,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResendConfig<S = Secret> {
    pub api_key: S,
    #[serde(default = "default_resend_api")]
    pub api_url: String,
}

/// An incident that matches every condition goes to these destinations. All
/// the routes are looked at, not only the first that matches.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub natures: Option<Vec<Nature>>,
    pub sources: Option<Vec<String>>,
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    pub destinations: Vec<String>,
}

#[derive(Clone)]
pub struct Secret(String);

fn default_sound_from() -> Severity {
    Severity::Critical
}
fn default_job_severity() -> Severity {
    Severity::Warning
}

fn default_min_severity() -> Severity {
    Severity::Info
}
fn default_telegram_api() -> String {
    "https://api.telegram.org".to_owned()
}
fn default_slack_api() -> String {
    "https://slack.com/api".to_owned()
}
fn default_ntfy_url() -> String {
    "https://ntfy.sh".to_owned()
}
fn default_resend_api() -> String {
    "https://api.resend.com".to_owned()
}
fn yes() -> bool {
    true
}

impl<S> TelegramConfig<S> {
    /// Whether to read what the bot gets.
    pub fn listens(&self) -> bool {
        self.buttons.unwrap_or(self.chat_id.is_none()) || self.chat_id.is_none()
    }

    fn try_map<T, E>(self, read: impl FnOnce(S) -> Result<T, E>) -> Result<TelegramConfig<T>, E> {
        Ok(TelegramConfig {
            token: read(self.token)?,
            chat_id: self.chat_id,
            webhook_url: self.webhook_url,
            buttons: self.buttons,
            create_topics: self.create_topics,
            topics: self.topics,
            sound_from: self.sound_from,
            template: self.template,
            templates: self.templates,
            group_template: self.group_template,
            group_templates: self.group_templates,
            api_url: self.api_url,
        })
    }
}

/// More are refused by ntfy.
const MAX_TOPIC: usize = 64;

impl<S> NtfyConfig<S> {
    fn validate(&self) -> Result<(), String> {
        if !(self.url.starts_with("https://") || self.url.starts_with("http://")) {
            return Err("`url` has to start with https:// or http://".to_owned());
        }
        for topic in std::iter::once(&self.topic).chain(self.topics.values()) {
            let plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
            if topic.is_empty() || topic.len() > MAX_TOPIC || !topic.chars().all(plain) {
                return Err(format!(
                    "topic {topic:?}: use from 1 to {MAX_TOPIC} letters, digits, - and _"
                ));
            }
        }
        Ok(())
    }
}

impl<S> GotifyConfig<S> {
    fn validate(&self) -> Result<(), String> {
        if !(self.url.starts_with("https://") || self.url.starts_with("http://")) {
            return Err("`url` has to start with https:// or http://".to_owned());
        }
        Ok(())
    }

    fn try_map<T, E>(self, mut read: impl FnMut(S) -> Result<T, E>) -> Result<GotifyConfig<T>, E> {
        let mut tokens = BTreeMap::new();
        for (nature, token) in self.tokens {
            tokens.insert(nature, read(token)?);
        }
        Ok(GotifyConfig {
            url: self.url,
            token: read(self.token)?,
            tokens,
            template: self.template,
            templates: self.templates,
            group_template: self.group_template,
            group_templates: self.group_templates,
        })
    }
}

/// As many as Resend takes in `to`.
const MAX_RECIPIENTS: usize = 50;

impl<S> EmailConfig<S> {
    pub fn people(&self, nature: Nature) -> People {
        let changes = self.natures.get(&nature).cloned().unwrap_or_default();
        let or = |changed: Option<Vec<Mailbox>>, all: &Vec<Mailbox>| {
            changed.unwrap_or_else(|| all.clone())
        };
        People {
            from: changes.from.unwrap_or_else(|| self.from.clone()),
            to: or(changes.to, &self.to),
            cc: or(changes.cc, &self.cc),
            bcc: or(changes.bcc, &self.bcc),
            reply_to: or(changes.reply_to, &self.reply_to),
        }
    }

    fn validate(&self) -> Result<(), String> {
        for nature in Nature::ALL {
            let People { to, cc, bcc, .. } = self.people(*nature);
            let recipients = to.len() + cc.len() + bcc.len();
            if recipients == 0 || recipients > MAX_RECIPIENTS {
                return Err(format!(
                    "`to`, `cc` and `bcc` need from 1 to 50 addresses in all, and for {nature} \
                     there are {recipients}"
                ));
            }
            if to.is_empty() && self.resend.is_some() {
                return Err(format!(
                    "`resend` needs an address in `to`, even with others in `bcc`, and for \
                     {nature} there is none"
                ));
            }
        }
        if self.smtp.is_some() == self.resend.is_some() {
            return Err("`email` needs exactly one of `smtp` or `resend`".to_owned());
        }
        if let Some(smtp) = &self.smtp {
            if smtp.username.is_some() != smtp.password.is_some() {
                return Err("`smtp` needs both `username` and `password`, or neither".to_owned());
            }
            if smtp.password.is_some() && smtp.security == Security::None {
                return Err(
                    "`smtp` would send the password in the clear: use another `security`"
                        .to_owned(),
                );
            }
        }
        Ok(())
    }

    pub fn try_map<T, E>(
        self,
        mut read: impl FnMut(S) -> Result<T, E>,
    ) -> Result<EmailConfig<T>, E> {
        let smtp = match self.smtp {
            Some(smtp) => Some(SmtpConfig {
                host: smtp.host,
                port: smtp.port,
                security: smtp.security,
                username: smtp.username,
                password: smtp.password.map(&mut read).transpose()?,
            }),
            None => None,
        };
        let resend = match self.resend {
            Some(resend) => Some(ResendConfig {
                api_key: read(resend.api_key)?,
                api_url: resend.api_url,
            }),
            None => None,
        };
        Ok(EmailConfig {
            from: self.from,
            to: self.to,
            cc: self.cc,
            bcc: self.bcc,
            reply_to: self.reply_to,
            natures: self.natures,
            smtp,
            resend,
            subject: self.subject,
            subjects: self.subjects,
            template: self.template,
            templates: self.templates,
            group_template: self.group_template,
            group_templates: self.group_templates,
        })
    }
}

#[cfg(test)]
impl TelegramConfig {
    /// Everything but the token, as in the file.
    pub fn for_tests(text: &str) -> Self {
        let config: TelegramConfig<String> =
            toml::from_str(&format!("token = \"1:bot\"\n{text}")).unwrap();
        let read = |token: String| Ok::<_, std::convert::Infallible>(token.as_str().into());
        config.try_map(read).unwrap()
    }
}

impl<S> Source<S> {
    /// The same with the secret that `read` gives.
    pub fn map<T, E>(self, mut read: impl FnMut(S) -> Result<T, E>) -> Result<Source<T>, E> {
        Ok(Source {
            name: self.name,
            kind: self.kind,
            token: read(self.token)?,
            nature: self.nature,
            allowed_natures: self.allowed_natures,
            success_notices: self.success_notices,
            allowed_destinations: self.allowed_destinations,
            stale_after_hours: self.stale_after_hours,
            metrics_url: self.metrics_url,
            read: self.read.map(|one| one.try_map(&mut read)).transpose()?,
            jobs: self.jobs,
            checks: self.checks,
        })
    }
}

impl<S> Settings<S> {
    /// What the types cannot say, such as a route to a destination that does
    /// not exist.
    pub fn validate(&self) -> Result<(), String> {
        if self.retention_days == 0 {
            return Err("retention_days must be at least 1".into());
        }
        let sources = names("source", self.sources.iter().map(|s| &s.name))?;
        let destinations = names("destination", self.destinations.iter().map(|d| &d.name))?;

        for source in &self.sources {
            if let Some(url) = &source.metrics_url {
                if source.kind != SourceKind::Crowdsec {
                    return Err(format!(
                        "source {:?}: only a \"crowdsec\" has `metrics_url`",
                        source.name
                    ));
                }
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return Err(format!(
                        "source {:?}: `metrics_url` has to start with http:// or https://",
                        source.name
                    ));
                }
            }
            if let Some(read) = &source.read {
                let problem = if source.kind == SourceKind::Gatus {
                    read.validate()
                } else {
                    Err("is only for kind = \"gatus\"".to_owned())
                };
                problem.map_err(|problem| format!("source {:?}: `read` {problem}", source.name))?;
            }
            let is_jobs = source.kind == SourceKind::Jobs;
            let problem = if is_jobs && source.jobs.is_empty() {
                "needs at least one `[[sources.jobs]]`"
            } else if !is_jobs && !source.jobs.is_empty() {
                "`jobs` is only for kind = \"jobs\""
            } else if is_jobs && source.stale_after_hours.is_some() {
                "`stale_after_hours` would close what is missed"
            } else {
                ""
            };
            if !problem.is_empty() {
                return Err(format!("source {:?}: {problem}", source.name));
            }
            names("job", source.jobs.iter().map(|job| &job.name))?;
            for job in &source.jobs {
                if let Some(server) = job.server.as_ref().filter(|server| !is_server(server)) {
                    return Err(format!(
                        "job {:?}: {server:?} is not the name of only one server",
                        job.name
                    ));
                }
            }
            if source.stale_after_hours == Some(0) {
                return Err(format!(
                    "source {:?}: `stale_after_hours` is at least 1",
                    source.name
                ));
            }
            if source.success_notices
                && !matches!(
                    source.kind,
                    SourceKind::Proxmox
                        | SourceKind::Pbs
                        | SourceKind::Jobs
                        | SourceKind::Healthchecks
                )
            {
                return Err(format!(
                    "source {:?}: `success_notices` is only for kind = \"proxmox\", \"pbs\", \"jobs\" or \"healthchecks\"",
                    source.name
                ));
            }
            if !source.checks.is_empty() && source.kind != SourceKind::Tls {
                return Err(format!(
                    "source {:?}: `checks` is only for kind = \"tls\"",
                    source.name
                ));
            }
            let mut seen_checks = BTreeSet::new();
            for check in &source.checks {
                let domain = check.host();
                if domain.is_empty()
                    || domain.chars().any(char::is_whitespace)
                    || domain.contains("://")
                    || domain.contains('/')
                {
                    return Err(format!(
                        "source {:?}: check domain {:?} must be a bare host name",
                        source.name, check.domain
                    ));
                }
                if domain.contains('*') {
                    return Err(format!(
                        "source {:?}: check domain {:?} cannot be a wildcard (probe a concrete hostname or use push hooks)",
                        source.name, check.domain
                    ));
                }
                if domain.contains(':') && domain.parse::<std::net::IpAddr>().is_err() {
                    return Err(format!(
                        "source {:?}: check domain {:?} must not include a port (use the `port` field)",
                        source.name, check.domain
                    ));
                }
                // What the probe does with it, which would fail on every run.
                if rustls::pki_types::ServerName::try_from(domain.as_str()).is_err() {
                    return Err(format!(
                        "source {:?}: check domain {:?} is not a valid host name",
                        source.name, check.domain
                    ));
                }
                let provider = check.provider.trim().to_ascii_lowercase();
                if provider.is_empty() || provider.chars().any(|c| c.is_whitespace() || c == ':') {
                    return Err(format!(
                        "source {:?}: check provider {:?} must not be empty or contain whitespace or colons",
                        source.name, check.provider
                    ));
                }
                if check.port == 0 {
                    return Err(format!(
                        "source {:?}: check port for {domain} must be 1..=65535",
                        source.name
                    ));
                }
                if check.warn_days < 1 {
                    return Err(format!(
                        "source {:?}: check `warn_days` for {domain} must be at least 1",
                        source.name
                    ));
                }
                if !seen_checks.insert((domain.clone(), check.port)) {
                    return Err(format!(
                        "source {:?}: duplicate check for {domain}:{}",
                        source.name, check.port
                    ));
                }
            }
            known(
                "destination",
                &destinations,
                source.allowed_destinations.iter().flatten(),
            )?;
        }
        for destination in &self.destinations {
            let channels = [
                destination.telegram.is_some(),
                destination.webhook.is_some(),
                destination.email.is_some(),
                destination.ntfy.is_some(),
                destination.gotify.is_some(),
                destination.discord.is_some(),
                destination.slack.is_some(),
            ];
            if channels.into_iter().filter(|there| *there).count() != 1 {
                return Err(format!(
                    "destination {:?} needs exactly one of `telegram`, `slack`, `discord`, \
                     `ntfy`, `gotify`, `email` or `webhook`",
                    destination.name
                ));
            }
            if let Some(grouping) = &destination.grouping {
                let problem = if destination.webhook.is_some() {
                    Err("a webhook gets each alert".to_owned())
                } else {
                    grouping.validate()
                };
                problem.map_err(|problem| {
                    format!("destination {:?}: `grouping`: {problem}", destination.name)
                })?;
            }
            if let Some(email) = &destination.email {
                email
                    .validate()
                    .map_err(|problem| format!("destination {:?}: {problem}", destination.name))?;
            }
            if let Some(ntfy) = &destination.ntfy {
                ntfy.validate().map_err(|problem| {
                    format!("destination {:?}: `ntfy`: {problem}", destination.name)
                })?;
            }
            if let Some(gotify) = &destination.gotify {
                gotify.validate().map_err(|problem| {
                    format!("destination {:?}: `gotify`: {problem}", destination.name)
                })?;
            }
            let Some(telegram) = &destination.telegram else {
                continue;
            };
            if let Some(url) = &telegram.webhook_url {
                let problem = if !telegram.listens() {
                    "is of no use with a `chat_id` and without `buttons`"
                } else if !url.starts_with("https://") {
                    "has to start with https://"
                } else {
                    continue;
                };
                return Err(format!(
                    "destination {:?}: `webhook_url` {problem}",
                    destination.name
                ));
            }
        }
        for route in &self.routes {
            known("source", &sources, route.sources.iter().flatten())?;
            known("destination", &destinations, &route.destinations)?;
        }
        let mut servers = Vec::new();
        for place in &self.places {
            let problem = if !(-90.0..=90.0).contains(&place.latitude) {
                "`latitude` goes from -90 to 90"
            } else if !(-180.0..=180.0).contains(&place.longitude) {
                "`longitude` goes from -180 to 180"
            } else if place.servers.is_empty() {
                "`servers` needs one at least"
            } else {
                servers.extend(&place.servers);
                continue;
            };
            return Err(format!("place {:?}: {problem}", place.name));
        }
        servers.sort();
        if let Some(twice) = servers.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(format!("server {:?} is in `places` twice", twice[0]));
        }
        Known::new(&self.servers).map(|_| ())
    }

    /// The same with every secret changed by `read`, which stops at the first
    /// that fails.
    pub fn try_map<T, E>(self, mut read: impl FnMut(S) -> Result<T, E>) -> Result<Settings<T>, E> {
        let mut sources = Vec::new();
        for source in self.sources {
            sources.push(source.map(&mut read)?);
        }
        let mut destinations = Vec::new();
        for destination in self.destinations {
            let telegram = match destination.telegram {
                Some(telegram) => Some(telegram.try_map(&mut read)?),
                None => None,
            };
            let webhook = match destination.webhook {
                Some(webhook) => Some(WebhookConfig {
                    url: webhook.url,
                    secret: webhook.secret.map(&mut read).transpose()?,
                    template: webhook.template,
                    templates: webhook.templates,
                }),
                None => None,
            };
            let email = match destination.email {
                Some(email) => Some(email.try_map(&mut read)?),
                None => None,
            };
            let ntfy = match destination.ntfy {
                Some(ntfy) => Some(NtfyConfig {
                    url: ntfy.url,
                    topic: ntfy.topic,
                    topics: ntfy.topics,
                    token: ntfy.token.map(&mut read).transpose()?,
                    updates: ntfy.updates,
                    template: ntfy.template,
                    templates: ntfy.templates,
                    group_template: ntfy.group_template,
                    group_templates: ntfy.group_templates,
                }),
                None => None,
            };
            let gotify = match destination.gotify {
                Some(gotify) => Some(gotify.try_map(&mut read)?),
                None => None,
            };
            let discord = match destination.discord {
                Some(discord) => Some(DiscordConfig {
                    webhook_url: read(discord.webhook_url)?,
                    threads: discord.threads,
                    sound_from: discord.sound_from,
                    template: discord.template,
                    templates: discord.templates,
                    group_template: discord.group_template,
                    group_templates: discord.group_templates,
                }),
                None => None,
            };
            let slack = match destination.slack {
                Some(slack) => Some(SlackConfig {
                    token: read(slack.token)?,
                    channel: slack.channel,
                    channels: slack.channels,
                    api_url: slack.api_url,
                    template: slack.template,
                    templates: slack.templates,
                    group_template: slack.group_template,
                    group_templates: slack.group_templates,
                }),
                None => None,
            };
            destinations.push(Destination {
                name: destination.name,
                email,
                ntfy,
                gotify,
                discord,
                slack,
                telegram,
                webhook,
                grouping: destination.grouping,
            });
        }
        Ok(Settings {
            page: self.page,
            retention_days: self.retention_days,
            sources,
            destinations,
            routes: self.routes,
            places: self.places,
            servers: self.servers,
            pages: self.pages,
            demo: self.demo,
            per_source_only: self.per_source_only,
        })
    }
}

fn names<'a>(what: &str, all: impl Iterator<Item = &'a String>) -> Result<Vec<&'a str>, String> {
    let mut seen = Vec::new();
    for name in all {
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        if name.is_empty() || !name.chars().all(plain) {
            return Err(format!(
                "{what} name {name:?}: use letters, digits, - and _"
            ));
        }
        if seen.contains(&name.as_str()) {
            return Err(format!("two {what}s are called {name:?}"));
        }
        seen.push(name);
    }
    Ok(seen)
}

fn known<'a>(
    what: &str,
    all: &[&str],
    used: impl IntoIterator<Item = &'a String>,
) -> Result<(), String> {
    match used.into_iter().find(|name| !all.contains(&name.as_str())) {
        Some(name) => Err(format!("there is no {what} called {name:?}")),
        None => Ok(()),
    }
}

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Secret {
    fn from(text: &str) -> Self {
        Self(text.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_not_printed() {
        assert_eq!(format!("{:?}", Secret::from("hunter2")), "Secret(..)");
    }

    #[test]
    fn success_notices_and_allowed_natures_validation() {
        let valid = |kind, success_notices, allowed_natures| {
            let jobs = if kind == SourceKind::Jobs {
                vec![Job {
                    name: "backup-db-1".into(),
                    max_silence: Silence::try_from("26h".to_owned()).unwrap(),
                    severity: Severity::Warning,
                    server: None,
                }]
            } else {
                Vec::new()
            };
            let source = Source {
                name: "s".into(),
                kind,
                token: Secret::from("01234567890123456789012345678901"),
                nature: None,
                allowed_natures,
                success_notices,
                allowed_destinations: None,
                stale_after_hours: None,
                metrics_url: None,
                read: None,
                jobs,
                checks: Vec::new(),
            };
            Settings {
                page: None,
                retention_days: 90,
                sources: vec![source],
                destinations: Vec::new(),
                routes: Vec::new(),
                places: Vec::new(),
                servers: Vec::new(),
                pages: Pages::default(),
                demo: false,
                per_source_only: false,
            }
            .validate()
        };
        for kind in [
            SourceKind::Proxmox,
            SourceKind::Pbs,
            SourceKind::Jobs,
            SourceKind::Healthchecks,
        ] {
            assert!(
                valid(kind, true, Some(vec![Nature::Task])).is_ok(),
                "{kind:?}"
            );
        }
        assert!(valid(SourceKind::Alertmanager, false, Some(vec![Nature::Outage])).is_ok());
        assert!(
            valid(SourceKind::Gatus, true, None)
                .unwrap_err()
                .contains("success_notices")
        );
    }
}
