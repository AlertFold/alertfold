use std::{collections::BTreeMap, fmt, net::SocketAddr, path::PathBuf};

use alertfold_sdk::{Nature, Severity};
use serde::Deserialize;

use crate::channels::telegram::template::Template;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default = "default_database")]
    pub database: PathBuf,
    /// Closed incidents older than this are deleted.
    #[serde(default = "default_retention")]
    pub retention_days: u32,
    pub web: Web,
    #[serde(default)]
    pub sources: Vec<Source>,
    #[serde(default)]
    pub destinations: Vec<Destination>,
    /// Without any, every incident goes to every destination.
    #[serde(default)]
    pub routes: Vec<Route>,
}

/// Exactly one of the two has to be set.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Web {
    /// Where people open the page. With it, each message links to its alert.
    pub url: Option<String>,
    #[serde(default = "default_username")]
    pub username: String,
    pub password: Option<SecretRef>,
    /// Anyone who reaches the port can read every incident.
    #[serde(default)]
    pub no_password: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub name: String,
    pub kind: SourceKind,
    pub token: SecretRef,
    /// For alerts that do not say their nature. The default depends on the kind.
    pub nature: Option<Nature>,
    /// The only natures this source may send. Only for `kind = "events"`.
    pub allowed_natures: Option<Vec<Nature>>,
    /// The only destinations its incidents may reach, whatever the routes say.
    pub allowed_destinations: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// Alertfold's own format, for scripts and plugins.
    Events,
    Alertmanager,
    Gatus,
    Diun,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub name: String,
    pub telegram: Option<TelegramConfig>,
    pub webhook: Option<WebhookConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramConfig {
    pub token: SecretRef,
    /// Without it, Alertfold gives a link that connects the chat it is opened
    /// from.
    pub chat_id: Option<i64>,
    /// The public address of Alertfold, for Telegram to send there what people
    /// write to the bot. Without it, Alertfold asks for it.
    pub webhook_url: Option<String>,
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
    #[serde(default = "default_telegram_api")]
    pub api_url: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: String,
    /// Signs each request, so the receiver can tell it is from here.
    pub secret: Option<SecretRef>,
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

/// Where a secret is. Never the secret itself, so the file can be shared.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretRef {
    Env(String),
    File(PathBuf),
}

#[derive(Clone)]
pub struct Secret(String);

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0}")]
    Syntax(#[from] toml::de::Error),
    #[error("{0}")]
    Invalid(String),
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}
fn default_database() -> PathBuf {
    "alertfold.db".into()
}
fn default_retention() -> u32 {
    90
}
fn default_username() -> String {
    "admin".to_owned()
}
fn default_sound_from() -> Severity {
    Severity::Critical
}
fn default_min_severity() -> Severity {
    Severity::Info
}
fn default_telegram_api() -> String {
    "https://api.telegram.org".to_owned()
}
fn yes() -> bool {
    true
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text)?;
        config.validate().map_err(ConfigError::Invalid)?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if self.web.password.is_some() == self.web.no_password {
            return Err("[web] needs either `password` or `no_password = true`".to_owned());
        }
        if let Some(url) = &self.web.url
            && !(url.starts_with("https://") || url.starts_with("http://"))
        {
            return Err("[web] `url` has to start with https:// or http://".to_owned());
        }
        let sources = names("source", self.sources.iter().map(|s| &s.name))?;
        let destinations = names("destination", self.destinations.iter().map(|d| &d.name))?;

        for source in &self.sources {
            if source.allowed_natures.is_some() && source.kind != SourceKind::Events {
                return Err(format!(
                    "source {:?}: `allowed_natures` is only for kind = \"events\"",
                    source.name
                ));
            }
            known(
                "destination",
                &destinations,
                source.allowed_destinations.iter().flatten(),
            )?;
        }
        for destination in &self.destinations {
            if destination.telegram.is_some() == destination.webhook.is_some() {
                return Err(format!(
                    "destination {:?} needs exactly one of `telegram` or `webhook`",
                    destination.name
                ));
            }
            let Some(telegram) = &destination.telegram else {
                continue;
            };
            if let Some(url) = &telegram.webhook_url {
                let problem = if telegram.chat_id.is_some() {
                    "is of no use with a `chat_id`"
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
        Ok(())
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

impl SecretRef {
    pub fn read(&self) -> Result<Secret, ConfigError> {
        let (place, value) = match self {
            Self::Env(name) => (
                format!("variable {name}"),
                std::env::var(name).map_err(|e| e.to_string()),
            ),
            Self::File(path) => (
                format!("file {}", path.display()),
                std::fs::read_to_string(path).map_err(|e| e.to_string()),
            ),
        };
        let value = value.map_err(|e| ConfigError::Invalid(format!("secret in {place}: {e}")))?;
        let value = value.trim();
        if value.is_empty() {
            return Err(ConfigError::Invalid(format!("secret in {place} is empty")));
        }
        Ok(Secret(value.to_owned()))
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
    fn the_example_is_valid() {
        let config = Config::parse(include_str!("../../../alertfold.example.toml")).unwrap();
        assert!(!config.sources.is_empty() && !config.destinations.is_empty());
    }

    #[test]
    fn mistakes_are_refused() {
        let open = "[web]\nno_password = true\n";
        let telegram = |more: &str| {
            format!(
                "{open}[[destinations]]\nname = \"a\"\n[destinations.telegram]\n\
                 token = {{ env = \"X\" }}\n{more}\n"
            )
        };
        let cases = [
            ("[web]\n", "needs either"),
            (
                "[web]\nno_password = true\npassword = { env = \"X\" }\n",
                "needs either",
            ),
            (&format!("{open}typo = 1\n"), "unknown field"),
            (
                &format!("{open}url = \"a.example\"\n"),
                "https:// or http://",
            ),
            (
                &format!("{open}[[destinations]]\nname = \"a\"\n"),
                "exactly one",
            ),
            (
                &format!("{open}[[routes]]\ndestinations = [\"a\"]\n"),
                "no destination called",
            ),
            (
                &format!(
                    "{open}[[sources]]\nname = \"a\"\nkind = \"diun\"\ntoken = {{ env = \"X\" }}\n\
                     allowed_natures = [\"task\"]\n"
                ),
                "only for kind",
            ),
            (
                &format!(
                    "{open}{}",
                    "[[sources]]\nname = \"a\"\nkind = \"diun\"\ntoken = { env = \"X\" }\n"
                        .repeat(2)
                ),
                "two sources",
            ),
            (&telegram("webhook_url = \"http://a.example\""), "https://"),
            (
                &telegram("template = \"{{ titel }}\""),
                "no variable called",
            ),
            (&telegram("templates.task = \"{% if %}\""), "syntax error"),
            (
                &telegram("webhook_url = \"https://a.example\"\nchat_id = 1"),
                "of no use",
            ),
        ];
        for (text, expected) in cases {
            let error = Config::parse(text).unwrap_err().to_string();
            assert!(error.contains(expected), "{text}\n{error}");
        }
    }

    #[test]
    fn a_secret_is_not_printed() {
        assert_eq!(format!("{:?}", Secret::from("hunter2")), "Secret(..)");
    }
}
