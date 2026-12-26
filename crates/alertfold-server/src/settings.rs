//! What to do with the alerts: where they come from and where they go.

use std::{collections::BTreeMap, fmt};

use alertfold_sdk::{Nature, Severity};
use serde::Deserialize;

use crate::channels::telegram::template::Template;

/// `S` is what a secret is: where to find it while it is only text in a file,
/// and then the secret itself. The rest only takes the second, so all of
/// them are read in one place, when it starts.
#[derive(Debug)]
pub struct Settings<S = Secret> {
    /// Where people open the page. With it, each message links to its alert.
    pub page: Option<String>,
    /// Closed incidents older than this are deleted.
    pub retention_days: u32,
    pub sources: Vec<Source<S>>,
    pub destinations: Vec<Destination<S>>,
    /// Without any, every incident goes to every destination.
    pub routes: Vec<Route>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source<S = Secret> {
    pub name: String,
    pub kind: SourceKind,
    pub token: S,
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
pub struct Destination<S = Secret> {
    pub name: String,
    pub telegram: Option<TelegramConfig<S>>,
    pub webhook: Option<WebhookConfig<S>>,
}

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
pub struct WebhookConfig<S = Secret> {
    pub url: String,
    /// Signs each request, so the receiver can tell it is from here.
    pub secret: Option<S>,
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
fn default_min_severity() -> Severity {
    Severity::Info
}
fn default_telegram_api() -> String {
    "https://api.telegram.org".to_owned()
}
fn yes() -> bool {
    true
}

impl<S> TelegramConfig<S> {
    fn try_map<T, E>(self, read: impl FnOnce(S) -> Result<T, E>) -> Result<TelegramConfig<T>, E> {
        Ok(TelegramConfig {
            token: read(self.token)?,
            chat_id: self.chat_id,
            webhook_url: self.webhook_url,
            create_topics: self.create_topics,
            topics: self.topics,
            sound_from: self.sound_from,
            template: self.template,
            templates: self.templates,
            api_url: self.api_url,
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

impl<S> Settings<S> {
    /// What the types cannot say, such as a route to a destination that does
    /// not exist.
    pub fn validate(&self) -> Result<(), String> {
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

    /// The same with every secret changed by `read`, which stops at the first
    /// that fails.
    pub fn try_map<T, E>(self, mut read: impl FnMut(S) -> Result<T, E>) -> Result<Settings<T>, E> {
        let mut sources = Vec::new();
        for source in self.sources {
            sources.push(Source {
                name: source.name,
                kind: source.kind,
                token: read(source.token)?,
                nature: source.nature,
                allowed_natures: source.allowed_natures,
                allowed_destinations: source.allowed_destinations,
            });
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
                }),
                None => None,
            };
            destinations.push(Destination {
                name: destination.name,
                telegram,
                webhook,
            });
        }
        Ok(Settings {
            page: self.page,
            retention_days: self.retention_days,
            sources,
            destinations,
            routes: self.routes,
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
}
