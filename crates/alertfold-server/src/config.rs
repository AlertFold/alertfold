//! The configuration file.

use std::{net::SocketAddr, path::PathBuf};

use axum::http::HeaderName;
use serde::Deserialize;

use crate::settings::{Destination, Pages, Place, Route, Secret, Server, Settings, Source};

/// The token of a source and the secret that signs a webhook cannot be shorter. As
/// hexadecimal it is 128 bits, and a UUID has 122: what is asked of a key is 112.
pub const MIN_KEY_LENGTH: usize = 32;

/// The password of the web cannot be shorter, as nothing limits how many can be tried.
pub const MIN_PASSWORD_LENGTH: usize = 16;

#[derive(Debug)]
pub struct Config<S = Secret> {
    pub listen: SocketAddr,
    pub database: PathBuf,
    pub access: Access<S>,
    pub settings: Settings<S>,
}

/// Who may see the page.
#[derive(Debug)]
pub struct Access<S = Secret> {
    pub username: String,
    /// Without it, anyone who reaches the port can read every incident.
    pub password: Option<S>,
    /// Where the proxy says who it is. Without it, everybody is `username`.
    pub user_header: Option<HeaderName>,
}

/// The file as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    #[serde(default = "default_database")]
    database: PathBuf,
    #[serde(default = "default_retention")]
    retention_days: u32,
    #[serde(default)]
    per_source_only: bool,
    web: Web,
    #[serde(default)]
    sources: Vec<Source<SecretRef>>,
    #[serde(default)]
    destinations: Vec<Destination<SecretRef>>,
    #[serde(default)]
    routes: Vec<Route>,
    #[serde(default)]
    places: Vec<Place>,
    #[serde(default)]
    servers: Vec<Server>,
}

/// Exactly one of `password` and `no_password` has to be set.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Web {
    url: Option<String>,
    #[serde(default = "default_username")]
    username: String,
    password: Option<SecretRef>,
    #[serde(default)]
    no_password: bool,
    user_header: Option<String>,
    #[serde(default)]
    pages: Pages,
}

/// Where a secret is. Never the secret itself, so the file can be shared.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretRef {
    Env(String),
    File(PathBuf),
}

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
impl Config<SecretRef> {
    /// Does not read the secrets.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let file: File = toml::from_str(text)?;
        let web = file.web;
        if web.password.is_some() == web.no_password {
            return Err(ConfigError::Invalid(
                "[web] needs either `password` or `no_password = true`".to_owned(),
            ));
        }
        if let Some(url) = &web.url
            && !(url.starts_with("https://") || url.starts_with("http://"))
        {
            return Err(ConfigError::Invalid(
                "[web] `url` has to start with https:// or http://".to_owned(),
            ));
        }
        let user_header = web.user_header.map(|name| {
            HeaderName::try_from(&name).map_err(|_| {
                ConfigError::Invalid(format!("[web] `user_header`: {name:?} is not a header"))
            })
        });
        let settings = Settings {
            page: web.url,
            retention_days: file.retention_days,
            per_source_only: file.per_source_only,
            sources: file.sources,
            destinations: file.destinations,
            routes: file.routes,
            places: file.places,
            servers: file.servers,
            pages: web.pages,
            demo: false,
        };
        settings.validate().map_err(ConfigError::Invalid)?;
        Ok(Self {
            listen: file.listen,
            database: file.database,
            access: Access {
                username: web.username,
                password: web.password,
                user_header: user_header.transpose()?,
            },
            settings,
        })
    }

    /// Fails if any is missing.
    pub fn read_secrets(self) -> Result<Config, ConfigError> {
        self.with_secrets(|secret| secret.read())
    }

    pub fn with_secrets(
        self,
        read: impl Fn(SecretRef) -> Result<Secret, ConfigError>,
    ) -> Result<Config, ConfigError> {
        Ok(Config {
            listen: self.listen,
            database: self.database,
            access: Access {
                username: self.access.username,
                password: self.access.password.map(&read).transpose()?,
                user_header: self.access.user_header,
            },
            settings: self.settings.try_map(&read)?,
        })
    }
}

impl SecretRef {
    fn read(&self) -> Result<Secret, ConfigError> {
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
        Ok(Secret::from(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_is_valid() {
        let config = Config::parse(include_str!("../../../alertfold.example.toml")).unwrap();
        let settings = config.settings;
        assert!(!settings.sources.is_empty() && !settings.destinations.is_empty());
    }

    #[test]
    fn history_needs_at_least_one_day() {
        let config = |days| {
            Config::parse(&format!(
                "retention_days = {days}\n[web]\nno_password = true\n"
            ))
        };
        assert!(
            config(0)
                .err()
                .unwrap()
                .to_string()
                .contains("retention_days")
        );
        assert!(config(1).is_ok());
    }

    #[test]
    fn what_is_read_has_one_address_or_several() {
        let read = |kind: &str, read: &str| {
            let text = format!(
                "[web]\nno_password = true\npages.certificate_warning = \"30d\"\n[[sources]]\n\
                 name = \"a\"\nkind = \"{kind}\"\ntoken = {{ env = \"X\" }}\n\
                 [sources.read]\n{read}\n"
            );
            Config::parse(&text).map_err(|error| error.to_string())
        };
        let url = "url = \"http://gatus:8080\"\n";
        for good in [
            url,
            "urls = [\"http://a:8080\", \"https://b/gatus/\"]\nevery = \"30s\"",
            &format!("{url}copies = \"dns\"\nplace = \"Lisbon\""),
            &format!("{url}username = \"a\"\npassword = {{ env = \"X\" }}\nallow_http = true"),
            "url = \"https://gatus\"\nusername = \"a\"\npassword = { env = \"X\" }\n\
             open = \"http://gatus:8080\"",
        ] {
            let settings = read("gatus", good).unwrap().settings;
            assert!(settings.sources[0].read.is_some() && settings.pages.websites);
        }
        for (bad, expected) in [
            ("every = \"30s\"", "either `url` or `urls`"),
            (
                &*format!("{url}urls = [\"http://b\"]"),
                "either `url` or `urls`",
            ),
            ("url = \"gatus:8080\"", "http:// or https://"),
            ("url = \"http://me:secret@gatus\"", "use `username`"),
            ("url = \"http://gatus/?a=1\"", "cannot have ?"),
            (
                "urls = [\"http://a\", \"https://a/\"]",
                "the same address twice",
            ),
            (
                "urls = [\"http://a/b\", \"http://A:80/b/\"]",
                "the same address twice",
            ),
            ("urls = [\"http://a\"]\ncopies = \"dns\"", "needs one `url`"),
            (&*format!("{url}every = \"1s\""), "\"10s\""),
            (&*format!("{url}every = \"é\""), "\"10s\""),
            (&*format!("{url}username = \"a\""), "or neither"),
            (
                &*format!("{url}username = \"a\"\npassword = {{ env = \"X\" }}"),
                "allow_http",
            ),
            (
                "urls = [\"https://a\", \"HTTP://b\"]\nusername = \"a\"\n\
                 password = { env = \"X\" }",
                "allow_http",
            ),
            (
                &*format!("{url}open = \"javascript:alert(1)\""),
                "http:// or https://",
            ),
            (&*format!("{url}place = \" \""), "is empty"),
        ] {
            let error = read("gatus", bad).err().unwrap();
            assert!(error.contains(expected), "{bad}: {error}");
        }
        assert!(read("diun", url).err().unwrap().contains("only for kind"));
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
        let ntfy = |more: &str| {
            format!("{open}[[destinations]]\nname = \"a\"\n[destinations.ntfy]\n{more}\n")
        };
        let gotify = |more: &str| {
            format!("{open}[[destinations]]\nname = \"a\"\n[destinations.gotify]\n{more}\n")
        };
        let place = |more: &str| format!("{open}[[places]]\nname = \"a\"\n{more}\n");
        let email = |more: &str| {
            format!(
                "{open}[[destinations]]\nname = \"a\"\n[destinations.email]\n\
                 from = \"alerts@example.com\"\n{more}\n"
            )
        };
        let to = "to = [\"ops@example.com\"]\n";
        let smtp = |more: &str| email(&format!("{to}smtp = {{ host = \"a.example\", {more} }}"));
        let cases = [
            (&email("to = [\"nobody\"]") as &str, "to"),
            (&email("to = []\nsmtp = { host = \"a\" }"), "from 1 to 50"),
            (
                &email("bcc = [\"ops@example.com\"]\nresend = { api_key = { env = \"X\" } }"),
                "address in `to`",
            ),
            (
                &email(&format!(
                    "{to}smtp = {{ host = \"a\" }}\nnatures.task.to = []"
                )),
                "for task there are 0",
            ),
            (
                &email(&format!(
                    "{to}smtp = {{ host = \"a\" }}\nnatures.other.to = []"
                )),
                "unknown variant",
            ),
            (&email(to), "exactly one of `smtp`"),
            (&smtp("username = \"a\""), "or neither"),
            (
                &smtp("security = \"none\", username = \"a\", password = { env = \"X\" }"),
                "in the clear",
            ),
            ("[web]\n", "needs either"),
            (
                "[web]\nno_password = true\npassword = { env = \"X\" }\n",
                "needs either",
            ),
            (&format!("{open}typo = 1\n"), "unknown field"),
            (
                &format!("{open}user_header = \"Remote User\"\n"),
                "is not a header",
            ),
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
                    "{open}[[sources]]\nname = \"a\"\nkind = \"diun\"\ntoken = {{ env = \"X\" }}\n\
                     metrics_url = \"http://a\"\n"
                ),
                "only a \"crowdsec\" has",
            ),
            (
                &format!(
                    "{open}[[sources]]\nname = \"a\"\nkind = \"crowdsec\"\ntoken = {{ env = \"X\" }}\n\
                     metrics_url = \"crowdsec:6060\"\n"
                ),
                "has to start with http://",
            ),
            (
                &format!(
                    "{open}[[sources]]\nname = \"a\"\nkind = \"jobs\"\ntoken = {{ env = \"X\" }}\n\
                     \n"
                ),
                "needs at least one",
            ),
            (
                &format!(
                    "{open}[[sources]]\nname = \"a\"\nkind = \"diun\"\ntoken = {{ env = \"X\" }}\n\
                     jobs = [{{ name = \"b\", max_silence = \"1h\" }}]\n"
                ),
                "only for kind = \"jobs\"",
            ),
            (
                &format!(
                    "{open}[[sources]]\nname = \"a\"\nkind = \"jobs\"\ntoken = {{ env = \"X\" }}\n\
                     jobs = [{{ name = \"b\", max_silence = \"1h\" }}]\nstale_after_hours = 9\n"
                ),
                "would close",
            ),
            (
                &format!(
                    "{open}[[sources]]\nname = \"a\"\nkind = \"jobs\"\ntoken = {{ env = \"X\" }}\n\
                     jobs = [{{ name = \"b\", max_silence = \"1 h\" }}]\n"
                ),
                "is not a time",
            ),
            (
                &format!(
                    "{open}[[sources]]\nname = \"a\"\nkind = \"jobs\"\ntoken = {{ env = \"X\" }}\n\
                     jobs = [{{ name = \"b\", max_silence = \"0h\" }}]\n"
                ),
                "is not a time",
            ),
            (
                &format!(
                    "{open}[[sources]]\nname = \"a\"\nkind = \"jobs\"\ntoken = {{ env = \"X\" }}\n\
                     jobs = [{{ name = \"b\", max_silence = \"1h\", server = \"localhost\" }}]\n"
                ),
                "only one server",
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
                &telegram("group_template = \"{{ summary }}\""),
                "no variable called",
            ),
            (
                &format!(
                    "{open}[[destinations]]\nname = \"a\"\n[destinations.slack]\n\
                     token = {{ env = \"X\" }}\nchannel = \"a\"\ntemplates.task = \"{{{{ titel }}}}\"\n"
                ),
                "no variable called",
            ),
            (
                &format!(
                    "{open}[[destinations]]\nname = \"a\"\n[destinations.webhook]\n\
                     url = \"http://a\"\ngroup_template = \"x\"\n"
                ),
                "unknown field `group_template`",
            ),
            (
                &format!("{}[destinations.grouping]\nlist = 99\n", telegram("")),
                "`list` goes from 1 to 50",
            ),
            (
                &format!(
                    "{open}[[destinations]]\nname = \"a\"\nwebhook = {{ url = \"http://a\" }}\n\
                     [destinations.grouping]\n"
                ),
                "a webhook gets each alert",
            ),
            (
                &place("latitude = 91\nlongitude = 0\nservers = [\"a\"]"),
                "goes from -90 to 90",
            ),
            (
                &place("latitude = nan\nlongitude = 0\nservers = [\"a\"]"),
                "goes from -90 to 90",
            ),
            (
                &place("latitude = 0\nlongitude = 181\nservers = [\"a\"]"),
                "goes from -180 to 180",
            ),
            (
                &place("latitude = 0\nlongitude = 0\nservers = []"),
                "needs one at least",
            ),
            (
                &place("latitude = 0\nlongitude = 0\nservers = [\"a\", \"b\", \"a\"]"),
                "twice",
            ),
            (&ntfy("topic = \"a b\""), "from 1 to 64 letters"),
            (
                &ntfy("topic = \"a\"\ntopics.task = \"\""),
                "from 1 to 64 letters",
            ),
            (
                &ntfy("topic = \"a\"\nurl = \"ntfy.example\""),
                "https:// or http://",
            ),
            (
                &gotify("url = \"https://a.example\""),
                "missing field `token`",
            ),
            (
                &gotify("url = \"a.example\"\ntoken = { env = \"X\" }"),
                "https:// or http://",
            ),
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
    fn secrets_are_read_apart() {
        let text = |name: &str| {
            format!(
                "[web]\nno_password = true\n[[destinations]]\nname = \"a\"\n\
                 webhook = {{ url = \"http://a\", secret = {{ env = \"{name}\" }} }}\n"
            )
        };
        // Cargo sets it for the tests.
        let config = Config::parse(&text("CARGO_PKG_NAME")).unwrap();
        let config = config.read_secrets().unwrap();
        let webhook = config.settings.destinations[0].webhook.as_ref();
        let secret = webhook.unwrap().secret.as_ref().unwrap();
        assert_eq!(secret.expose(), env!("CARGO_PKG_NAME"));

        let config = Config::parse(&text("ALERTFOLD_NOT_SET")).unwrap();
        let error = config.read_secrets().unwrap_err().to_string();
        assert!(error.contains("variable ALERTFOLD_NOT_SET"), "{error}");
    }

    #[test]
    fn tls_checks_are_validated() {
        let tls = |kind: &str, checks: &str| {
            let text = format!(
                "[web]\nno_password = true\n[[sources]]\nname = \"certs\"\nkind = \"{kind}\"\n\
                 token = {{ env = \"X\" }}\n{checks}\n"
            );
            Config::parse(&text).map_err(|error| error.to_string())
        };
        let valid = tls(
            "tls",
            "[[sources.checks]]\ndomain = \"shop.example.com\"\n\
             [[sources.checks]]\ndomain = \"api.example.com\"\nport = 8443\nwarn_days = 21\n\
             provider = \"edge-probe\"",
        )
        .unwrap();
        assert_eq!(valid.settings.sources[0].checks.len(), 2);
        assert_eq!(valid.settings.sources[0].checks[0].port, 443);
        assert_eq!(valid.settings.sources[0].checks[0].warn_days, 14);
        assert_eq!(valid.settings.sources[0].checks[0].provider, "check-tls");

        // The probe dials the same name that was validated.
        let dots = tls("tls", "checks = [{ domain = \" Example.com.. \" }]").unwrap();
        assert_eq!(dots.settings.sources[0].checks[0].host(), "example.com");

        for (kind, bad, expected) in [
            (
                "diun",
                "checks = [{ domain = \"example.com\" }]",
                "only for kind = \"tls\"",
            ),
            (
                "tls",
                "checks = [{ domain = \"https://example.com\" }]",
                "bare host name",
            ),
            ("tls", "checks = [{ domain = \" \" }]", "bare host name"),
            (
                "tls",
                "checks = [{ domain = \"example.com\", port = 0 }]",
                "1..=65535",
            ),
            (
                "tls",
                "checks = [{ domain = \"example.com\", warn_days = 0 }]",
                "at least 1",
            ),
            (
                "tls",
                "checks = [{ domain = \"example.com\", provider = \"bad name\" }]",
                "whitespace",
            ),
            (
                "tls",
                "checks = [{ domain = \"example.com\", provider = \"probe:1\" }]",
                "colons",
            ),
            (
                "tls",
                "checks = [{ domain = \"*.example.com\" }]",
                "wildcard",
            ),
            (
                "tls",
                "checks = [{ domain = \"shop.example.com:8443\" }]",
                "port",
            ),
            (
                "tls",
                "checks = [{ domain = \"shop..example.com\" }]",
                "not a valid host name",
            ),
            (
                "tls",
                "checks = [{ domain = \"Example.com\" }, { domain = \"example.com.\", port = 443 }]",
                "duplicate check",
            ),
        ] {
            let error = tls(kind, bad).unwrap_err();
            assert!(error.contains(expected), "{bad}: {error}");
        }
    }
}
