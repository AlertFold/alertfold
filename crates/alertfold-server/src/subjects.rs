//! What alerts are about, written the same way whatever tool says it: that is how to
//! know that two of them talk about the same thing. It never guesses. Two names are
//! one server only if the configuration says so.

use std::{collections::HashMap, net::IpAddr};

use alertfold_sdk::{Event, Subject, SubjectKind};

use crate::settings::Server;

/// Which server each name, address and website is.
#[derive(Debug, Clone, Default)]
pub struct Known {
    names: HashMap<String, String>,
    sites: HashMap<String, String>,
}

impl Known {
    pub fn new(servers: &[Server]) -> Result<Self, String> {
        let mut known = Self::default();
        for server in servers {
            let name = server.name.trim();
            let own = std::iter::once(&server.name).chain(&server.aliases);
            for (texts, all, what) in [
                (own.collect::<Vec<_>>(), &mut known.names, "name or address"),
                (server.sites.iter().collect(), &mut known.sites, "domain"),
            ] {
                for text in texts {
                    let host = host(text).ok_or_else(|| {
                        format!("server {name:?}: {text:?} is not the {what} of only one server")
                    })?;
                    let before = all.insert(host, name.to_owned());
                    if let Some(other) = before.filter(|other| other != name) {
                        return Err(format!(
                            "{text:?} is in `servers` for both {other:?} and {name:?}"
                        ));
                    }
                }
            }
        }
        if known
            .names
            .values()
            .collect::<std::collections::HashSet<_>>()
            .len()
            < servers.len()
        {
            return Err("two `servers` have the same name".to_owned());
        }
        Ok(known)
    }

    /// The same event about things that others can be about too.
    pub fn read(&self, mut event: Event) -> Event {
        if let Event::Firing(details) | Event::Notice(details) = &mut event {
            details.about = self.settle(std::mem::take(&mut details.about));
        }
        event
    }

    /// Each one once. What says nothing, such as "localhost", is left out.
    pub fn settle(&self, about: Vec<Subject>) -> Vec<Subject> {
        let mut settled = Vec::new();
        for Subject { kind, value } in about {
            let mut add = |kind, value: Option<String>| {
                settled.extend(value.map(|value| Subject { kind, value }));
            };
            match kind {
                SubjectKind::Server => add(kind, host(&value).map(|host| self.server(host))),
                SubjectKind::Site => {
                    let Some(host) = site(&value) else {
                        continue;
                    };
                    // An address, or a name that is only known inside.
                    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
                        add(SubjectKind::Server, Some(self.server(host)));
                        continue;
                    }
                    let server = self.sites.get(&host).or_else(|| self.names.get(&host));
                    add(SubjectKind::Server, server.cloned());
                    add(kind, Some(host));
                }
                SubjectKind::Image => add(kind, image(&value)),
                SubjectKind::Repository => add(kind, repository(&value)),
                SubjectKind::Address => {
                    let address = value.trim().parse::<IpAddr>().ok();
                    add(kind, address.map(|ip| ip.to_canonical().to_string()));
                }
                SubjectKind::Advisory => add(kind, advisory(&value)),
            }
        }
        settled.sort();
        settled.dedup();
        settled
    }

    fn server(&self, host: String) -> String {
        let known = self.names.get(&host).or_else(|| self.sites.get(&host));
        known.cloned().unwrap_or(host)
    }
}

/// "edge-1" of "Edge-1:9100". None for what every machine calls itself.
fn host(text: &str) -> Option<String> {
    let text = text.trim().to_lowercase();
    let text = match text.split_once("://") {
        Some((_, rest)) => {
            let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
            rest.rsplit('@').next().unwrap_or_default()
        }
        None => &*text,
    };
    let address = |text: &str| text.parse::<IpAddr>().ok();
    let host = if let Some(rest) = text.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else if address(text).is_some() {
        text
    } else {
        match text.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
            _ => text,
        }
    };
    if let Some(ip) = address(host) {
        let ip = ip.to_canonical();
        return (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string());
    }
    let host = host.trim_end_matches('.');
    (!host.is_empty() && host != "localhost").then(|| host.to_owned())
}

/// The domain of a URL, which may come without its scheme.
fn site(text: &str) -> Option<String> {
    let text = text.trim();
    if text.contains("://") {
        host(text)
    } else {
        host(text.split(['/', '?', '#']).next()?)
    }
}

/// "nginx" of "docker.io/library/nginx:1.30@sha256:...". The registry stays if it is
/// another one, because the same name may be another image there.
fn image(text: &str) -> Option<String> {
    let text = text.trim().to_lowercase();
    let name = text.split('@').next().unwrap_or_default();
    let name = match name.rsplit_once(':') {
        // What is after the colon of a port has a slash.
        Some((name, tag)) if !tag.contains('/') => name,
        _ => name,
    };
    let name = ["docker.io/", "index.docker.io/", "registry-1.docker.io/"]
        .iter()
        .find_map(|hub| name.strip_prefix(hub))
        .unwrap_or(name);
    let name = name.strip_prefix("library/").unwrap_or(name);
    // An image without a name goes by its digest.
    (!name.is_empty() && name != "sha256").then(|| name.to_owned())
}

/// "acme/shop" of "https://github.com/acme/shop.git". The site stays if it is another
/// one.
fn repository(text: &str) -> Option<String> {
    let text = text.trim().to_lowercase();
    let name = match (text.split_once("://"), text.strip_prefix("git@")) {
        (Some((_, rest)), _) => rest.to_owned(),
        (None, Some(rest)) => rest.replacen(':', "/", 1),
        (None, None) => text,
    };
    let name = match name.strip_prefix("github.com/") {
        // It may be the address of a folder of it.
        Some(path) => path.splitn(3, '/').take(2).collect::<Vec<_>>().join("/"),
        None => name,
    };
    let name = name.trim_end_matches('/');
    let name = name.strip_suffix(".git").unwrap_or(name);
    (!name.is_empty()).then(|| name.to_owned())
}

/// As each database writes them: "CVE-2099-1" and "GHSA-abcd-efgh-jkmp".
fn advisory(text: &str) -> Option<String> {
    let text = text.trim().to_uppercase();
    match text.strip_prefix("GHSA-") {
        Some(rest) => Some(format!("GHSA-{}", rest.to_lowercase())),
        None => (!text.is_empty()).then_some(text),
    }
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::SubjectKind::{
        Address, Advisory, Image, Repository, Server as Machine, Site,
    };

    use super::*;

    fn server(name: &str, aliases: &[&str], sites: &[&str]) -> Server {
        let own = |texts: &[&str]| texts.iter().map(|&text| text.to_owned()).collect();
        Server {
            name: name.to_owned(),
            aliases: own(aliases),
            sites: own(sites),
        }
    }

    fn known() -> Known {
        let edge = server(
            "edge-1",
            &["edge-1.example.com", "10.20.0.11"],
            &["shop.example.com"],
        );
        Known::new(&[edge, server("db-1", &[], &[])]).unwrap()
    }

    /// "server edge-1, site shop.example.com".
    fn settled(kind: SubjectKind, value: &str) -> String {
        let value = value.to_owned();
        let settled = known().settle(vec![Subject { kind, value }]);
        let texts = settled.iter().map(|s| format!("{} {}", s.kind, s.value));
        texts.collect::<Vec<_>>().join(", ")
    }

    #[test]
    fn each_tool_writes_the_same_thing_its_own_way() {
        for (kind, value, expected) in [
            (Machine, "Edge-1", "server edge-1"),
            (Machine, "edge-1.example.com:9100", "server edge-1"),
            (Machine, "10.20.0.11:9100", "server edge-1"),
            (Machine, "::ffff:10.20.0.11", "server edge-1"),
            (Machine, "shop.example.com", "server edge-1"),
            (Machine, "[2001:db8::1]:9100", "server 2001:db8::1"),
            (Machine, "2001:db8::1", "server 2001:db8::1"),
            (Machine, "My NAS", "server my nas"),
            (
                Site,
                "https://Shop.example.com:443/pay?a=b",
                "server edge-1, site shop.example.com",
            ),
            (Site, "wiki.example.com/home", "site wiki.example.com"),
            (
                Site,
                "https://user:pass@wiki.example.com",
                "site wiki.example.com",
            ),
            (Site, "tcp://db-1:5432", "server db-1"),
            (Site, "http://10.20.0.11/health", "server edge-1"),
            (Image, "docker.io/library/nginx:1.30", "image nginx"),
            (Image, "nginx@sha256:abc", "image nginx"),
            (Image, "localhost:5000/shop", "image localhost:5000/shop"),
            (
                Image,
                "registry.example.com/Acme/shop:2.4.1",
                "image registry.example.com/acme/shop",
            ),
            (
                Repository,
                "https://github.com/Acme/shop/tree/main",
                "repository acme/shop",
            ),
            (
                Repository,
                "git@github.com:acme/shop.git",
                "repository acme/shop",
            ),
            (
                Repository,
                "https://git.example.com/acme/shop",
                "repository git.example.com/acme/shop",
            ),
            (Address, " 198.51.100.23 ", "address 198.51.100.23"),
            (Advisory, "cve-2099-1", "advisory CVE-2099-1"),
            (
                Advisory,
                "ghsa-ABCD-efgh-jkmp",
                "advisory GHSA-abcd-efgh-jkmp",
            ),
        ] {
            assert_eq!(settled(kind, value), expected, "{value}");
        }
    }

    #[test]
    fn what_looks_alike_is_not_the_same() {
        assert_eq!(settled(Machine, "db-10"), "server db-10");
        assert_eq!(
            settled(Machine, "db-1.example.com"),
            "server db-1.example.com"
        );
        assert_eq!(
            settled(Image, "ghcr.io/library/nginx"),
            "image ghcr.io/library/nginx"
        );
    }

    #[test]
    fn what_says_nothing_is_left_out() {
        for (kind, value) in [
            (Machine, "localhost:9090"),
            (Machine, "127.0.0.1:9100"),
            (Machine, "0.0.0.0"),
            (Site, "https://"),
            (Image, "sha256:abc"),
            (Address, "198.51.100.0/24"),
            (Address, "somebody"),
        ] {
            assert_eq!(settled(kind, value), "", "{value}");
        }
    }

    #[test]
    fn settling_twice_changes_nothing() {
        let known = known();
        let about = [(Machine, "10.20.0.11"), (Site, "shop.example.com")];
        let about = about.map(|(kind, value)| Subject {
            kind,
            value: value.to_owned(),
        });
        let once = known.settle(about.to_vec());
        assert_eq!(known.settle(once.clone()), once);
    }

    #[test]
    fn mistakes_are_refused() {
        for (servers, expected) in [
            (
                vec![server("a", &["b"], &[]), server("b", &[], &[])],
                "both \"a\" and \"b\"",
            ),
            (
                vec![
                    server("a", &[], &["x.example.com"]),
                    server("b", &[], &["x.example.com"]),
                ],
                "both",
            ),
            (vec![server("a", &["localhost"], &[])], "only one server"),
            (vec![server("", &[], &[])], "only one server"),
            (
                vec![server("a", &[], &[]), server("a", &[], &[])],
                "same name",
            ),
        ] {
            let error = Known::new(&servers).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }
}
