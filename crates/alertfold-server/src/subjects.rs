//! What alerts are about, written the same way whatever tool says it: that is how to
//! know that two of them talk about the same thing. It never guesses. Two names are
//! one server only if the configuration says so.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
};

use alertfold_sdk::{Details, Event, Subject, SubjectKind};

use crate::settings::Server;

/// What was said that is each of these servers: its name, another one, or a website. If a
/// server is not here, only its name was.
pub type Hosts = BTreeMap<String, BTreeSet<String>>;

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
            // As every other name, or it would change when nobody says it here anymore.
            let name = &host(&server.name)
                .ok_or_else(|| format!("{:?} is not the name of only one server", server.name))?;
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
        // A domain cannot be another name of one, and a website of the other.
        for (host, name) in &known.sites {
            if let Some(other) = known.names.get(host).filter(|other| *other != name) {
                return Err(format!(
                    "{host:?} is in `servers` for both {other:?} and {name:?}"
                ));
            }
        }
        if known.names.values().collect::<HashSet<_>>().len() < servers.len() {
            return Err("two `servers` have the same name".to_owned());
        }
        Ok(known)
    }

    /// The same event about things that others can be about too.
    #[hotpath::measure]
    pub fn read(&self, mut event: Event) -> Event {
        if let Event::Firing(details) | Event::Notice(details) = &mut event {
            details.about = self.settle(std::mem::take(&mut details.about));
        }
        event
    }

    /// Each host that may change what an alert is about: every alias and site, plus
    /// any server name with a dot (which can also be a website).
    pub fn others(&self) -> Vec<&str> {
        let names = self
            .names
            .iter()
            .filter(|(host, name)| host != name || host.contains('.'))
            .map(|(host, _)| &**host);
        let sites = self.sites.keys().map(String::as_str);
        names.chain(sites).collect()
    }

    /// All that is known of some server.
    pub fn hosts(&self) -> Vec<&str> {
        let hosts = self.names.keys().chain(self.sites.keys());
        hosts.map(String::as_str).collect()
    }

    /// Why it is about each server, to look again if they change. It has to be asked
    /// before `read`.
    #[hotpath::measure]
    pub fn hosts_of(&self, event: &Event) -> Hosts {
        match event {
            Event::Firing(details) | Event::Notice(details) => {
                fit(self.look(details.about.clone())).1
            }
            Event::Resolved { .. } => Hosts::new(),
        }
    }

    /// Each one once. What says nothing, such as "localhost", is left out.
    pub fn settle(&self, about: Vec<Subject>) -> Vec<Subject> {
        fit(self.look(about)).0
    }

    /// With the servers of now. A host that is of none stays in the one where it was.
    pub fn settle_again(&self, about: Vec<Subject>, hosts: &Hosts) -> (Vec<Subject>, Hosts) {
        let (settled, mut now) = self.look(about);
        for (server, hosts) in hosts {
            for host in hosts {
                let name = match self.server_of(host) {
                    Some(name) => name.clone(),
                    None => self.server(server.clone()),
                };
                now.entry(name).or_default().insert(host.clone());
            }
        }
        fit((settled, now))
    }

    /// The servers go apart.
    fn look(&self, about: Vec<Subject>) -> (Vec<Subject>, Hosts) {
        let mut settled = Vec::new();
        let mut hosts = Hosts::new();
        for Subject { kind, value } in about {
            let mut is_on = |server, host| {
                hosts.entry(server).or_default().insert(host);
            };
            let value = match kind {
                SubjectKind::Server => {
                    if let Some(host) = host(&value) {
                        is_on(self.server(host.clone()), host);
                    }
                    None
                }
                SubjectKind::Site => {
                    let Some(host) = site(&value) else {
                        continue;
                    };
                    // An address, or a name that is only known inside.
                    if is_address(&host) || !host.contains('.') {
                        is_on(self.server(host.clone()), host);
                        continue;
                    }
                    if let Some(server) = self.server_of(&host) {
                        is_on(server.clone(), host.clone());
                    }
                    Some(host)
                }
                SubjectKind::Image => image(&value),
                SubjectKind::Repository => repository(&value),
                SubjectKind::Address => {
                    let address = value.trim().parse::<IpAddr>().ok();
                    address.map(|ip| ip.to_canonical().to_string())
                }
                SubjectKind::Advisory => advisory(&value),
            };
            settled.extend(value.map(|value| Subject { kind, value }));
        }
        (settled, hosts)
    }

    // A host cannot be the name of one and a website of another.
    fn server_of(&self, host: &str) -> Option<&String> {
        self.names.get(host).or_else(|| self.sites.get(host))
    }

    fn server(&self, host: String) -> String {
        self.server_of(&host).cloned().unwrap_or(host)
    }
}

/// All together, in order, and as many as there may be.
fn fit((mut settled, mut hosts): (Vec<Subject>, Hosts)) -> (Vec<Subject>, Hosts) {
    let kind = SubjectKind::Server;
    settled.extend(hosts.keys().map(|name| Subject {
        kind,
        value: name.clone(),
    }));
    settled.sort();
    settled.dedup();
    // A website may have added its server.
    if settled.len() > Details::MAX_ABOUT {
        // Without its address, an attack would not be known as one.
        settled.sort_by_key(|subject| subject.kind != SubjectKind::Address);
        settled.truncate(Details::MAX_ABOUT);
        settled.sort();
        let kept = settled.iter().filter(|one| one.kind == kind);
        let kept: HashSet<_> = kept.map(|one| &one.value).collect();
        hosts.retain(|name, _| kept.contains(name));
    }
    (settled, hosts)
}

/// Whether it is the name of only one server, and not what each calls itself.
pub fn is_server(text: &str) -> bool {
    host(text).is_some()
}

/// It may say in which network it is: "fe80::1%eth0.10".
fn is_address(host: &str) -> bool {
    let address = host.split('%').next().unwrap_or_default();
    address.parse::<IpAddr>().is_ok()
}

/// The scheme of a URL, and the rest. Another URL may be in what comes after a path.
pub fn scheme(text: &str) -> Option<(&str, &str)> {
    text.split_once("://").filter(|(scheme, _)| {
        scheme.starts_with(|first: char| first.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
    })
}

/// What a machine calls itself if nobody gave it a name, or only inside of it.
fn is_itself(host: &str) -> bool {
    matches!(host, "localhost" | "localhost.localdomain") || host.ends_with(".localhost")
}

/// "edge-1" of "Edge-1:9100". None for what every machine calls itself.
fn host(text: &str) -> Option<String> {
    let text = text.trim().to_lowercase();
    let text = match scheme(&text) {
        Some((_, rest)) => {
            let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
            rest.rsplit('@').next().unwrap_or_default()
        }
        None => &*text,
    };
    // The dot at the end of a whole name.
    let address = |text: &str| text.trim_end_matches('.').parse::<IpAddr>().ok();
    // "[prod] db" is a name, and not an address with its port. One may have a zone.
    let inside = text.strip_prefix('[').and_then(|rest| rest.split_once(']'));
    let inside = inside
        .map(|(inside, _)| inside)
        .filter(|inside| is_address(inside));
    let host = if let Some(inside) = inside {
        inside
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
    (!host.is_empty() && !is_itself(host)).then(|| host.to_owned())
}

/// The domain of a URL, which may come without its scheme.
pub fn site(text: &str) -> Option<String> {
    let text = text.trim();
    if scheme(text).is_some() {
        host(text)
    } else {
        let site = text.split(['/', '?', '#']).next()?;
        // Without who signs in.
        host(site.rsplit('@').next()?)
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
    let text = text.split(['?', '#']).next().unwrap_or_default();
    let name = match (scheme(text), text.strip_prefix("git@")) {
        (Some((scheme, rest)), _) => {
            // The address of a site alone is not one.
            let (site, path) = rest.split_once('/')?;
            let path = path.trim_matches('/');
            if path.is_empty() {
                return None;
            }
            // Without who signs in, which goes before the site, nor the usual port.
            let site = site.rsplit('@').next().unwrap_or_default();
            let port = match scheme {
                "ssh" | "git+ssh" => ":22",
                "https" => ":443",
                "http" => ":80",
                _ => "",
            };
            format!("{}/{path}", site.strip_suffix(port).unwrap_or(site))
        }
        (None, Some(rest)) => {
            let (site, path) = rest.split_once(':').or_else(|| rest.split_once('/'))?;
            let path = path.trim_matches('/');
            if path.is_empty() {
                return None;
            }
            format!("{site}/{path}")
        }
        (None, None) => text.to_owned(),
    };
    let name = match name.strip_prefix("github.com/") {
        // It may be the address of a folder of it.
        Some(path) => {
            let mut parts = path.split('/').filter(|part| !part.is_empty());
            // Who owns it is not enough: they may have many.
            let (owner, name) = (parts.next()?, parts.next()?);
            if name == ".git" {
                return None;
            }
            format!("{owner}/{name}")
        }
        None => name,
    };
    let name = name.trim_end_matches('/');
    let name = name.strip_suffix(".git").unwrap_or(name);
    let name = name.trim_end_matches('/');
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
            (Machine, "[fe80::1%eth0]:9100", "server fe80::1%eth0"),
            (
                Site,
                "http://[fe80::1%eth0.10]:8080",
                "server fe80::1%eth0.10",
            ),
            (Machine, "[prod] db", "server [prod] db"),
            (Machine, "https://127.0.0.1.:8080", ""),
            (Machine, "10.20.0.9.", "server 10.20.0.9"),
            (Machine, "[prod] web:9100", "server [prod] web"),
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
            (
                Site,
                "wiki.example.com/login?next=https://other.example.com",
                "site wiki.example.com",
            ),
            (
                Repository,
                "git.example.com/acme/shop/https://other.example.com",
                "repository git.example.com/acme/shop/https://other.example.com",
            ),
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
            (Machine, "localhost.localdomain"),
            (Site, "http://shop.localhost:8080"),
            (Machine, "127.0.0.1:9100"),
            (Machine, "0.0.0.0"),
            (Site, "https://"),
            (Image, "sha256:abc"),
            (Address, "198.51.100.0/24"),
            (Address, "somebody"),
            (Site, "user:pass@localhost/health"),
        ] {
            assert_eq!(settled(kind, value), "", "{value}");
        }
    }

    #[test]
    fn an_attack_keeps_its_address_among_many_servers() {
        let servers = (0..Details::MAX_ABOUT).map(|n| (Machine, format!("app-{n}")));
        let about = servers.chain([(Address, "198.51.100.23".to_owned())]);
        let about = about.map(|(kind, value)| Subject { kind, value }).collect();
        let about = Known::default().settle(about);
        assert_eq!(about.len(), Details::MAX_ABOUT);
        assert_eq!(about.last().unwrap().kind, Address);
        assert!(about.is_sorted());
    }

    #[test]
    fn a_server_without_a_place_has_no_hosts() {
        let known = Known::new(&[server("web-1", &[], &["shop.example.com"])]).unwrap();
        for (others, expected) in [(99, true), (100, false)] {
            let others = (0..others).map(|n| (Machine, format!("app-{n:03}")));
            let about = others.chain([(Site, "shop.example.com".to_owned())]);
            let about = about.map(|(kind, value)| Subject { kind, value }).collect();
            let (about, hosts) = fit(known.look(about));
            assert_eq!(about.len(), Details::MAX_ABOUT);
            assert_eq!(hosts.contains_key("web-1"), expected);
        }
    }

    #[test]
    fn a_website_is_told_without_who_signs_in() {
        for text in [
            "user:pass@shop.example.com/health",
            "https://user:pass@shop.example.com/health",
            "shop.example.com/@mira",
        ] {
            let expected = "server edge-1, site shop.example.com";
            assert_eq!(settled(Site, text), expected, "{text}");
        }
    }

    #[test]
    fn a_repository_is_the_same_however_it_is_cloned() {
        for text in [
            "ssh://git@github.com/acme/shop.git",
            "ssh://git@github.com:22/acme/shop.git",
            "git@github.com:/acme/shop.git",
            "https://github.com:443/acme/shop/",
            "https://user:token@github.com/acme/shop",
            "https://github.com/acme/shop.git?ref=main",
            "https://github.com/acme/shop#readme",
        ] {
            assert_eq!(settled(Repository, text), "repository acme/shop", "{text}");
        }
        for (text, expected) in [
            (
                "ssh://git@git.example.com:22/acme/shop.git",
                "repository git.example.com/acme/shop",
            ),
            (
                "ssh://git@git.example.com:2222/acme/shop.git",
                "repository git.example.com:2222/acme/shop",
            ),
            (
                "git@git.example.com:/acme/shop.git",
                "repository git.example.com/acme/shop",
            ),
            ("git@github.com:", ""),
            ("https://github.com", ""),
            ("https://github.com/acme", ""),
            ("https://github.com/acme/", ""),
            ("https://github.com/acme/.git", ""),
            ("git@github.com:acme", ""),
            ("https://github.com//acme//shop.git", "repository acme/shop"),
            ("https://git.example.com/", ""),
            (
                "https://git.example.com/acme/.git",
                "repository git.example.com/acme",
            ),
        ] {
            assert_eq!(settled(Repository, text), expected, "{text}");
        }
    }

    #[test]
    fn the_name_of_a_server_is_written_as_the_others() {
        let known = Known::new(&[server("Edge-1", &["10.20.0.11"], &[])]).unwrap();
        for value in ["edge-1", "EDGE-1", "10.20.0.11"] {
            let (kind, value) = (Machine, value.to_owned());
            assert_eq!(
                known.settle(vec![Subject { kind, value }])[0].value,
                "edge-1"
            );
        }
    }

    #[test]
    fn there_are_never_more_than_an_alert_may_have() {
        let sites: Vec<_> = (0..100).map(|n| format!("s{n}.example.com")).collect();
        let servers: Vec<_> = sites
            .iter()
            .enumerate()
            .map(|(n, site)| server(&format!("app-{n}"), &[], &[site]))
            .collect();
        let known = Known::new(&servers).unwrap();
        let about = sites.into_iter().map(|value| Subject { kind: Site, value });
        let once = known.settle(about.collect());
        assert_eq!(once.len(), Details::MAX_ABOUT);
        assert_eq!(known.settle(once.clone()), once);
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
            (
                vec![
                    server("a", &["x.example.com"], &[]),
                    server("b", &[], &["x.example.com"]),
                ],
                "both \"a\" and \"b\"",
            ),
            (vec![server("a", &["localhost"], &[])], "only one server"),
            (vec![server("", &[], &[])], "only one server"),
            (
                vec![server("a", &[], &[]), server("A", &[], &[])],
                "same name",
            ),
        ] {
            let error = Known::new(&servers).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }
}
