use alertfold_sdk::Details;

use crate::config::{Config, Route, Source};

/// The destinations of an incident, in the order of the configuration.
pub fn destinations(config: &Config, source: &Source, details: &Details) -> Vec<String> {
    config
        .destinations
        .iter()
        .map(|destination| &destination.name)
        .filter(|name| {
            source
                .allowed_destinations
                .as_ref()
                .is_none_or(|allowed| allowed.contains(name))
        })
        .filter(|name| {
            config.routes.is_empty()
                || config.routes.iter().any(|route| {
                    route.destinations.contains(name) && matches(route, source, details)
                })
        })
        .cloned()
        .collect()
}

fn matches(route: &Route, source: &Source, details: &Details) -> bool {
    details.severity >= route.min_severity
        && route
            .natures
            .as_ref()
            .is_none_or(|natures| natures.contains(&details.nature))
        && route
            .sources
            .as_ref()
            .is_none_or(|sources| sources.contains(&source.name))
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::{Nature, Severity};

    use super::*;

    const BASE: &str = r#"
        [web]
        no_password = true
        [[sources]]
        name = "free"
        kind = "events"
        token = { env = "X" }
        [[sources]]
        name = "tied"
        kind = "events"
        token = { env = "X" }
        allowed_destinations = ["b"]
        [[destinations]]
        name = "a"
        webhook = { url = "http://a" }
        [[destinations]]
        name = "b"
        webhook = { url = "http://b" }
    "#;

    fn route(routes: &str, source: usize, nature: Nature, severity: Severity) -> Vec<String> {
        let config = Config::parse(&format!("{BASE}{routes}")).unwrap();
        destinations(
            &config,
            &config.sources[source],
            &Details::new("k", nature, severity, "t"),
        )
    }

    #[test]
    fn without_routes_everything_goes_everywhere() {
        assert_eq!(route("", 0, Nature::Task, Severity::Info), ["a", "b"]);
    }

    #[test]
    fn a_source_only_reaches_what_it_may() {
        assert_eq!(route("", 1, Nature::Task, Severity::Info), ["b"]);
        let to_a = "[[routes]]\ndestinations = [\"a\"]\n";
        assert!(route(to_a, 1, Nature::Task, Severity::Info).is_empty());
    }

    #[test]
    fn every_route_that_matches_counts() {
        let routes = r#"
            [[routes]]
            natures = ["outage"]
            destinations = ["a"]
            [[routes]]
            min_severity = "critical"
            sources = ["free"]
            destinations = ["a", "b"]
        "#;
        assert_eq!(route(routes, 0, Nature::Outage, Severity::Warning), ["a"]);
        assert_eq!(
            route(routes, 0, Nature::Outage, Severity::Critical),
            ["a", "b"]
        );
        assert!(route(routes, 0, Nature::Task, Severity::Warning).is_empty());
    }
}
