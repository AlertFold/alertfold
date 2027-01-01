use alertfold_sdk::Details;

use crate::settings::{Route, Settings, Source};

/// The destinations of an incident, in the order of the configuration.
#[hotpath::measure]
pub fn destinations(settings: &Settings, source: &Source, details: &Details) -> Vec<String> {
    settings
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
            settings.routes.is_empty()
                || settings.routes.iter().any(|route| {
                    matches(route, source, details) && route.destinations.contains(name)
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
    use crate::settings::{Destination, SourceKind};

    #[derive(serde::Deserialize)]
    struct Routes {
        #[serde(default)]
        routes: Vec<Route>,
    }

    /// The first source is free, and the second can only reach "b".
    fn settings(routes: &str) -> Settings {
        let source = |name: &str, allowed_destinations| Source {
            name: name.to_owned(),
            kind: SourceKind::Events,
            token: "token".into(),
            nature: None,
            allowed_natures: None,
            success_notices: false,
            allowed_destinations,
            stale_after_hours: None,
            metrics_url: None,
            read: None,
            jobs: Vec::new(),
            checks: Vec::new(),
        };
        let destination = |name: &str| Destination {
            name: name.to_owned(),
            ntfy: None,
            gotify: None,
            discord: None,
            slack: None,
            telegram: None,
            webhook: None,
            email: None,
            grouping: None,
        };
        Settings {
            page: None,
            retention_days: 90,
            sources: vec![
                source("free", None),
                source("tied", Some(vec!["b".to_owned()])),
            ],
            destinations: vec![destination("a"), destination("b")],
            routes: toml::from_str::<Routes>(routes).unwrap().routes,
            places: Vec::new(),
            servers: Vec::new(),
            pages: crate::settings::Pages::default(),
            demo: false,
            per_source_only: false,
        }
    }

    fn route(routes: &str, source: usize, nature: Nature, severity: Severity) -> Vec<String> {
        let settings = settings(routes);
        destinations(
            &settings,
            &settings.sources[source],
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
