//! Diun's webhook: there is a new version of a container image, or the one of a
//! version was built again.

use alertfold_sdk::{Details, Event, Nature, Severity};
use serde::Deserialize;

use super::SourceError;

#[derive(Deserialize)]
struct Payload {
    #[serde(default)]
    hostname: String,
    /// "new" the first time Diun sees a tag, and "update" when what is behind it
    /// changes.
    status: String,
    image: String,
    #[serde(default)]
    hub_link: String,
    #[serde(default)]
    digest: String,
    #[serde(default)]
    platform: String,
}

pub fn parse(body: &[u8], default: Option<Nature>) -> Result<Vec<Event>, SourceError> {
    let payload: Payload = serde_json::from_slice(body)?;
    // A service that is pinned comes as name:tag@digest.
    let image = payload.image.split('@').next().unwrap_or_default();
    let (name, tag) = name_and_tag(image);
    let what = format!("{name} {tag}");
    let what = what.trim_end();
    let (title, summary) = if payload.status == "new" {
        (format!("{what} is available"), "")
    } else if is_one_version(tag) {
        (
            format!("{what} was rebuilt"),
            "The same version, often with security fixes. Deploy it again to get them.",
        )
    } else {
        (
            format!("{what} has changed"),
            "A newer version, or the same one with fixes.",
        )
    };
    let mut details = Details::new(
        format!("{image}@{}", payload.digest),
        default.unwrap_or(Nature::Update),
        Severity::Info,
        title,
    )
    .summary(summary)
    .service(image)
    .link("Registry", &payload.hub_link);
    for (name, value) in [
        ("digest", payload.digest),
        ("platform", payload.platform),
        ("host", payload.hostname),
    ] {
        if !value.is_empty() {
            details = details.label(name, value);
        }
    }
    Ok(vec![Event::Notice(details.clamp())])
}

/// "docker.io/library/nginx:1.30" is "nginx" and "1.30".
fn name_and_tag(image: &str) -> (&str, &str) {
    let (name, tag) = match image.rsplit_once(':') {
        // The colon of a port: registry:5000/name.
        Some((_, tag)) if tag.contains('/') => (image, ""),
        Some(both) => both,
        None => (image, ""),
    };
    let name = match name.split_once('/') {
        Some((registry, path)) if registry.contains(['.', ':']) || registry == "localhost" => path,
        _ => name,
    };
    (name.strip_prefix("library/").unwrap_or(name), tag)
}

/// Whether a tag is always the same version, such as v1.2.3 or 1.2.3-alpine, and
/// not one that moves, such as 1.2 or latest.
fn is_one_version(tag: &str) -> bool {
    let numbers = tag.strip_prefix('v').unwrap_or(tag);
    let numbers = numbers.split('-').next().unwrap_or_default();
    numbers.split('.').count() >= 3
        && numbers
            .split('.')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(status: &str, image: &str) -> Details {
        let body = serde_json::json!({"status": status, "image": image, "digest": "sha256:abc"});
        match parse(body.to_string().as_bytes(), None).unwrap().remove(0) {
            Event::Notice(details) => details,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn says_what_happened() {
        for (status, image, title) in [
            (
                "new",
                "docker.io/n8nio/n8n:3.8.2",
                "n8nio/n8n 3.8.2 is available",
            ),
            (
                "update",
                "docker.io/library/nginx:1.30.9-alpine",
                "nginx 1.30.9-alpine was rebuilt",
            ),
            (
                "update",
                "ghcr.io/a/b:v1.2.3@sha256:def",
                "a/b v1.2.3 was rebuilt",
            ),
            (
                "update",
                "docker.io/library/postgres:17",
                "postgres 17 has changed",
            ),
            (
                "update",
                "metabase/metabase:v0.66.x",
                "metabase/metabase v0.66.x has changed",
            ),
            ("update", "registry.example.com:5000/app", "app has changed"),
        ] {
            assert_eq!(told(status, image).title, title);
        }
    }

    #[test]
    fn a_pinned_image_is_the_same_one() {
        let pinned = told("update", "nginx:1.30.9@sha256:def");
        assert_eq!(pinned.key, told("update", "nginx:1.30.9").key);
        assert_eq!(pinned.service.as_deref(), Some("nginx:1.30.9"));
    }

    #[test]
    fn reads_an_update() {
        let body = br#"{"diun_version": "4.24.0", "hostname": "node-1", "status": "update",
            "provider": "swarm", "image": "docker.io/library/nginx:latest",
            "hub_link": "https://hub.docker.com/_/nginx", "digest": "sha256:abc",
            "platform": "linux/amd64", "metadata": {}}"#;
        let [Event::Notice(details)] = &parse(body, None).unwrap()[..] else {
            panic!()
        };
        assert_eq!(details.key, "docker.io/library/nginx:latest@sha256:abc");
        assert_eq!(details.title, "nginx latest has changed");
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Update, Severity::Info)
        );
        assert_eq!(details.links.len(), 1);
    }
}
