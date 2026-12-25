//! Diun's webhook: a container image has a new version.

use alertfold_sdk::{Details, Event, Nature, Severity};
use serde::Deserialize;

use super::SourceError;

#[derive(Deserialize)]
struct Payload {
    #[serde(default)]
    hostname: String,
    /// "new" the first time Diun sees the image, then "update".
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
    let title = if payload.status == "new" {
        format!("New image {}", payload.image)
    } else {
        format!("{} was updated", payload.image)
    };
    let mut details = Details::new(
        format!("{}@{}", payload.image, payload.digest),
        default.unwrap_or(Nature::Update),
        Severity::Info,
        title,
    )
    .service(&payload.image)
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(details.title, "docker.io/library/nginx:latest was updated");
        assert_eq!(
            (details.nature, details.severity),
            (Nature::Update, Severity::Info)
        );
        assert_eq!(details.links.len(), 1);
    }
}
