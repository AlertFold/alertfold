//! Where incidents are told. The rest of Alertfold does not know how any
//! channel works, only what it can do.

pub mod discord;
pub mod email;
pub mod gotify;
pub mod ntfy;
pub mod slack;
pub mod telegram;
pub mod webhook;

use std::{sync::Arc, time::Duration};

use alertfold_sdk::Nature;
use async_trait::async_trait;

use crate::incident::{Group, Incident};

#[async_trait]
pub trait Channel: Send + Sync {
    /// Whether a message can be changed after it is sent. A channel that
    /// cannot gets a new message when an incident ends or changes severity,
    /// and nothing for smaller changes.
    fn can_edit(&self) -> bool;

    /// Tells an incident and returns what names the message, for `edit`.
    async fn send(&self, incident: &Incident) -> Result<String, ChannelError>;

    /// Changes a message to what the incident is now. It has to be safe to
    /// repeat.
    async fn edit(&self, message: &str, incident: &Incident) -> Result<(), ChannelError>;

    /// Tells several incidents in one message. What names it is as for `send`: the
    /// same message can go from one incident to several.
    async fn send_group(&self, group: &Group) -> Result<String, ChannelError> {
        let mut last = String::new();
        for incident in &group.incidents {
            last = self.send(incident).await?;
        }
        Ok(last)
    }

    async fn edit_group(&self, _: &str, _: &Group) -> Result<(), ChannelError> {
        Err(ChannelError::Gone)
    }

    /// Takes away a message that another one replaces.
    async fn delete(&self, _: &str) -> Result<(), ChannelError> {
        Ok(())
    }

    /// Something to fix in its configuration, although the alerts arrive.
    fn problem(&self) -> Option<String> {
        None
    }

    /// The template of its messages about a nature, if it has them.
    fn template(&self, _: Nature) -> Option<&str> {
        None
    }

    /// What `send` would tell, with another template if it has them, or what is
    /// wrong with it.
    fn preview(&self, incident: &Incident, _: Option<&str>) -> Result<String, String> {
        serde_json::to_string_pretty(incident).map_err(|error| error.to_string())
    }

    /// Sends what `preview` shows, marked as a test.
    async fn send_test(&self, incident: &Incident, _: Option<&str>) -> Result<(), ChannelError> {
        let mut incident = incident.clone();
        incident.title = format!("Test: {}", incident.title);
        self.send(&incident).await.map(|_| ())
    }
}

/// Looks like another channel and sends nothing, for the demo.
pub struct Muted(pub Arc<dyn Channel>);

#[async_trait]
impl Channel for Muted {
    fn can_edit(&self) -> bool {
        self.0.can_edit()
    }

    async fn send(&self, _: &Incident) -> Result<String, ChannelError> {
        Ok("demo".to_owned())
    }

    async fn edit(&self, _: &str, _: &Incident) -> Result<(), ChannelError> {
        Ok(())
    }

    async fn send_group(&self, _: &Group) -> Result<String, ChannelError> {
        Ok("demo".to_owned())
    }

    async fn edit_group(&self, _: &str, _: &Group) -> Result<(), ChannelError> {
        Ok(())
    }

    fn template(&self, nature: Nature) -> Option<&str> {
        self.0.template(nature)
    }

    fn preview(&self, incident: &Incident, template: Option<&str>) -> Result<String, String> {
        self.0.preview(incident, template)
    }

    async fn send_test(&self, _: &Incident, _: Option<&str>) -> Result<(), ChannelError> {
        Err(ChannelError::Failed("the demo sends nothing".to_owned()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChannelError {
    /// The channel asks for silence: nothing else is sent to it meanwhile.
    #[error("asked to wait {} s", .0.as_secs())]
    Wait(Duration),
    /// The message to edit is no longer there.
    #[error("the message no longer exists")]
    Gone,
    /// Never has a secret in it: it is logged and shown on the web.
    #[error("{0}")]
    Failed(String),
}

impl From<reqwest::Error> for ChannelError {
    fn from(error: reqwest::Error) -> Self {
        // The address may carry a secret, as Telegram's does.
        let error = error.without_url();
        let cause = std::error::Error::source(&error)
            .map(|c| format!(": {c}"))
            .unwrap_or_default();
        Self::Failed(format!("{error}{cause}"))
    }
}

/// For every request to a channel.
pub fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}
