use std::{fmt, time::Duration};

use crate::Event;

/// Sends events to one Alertfold server, as one source.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    url: String,
    token: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("could not reach Alertfold")]
    Transport(#[from] reqwest::Error),
    /// Sending the same events again would get the same answer, unless the
    /// status is 5xx.
    #[error("Alertfold answered {status}: {message}")]
    Rejected { status: u16, message: String },
}

impl Client {
    /// `base_url` is where the server is, without `/api`.
    pub fn new(base_url: &str, token: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::new(),
            url: format!("{}/api/v1/events", base_url.trim_end_matches('/')),
            token: token.into(),
        }
    }

    /// For one of several programs that report the same problems with the same keys. What
    /// some of them reported is over once all of them say so, so each one needs a name of
    /// its own that stays the same, such as that of its server.
    pub fn copy(mut self, name: &str) -> Self {
        let address = self.url.split('?').next().unwrap_or_default();
        let mut url = format!("{address}?copy=");
        for byte in name.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                url.push(byte.into());
            } else {
                url.push_str(&format!("%{byte:02X}"));
            }
        }
        self.url = url;
        self
    }

    pub async fn send(&self, event: &Event) -> Result<(), ClientError> {
        self.send_all(std::slice::from_ref(event)).await
    }

    /// All of them are accepted, or none.
    pub async fn send_all(&self, events: &[Event]) -> Result<(), ClientError> {
        let response = self
            .http
            .post(&self.url)
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(15))
            .json(events)
            .send()
            .await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let message = response.text().await.unwrap_or_default();
        Err(ClientError::Rejected {
            status: status.as_u16(),
            message,
        })
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path, query_param},
    };

    use super::*;

    #[tokio::test]
    async fn sends_with_the_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/events"))
            .and(header("authorization", "Bearer secret"))
            .and(body_json(
                serde_json::json!([{"status": "resolved", "key": "db"}]),
            ))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
        let client = Client::new(&format!("{}/", server.uri()), "secret");
        client.send(&Event::resolved("db")).await.unwrap();
        assert!(!format!("{client:?}").contains("secret"));
    }

    #[tokio::test]
    async fn says_which_copy_it_is() {
        let server = MockServer::start().await;
        Mock::given(path("/api/v1/events"))
            .and(query_param("copy", "app 1&2/ñ"))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
        let client = Client::new(&server.uri(), "t").copy("other");
        let client = client.copy("app 1&2/ñ");
        client.send(&Event::resolved("db")).await.unwrap();
    }

    #[tokio::test]
    async fn says_why_it_was_rejected() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(422).set_body_string("key is empty"))
            .mount(&server)
            .await;
        let error = Client::new(&server.uri(), "t")
            .send(&Event::resolved(""))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "Alertfold answered 422: key is empty");
    }
}
