use std::{fmt, time::Duration};

use reqwest::StatusCode;

use crate::{Event, Invalid};

/// With the waits, half a minute: Alertfold is down for a few seconds while it is updated.
const RETRIES: u32 = 5;
const FIRST_WAIT: Duration = Duration::from_secs(1);
const MAX_WAIT: Duration = Duration::from_secs(60);

/// Sends events to one Alertfold server, as one source.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    source: Option<String>,
    copy: Option<String>,
    token: String,
    retries: u32,
    first_wait: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("could not reach Alertfold")]
    Transport(#[from] reqwest::Error),
    /// Also if the answer is not the one of Alertfold, such as that of a login page in front
    /// of it.
    #[error("Alertfold answered {status}: {message}")]
    Rejected { status: u16, message: String },
}

impl ClientError {
    /// If the same events may be accepted in a moment.
    fn may_pass(&self) -> bool {
        match self {
            // Not if the address or the token cannot even be sent.
            Self::Transport(error) => !error.is_builder(),
            // A proxy may answer 404 while there is no Alertfold behind it.
            Self::Rejected { status, .. } => matches!(status, 404 | 408 | 429 | 500..),
        }
    }
}

impl Client {
    /// `base_url` is where the server is, without `/api`.
    pub fn new(base_url: &str, token: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::new(),
            base: base_url.trim_end_matches('/').to_owned(),
            source: None,
            copy: None,
            token: token.into(),
            retries: RETRIES,
            first_wait: FIRST_WAIT,
        }
    }

    /// Sends to the path of this source, `/api/v1/sources/{name}/events`, which only accepts
    /// its own token. `name` is the one in the configuration of the server. It is needed
    /// if the server has `per_source_only = true`. Servers up to 0.0.4 do not have that path.
    pub fn source(mut self, name: &str) -> Result<Self, Invalid> {
        // As the server wants them. Any other, such as `..`, could lead to another path.
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        if name.is_empty() || !name.chars().all(plain) {
            return Err(Invalid(format!(
                "source name {name:?}: use letters, digits, - and _"
            )));
        }
        self.source = Some(name.to_owned());
        Ok(self)
    }

    /// For one of several programs that report the same problems with the same keys. What
    /// some of them reported is over once all of them say so, so each one needs a name of
    /// its own that stays the same, such as that of its server.
    pub fn copy(mut self, name: &str) -> Self {
        self.copy = Some(encode(name));
        self
    }

    /// How many times to send the same again if Alertfold cannot be reached, or cannot take it
    /// now: 5 if this is not called, and 0 for never. It waits 1 second before the first one,
    /// and twice as long before each of the next, up to a minute.
    pub fn retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    fn url(&self) -> String {
        let mut url = match &self.source {
            Some(source) => format!("{}/api/v1/sources/{source}/events", self.base),
            None => format!("{}/api/v1/events", self.base),
        };
        if let Some(copy) = &self.copy {
            url.push_str("?copy=");
            url.push_str(copy);
        }
        url
    }

    /// See [`send_all`](Self::send_all).
    pub async fn send(&self, event: &Event) -> Result<(), ClientError> {
        self.send_all(std::slice::from_ref(event)).await
    }

    /// All of them are accepted, or none.
    ///
    /// With its [`retries`](Self::retries) it can take half a minute to fail, and two minutes if
    /// nothing answers. Alertfold may get the same events twice, which does not tell anybody
    /// twice, unless they have both the start and the end of a problem: that one would start
    /// again. Send its end on its own, and only once this is done: if the start arrives later,
    /// the alert stays open.
    pub async fn send_all(&self, events: &[Event]) -> Result<(), ClientError> {
        let mut wait = self.first_wait;
        for _ in 0..self.retries {
            match self.send_once(events).await {
                Err(error) if error.may_pass() => tokio::time::sleep(wait).await,
                done => return done,
            }
            wait = (wait * 2).min(MAX_WAIT);
        }
        self.send_once(events).await
    }

    async fn send_once(&self, events: &[Event]) -> Result<(), ClientError> {
        let response = self
            .http
            .post(self.url())
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(15))
            .json(events)
            .send()
            .await?;
        let status = response.status();
        if status == StatusCode::ACCEPTED {
            return Ok(());
        }
        // After a redirect to a login page, its 200 would pass for an alert that was stored.
        let message = if status.is_success() {
            "this is not its usual answer, is there a login page in front of it?".to_owned()
        } else {
            response.text().await.unwrap_or_default()
        };
        Err(ClientError::Rejected {
            status: status.as_u16(),
            message,
        })
    }
}

/// Percent-encoded, for the query.
fn encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte.into());
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("url", &self.url())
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
    async fn sends_to_the_path_of_its_source() {
        let server = MockServer::start().await;
        Mock::given(path("/api/v1/sources/night_jobs-2/events"))
            .and(query_param("copy", "app 1"))
            .respond_with(ResponseTemplate::new(202))
            .expect(2)
            .mount(&server)
            .await;
        let client = Client::new(&server.uri(), "t");
        // In any order.
        for client in [
            client.clone().source("night_jobs-2").unwrap().copy("app 1"),
            client.copy("app 1").source("night_jobs-2").unwrap(),
        ] {
            client.send(&Event::resolved("db")).await.unwrap();
        }
    }

    #[test]
    fn a_source_has_a_name_that_the_server_takes() {
        for name in ["", "..", "a/b", "night jobs", "a?copy=b", "ñ"] {
            let client = Client::new("https://alerts.example.com", "t");
            assert!(client.source(name).is_err(), "{name:?}");
        }
    }

    /// Answers `status` the first `times`, and then as Alertfold does.
    async fn recovers_after(status: u16, times: u64) -> (MockServer, Client) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(status))
            .up_to_n_times(times)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_json(
                serde_json::json!([{"status": "resolved", "key": "db"}]),
            ))
            .respond_with(ResponseTemplate::new(202))
            .mount(&server)
            .await;
        let mut client = Client::new(&server.uri(), "t");
        client.first_wait = Duration::from_millis(1);
        (server, client)
    }

    async fn requests(server: &MockServer) -> usize {
        server.received_requests().await.unwrap().len()
    }

    #[tokio::test]
    async fn sends_again_what_may_pass() {
        for status in [404, 408, 429, 500, 502, 503] {
            let (server, client) = recovers_after(status, 5).await;
            client.send(&Event::resolved("db")).await.unwrap();
            assert_eq!(requests(&server).await, 6, "{status}");
        }
    }

    #[tokio::test]
    async fn gives_up_with_the_last_answer() {
        for (retries, sent) in [(0, 1), (2, 3)] {
            let (server, client) = recovers_after(503, 10).await;
            let client = client.retries(retries);
            let error = client.send(&Event::resolved("db")).await.unwrap_err();
            assert!(matches!(error, ClientError::Rejected { status: 503, .. }));
            assert_eq!(requests(&server).await, sent);
        }
    }

    #[tokio::test]
    async fn does_not_send_again_what_is_refused() {
        for status in [400, 401, 403, 413, 422] {
            let (server, client) = recovers_after(status, 1).await;
            client.send(&Event::resolved("db")).await.unwrap_err();
            assert_eq!(requests(&server).await, 1, "{status}");
        }
    }

    #[tokio::test]
    async fn sends_again_if_nobody_listened() {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = free.local_addr().unwrap();
        drop(free);
        let mut client = Client::new(&format!("http://{address}"), "t");
        client.first_wait = Duration::from_millis(100);
        let event = Event::resolved("db");
        let late = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let listener = std::net::TcpListener::bind(address).unwrap();
            let server = MockServer::builder().listener(listener).start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(202))
                .mount(&server)
                .await;
            server
        };
        let (sent, _server) = tokio::join!(client.send(&event), late);
        sent.unwrap();
    }

    #[tokio::test]
    async fn does_not_send_again_what_cannot_be_sent() {
        let client = Client::new("no address", "t");
        let event = Event::resolved("db");
        let sent = client.send(&event);
        // Less than the first wait.
        let sent = tokio::time::timeout(Duration::from_millis(900), sent).await;
        assert!(matches!(sent, Ok(Err(ClientError::Transport(_)))));
    }

    #[tokio::test]
    async fn a_login_page_is_not_a_yes() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/login"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/login"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<html>"))
            .expect(1)
            .mount(&server)
            .await;
        let error = Client::new(&server.uri(), "t")
            .send(&Event::resolved("db"))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("login page"), "{error}");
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
