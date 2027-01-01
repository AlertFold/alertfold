//! What the log says, from the program itself: in the other tests many servers share a process.

#![cfg(unix)]
#![allow(clippy::unwrap_used, reason = "the helpers are test code too")]

use std::{
    io::{BufRead, BufReader, Lines},
    process::{Child, ChildStdout, Command, Stdio},
};

use alertfold_sdk::{Client, Event};

const SCRIPT_TOKEN: &str = "events-token-0123456789-0123456789";
const GITHUB_TOKEN: &str = "alertfold-server-0123456789-0123";

struct Server {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
    url: String,
    folder: std::path::PathBuf,
}

impl Server {
    fn start() -> Self {
        let folder = std::env::temp_dir().join(format!("alertfold-log-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let config = folder.join("alertfold.toml");
        let text = format!(
            r#"
            listen = "127.0.0.1:0"
            database = '{}'
            [web]
            no_password = true
            [[sources]]
            name = "script"
            kind = "events"
            token = {{ env = "SCRIPT_TOKEN" }}
            [[sources]]
            name = "code"
            kind = "github"
            token = {{ env = "GITHUB_TOKEN" }}
            "#,
            folder.join("alertfold.db").display()
        );
        std::fs::write(&config, text).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_alertfold"))
            .arg("--config")
            .arg(&config)
            .env("SCRIPT_TOKEN", SCRIPT_TOKEN)
            .env("GITHUB_TOKEN", GITHUB_TOKEN)
            .env("RUST_LOG", "info")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let url = loop {
            let line = lines.next().expect("it did not start").unwrap();
            if let Some((_, address)) = line.split_once("listening on ") {
                break format!("http://{address}");
            }
        };
        Self {
            child,
            lines,
            url,
            folder,
        }
    }

    /// Everything it said after it started, until it ends.
    fn stop(mut self) -> Vec<String> {
        let id = self.child.id().to_string();
        assert!(Command::new("kill").arg(id).status().unwrap().success());
        let said = self.lines.by_ref().map(Result::unwrap).collect();
        assert!(self.child.wait().unwrap().success());
        said
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

#[tokio::test]
async fn says_which_tool_has_the_wrong_address_and_counts_the_strangers() {
    let server = Server::start();
    let script = Client::new(&server.url, SCRIPT_TOKEN);
    let stranger = Client::new(&server.url, "a-token-of-nobody");
    for client in [
        // The source of another, and one that does not exist.
        script.clone().source("code").unwrap(),
        script.clone().source("scripts").unwrap(),
        // Its token, where the name should be.
        script.source(SCRIPT_TOKEN).unwrap(),
        stranger.clone(),
        stranger.source("script").unwrap(),
    ] {
        let error = client.send(&Event::resolved("a")).await.unwrap_err();
        let error = error.to_string();
        assert!(error.starts_with("Alertfold answered 401"), "{error}");
    }

    // GitHub says who it is with the signature.
    let body = r#"{"action":"created","alert":{"number":1},"repository":{"full_name":"acme/shop","default_branch":"main"}}"#;
    // printf %s "$body" | openssl dgst -sha256 -hmac alertfold-server-0123456789-0123
    let right = "sha256=1663453fe35c762b192047b10ca1d6c7b801127b36945052c11ee1c4af44c72d";
    for signature in [right, "sha256=00"] {
        let request = reqwest::Client::new()
            .post(format!("{}/api/v1/sources/codes/events", server.url))
            .header("X-Hub-Signature-256", signature)
            .body(body);
        assert_eq!(request.send().await.unwrap().status(), 401);
    }

    let said = server.stop();
    let refused: Vec<_> = said
        .iter()
        .filter(|line| line.contains("refused"))
        .collect();
    let expected = [
        r#"source="script" address="code""#,
        r#"source="script" error="there is no source with the name in the address""#,
        r#"source="script" error="there is no source with the name in the address""#,
        r#"source="code" error="there is no source with the name in the address""#,
        "requests=3",
    ];
    assert_eq!(refused.len(), expected.len(), "{said:#?}");
    for (line, expected) in refused.iter().zip(expected) {
        assert!(line.contains("WARN") && line.contains(expected), "{line}");
    }
    let said = said.join("\n");
    for token in [SCRIPT_TOKEN, GITHUB_TOKEN, "a-token-of-nobody"] {
        assert!(!said.contains(token));
    }
}
