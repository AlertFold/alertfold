//! What each tool really sends, in `fixtures`, through the whole server. All of
//! it is from the invented network of CONTRIBUTING.md.

#![allow(clippy::unwrap_used, reason = "the helpers are test code too")]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use alertfold::{app::App, config::Config, http, store::Sqlite};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use tokio::{net::TcpListener, sync::watch};

const TOKEN: &str = "fixtures-token-0123456789-0123456789";

/// Sorted by name, which is the order in which they are sent.
fn list(folder: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    paths
}

fn name(path: &Path) -> String {
    path.file_name().unwrap().to_str().unwrap().to_owned()
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// The address of a server with only this source, and what stops it.
async fn start(kind: &str) -> (String, watch::Sender<bool>) {
    // Several tests start the same kind at the same time.
    static STARTED: AtomicUsize = AtomicUsize::new(0);
    let number = STARTED.fetch_add(1, Ordering::Relaxed);
    let id = std::process::id();
    let token = std::env::temp_dir().join(format!("alertfold-{id}-{number}-{kind}"));
    fs::write(&token, TOKEN).unwrap();
    let more = if kind == "jobs" {
        "jobs = [{ name = \"backup-db-1\", max_silence = \"26h\", severity = \"critical\" }]"
    } else {
        ""
    };
    let config = Config::parse(&format!(
        "[web]\nno_password = true\n[[sources]]\nname = \"{kind}\"\nkind = \"{kind}\"\n\
         token = {{ file = '{}' }}\n{more}",
        token.display()
    ))
    .unwrap()
    .read_secrets()
    .unwrap();
    fs::remove_file(token).unwrap();
    let (stop, stopped) = watch::channel(false);
    let store = Arc::new(Sqlite::in_memory().unwrap());
    let (app, _) = App::start(config.access, config.settings, store, &stopped)
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/api/v1", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, http::router(app)).await });
    (url, stop)
}

/// As the tool does. The file of GitHub is `order-event-what.json`.
async fn send(url: &str, kind: &str, file: &Path) {
    let body = fs::read(file).unwrap();
    let request = reqwest::Client::new().post(format!("{url}/events"));
    let request = if kind == "github" {
        let mut mac = Hmac::<Sha256>::new_from_slice(TOKEN.as_bytes()).unwrap();
        mac.update(&body);
        let signature = mac.finalize().into_bytes();
        let signature: String = signature.iter().map(|b| format!("{b:02x}")).collect();
        let name = name(file);
        let event = name.trim_end_matches(".json").split('-').nth(1).unwrap();
        request
            .header("X-GitHub-Event", event)
            .header("X-Hub-Signature-256", format!("sha256={signature}"))
    } else {
        request.bearer_auth(TOKEN)
    };
    let answer = request.body(body).send().await.unwrap();
    let status = answer.status();
    let why = answer.text().await.unwrap();
    assert_eq!(status, 202, "{}: {why}", file.display());
}

/// By their id, without what depends on when this runs.
async fn incidents(url: &str) -> BTreeMap<i64, Value> {
    let mut all = BTreeMap::new();
    for open in [true, false] {
        let answer = reqwest::get(format!("{url}/incidents?open={open}")).await;
        let found: Vec<Value> = answer.unwrap().json().await.unwrap();
        for mut incident in found {
            let fields = incident.as_object_mut().unwrap();
            for field in [
                "episode",
                "recurring_since",
                "returned_as",
                "first_seen",
                "last_seen",
                "resolved_at",
            ] {
                fields.remove(field);
            }
            let id = fields.remove("id").unwrap().as_i64().unwrap();
            all.insert(id, incident);
        }
    }
    all
}

#[tokio::test]
async fn what_each_tool_sends_is_the_alert_it_should_be() {
    for folder in list(&fixtures()) {
        let kind = name(&folder);
        let (url, _stop) = start(&kind).await;
        let mut before = BTreeMap::new();
        // The alerts that each file starts, changes or ends.
        let mut told = BTreeMap::new();
        for file in list(&folder) {
            if file.ends_with("expected.json") {
                continue;
            }
            send(&url, &kind, &file).await;
            let after = incidents(&url).await;
            let changed: Vec<_> = after
                .iter()
                .filter(|(id, incident)| before.get(*id) != Some(*incident))
                .map(|(_, incident)| incident.clone())
                .collect();
            told.insert(name(&file), changed);
            before = after;
        }
        let path = folder.join("expected.json");
        if std::env::var_os("UPDATE_FIXTURES").is_some() {
            let text = serde_json::to_string_pretty(&told).unwrap();
            fs::write(&path, text + "\n").unwrap();
        }
        let expected = fs::read_to_string(&path).unwrap_or_else(|_| "{}".to_owned());
        let expected: BTreeMap<String, Vec<Value>> = serde_json::from_str(&expected).unwrap();
        for (file, told) in &told {
            assert_eq!(
                Some(told),
                expected.get(file),
                "{kind}/{file}: if this is right, run it with UPDATE_FIXTURES=1"
            );
        }
        assert_eq!(
            told.len(),
            expected.len(),
            "{kind} expects a file that is gone"
        );
    }
}

#[test]
fn every_source_has_fixtures() {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/sources");
    let mut kinds: BTreeSet<_> = list(&sources)
        .iter()
        .map(|path| name(path).trim_end_matches(".rs").to_owned())
        .collect();
    // It is where the format of Alertfold itself is read.
    kinds.remove("mod");
    kinds.insert("events".to_owned());
    let folders: BTreeSet<_> = list(&fixtures()).iter().map(|path| name(path)).collect();
    assert_eq!(folders, kinds);
}

/// Their messages are templates that people copy from the documentation, so
/// what was recorded has to be what it says.
#[test]
fn the_templates_of_the_documentation_send_the_same() {
    let docs = include_str!("../../../docs/sources.md");
    let section = |title: &str| {
        let start = docs.split_once(&format!("\n## {title} (")).unwrap().1;
        start.split("\n## ").next().unwrap()
    };
    let read = |path: &str| fs::read_to_string(fixtures().join(path)).unwrap();

    let template = section("Gatus").split_once("body: |\n").unwrap().1;
    let template = template.split_once("default-alert:").unwrap().0;
    let fields = |text: &str| -> Vec<String> {
        text.lines()
            .filter_map(|line| Some(line.trim().split_once('=')?.0.to_owned()))
            .collect()
    };
    assert_eq!(fields(template), fields(&read("gatus/2-shop-up.lines")));

    let documented: Vec<_> = section("fail2ban")
        .split("--data-urlencode \"")
        .skip(1)
        .map(|field| field.split_once('=').unwrap().0)
        .collect();
    let form = read("fail2ban/1-ssh.form");
    let sent: Vec<_> = form
        .split('&')
        .map(|field| field.split_once('=').unwrap().0)
        .collect();
    assert_eq!(documented, sent);

    // What it fills in is JSON, or goes between quotes.
    let template = section("Healthchecks").split("```").nth(1).unwrap();
    let filled = template.replace("$JSON", "{}");
    let documented: BTreeMap<String, Value> = serde_json::from_str(&filled).unwrap();
    let sent = read("healthchecks/2-report-failed.json");
    let sent: BTreeMap<String, Value> = serde_json::from_str(&sent).unwrap();
    assert!(documented.keys().eq(sent.keys()));
}

#[tokio::test]
async fn tls_accepts_both_bearer_and_hmac_signature() {
    let (url, _stop) = start("tls").await;
    let body = fs::read(fixtures().join("tls/1-expiring-14d.json")).unwrap();
    let client = reqwest::Client::new();

    // Bearer token
    let bearer = client
        .post(format!("{url}/events"))
        .bearer_auth(TOKEN)
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bearer.status(), 202);

    // HMAC-SHA256 signature using the same source token
    let mut mac = Hmac::<Sha256>::new_from_slice(TOKEN.as_bytes()).unwrap();
    mac.update(&body);
    let signature: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let signed = client
        .post(format!("{url}/events"))
        .header("X-Hub-Signature-256", format!("sha256={signature}"))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(signed.status(), 202);

    // Also in the path of this source, and not in that of another.
    for (name, status) in [("tls", 202), ("other", 401)] {
        let named = client
            .post(format!("{url}/sources/{name}/events"))
            .header("X-Hub-Signature-256", format!("sha256={signature}"))
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(named.status(), status, "{name}");
    }

    // Invalid signature is rejected
    let rejected = client
        .post(format!("{url}/events"))
        .header(
            "X-Hub-Signature-256",
            "sha256=0000000000000000000000000000000000000000000000000000000000000000",
        )
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 401);
}
