//! From what a source posts to what a channel receives.

#![allow(clippy::unwrap_used, reason = "the helpers are test code too")]

use std::{net::SocketAddr, sync::Arc, time::Duration};

use alertfold::{
    app::{self, App},
    channels::telegram::onboarding,
    config::Config,
    http,
    store::{Sqlite, Store},
};
use alertfold_sdk::{Client, Details, Event, Nature, Severity};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::watch};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_partial_json, path_regex},
};

const EVENTS_TOKEN: &str = "events-token-0123456789-0123456789";
const GATUS_TOKEN: &str = "gatus-token-0123456789-0123456789";
const CROWDSEC_TOKEN: &str = "crowdsec-token-0123456789-0123456789";
const FAIL2BAN_TOKEN: &str = "fail2ban-token-0123456789-0123456789";

struct Running {
    address: SocketAddr,
    telegram: MockServer,
    webhook: MockServer,
    _crowdsec: MockServer,
    _stop: watch::Sender<bool>,
    _files: Vec<TempFile>,
}

/// To go over a limit, one byte more is enough. With many more, the connection may
/// close while they are being sent, and then there is no answer to read.
const MEGABYTE: usize = 1024 * 1024;

struct TempFile(std::path::PathBuf);

impl TempFile {
    fn new(name: &str, text: &str) -> Self {
        let unique = format!("alertfold-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(unique);
        std::fs::write(&path, text).unwrap();
        Self(path)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `test` keeps the files of tests that run at once apart.
async fn start(test: &str, webhook_status: u16) -> Running {
    start_with(test, webhook_status, "").await
}

/// With more settings for the Telegram destination.
async fn start_with(test: &str, webhook_status: u16, more: &str) -> Running {
    start_from(test, webhook_status, "", more).await
}

/// Also with settings that are of no table, which go at the top.
async fn start_from(test: &str, webhook_status: u16, top: &str, more: &str) -> Running {
    let telegram = MockServer::start().await;
    Mock::given(path_regex("createForumTopic$"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"ok": true, "result": {"message_thread_id": 7}})),
        )
        .mount(&telegram)
        .await;
    Mock::given(path_regex("(sendMessage|editMessageText|deleteMessage)$"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"ok": true, "result": {"message_id": 42}})),
        )
        .mount(&telegram)
        .await;
    let webhook = MockServer::start().await;
    Mock::given(path_regex(".*"))
        .respond_with(ResponseTemplate::new(webhook_status))
        .mount(&webhook)
        .await;

    let crowdsec = MockServer::start().await;
    let metrics = include_str!("../src/modules/crowdsec/metrics.txt");
    Mock::given(path_regex("^/metrics$"))
        .respond_with(ResponseTemplate::new(200).set_body_string(metrics))
        .mount(&crowdsec)
        .await;

    let secrets = [
        ("events", EVENTS_TOKEN),
        ("gatus", GATUS_TOKEN),
        ("bot", "1:bot"),
        ("web", "web-password-0123"),
        ("crowdsec", CROWDSEC_TOKEN),
        ("fail2ban", FAIL2BAN_TOKEN),
    ];
    let files: Vec<_> = secrets
        .iter()
        .map(|(name, s)| TempFile::new(&format!("{test}-{name}"), s))
        .collect();
    let file = |index: usize| files[index].0.display().to_string();
    let config = Config::parse(&format!(
        r#"
        {top}
        [web]
        url = "https://alerts.example.com/"
        password = {{ file = '{web}' }}
        user_header = "Remote-User"
        [[sources]]
        name = "script"
        kind = "events"
        token = {{ file = '{events}' }}
        allowed_natures = ["task", "outage"]
        [[sources]]
        name = "gatus"
        kind = "gatus"
        token = {{ file = '{gatus}' }}
        [[sources]]
        name = "shield"
        kind = "crowdsec"
        token = {{ file = '{crowdsec}' }}
        metrics_url = "{metrics}/metrics"
        [[sources]]
        name = "bans"
        kind = "fail2ban"
        token = {{ file = '{fail2ban}' }}
        [[destinations]]
        name = "hook"
        webhook = {{ url = "{hook}" }}
        [[destinations]]
        name = "ops"
        telegram = {{ token = {{ file = '{bot}' }}, chat_id = -5, api_url = "{api}" }}
        [[places]]
        name = "Lisbon"
        latitude = 38.72
        longitude = -9.14
        servers = ["edge-1"]
        {more}
        "#,
        events = file(0),
        gatus = file(1),
        bot = file(2),
        web = file(3),
        crowdsec = file(4),
        fail2ban = file(5),
        metrics = crowdsec.uri(),
        hook = webhook.uri(),
        api = telegram.uri(),
    ))
    .unwrap()
    .read_secrets()
    .unwrap();

    let (stop, stopped) = watch::channel(false);
    let (app, mut tasks) = App::start(
        config.access,
        config.settings,
        Arc::new(Sqlite::in_memory().unwrap()),
        &stopped,
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, http::router(app)).await });
    tokio::spawn(async move { while tasks.join_next().await.is_some() {} });
    Running {
        address,
        telegram,
        webhook,
        _crowdsec: crowdsec,
        _stop: stop,
        _files: files,
    }
}

impl Running {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    fn client(&self) -> Client {
        Client::new(&self.url(""), EVENTS_TOKEN)
    }

    /// What the pages read.
    async fn read(&self, path: &str) -> Value {
        let request = reqwest::Client::new().get(self.url(&format!("/api/v1/{path}")));
        let response = request
            .basic_auth("admin", Some("web-password-0123"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{path}");
        response.json().await.unwrap()
    }
}

/// The calls a server got, once there are `count` of them.
async fn calls(server: &MockServer, count: usize) -> Vec<(String, Value)> {
    for _ in 0..200 {
        let requests = server.received_requests().await.unwrap();
        if requests.len() >= count {
            assert_eq!(requests.len(), count);
            return requests
                .iter()
                .map(|r| {
                    let call = r.url.path().rsplit('/').next().unwrap().to_owned();
                    (call, r.body_json().unwrap())
                })
                .collect();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("fewer than {count} calls");
}

fn failure() -> Event {
    let details = Details::new("backup", Nature::Task, Severity::Critical, "Backup failed");
    Event::Firing(details.summary("<disk full>"))
}

#[tokio::test]
async fn a_problem_is_one_message_that_ends_resolved() {
    let running = start("flow", 200).await;
    running.client().send(&failure()).await.unwrap();
    let before = calls(&running.telegram, 2).await;
    assert_eq!(before[0].0, "createForumTopic");
    assert_eq!(before[1].1["message_thread_id"], 7);
    calls(&running.webhook, 1).await;

    running.client().send(&failure()).await.unwrap();
    running
        .client()
        .send(&Event::resolved("backup"))
        .await
        .unwrap();
    let after = calls(&running.telegram, 3).await;
    assert_eq!(after[2].0, "editMessageText");
    assert_eq!(after[2].1["message_id"], 42);
    assert!(
        after[2].1["text"]
            .as_str()
            .unwrap()
            .contains("Resolved after")
    );

    // Both take whoever reads them to the alert in the page.
    let link = "https://alerts.example.com/alerts/1";
    for message in [&before[1], &after[2]] {
        assert!(message.1["text"].as_str().unwrap().contains(link));
    }
    let kept = running.read("incidents/1").await;
    assert_eq!(kept["incident"]["title"], "Backup failed");
    let kinds = kept["changes"].as_array().unwrap().iter();
    let kinds: Vec<_> = kinds.map(|change| &change["kind"]).collect();
    assert_eq!(kinds, ["opened", "repeated", "resolved"]);

    // It cannot edit, so it gets the end as another request.
    let hook = calls(&running.webhook, 2).await;
    assert_eq!(hook[1].1["links"][0]["url"], link);
    assert_eq!(hook[1].1["status"], "resolved");
    assert_eq!(hook[1].1["count"], 2);
}

/// Whatever the tool is: it is in the address that it sends to.
#[tokio::test]
async fn an_alert_of_two_copies_ends_when_both_say_so() {
    let running = start("copies", 200).await;
    let gatus = async |copy: &str, status: &str| {
        let body = format!("status={status}\nprobe=eu\ngroup=Core\nname=Web\nerrors=timeout");
        let request = reqwest::Client::new()
            .post(running.url(&format!("/api/v1/events{copy}")))
            .bearer_auth(GATUS_TOKEN)
            .body(body);
        request.send().await.unwrap().status()
    };
    let status = async |id: i64| {
        let page = running.read(&format!("incidents/{id}")).await;
        (page["incident"]["status"].clone(), page["copies"].clone())
    };
    assert_eq!(gatus("?copy=app-1", "TRIGGERED").await, 202);
    assert_eq!(gatus("?copy=app-2", "TRIGGERED").await, 202);
    assert_eq!(gatus("?copy=app-1", "RESOLVED").await, 202);
    let (is, copies) = status(1).await;
    assert_eq!(is, "open");
    assert_eq!(copies[0]["name"], "app-2");
    assert_eq!(
        (&copies[0]["failing"], &copies[1]["failing"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(gatus("?copy=app-2", "RESOLVED").await, 202);
    assert_eq!(status(1).await, (json!("resolved"), json!([])));

    // Without a name, as always. Nor if the variable that has it is not there.
    for copy in ["", "?copy=", "?other=1&other=2"] {
        assert_eq!(gatus(copy, "TRIGGERED").await, 202);
        assert_eq!(gatus(copy, "RESOLVED").await, 202);
    }
    // An alert that is repeated, or that ends for a copy, takes a number too.
    assert_eq!(status(6).await, (json!("resolved"), json!([])));
    // Twice in the address is no reason to lose it.
    assert_eq!(gatus("?copy=&copy=app-1&copy=x", "TRIGGERED").await, 202);
    assert_eq!(status(7).await.1[0]["name"], "app-1");
    // Nor what is not well written, such as a template that was left as it was.
    for odd in ["?copy=%", "?copy=app-1&other=%ff%zz"] {
        assert_eq!(gatus(odd, "TRIGGERED").await, 202, "{odd}");
    }
    let long = format!("?copy={}", "x".repeat(101));
    assert_eq!(gatus(&long, "TRIGGERED").await, 422);

    // The same with the events of any program, also in the path of its source.
    let named = |copy| running.client().source("script").unwrap().copy(copy);
    let (one, other) = (named("one"), named("other"));
    for client in [&one, &other] {
        client.send(&failure()).await.unwrap();
    }
    one.send(&Event::resolved("backup")).await.unwrap();
    assert_eq!(status(10).await.0, "open");
    other.send(&Event::resolved("backup")).await.unwrap();
    assert_eq!(status(10).await.0, "resolved");
}

#[tokio::test]
async fn a_destination_that_fails_does_not_stop_the_others() {
    let running = start("failing", 500).await;
    let body = "status=TRIGGERED\ngroup=Core\nname=Web\nerrors=timeout";
    let response = reqwest::Client::new()
        .post(running.url("/api/v1/events"))
        .bearer_auth(GATUS_TOKEN)
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 202);
    calls(&running.webhook, 1).await;
    let told = calls(&running.telegram, 2).await;
    assert!(
        told[1].1["text"]
            .as_str()
            .unwrap()
            .contains("Web is failing")
    );

    // The answer reaches the wiremock before the failure is written down.
    for _ in 0..100 {
        let overview = running.read("overview").await;
        let error = overview["destinations"][0]["error"].as_str();
        if error.is_some_and(|error| error.contains("the webhook answered 500")) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the failure is not shown");
}

#[tokio::test]
async fn the_pages_and_what_they_read_need_the_password() {
    let running = start("page", 200).await;
    let http = reqwest::Client::new();
    for path in [
        "/",
        "/alerts/1",
        "/trends",
        "/alerts",
        "/software",
        "/attacks",
        "/attacks/list",
        "/crowdsec",
        "/crowdsec/attacks",
        "/config",
        "/config/sources",
        "/playground/",
        "/api/v1/software",
        "/api/v1/attacks?days=7",
        "/api/v1/attacks/hours?days=7",
        "/api/v1/attacks/list?days=7",
        "/api/v1/attacks/addresses?days=7",
        "/api/v1/overview",
        "/api/v1/incidents?open=true",
        "/api/v1/incidents/1",
        "/api/v1/history?days=7",
    ] {
        for credentials in [
            None,
            Some(("admin", "wrong")),
            Some(("other", "web-password-0123")),
            Some(("admin", EVENTS_TOKEN)),
        ] {
            let mut request = http.get(running.url(path));
            if let Some((name, password)) = credentials {
                request = request.basic_auth(name, Some(password));
            }
            assert_eq!(request.send().await.unwrap().status(), 401, "{path}");
        }
    }
    for path in ["/healthz", "/healthz/deliveries"] {
        let answer = http.get(running.url(path)).send().await.unwrap();
        assert_eq!(answer.status(), 200, "{path}");
    }

    let get = async |path: &str| {
        let request = http.get(running.url(path));
        let request = request.basic_auth("admin", Some("web-password-0123"));
        request.send().await.unwrap()
    };
    // Whether the pages are in this build or not.
    let page = get("/").await;
    assert!([200, 503].contains(&page.status().as_u16()));
    let policy = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("script-src 'self'") && !policy.contains("unsafe"));
    for (path, status) in [
        ("/api/v1/incidents/2", 404),
        ("/api/v1/nothing", 404),
        ("/nothing", 404),
        ("/assets/../index.html", 404),
        ("/assets/%2e%2e%2f%2e%2e%2fpackage.json", 404),
        ("/api/v1/incidents/x", 400),
        ("/api/v1/incidents?open=true&severity=huge", 400),
        ("/api/v1/incidents?open=true&sort=title", 400),
    ] {
        assert_eq!(get(path).await.status(), status, "{path}");
    }
}

#[tokio::test]
async fn what_the_pages_read_is_filtered_by_everything_at_once() {
    let running = start("filters", 200).await;
    running.client().send(&failure()).await.unwrap();
    let count = async |path: &str| running.read(path).await.as_array().unwrap().len();
    for path in [
        "",
        "&nature=task",
        "&severity=critical",
        "&source=script",
        "&status=open",
        "&status=open&nature=task&severity=critical&source=script",
        "&acknowledged=false",
        "&silenced=false",
        "&acknowledged=false&silenced=false",
    ] {
        assert_eq!(count(&format!("incidents?open=true{path}")).await, 1);
        let history = running.read(&format!("history?days=1{path}")).await;
        assert_eq!(history["spans"][0]["title"], "Backup failed", "{path}");
        assert_eq!(history["truncated"], false);
    }
    for path in [
        "&nature=outage",
        "&severity=info",
        "&source=gatus",
        "&status=resolved",
        "&nature=task&source=gatus",
        "&acknowledged=true",
        "&silenced=true",
    ] {
        assert_eq!(count(&format!("incidents?open=true{path}")).await, 0);
        let history = running.read(&format!("history?days=1{path}")).await;
        assert_eq!(history["spans"], json!([]), "{path}");
    }
    assert_eq!(count("incidents?open=false").await, 0);

    let overview = running.read("overview").await;
    assert_eq!(
        overview["tallies"],
        json!([{"status": "open", "nature": "task", "severity": "critical",
                "source": "script", "acknowledged": false, "silenced": false,
                "count": 1}])
    );
    assert!(overview["sources"][0]["last_event_at"].is_string());
    assert_eq!(overview["sources"][1]["last_event_at"], Value::Null);
}

#[tokio::test]
async fn what_crowdsec_sends_has_a_page_of_its_own() {
    let running = start("crowdsec", 200).await;
    running.client().send(&failure()).await.unwrap();
    let ban = |id: &str, ip: &str, simulated: bool| {
        json!({
            "uuid": id, "scenario": "crowdsecurity/ssh-bf", "simulated": simulated,
            "source": {"scope": "Ip", "value": ip, "cn": "FR", "as_name": "Example SAS"},
            "decisions": [{"type": "ban", "value": ip, "duration": "4h"}],
            "events": [{"meta": [{"key": "service", "value": "ssh"}]}],
        })
    };
    let alerts = json!([
        ban("a", "198.51.100.1", false),
        ban("b", "198.51.100.2", true)
    ]);
    let request = reqwest::Client::new().post(running.url("/api/v1/events"));
    let request = request.bearer_auth(CROWDSEC_TOKEN).json(&alerts);
    assert_eq!(request.send().await.unwrap().status(), 202);

    let all = running.read("attacks?days=1").await;
    assert_eq!(
        all["counts"],
        json!({"blocked": 1, "simulated": 1, "allowed": 0})
    );
    assert_eq!(
        (&all["addresses"], &all["blocked_now"]),
        (&json!(2), &json!(1))
    );
    assert_eq!(all["countries"][0]["name"], "FR");
    let one = running
        .read("attacks?days=1&address=198.51.100.2&network=Example%20SAS")
        .await;
    assert_eq!(one["attacks"].as_array().unwrap().len(), 1);
    assert_eq!(one["attacks"][0]["outcome"], "simulated");

    // It is read when it starts, which may not have ended.
    let mut health = running.read("crowdsec/health").await;
    for _ in 0..100 {
        if !health[0]["reading"].is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        health = running.read("crowdsec/health").await;
    }
    assert_eq!(health[0]["source"], "shield");
    assert_eq!(health[0]["servers"][0]["name"], "edge-1");
    let rules = health[0]["reading"]["rules"].as_array().unwrap();
    let rule = rules.iter().find(|rule| rule["name"] == "ssh-bf").unwrap();
    assert_eq!((&rule["alerts"], &rule["told"]), (&json!(2), &json!(2)));
    let address = running.url("/api/v1/crowdsec/health");
    let nobody = reqwest::get(address).await.unwrap();
    assert_eq!(nobody.status(), 401);

    // The general lists can do without it.
    let count = async |path: &str| running.read(path).await.as_array().unwrap().len();
    assert_eq!(count("incidents?open=false").await, 2);
    assert_eq!(count("incidents?open=false&general=true").await, 0);
    let history = running.read("history?days=1&general=true").await;
    assert_eq!(history["spans"].as_array().unwrap().len(), 1);
    let overview = running.read("overview").await;
    assert_eq!(overview["sources"][2]["kind"], "crowdsec");
    assert_eq!(
        overview["places"],
        json!([{"name": "Lisbon", "latitude": 38.72, "longitude": -9.14, "servers": ["edge-1"]}])
    );
}

#[tokio::test]
async fn the_attacks_that_both_tools_see_are_together() {
    let running = start("attacks", 200).await;
    let http = reqwest::Client::new();
    let post = async |token: &str, body: String| {
        let request = http.post(running.url("/api/v1/events")).bearer_auth(token);
        assert_eq!(request.body(body).send().await.unwrap().status(), 202);
    };
    let alert = json!([{
        "uuid": "a", "scenario": "crowdsecurity/ssh-bf",
        "source": {"scope": "Ip", "value": "2001:db8::1", "cn": "FR", "as_name": "Example SAS"},
    }]);
    post(CROWDSEC_TOKEN, alert.to_string()).await;
    let ban = "host=edge-1&jail=sshd&ip=2001:DB8::1&time=1&failures=5&bantime=86400&matches=";
    post(FAIL2BAN_TOKEN, ban.to_owned()).await;

    for path in ["", "&address=2001:DB8::1", "&country=FR", "&blocked=true"] {
        let page = running.read(&format!("attacks?days=1{path}")).await;
        assert_eq!(page["counts"]["blocked"], 1, "{path}");
        assert_eq!(page["counts"]["allowed"], 1, "{path}");
        let attacker = &page["attackers"][0];
        assert_eq!(attacker["address"], "2001:db8::1");
        assert_eq!(attacker["tools"], json!(["crowdsec", "fail2ban"]));
        assert_eq!(attacker["blocked_on"], json!(["edge-1"]));
    }
    let page = running.read("attacks?days=1&tool=fail2ban").await;
    assert_eq!(page["attacks"].as_array().unwrap().len(), 1);
    // As with those of CrowdSec.
    let general = running.read("incidents?open=false&general=true").await;
    assert_eq!(general, json!([]));
}

#[tokio::test]
async fn the_playground_shows_a_message_and_sends_it() {
    let running = start("playground", 200).await;
    let http = reqwest::Client::new();
    let post = async |path: &str, change: Value| {
        let mut body = json!({"destination": "ops", "incident": null, "nature": "task",
                              "severity": "info", "status": "open", "template": null});
        for (key, value) in change.as_object().unwrap() {
            body[key] = value.clone();
        }
        let request = http.post(running.url(path)).json(&body);
        let request = request.basic_auth("admin", Some("web-password-0123"));
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.text().await.unwrap())
    };
    let preview = async |change: Value| {
        let (status, body) = post("/playground/preview", change).await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };

    let standard = preview(json!({})).await;
    let text = standard["message"]["text"].as_str().unwrap();
    assert!(text.starts_with("🔵 <b>Backup failed</b>\nThe disk is full &amp;"));
    let mine =
        preview(json!({"template": "{{ title }} {{ duration }}", "status": "resolved"})).await;
    assert_eq!(mine["message"]["text"], "Backup failed 12m");
    let wrong = preview(json!({"template": "{{ titel }}"})).await;
    let error = wrong["message"]["error"].as_str().unwrap();
    assert!(error.contains("titel"));
    let hook = preview(json!({"destination": "hook"})).await;
    assert_eq!(
        (&hook["format"], &hook["table"]),
        (&json!("json"), &json!("webhook"))
    );
    let text = hook["message"]["text"].as_str().unwrap();
    assert!(text.contains("\"nature\": \"task\""));
    assert_eq!(hook["subject"], Value::Null);
    let mine = preview(json!({"destination": "hook", "template": "[{{ title }}]"})).await;
    assert_eq!(mine["message"]["text"], "[\"Backup failed\"]");
    let wrong = preview(json!({"destination": "hook", "template": "[{{ title }}"})).await;
    let error = wrong["message"]["error"].as_str().unwrap();
    assert!(error.contains("valid JSON"));

    // Only what is written changes, and what is worked out follows.
    let changed = preview(json!({
        "status": "resolved",
        "template": "{{ title }}|{{ summary }}|{{ labels.team }}|{{ duration }}|{{ silenced.by }}",
        "values": {"title": "<Mine>", "labels": {"team": "blue"}, "silenced_by": "Ana",
                   "first_seen": "2030-01-01T00:00:00Z", "last_seen": "2030-01-01T02:05:00Z"},
    }))
    .await;
    assert_eq!(
        changed["message"]["text"],
        "&lt;Mine&gt;|The disk is full &amp; nothing was &lt;kept&gt;|blue|2h 5m|Ana"
    );
    assert_eq!(changed["values"]["duration"], "2h 5m");
    assert_eq!(changed["values"]["icon"], "✅");
    for (values, expected) in [
        (json!({"title": " "}), "title is empty"),
        (json!({"first_seen": "today"}), "first_seen is not a time"),
        (
            json!({"links": [{"title": "Run", "url": "javascript:alert(1)"}]}),
            "must start with http",
        ),
    ] {
        let (status, why) = post("/playground/preview", json!({"values": values})).await;
        assert_eq!(status, 422);
        assert!(why.contains(expected), "{why}");
    }

    // Looking sends nothing.
    calls(&running.telegram, 0).await;
    let (status, _) = post(
        "/playground/send",
        json!({"template": "<b>{{ title }}</b>"}),
    )
    .await;
    assert_eq!(status, 204);
    let sent = calls(&running.telegram, 2).await;
    assert_eq!(sent[1].1["text"], "🧪 <i>Test</i>\n<b>Backup failed</b>");
    assert_eq!(post("/playground/send", json!({})).await.0, 429);
    assert_eq!(
        post("/playground/send", json!({"destination": "x"}))
            .await
            .0,
        404
    );
    assert_eq!(running.read("overview").await["tallies"], json!([]));
}

#[tokio::test]
async fn the_playground_is_not_for_other_websites_or_strangers() {
    let running = start("strangers", 200).await;
    let body = json!({"destination": "ops", "nature": "task", "severity": "info",
                      "status": "open"});
    for path in ["/playground/preview", "/playground/send"] {
        let request = || reqwest::Client::new().post(running.url(path));
        let stranger = request().json(&body).send().await.unwrap();
        assert_eq!(stranger.status(), 401);
        let known = || request().basic_auth("admin", Some("web-password-0123"));
        let other = known().header("sec-fetch-site", "cross-site").json(&body);
        assert_eq!(other.send().await.unwrap().status(), 403);
        // What a form of another website can send without asking.
        let form = known().header("content-type", "text/plain");
        let form = form.body(body.to_string()).send().await.unwrap();
        assert_eq!(form.status(), 415);
    }
    calls(&running.telegram, 0).await;
}

#[tokio::test]
async fn an_alert_can_be_handled_from_its_page() {
    let running = start("actions", 200).await;
    running.client().send(&failure()).await.unwrap();
    calls(&running.telegram, 2).await;
    let request = |id: i64| {
        let url = running.url(&format!("/api/v1/incidents/{id}/actions"));
        reqwest::Client::new().post(url)
    };
    let act = async |id: i64, body: Value| {
        let request = request(id).basic_auth("admin", Some("web-password-0123"));
        let request = request.header("remote-user", "Mira");
        request.json(&body).send().await.unwrap()
    };

    let done = act(1, json!({"action": "acknowledge"})).await;
    assert_eq!(done.status(), 200);
    let page: Value = done.json().await.unwrap();
    assert_eq!(page["incident"]["acknowledged_by"], "Mira");
    assert_eq!(page["changes"][1]["author"], "Mira");
    // Who sees it somewhere else knows too.
    let told = calls(&running.telegram, 3).await;
    assert_eq!(told[2].0, "editMessageText");
    let text = told[2].1["text"].as_str().unwrap();
    assert!(text.contains("Mira is on it"), "{text}");

    let silence = json!({"action": "silence", "seconds": 3600});
    let page: Value = act(1, silence).await.json().await.unwrap();
    assert_eq!(page["incident"]["silenced"]["by"], "Mira");
    assert!(page["incident"]["silenced"]["until"].is_string());

    let filtered = running
        .read("incidents?open=true&acknowledged=true&silenced=true")
        .await;
    assert_eq!(filtered.as_array().unwrap().len(), 1);
    let history = running
        .read("history?days=1&acknowledged=true&silenced=true")
        .await;
    assert_eq!(history["spans"].as_array().unwrap().len(), 1);
    assert_eq!(
        running.read("incidents?open=true&acknowledged=false").await,
        json!([])
    );
    assert_eq!(
        running.read("incidents?open=true&silenced=false").await,
        json!([])
    );
    let overview = running.read("overview").await;
    assert_eq!(overview["tallies"][0]["acknowledged"], true);
    assert_eq!(overview["tallies"][0]["silenced"], true);
    let invalid = reqwest::Client::new()
        .get(running.url("/api/v1/incidents?open=true&acknowledged=maybe"))
        .basic_auth("admin", Some("web-password-0123"))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), 400);

    for (id, body, status) in [
        (1, json!({"action": "silence", "seconds": 0}), 422),
        (1, json!({"action": "silence", "seconds": i64::MAX}), 422),
        (1, json!({"action": "forget"}), 422),
        (2, json!({"action": "release"}), 404),
    ] {
        assert_eq!(act(id, body.clone()).await.status(), status, "{body}");
    }
    let resolved = Event::resolved("backup");
    running.client().send(&resolved).await.unwrap();
    let late = act(1, json!({"action": "release"})).await;
    assert_eq!(late.status(), 409);

    let body = json!({"action": "release"});
    let stranger = request(1).json(&body).send().await.unwrap();
    assert_eq!(stranger.status(), 401);
    let known = || request(1).basic_auth("admin", Some("web-password-0123"));
    let other = known().header("sec-fetch-site", "cross-site").json(&body);
    assert_eq!(other.send().await.unwrap().status(), 403);
    let form = known().header("content-type", "text/plain");
    let form = form.body(body.to_string()).send().await.unwrap();
    assert_eq!(form.status(), 415);
}

#[tokio::test]
async fn a_token_only_does_what_it_may() {
    let running = start("tokens", 200).await;
    let send = async |token: &str, nature| {
        let event = Event::Notice(Details::new("k", nature, Severity::Info, "t"));
        let result = Client::new(&running.url(""), token).send(&event).await;
        result.map_err(|error| error.to_string())
    };
    send(EVENTS_TOKEN, Nature::Task).await.unwrap();
    let error = send(EVENTS_TOKEN, Nature::Security).await.unwrap_err();
    assert!(error.contains("403"), "{error}");
    let error = send("not-a-token-0123456789", Nature::Task)
        .await
        .unwrap_err();
    assert!(error.contains("401"), "{error}");
    // Another kind of source's token does not read this format.
    let error = send(GATUS_TOKEN, Nature::Task).await.unwrap_err();
    assert!(error.contains("422"), "{error}");
}

#[tokio::test]
async fn github_signs_instead_of_sending_a_token() {
    let token = TempFile::new("github-code", "alertfold-server-0123456789-0123");
    let source = format!(
        "[[sources]]\nname = \"code\"\nkind = \"github\"\ntoken = {{ file = '{}' }}",
        token.0.display()
    );
    let running = start_with("github", 200, &source).await;
    let body = r#"{"action":"created","alert":{"number":1},"repository":{"full_name":"acme/shop","default_branch":"main"}}"#;
    let send = async |signature: &str, body: String| {
        let request = reqwest::Client::new()
            .post(running.url("/api/v1/events"))
            .header("X-GitHub-Event", "secret_scanning_alert")
            .header("X-Hub-Signature-256", signature)
            .body(body);
        request.send().await.unwrap().status().as_u16()
    };
    // printf %s "$body" | openssl dgst -sha256 -hmac alertfold-server-0123456789-0123
    let signature = "sha256=1663453fe35c762b192047b10ca1d6c7b801127b36945052c11ee1c4af44c72d";
    assert_eq!(send(signature, format!("{body} ")).await, 401);
    assert_eq!(send("sha256=00", body.to_owned()).await, 401);
    assert_eq!(send(signature, " ".repeat(MEGABYTE + 1)).await, 413);
    assert_eq!(send(signature, body.to_owned()).await, 202);
    let told = calls(&running.webhook, 1).await;
    assert_eq!(told[0].1["source"], "code");
}

#[tokio::test]
async fn a_source_path_only_accepts_its_own_credentials() {
    let token = TempFile::new("source-events-code", "alertfold-server-0123456789-0123");
    let other = TempFile::new("source-events-other", "alertfold-other-0123456789-01234");
    let restricted = TempFile::new(
        "source-events-restricted",
        "alertfold-restr-0123456789-01234",
    );
    let sources = format!(
        "[[sources]]\nname = \"code\"\nkind = \"github\"\ntoken = {{ file = '{}' }}\n\
         [[sources]]\nname = \"other-code\"\nkind = \"github\"\ntoken = {{ file = '{}' }}\n\
         [[sources]]\nname = \"ops\"\nkind = \"events\"\ntoken = {{ file = '{}' }}\n\
         allowed_natures = [\"outage\"]",
        token.0.display(),
        other.0.display(),
        restricted.0.display(),
    );
    let running = start_with("source-events-route", 200, &sources).await;
    let client = reqwest::Client::new();
    let event =
        r#"{"status":"notice","key":"source-path","nature":"task","severity":"info","title":"ok"}"#;
    let bearer = async |path: &str, token: &str| {
        client
            .post(running.url(path))
            .bearer_auth(token)
            .body(event)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(
        bearer("/api/v1/sources/script/events", EVENTS_TOKEN).await,
        202
    );
    assert_eq!(
        bearer("/api/v1/sources/gatus/events", EVENTS_TOKEN).await,
        401
    );
    assert_eq!(
        bearer("/api/v1/sources/missing/events", EVENTS_TOKEN).await,
        401
    );
    assert_eq!(bearer("/api/v1/events", EVENTS_TOKEN).await, 202);
    // With a good token, what is wrong may be the name.
    let wrong = running.client().source("missing").unwrap();
    assert_eq!(
        wrong.send(&failure()).await.unwrap_err().to_string(),
        "Alertfold answered 401: the credentials do not match this source"
    );
    // allowed_natures is enforced on the named endpoint.
    assert_eq!(
        bearer(
            "/api/v1/sources/ops/events",
            "alertfold-restr-0123456789-01234"
        )
        .await,
        403
    );
    // Unsigned payload limit (1 MiB) and authenticated payload limit (16 MiB) apply.
    let too_large_signed = vec![b'a'; 1024 * 1024 + 1];
    assert_eq!(
        client
            .post(running.url("/api/v1/sources/code/events"))
            .header("X-Hub-Signature-256", "sha256=00")
            .body(too_large_signed)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        413
    );
    let too_large_bearer = vec![b'a'; 16 * 1024 * 1024 + 1];
    assert_eq!(
        client
            .post(running.url("/api/v1/sources/script/events"))
            .bearer_auth(EVENTS_TOKEN)
            .body(too_large_bearer)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        413
    );

    let body = r#"{"action":"created","alert":{"number":1},"repository":{"full_name":"acme/shop","default_branch":"main"}}"#;
    // printf %s "$body" | openssl dgst -sha256 -hmac alertfold-server-0123456789-0123
    let signature = "sha256=1663453fe35c762b192047b10ca1d6c7b801127b36945052c11ee1c4af44c72d";
    let signed = async |path: &str, sig: &str| {
        client
            .post(running.url(path))
            .header("X-GitHub-Event", "secret_scanning_alert")
            .header("X-Hub-Signature-256", sig)
            .body(body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(signed("/api/v1/sources/code/events", signature).await, 202);
    assert_eq!(
        signed("/api/v1/sources/other-code/events", signature).await,
        401
    );
    assert_eq!(
        signed("/api/v1/sources/script/events", signature).await,
        401
    );
    assert_eq!(
        signed("/api/v1/sources/missing/events", signature).await,
        401
    );
    assert_eq!(signed("/api/v1/events", signature).await, 202);
    // Nor with the token of the first source, which is the one tried if there is no such name.
    // printf %s "$body" | openssl dgst -sha256 -hmac "$EVENTS_TOKEN"
    let first = "sha256=d00699a6324b45abae9f37468106e47e82cb0ec8239a2949a85543af809c8b85";
    for name in ["missing", "script"] {
        let path = format!("/api/v1/sources/{name}/events");
        assert_eq!(signed(&path, first).await, 401, "{name}");
    }

    // Accepted events are attributed to the matching source.
    let told = calls(&running.webhook, 2).await;
    let sources_seen: std::collections::BTreeSet<&str> = told
        .iter()
        .filter_map(|(_, item)| item["source"].as_str())
        .collect();
    assert!(sources_seen.contains("script"));
    assert!(sources_seen.contains("code"));
}

#[tokio::test]
async fn each_source_may_have_to_use_its_own_path() {
    let token = TempFile::new("per-source-code", "alertfold-server-0123456789-0123");
    let github = format!(
        "[[sources]]\nname = \"code\"\nkind = \"github\"\ntoken = {{ file = '{}' }}",
        token.0.display()
    );
    let running = start_from("per-source", 200, "per_source_only = true", &github).await;
    let error = running.client().send(&failure()).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Alertfold answered 403: send to /api/v1/sources/script/events"
    );
    // Nor is the name of the copy lost.
    let copy = running.client().copy("app 1&2");
    assert_eq!(
        copy.send(&failure()).await.unwrap_err().to_string(),
        "Alertfold answered 403: send to /api/v1/sources/script/events?copy=app+1%262"
    );
    // Who has no token learns nothing.
    let stranger = Client::new(&running.url(""), "x").send(&failure()).await;
    assert_eq!(
        stranger.unwrap_err().to_string(),
        "Alertfold answered 401: unknown token"
    );

    let body = r#"{"action":"created","alert":{"number":1},"repository":{"full_name":"acme/shop","default_branch":"main"}}"#;
    // printf %s "$body" | openssl dgst -sha256 -hmac alertfold-server-0123456789-0123
    let signature = "sha256=1663453fe35c762b192047b10ca1d6c7b801127b36945052c11ee1c4af44c72d";
    let signed = async |path: &str| {
        let request = reqwest::Client::new()
            .post(running.url(path))
            .header("X-GitHub-Event", "secret_scanning_alert")
            .header("X-Hub-Signature-256", signature)
            .body(body);
        request.send().await.unwrap().status()
    };
    assert_eq!(signed("/api/v1/events").await, 403);
    // Nothing that was refused is kept.
    assert_eq!(running.read("incidents?open=true").await, json!([]));

    assert_eq!(signed("/api/v1/sources/code/events").await, 202);
    let client = running.client().source("script").unwrap();
    client.send(&failure()).await.unwrap();
    calls(&running.webhook, 2).await;
}

#[tokio::test]
async fn takes_large_reports_but_not_any_size() {
    let running = start("sizes", 200).await;
    for (size, status) in [(16 * MEGABYTE, 422), (16 * MEGABYTE + 1, 413)] {
        let response = reqwest::Client::new()
            .post(running.url("/api/v1/events"))
            .bearer_auth(EVENTS_TOKEN)
            .body(" ".repeat(size))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
}

#[tokio::test]
async fn a_bot_with_a_webhook_is_linked_through_it() {
    let telegram = MockServer::start().await;
    let result = json!({"username": "the_bot", "message_id": 1, "message_thread_id": 1});
    Mock::given(path_regex(".*"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"ok": true, "result": result})),
        )
        .mount(&telegram)
        .await;
    let token = TempFile::new("webhook-bot", "1:bot");
    let config = Config::parse(&format!(
        r#"
        [web]
        no_password = true
        [[destinations]]
        name = "ops"
        [destinations.telegram]
        token = {{ file = '{}' }}
        webhook_url = "https://alerts.example/"
        create_topics = false
        api_url = "{}"
        "#,
        token.0.display(),
        telegram.uri(),
    ))
    .unwrap()
    .read_secrets()
    .unwrap();
    let (_stop, stopped) = watch::channel(false);
    let store: Arc<dyn Store> = Arc::new(Sqlite::in_memory().unwrap());
    let (app, _tasks) = App::start(config.access, config.settings, store.clone(), &stopped)
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, http::router(app)).await });

    let started = calls(&telegram, 2).await;
    assert_eq!(started[1].0, "setWebhook");
    assert_eq!(started[1].1["url"], "https://alerts.example/telegram/ops");
    let secret = started[1].1["secret_token"].as_str().unwrap();
    let links = loop {
        if let Some(links) = onboarding::links(&*store, "ops").await.unwrap() {
            break links;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let code = links.you.split_once("start=").unwrap().1;
    let update = json!({"update_id": 1, "message": {
        "chat": {"id": 5, "type": "private"}, "text": format!("/start {code}"),
    }});
    let post = async |destination: &str, secret: &str| {
        let request =
            reqwest::Client::new().post(format!("http://{address}/telegram/{destination}"));
        let request = request.header("X-Telegram-Bot-Api-Secret-Token", secret);
        request
            .json(&update)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(post("ops", "wrong").await, 401);
    assert_eq!(post("other", secret).await, 401);
    assert_eq!(post("ops", secret).await, 200);
    let welcome = &calls(&telegram, 3).await[2];
    assert_eq!(
        (welcome.0.as_str(), &welcome.1["chat_id"]),
        ("sendMessage", &json!(5))
    );
}

#[tokio::test]
async fn a_storm_is_one_message() {
    // It tells again when there are 20, however many a slow machine sends at a time.
    let grouping = "[destinations.grouping]\nupdate_seconds = 2\ngrow_at = [20]\n\
                    natures.task.enabled = false";
    let running = start_with("storm", 200, grouping).await;
    let firing = |key: String, nature, severity| {
        Event::Firing(Details::new(
            &key,
            nature,
            severity,
            format!("{key} is down"),
        ))
    };
    let mut events = Vec::new();
    for i in 0..20 {
        events.push(firing(
            format!("web-{i}"),
            Nature::Outage,
            Severity::Warning,
        ));
    }
    events.push(firing("alone".into(), Nature::Task, Severity::Warning));
    running.client().send(&events[0]).await.unwrap();
    // What was said to Telegram, once it has this and whatever was before it is deleted.
    let said = async |text: &str, deleted: usize| {
        for _ in 0..1_200 {
            let requests = running.telegram.received_requests().await.unwrap();
            let said: Vec<(String, String)> = requests
                .iter()
                .map(|r| {
                    let body: Value = r.body_json().unwrap();
                    let text = body["text"].as_str().unwrap_or_default();
                    let call = r.url.path().rsplit('/').next().unwrap();
                    (
                        call.to_owned(),
                        text.lines().next().unwrap_or_default().to_owned(),
                    )
                })
                .filter(|(call, _)| call != "createForumTopic")
                .collect();
            let deletes = said.iter().filter(|(call, _)| call == "deleteMessage");
            if deletes.count() >= deleted && said.iter().any(|(_, said)| said.contains(text)) {
                return said;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("it never said {text:?}")
    };
    // The others come once it is sent.
    said("web-0 is down", 0).await;
    for event in &events[1..] {
        running.client().send(event).await.unwrap();
    }
    said("Outages: 20 open", 1).await;
    said("alone is down", 1).await;
    let db = firing("db".into(), Nature::Outage, Severity::Critical);
    running.client().send(&db).await.unwrap();
    let said = said("Outages: 21 open", 2).await;

    let sent = said
        .iter()
        .filter(|(call, _)| call == "sendMessage")
        .count();
    // The first, the one that does not share, when there are 20, and the urgent one.
    assert_eq!(sent, 4, "{said:?}");
    assert_eq!(said.last().unwrap().0, "deleteMessage");
    let last = &said[said.len() - 2].1;
    assert_eq!(last, "🔴 <b>Outages: 21 open</b>");
    // Whoever is not a person gets them all.
    calls(&running.webhook, 22).await;
}

#[tokio::test]
async fn only_a_valid_start_forgets_a_removed_destination() {
    let store = Arc::new(Sqlite::in_memory().unwrap());
    store
        .set_channel_state("ops", "chat", Some("old".into()))
        .await
        .unwrap();
    let config = || {
        Config::parse("[web]\nno_password = true")
            .unwrap()
            .read_secrets()
            .unwrap()
    };
    let mut invalid = config();
    invalid.settings.retention_days = 0;
    let (_stop, stopped) = watch::channel(false);
    assert!(
        App::start(invalid.access, invalid.settings, store.clone(), &stopped)
            .await
            .is_err()
    );
    assert_eq!(
        store.channel_state("ops", "chat").await.unwrap().as_deref(),
        Some("old")
    );
    let valid = config();
    let (_app, _tasks) = App::start(valid.access, valid.settings, store.clone(), &stopped)
        .await
        .unwrap();
    assert!(store.channel_state("ops", "chat").await.unwrap().is_none());
}

#[tokio::test]
async fn after_a_start_what_a_copy_said_goes_where_it_may_now() {
    let hook = MockServer::start().await;
    let answer = Mock::given(path_regex(".*")).respond_with(ResponseTemplate::new(200));
    answer.mount(&hook).await;
    let token = TempFile::new("again", EVENTS_TOKEN);
    let store = Arc::new(Sqlite::in_memory().unwrap());
    let report = async |allowed: &str, copy: &str, severity| {
        let config = Config::parse(&format!(
            r#"
            [web]
            no_password = true
            [[sources]]
            name = "script"
            kind = "events"
            token = {{ file = '{}' }}
            allowed_destinations = ["{allowed}"]
            [[destinations]]
            name = "before"
            webhook = {{ url = "{url}/before" }}
            [[destinations]]
            name = "after"
            webhook = {{ url = "{url}/after" }}
            "#,
            token.0.display(),
            url = hook.uri(),
        ));
        let config = config.unwrap().read_secrets().unwrap();
        let (stop, stopped) = watch::channel(false);
        let started = App::start(config.access, config.settings, store.clone(), &stopped).await;
        let (app, mut tasks) = started.unwrap();
        let event = Event::Firing(Details::new("db", Nature::Outage, severity, "It fails"));
        let source = &app.settings.sources[0];
        let sent = app.ingest_from(source, Some(copy), vec![event]);
        sent.await.unwrap();
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        stop.send(true).unwrap();
        while tasks.join_next().await.is_some() {}
        let told = hook.received_requests().await.unwrap().into_iter();
        told.map(|request| {
            let body: Value = request.body_json().unwrap();
            (
                request.url.path().to_owned(),
                body.to_string().contains("critical"),
            )
        })
        .collect::<Vec<_>>()
    };
    let before = ("/before".to_owned(), true);
    let told = report("before", "a", Severity::Critical).await;
    assert_eq!(told, std::slice::from_ref(&before));
    // It is still about what the first one said, but not for who heard of it then.
    let told = report("after", "b", Severity::Warning).await;
    assert_eq!(told, [before, ("/after".to_owned(), true)]);
}

/// An alert from before the copies had names goes where it would now, and not where the one
/// that speaks sends its own.
#[tokio::test]
async fn what_had_no_name_goes_where_the_configuration_says_now() {
    let hook = MockServer::start().await;
    let answer = Mock::given(path_regex(".*")).respond_with(ResponseTemplate::new(200));
    answer.mount(&hook).await;
    let token = TempFile::new("nameless", EVENTS_TOKEN);
    // It went to "a". Who may hear of it then, and what a copy says.
    let warning = || {
        let details = Details::new("db", Nature::Outage, Severity::Warning, "It is slow");
        Event::Firing(details)
    };
    let stories = [
        // One more may hear of it.
        ("x", ("a\", \"b", "info"), warning()),
        // Only of what is critical, and the copy says less.
        ("y", ("a\", \"b", "critical"), warning()),
        // The first one is there no more, and the copy says that it is over.
        ("z", ("b", "info"), Event::resolved("db")),
    ];
    // All at once, as each one waits for what is sent.
    let tell = async |(story, (allowed, least), event): (&str, (&str, &str), Event)| {
        let store = Arc::new(Sqlite::in_memory().unwrap());
        let say = async |allowed: &str, least: &str, copy: Option<&str>, event| {
            let config = Config::parse(&format!(
                r#"
                [web]
                no_password = true
                [[sources]]
                name = "script"
                kind = "events"
                token = {{ file = '{}' }}
                allowed_destinations = ["{allowed}"]
                [[destinations]]
                name = "a"
                webhook = {{ url = "{url}/{story}/a" }}
                [[destinations]]
                name = "b"
                webhook = {{ url = "{url}/{story}/b" }}
                [[routes]]
                destinations = ["a"]
                [[routes]]
                min_severity = "{least}"
                destinations = ["b"]
                "#,
                token.0.display(),
                url = hook.uri(),
            ));
            let config = config.unwrap().read_secrets().unwrap();
            let (stop, stopped) = watch::channel(false);
            let started = App::start(config.access, config.settings, store.clone(), &stopped).await;
            let (app, mut tasks) = started.unwrap();
            let sent = app.ingest_from(&app.settings.sources[0], copy, vec![event]);
            sent.await.unwrap();
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            stop.send(true).unwrap();
            while tasks.join_next().await.is_some() {}
        };
        let details = Details::new("db", Nature::Outage, Severity::Critical, "It fails");
        say("a", "info", None, Event::Firing(details)).await;
        say(allowed, least, Some("one"), event).await;
        let all = hook.received_requests().await.unwrap();
        let of = format!("/{story}/");
        let mut who: Vec<_> = all
            .iter()
            .filter_map(|request| request.url.path().strip_prefix(&of))
            .collect();
        who.sort_unstable();
        who.dedup();
        assert_eq!(who, ["a", "b"], "{story}");
    };
    let [x, y, z] = stories;
    tokio::join!(tell(x), tell(y), tell(z));
}

#[tokio::test]
async fn secrets_that_are_easy_to_guess_do_not_start() {
    let start = async |password: usize, token: usize, secret: usize| {
        let test = format!("short-{password}-{token}-{secret}");
        let file = |name: &str, length: usize| {
            // Of two bytes, as characters are what counts.
            TempFile::new(&format!("{test}-{name}"), &"ñ".repeat(length))
        };
        let (password, token) = (file("password", password), file("token", token));
        let secret = file("secret", secret);
        let config = Config::parse(&format!(
            r#"
            [web]
            password = {{ file = '{}' }}
            [[sources]]
            name = "script"
            kind = "events"
            token = {{ file = '{}' }}
            [[destinations]]
            name = "hook"
            webhook = {{ url = "http://127.0.0.1:9", secret = {{ file = '{}' }} }}
            "#,
            password.0.display(),
            token.0.display(),
            secret.0.display(),
        ));
        let config = config.unwrap().read_secrets().unwrap();
        let checked = app::check(&config).map_err(|error| error.to_string());
        let checked = checked.map(|problems| assert!(problems.is_empty(), "{problems:?}"));
        let (_stop, stopped) = watch::channel(false);
        let store = Arc::new(Sqlite::in_memory().unwrap());
        let started = App::start(config.access, config.settings, store, &stopped).await;
        let started = started.map(|_| ()).map_err(|error| error.to_string());
        assert_eq!(checked, started);
        started
    };
    assert_eq!(start(16, 32, 32).await, Ok(()));
    let password = "the password of [web] is shorter than 16 characters";
    let token = "the token of source \"script\" is shorter than 32 characters";
    let secret = "the webhook secret of destination \"hook\" is shorter than 32 characters";
    for (lengths, wrong) in [
        ((15, 32, 32), vec![password]),
        ((16, 31, 32), vec![token]),
        ((16, 32, 31), vec![secret]),
        // All at once.
        ((15, 31, 31), vec![password, token, secret]),
    ] {
        let error = start(lengths.0, lengths.1, lengths.2).await.unwrap_err();
        for problem in [password, token, secret] {
            assert_eq!(error.contains(problem), wrong.contains(&problem), "{error}");
        }
    }
}

/// The version before could not open it again.
#[test]
fn what_is_refused_leaves_the_database_as_it_was() {
    let database = TempFile::new("untouched-database", "");
    std::fs::remove_file(&database.0).unwrap();
    let token = TempFile::new("untouched-token", "short");
    let config = TempFile::new(
        "untouched-config",
        &format!(
            "listen = \"127.0.0.1:0\"\ndatabase = '{}'\n[web]\nno_password = true\n\
             [[sources]]\nname = \"script\"\nkind = \"events\"\ntoken = {{ file = '{}' }}\n",
            database.0.display(),
            token.0.display(),
        ),
    );
    for (arguments, problem) in [
        (vec![], "shorter than 32 characters"),
        // Nor a name with a mistake.
        (vec!["unlink", "nobody"], "is not a Telegram destination"),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_alertfold"))
            .args(arguments)
            .arg("--config")
            .arg(&config.0)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(said.contains(problem), "{said}");
        assert!(!database.0.exists());
    }
}

#[tokio::test]
async fn filtered_alerts_can_be_handled_together() {
    use alertfold_sdk::SubjectKind;

    let running = start("bulk", 200).await;
    for (key, server) in [("web", "app-1"), ("api", "app-2")] {
        let details = Details::new(key, Nature::Task, Severity::Critical, "Failed")
            .service(key)
            .label("app", "shop")
            .about(SubjectKind::Site, "https://shop.example.com/health")
            .about(SubjectKind::Server, server)
            .about(SubjectKind::Image, "acme/shop:latest");
        running
            .client()
            .send(&Event::Firing(details))
            .await
            .unwrap();
    }
    running.client().send(&failure()).await.unwrap();
    let read = async |filter: &str| running.read(&format!("incidents?open=true&{filter}")).await;
    let one = read("server=app-1&software=acme/shop&app=shop.example.com").await;
    assert_eq!(one.as_array().unwrap().len(), 1);
    assert_eq!(one[0]["service"], "web");
    assert_eq!(read("server=app-1&app=api").await, json!([]));
    assert_eq!(read("app=acme/shop").await.as_array().unwrap().len(), 2);
    let selected = read("app=shop&selection=true&limit=1").await;
    assert_eq!(selected.as_array().unwrap().len(), 2);
    let counts = running.read("alert-tallies").await;
    assert_eq!(
        counts
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["app"].as_array().unwrap().contains(&json!("shop")))
            .count(),
        2
    );
    let client = reqwest::Client::new();
    let url = running.url("/api/v1/incidents");
    let request = || client.post(&url);
    let known = || request().basic_auth("admin", Some("web-password-0123"));
    let body = json!({"ids": [1], "act": {"action": "acknowledge"}});
    assert_eq!(request().json(&body).send().await.unwrap().status(), 401);
    let cross_site = known().header("sec-fetch-site", "cross-site").json(&body);
    assert_eq!(cross_site.send().await.unwrap().status(), 403);
    let invalid = client
        .get(format!("{url}?selection=true&open=false"))
        .basic_auth("admin", Some("web-password-0123"));
    assert_eq!(invalid.send().await.unwrap().status(), 400);

    let post = async |ids: Value, act: Value| {
        known()
            .header("remote-user", "Mira")
            .json(&json!({"ids":ids,"act":act}))
            .send()
            .await
            .unwrap()
    };
    let ids = json!([selected[0], selected[1], selected[0], 404]);
    assert_eq!(
        post(ids.clone(), json!({"action":"silence","seconds":0}))
            .await
            .status(),
        422
    );
    let apply = async |act: Value| post(ids.clone(), act).await.json::<usize>().await.unwrap();
    assert_eq!(apply(json!({"action":"acknowledge"})).await, 2);
    assert_eq!(apply(json!({"action":"acknowledge"})).await, 0);
    assert_eq!(
        read("acknowledged=true").await[0]["acknowledged_by"],
        "Mira"
    );
    // A mixed selection preserves the existing silence.
    let until_end = json!({"action":"silence","seconds":null});
    assert_eq!(post(json!([1]), until_end).await.status(), 200);
    assert_eq!(apply(json!({"action":"silence","seconds":3600})).await, 1);
    assert_eq!(
        read("server=app-1").await[0]["silenced"]["until"],
        Value::Null
    );
    assert!(read("server=app-2").await[0]["silenced"]["until"].is_string());
    assert_eq!(read("silenced=false").await[0]["id"], 3);
    assert_eq!(apply(json!({"action":"unsilence"})).await, 2);
    running
        .client()
        .send(&Event::resolved("web"))
        .await
        .unwrap();
    assert_eq!(apply(json!({"action":"release"})).await, 1);
    assert_eq!(read("acknowledged=true").await, json!([]));
}

#[tokio::test]
async fn bulk_actions_accept_large_selections_and_reject_overflow_atomically() {
    let running = start("bulk-limit", 200).await;
    running.client().send(&failure()).await.unwrap();
    let post = async |ids: Vec<i64>| {
        reqwest::Client::new()
            .post(running.url("/api/v1/incidents"))
            .basic_auth("admin", Some("web-password-0123"))
            .json(&json!({"ids": ids, "act": {"action": "acknowledge"}}))
            .send()
            .await
            .unwrap()
    };
    let mut ids = vec![i64::MAX; 250_001];
    ids[0] = 1;
    assert_eq!(post(ids.clone()).await.status(), 413);
    assert_eq!(
        running.read("incidents?open=true&acknowledged=true").await,
        json!([])
    );
    // The full selection exceeds the default 1 MiB request limit.
    ids.pop();
    let response = post(ids).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.json::<usize>().await.unwrap(), 1);
}

/// Starts with this chat, lets it tell what it has to, and stops.
async fn run_with_chat(
    api: &MockServer,
    store: &Arc<Sqlite>,
    test: &str,
    chat: i64,
    events: Vec<Event>,
) {
    let token = TempFile::new(&format!("{test}-token"), EVENTS_TOKEN);
    let bot = TempFile::new(&format!("{test}-bot"), "1:bot-token");
    let config = Config::parse(&format!(
        r#"
        [web]
        no_password = true
        [[sources]]
        name = "script"
        kind = "events"
        token = {{ file = '{}' }}
        [[destinations]]
        name = "ops"
        telegram = {{ token = {{ file = '{}' }}, chat_id = {chat}, create_topics = false, api_url = "{}" }}
        "#,
        token.0.display(),
        bot.0.display(),
        api.uri(),
    ));
    let config = config.unwrap().read_secrets().unwrap();
    let (stop, stopped) = watch::channel(false);
    let started = App::start(config.access, config.settings, store.clone(), &stopped).await;
    let (app, mut tasks) = started.unwrap();
    if !events.is_empty() {
        let source = &app.settings.sources[0];
        app.ingest_from(source, None, events).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    stop.send(true).unwrap();
    while tasks.join_next().await.is_some() {}
}

/// A Telegram that answers with this, and who was written to since it does.
async fn telegram_that_says(status: u16) -> MockServer {
    let api = MockServer::start().await;
    let answer =
        json!({"ok": status == 200, "description": "Forbidden", "result": {"message_id": 7}});
    let answer = ResponseTemplate::new(status).set_body_json(answer);
    Mock::given(path_regex(".*"))
        .respond_with(answer)
        .mount(&api)
        .await;
    api
}

async fn chats_told(api: &MockServer) -> Vec<(String, i64)> {
    let requests = api.received_requests().await.unwrap();
    let told = requests.iter().filter_map(|request| {
        let body: Value = request.body_json().ok()?;
        let call = request.url.path().rsplit('/').next()?.to_owned();
        Some((call, body["chat_id"].as_i64()?))
    });
    told.collect()
}

#[tokio::test]
async fn what_waited_for_a_chat_is_not_told_to_another() {
    let store = Arc::new(Sqlite::in_memory().unwrap());
    let (broken, works) = (telegram_that_says(403).await, telegram_that_says(200).await);
    run_with_chat(&broken, &store, "waited", -1, vec![failure()]).await;
    assert!(!chats_told(&broken).await.is_empty());
    store.retry_now("ops").await.unwrap();
    run_with_chat(&works, &store, "waited", -2, vec![]).await;
    assert_eq!(chats_told(&works).await, []);
}

#[tokio::test]
async fn a_chat_that_was_replaced_hears_no_more() {
    let store = Arc::new(Sqlite::in_memory().unwrap());
    let (before, after) = (telegram_that_says(200).await, telegram_that_says(200).await);
    run_with_chat(&before, &store, "replaced", -1, vec![failure()]).await;
    assert_eq!(chats_told(&before).await, [("sendMessage".to_owned(), -1)]);
    // It is still going on, so the new one hears of it as well.
    run_with_chat(&after, &store, "replaced", -2, vec![failure()]).await;
    assert_eq!(chats_told(&after).await, [("sendMessage".to_owned(), -2)]);
}

#[tokio::test]
async fn the_same_chat_gets_what_waited_after_a_start() {
    let store = Arc::new(Sqlite::in_memory().unwrap());
    let (broken, works) = (telegram_that_says(403).await, telegram_that_says(200).await);
    run_with_chat(&broken, &store, "same", -1, vec![failure()]).await;
    store.retry_now("ops").await.unwrap();
    run_with_chat(&works, &store, "same", -1, vec![]).await;
    assert_eq!(chats_told(&works).await, [("sendMessage".to_owned(), -1)]);
}

/// Telegram gives a group another number when it grows, and the configuration may say the
/// new one later.
#[tokio::test]
async fn a_group_with_another_number_is_the_same_chat() {
    let store = Arc::new(Sqlite::in_memory().unwrap());
    let moved = MockServer::start().await;
    let answer = |status: u16, body| ResponseTemplate::new(status).set_body_json(body);
    Mock::given(body_partial_json(json!({"chat_id": -1})))
        .respond_with(answer(
            400,
            json!({"ok": false, "description": "upgraded", "parameters": {"migrate_to_chat_id": -100}}),
        ))
        .mount(&moved)
        .await;
    Mock::given(body_partial_json(json!({"chat_id": -100})))
        .respond_with(answer(
            200,
            json!({"ok": true, "result": {"message_id": 7}}),
        ))
        .mount(&moved)
        .await;
    run_with_chat(&moved, &store, "moved", -1, vec![failure()]).await;
    let after = telegram_that_says(200).await;
    let over = Event::Resolved {
        key: "backup".into(),
    };
    run_with_chat(&after, &store, "moved", -100, vec![over]).await;
    // The message that it has changes, as if nothing had happened.
    assert_eq!(
        chats_told(&after).await,
        [("editMessageText".to_owned(), -100)]
    );
}

/// What is kept of who each channel writes to, once it starts with this.
async fn kept_recipients(channel: &str, secret: &str, test: &str) -> String {
    let secret = TempFile::new(test, secret);
    let channel = channel.replace("SECRET", &format!("{{ file = '{}' }}", secret.0.display()));
    let config = Config::parse(&format!(
        "[web]\nno_password = true\n[[destinations]]\nname = \"ops\"\n{channel}"
    ));
    let config = config.unwrap().read_secrets().unwrap();
    let store = Arc::new(Sqlite::in_memory().unwrap());
    let (_stop, stopped) = watch::channel(false);
    let started = App::start(config.access, config.settings, store.clone(), &stopped).await;
    let (_app, _tasks) = started.unwrap();
    let kept = store.channel_state("ops", "recipients").await.unwrap();
    kept.unwrap()
}

#[tokio::test]
async fn another_credential_is_not_another_recipient() {
    let slack = r#"slack = { token = SECRET, channel = "alerts" }"#;
    let ntfy = r#"ntfy = { url = "https://ntfy.example.com", topic = "alerts", token = SECRET }"#;
    let email = r#"email = { from = "alerts@example.com", to = ["mira@example.com"], resend = { api_key = SECRET } }"#;
    let telegram = "telegram = { token = SECRET, chat_id = -1 }";
    let gotify = r#"gotify = { url = "https://gotify.example.com", token = SECRET }"#;
    let discord = "discord = { webhook_url = SECRET }";
    let hook = |id: u8, token: &str| format!("https://discord.com/api/webhooks/{id}/{token}");
    for (test, channel, one, other, same) in [
        ("slack", slack, "xoxb-1".into(), "xoxb-2".into(), true),
        ("ntfy", ntfy, "tk_1".into(), "tk_2".into(), true),
        ("email", email, "re_1".into(), "re_2".into(), true),
        ("telegram", telegram, "1:a".into(), "2:b".into(), true),
        ("gotify", gotify, "A1".into(), "A2".into(), false),
        ("discord", discord, hook(1, "a"), hook(1, "b"), true),
        ("discord", discord, hook(1, "a"), hook(2, "b"), false),
    ] {
        let one = kept_recipients(channel, &one, &format!("kept-{test}")).await;
        let other = kept_recipients(channel, &other, &format!("kept-{test}")).await;
        assert_eq!(one == other, same, "{test}");
    }
}

/// Starts with this destination and stops. Returns what the store keeps of it under `key`.
async fn restart(store: &Arc<Sqlite>, destination: &str, key: &str) -> Option<String> {
    let secret = TempFile::new(&format!("restart-{}", destination.len()), "xoxb-1");
    let destination =
        destination.replace("SECRET", &format!("{{ file = '{}' }}", secret.0.display()));
    let config = Config::parse(&format!(
        "[web]\nno_password = true\n[[destinations]]\nname = \"ops\"\n{destination}"
    ));
    let config = config.unwrap().read_secrets().unwrap();
    let (stop, stopped) = watch::channel(false);
    let started = App::start(config.access, config.settings, store.clone(), &stopped).await;
    let (_app, mut tasks) = started.unwrap();
    stop.send(true).unwrap();
    while tasks.join_next().await.is_some() {}
    store.channel_state("ops", key).await.unwrap()
}

#[tokio::test]
async fn a_link_that_was_forgotten_is_not_forgotten_again() {
    let api = telegram_that_says(403).await;
    let store = Arc::new(Sqlite::in_memory().unwrap());
    let telegram = |chat: &str| {
        let url = api.uri();
        format!("telegram = {{ token = SECRET, {chat} api_url = \"{url}\" }}")
    };
    restart(&store, &telegram("chat_id = -1,"), "recipients").await;
    // From before it had a `chat_id`.
    let chat = store.set_channel_state("ops", "chat", Some("5".into()));
    chat.await.unwrap();
    assert_eq!(restart(&store, &telegram(""), "chat").await, None);
    let canary = store.set_channel_state("ops", "canary", Some("kept".into()));
    canary.await.unwrap();
    assert!(restart(&store, &telegram(""), "canary").await.is_some());
}

/// Two alerts wait for a Slack that does not answer, and then it has these channels.
#[tokio::test]
async fn only_what_was_for_another_channel_is_forgotten() {
    let alerts = || {
        let web = Details::new("web", Nature::Outage, Severity::Critical, "It is down");
        vec![failure(), Event::Firing(web)]
    };
    for (main, tasks, told) in [
        ("main", "tasks", &["main", "tasks"][..]),
        ("other", "tasks", &["tasks"]),
        ("main", "other", &["main"]),
        ("other", "another", &[]),
    ] {
        let store = Arc::new(Sqlite::in_memory().unwrap());
        let run = async |main: &str, tasks: &str, status: u16, events: Vec<Event>| {
            let api = MockServer::start().await;
            let answer = ResponseTemplate::new(status);
            let answer = answer.set_body_json(
                json!({"ok": status == 200, "error": "fatal_error", "channel": "C1", "ts": "1.2"}),
            );
            Mock::given(path_regex(".*"))
                .respond_with(answer)
                .mount(&api)
                .await;
            let token = TempFile::new("channels-token", EVENTS_TOKEN);
            let bot = TempFile::new("channels-bot", "xoxb-1");
            let config = Config::parse(&format!(
                r#"
                [web]
                no_password = true
                [[sources]]
                name = "script"
                kind = "events"
                token = {{ file = '{}' }}
                [[destinations]]
                name = "ops"
                [destinations.slack]
                token = {{ file = '{}' }}
                channel = "{main}"
                channels = {{ task = "{tasks}" }}
                api_url = "{}"
                "#,
                token.0.display(),
                bot.0.display(),
                api.uri(),
            ));
            let config = config.unwrap().read_secrets().unwrap();
            let (stop, stopped) = watch::channel(false);
            let started = App::start(config.access, config.settings, store.clone(), &stopped);
            let (app, mut running) = started.await.unwrap();
            let source = &app.settings.sources[0];
            app.ingest_from(source, None, events).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            stop.send(true).unwrap();
            while running.join_next().await.is_some() {}
            let requests = api.received_requests().await.unwrap().into_iter();
            let mut channels: Vec<String> = requests
                .filter_map(|r| Some(r.body_json::<Value>().ok()?["channel"].as_str()?.to_owned()))
                .collect();
            channels.sort();
            channels
        };
        assert!(!run("main", "tasks", 500, alerts()).await.is_empty());
        store.retry_now("ops").await.unwrap();
        assert_eq!(run(main, tasks, 200, vec![]).await, told, "{main} {tasks}");
    }
}

/// The next chat can be of somebody else.
#[tokio::test]
async fn what_waited_for_a_chat_that_is_unlinked_is_not_for_the_next_one() {
    let store = Arc::new(Sqlite::in_memory().unwrap());
    let (broken, works) = (telegram_that_says(403).await, telegram_that_says(200).await);
    run_with_chat(&broken, &store, "unlinked", -1, vec![failure()]).await;
    onboarding::unlink(&*store, "ops").await.unwrap();
    run_with_chat(&works, &store, "unlinked", -2, vec![]).await;
    assert_eq!(chats_told(&works).await, []);
    run_with_chat(&works, &store, "unlinked", -2, vec![failure()]).await;
    assert_eq!(chats_told(&works).await, [("sendMessage".to_owned(), -2)]);
}
