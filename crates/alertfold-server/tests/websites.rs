//! From what a Gatus says of its websites to what the page gets.

#![allow(clippy::unwrap_used, reason = "the helpers are test code too")]

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use alertfold::{
    app::App,
    checks::Reading,
    config::Config,
    http,
    settings::Secret,
    store::{Sqlite, Store},
};
use alertfold_sdk::{Details, Event, Nature, Severity};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::watch, task::JoinSet};
use wiremock::{
    Mock, MockServer, Request, Respond, ResponseTemplate,
    matchers::{any, basic_auth},
};

/// The checks of one website, the oldest first, as Gatus gives them.
#[derive(Clone, Default)]
struct Gatus {
    checks: Arc<Mutex<Vec<Value>>>,
    asked: Arc<Mutex<Vec<String>>>,
    /// It does not give the history of a website.
    fails: Arc<AtomicBool>,
}

impl Gatus {
    /// One each minute until now, that go well or not by how many minutes ago they were.
    fn new(minutes: i64, seconds: i64, ok: impl Fn(i64) -> bool) -> Self {
        let now = Timestamp::now() - SignedDuration::from_secs(seconds);
        let checks = (0..minutes).rev().map(|ago| {
            let ok = ok(ago);
            json!({
                "timestamp": now - SignedDuration::from_mins(ago),
                "duration": 120_000_000,
                "success": ok,
                "conditionResults": [{"condition": "[STATUS] == 200", "success": ok}],
            })
        });
        Self {
            checks: Arc::new(Mutex::new(checks.collect())),
            asked: Arc::default(),
            fails: Arc::default(),
        }
    }
}

impl Respond for Gatus {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        self.asked
            .lock()
            .unwrap()
            .push(request.url.path().to_owned());
        let query: HashMap<_, _> = request.url.query_pairs().into_owned().collect();
        let number = |name: &str| query.get(name).map_or(1, |n| n.parse::<usize>().unwrap());
        let (page, size) = (number("page"), number("pageSize"));
        let checks = self.checks.lock().unwrap();
        let end = checks.len().saturating_sub((page - 1) * size);
        let results = &checks[end.saturating_sub(size)..end];
        let shop = json!({
            "name": "Shop", "group": "Apps", "key": "apps_shop", "results": results,
        });
        match request.url.path() {
            "/metrics" => ResponseTemplate::new(200).set_body_string(
                "gatus_results_certificate_expiration_seconds{key=\"apps_shop\"} 864000\n",
            ),
            "/api/v1/endpoints/statuses" => ResponseTemplate::new(200).set_body_json([shop]),
            "/api/v1/endpoints/apps_shop/statuses" if self.fails.load(Ordering::Relaxed) => {
                ResponseTemplate::new(500)
            }
            "/api/v1/endpoints/apps_shop/statuses" => {
                ResponseTemplate::new(200).set_body_json(shop)
            }
            _ => ResponseTemplate::new(404),
        }
    }
}

async fn serve(gatus: &Gatus) -> MockServer {
    let server = MockServer::start().await;
    let mock = Mock::given(any()).and(basic_auth("alertfold", "a-password-of-gatus"));
    mock.respond_with(gatus.clone()).mount(&server).await;
    server
}

struct Running {
    address: SocketAddr,
    app: Arc<App>,
    _stop: watch::Sender<bool>,
    _tasks: JoinSet<()>,
}

/// With what each source has in `read`, if it is read.
async fn start(store: &Arc<dyn Store>, sources: &[(&str, Option<String>)], web: &str) -> Running {
    let mut text = format!("[web]\nno_password = true\n{web}\n");
    for (name, read) in sources {
        text += &format!(
            "[[sources]]\nname = \"{name}\"\nkind = \"gatus\"\ntoken = {{ env = \"{name}\" }}\n"
        );
        if let Some(read) = read {
            text += &format!(
                "[sources.read]\n{read}\nusername = \"alertfold\"\npassword = {{ env = \"GATUS\" }}\n\
                 allow_http = true\n"
            );
        }
    }
    let config = Config::parse(&text).unwrap();
    let config = config.with_secrets(|secret| {
        let name = format!("{secret:?}");
        Ok(if name.contains("GATUS") {
            Secret::from("a-password-of-gatus")
        } else {
            Secret::from(&*format!("{name}-0123456789-0123456789-0123456789"))
        })
    });
    let config = config.unwrap();
    let (stop, stopped) = watch::channel(false);
    let started = App::start(config.access, config.settings, Arc::clone(store), &stopped);
    let (app, tasks) = started.await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = http::router(Arc::clone(&app));
    tokio::spawn(async move { axum::serve(listener, router).await });
    Running {
        address,
        app,
        _stop: stop,
        _tasks: tasks,
    }
}

impl Running {
    async fn get(&self, path: &str) -> Value {
        let response = reqwest::get(format!("http://{}{path}", self.address));
        response.await.unwrap().json().await.unwrap()
    }

    /// Once all the sources have been read.
    async fn page(&self, days: u32) -> Value {
        for _ in 0..600 {
            let page = self.get(&format!("/api/v1/websites?days={days}")).await;
            let mut watchers = page["watchers"].as_array().unwrap().iter();
            if watchers.all(|one| one["read_at"].is_string() || one["problems"] != json!([])) {
                return page;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the sources were not read")
    }
}

fn store() -> Arc<dyn Store> {
    Arc::new(Sqlite::in_memory().unwrap())
}

#[tokio::test]
async fn two_copies_and_another_place_are_one_website() {
    // One of the copies started yesterday, and the other one has not reached it lately.
    let (one, other) = (
        Gatus::new(26 * 60, 5, |_| true),
        Gatus::new(4 * 24 * 60, 25, |ago| ago > 10),
    );
    let away = Gatus::new(60, 15, |ago| ago > 30);
    let (a, b, c) = (serve(&one).await, serve(&other).await, serve(&away).await);
    let both = format!(
        "place = \"Lisbon\"\nurls = [\"{}\", \"{}/\"]\nopen = \"https://status.example.com\"",
        a.uri(),
        b.uri()
    );
    let away = format!("url = \"{}\"", c.uri());
    let store = store();
    let running = start(&store, &[("near", Some(both)), ("far", Some(away))], "").await;

    let page = running.page(7).await;
    assert_eq!(page["watchers"][0]["place"], "Lisbon");
    assert_eq!(page["watchers"][0]["copies"], 2);
    assert_eq!(page["watchers"][1]["place"], "far");
    let shop = &page["websites"][0];
    assert_eq!(page["websites"].as_array().unwrap().len(), 1);
    assert_eq!(
        (&shop["name"], &shop["group"]),
        (&json!("Shop"), &json!("Apps"))
    );
    assert_eq!(shop["state"], "partial");
    assert_eq!(shop["views"][0]["up"], true);
    assert_eq!(shop["views"][1]["up"], false);
    assert_eq!(shop["views"][1]["why"], "[STATUS] == 200");
    assert_eq!(shop["certificate_soon"], true);
    // All the history of both, and each check once.
    let all = 26 * 60 + 4 * 24 * 60 + 60;
    assert_eq!(shop["total"]["checks"], all);
    assert_eq!(shop["total"]["ok"], all - 11 - 31);
    // Somebody always reached it.
    assert_eq!(shop["total"]["up"], shop["total"]["known"]);
    let known = shop["total"]["known"].as_i64().unwrap();
    assert!(
        (4 * 24 * 60 - 2..=4 * 24 * 60 + 1).contains(&known),
        "{known}"
    );
    assert_eq!(running.get("/api/v1/overview").await["websites"], true);

    let one = running.get("/api/v1/websites/apps_shop?days=1").await;
    assert_eq!(one["lines"].as_array().unwrap().len(), 2);
    assert_eq!(one["failures"].as_array().unwrap().len(), 11 + 31);
    let missing = reqwest::get(format!("http://{}/api/v1/websites/no", running.address));
    assert_eq!(missing.await.unwrap().status(), 404);

    // After a restart, nothing is counted twice, and the old checks are not asked for.
    drop(running);
    other.asked.lock().unwrap().clear();
    let (both, away) = (
        format!("urls = [\"{}\", \"{}\"]", a.uri(), b.uri()),
        format!("url = \"{}\"", c.uri()),
    );
    let running = start(&store, &[("near", Some(both)), ("far", Some(away))], "").await;
    let page = running.page(7).await;
    assert_eq!(page["websites"][0]["total"]["checks"], all);
    let asked = other.asked.lock().unwrap().clone();
    assert!(
        asked.iter().all(|path| !path.contains("apps_shop")),
        "{asked:?}"
    );
}

#[tokio::test]
async fn a_copy_that_does_not_answer_does_not_stop_the_other() {
    let gatus = Gatus::new(30, 5, |ago| ago > 20);
    let good = serve(&gatus).await;
    let read = format!("urls = [\"http://127.0.0.1:9\", \"{}\"]", good.uri());
    let store = store();
    let running = start(&store, &[("near", Some(read))], "").await;
    let page = running.page(1).await;
    let watcher = &page["watchers"][0];
    assert!(watcher["read_at"].is_string());
    assert_eq!(watcher["problems"].as_array().unwrap().len(), 1);
    assert_eq!(watcher["problems"][0]["copy"], "127.0.0.1:9");
    let shop = &page["websites"][0];
    assert_eq!(
        (&shop["state"], &shop["untold"]),
        (&json!("down"), &json!(true))
    );

    // An alert says so, and it is linked. That of another group is of another website.
    let source = &running.app.settings.sources[0];
    for (key, group) in [("other", "Web"), ("shop", "Apps")] {
        let details = Details::new(key, Nature::Outage, Severity::Critical, "Shop is failing");
        let details = details.service("Shop").label("group", group);
        let events = vec![Event::Firing(details)];
        running.app.ingest(source, events).await.unwrap();
    }
    let shop = running.page(1).await["websites"][0].clone();
    assert_eq!(shop["untold"], false);
    let alert = running
        .get(&format!("/api/v1/incidents/{}", shop["alert"]["id"]))
        .await;
    assert_eq!(alert["incident"]["labels"]["group"], "Apps");
    let one = running.get("/api/v1/websites/apps_shop?days=1").await;
    assert_eq!(one["alerts"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_place_that_stopped_still_says_until_when_it_was_up() {
    let failing = Gatus::new(60, 5, |_| false);
    // It reached the website until 12 minutes ago, failed once and stopped.
    let stopped = Gatus::new(60, 5, |ago| ago > 11);
    stopped.checks.lock().unwrap().truncate(60 - 11);
    let (a, b) = (serve(&failing).await, serve(&stopped).await);
    let read = |server: &MockServer| Some(format!("url = \"{}\"", server.uri()));
    let running = start(&store(), &[("near", read(&a)), ("far", read(&b))], "").await;
    let shop = running.page(1).await["websites"][0].clone();
    assert_eq!(
        (&shop["state"], &shop["views"][1]["up"]),
        (&json!("down"), &Value::Null)
    );
    let since: Timestamp = shop["since"].as_str().unwrap().parse().unwrap();
    let minutes = Timestamp::now().duration_since(since).as_mins();
    assert_eq!(minutes, 11);

    // Another place that starts now does not know since when.
    let new = serve(&Gatus::new(3, 5, |_| false)).await;
    let running = start(
        &store(),
        &[("near", read(&a)), ("far", read(&b)), ("new", read(&new))],
        "",
    )
    .await;
    let page = running.page(1).await;
    assert_eq!(page["websites"][0]["since"], shop["since"]);
}

#[tokio::test]
async fn what_only_a_copy_that_fails_checks_does_not_leave_the_page() {
    let gatus = Gatus::new(10, 5, |_| true);
    let (one, other) = (serve(&gatus).await, MockServer::start().await);
    let mail = json!([{"name": "Mail", "group": "Apps", "key": "apps_mail", "results": []}]);
    let answer = ResponseTemplate::new(200).set_body_json(mail);
    let mail = Mock::given(any()).respond_with(answer);
    let mail = mail.mount_as_scoped(&other).await;
    let read = format!(
        "urls = [\"{}\", \"{}\"]\nevery = \"10s\"",
        one.uri(),
        other.uri()
    );
    let running = start(&store(), &[("near", Some(read))], "").await;
    let count = |page: &Value| page["websites"].as_array().unwrap().len();
    assert_eq!(count(&running.page(1).await), 2);
    // From now on it answers that there is nothing there.
    drop(mail);
    for _ in 0..300 {
        let page = running.page(1).await;
        assert_eq!(count(&page), 2);
        if page["watchers"][0]["problems"] != json!([]) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("it was not read again")
}

#[tokio::test]
async fn a_website_is_there_even_if_its_history_cannot_be_read() {
    let gatus = Gatus::new(30, 5, |_| true);
    gatus.fails.store(true, Ordering::Relaxed);
    let server = serve(&gatus).await;
    let read = || Some(format!("url = \"{}\"", server.uri()));
    let store = store();
    let running = start(&store, &[("near", read())], "").await;
    let page = running.page(1).await;
    assert_eq!(page["watchers"][0]["problems"].as_array().unwrap().len(), 1);
    assert_eq!(page["websites"][0]["name"], "Shop");
    assert_eq!(page["websites"][0]["state"], "unknown");
    assert_eq!(page["websites"][0]["total"]["checks"], 0);

    // Once it can, none is missing.
    drop(running);
    gatus.fails.store(false, Ordering::Relaxed);
    let running = start(&store, &[("near", read())], "").await;
    let page = running.page(1).await;
    assert_eq!(page["websites"][0]["state"], "up");
    assert_eq!(page["websites"][0]["total"]["checks"], 30);
}

#[tokio::test]
async fn a_new_website_waits_for_the_history_of_all_its_copies() {
    let (one, other) = (
        Gatus::new(30, 5, |_| true),
        Gatus::new(4 * 24 * 60, 25, |_| true),
    );
    other.fails.store(true, Ordering::Relaxed);
    let (a, b) = (serve(&one).await, serve(&other).await);
    let read = || Some(format!("urls = [\"{}\", \"{}\"]", a.uri(), b.uri()));
    let store = store();
    let running = start(&store, &[("near", read())], "").await;
    let page = running.page(7).await;
    assert_eq!(page["websites"][0]["name"], "Shop");
    assert_eq!(page["websites"][0]["total"]["checks"], 0);

    // If not, the checks from before the last two days would be lost.
    drop(running);
    other.fails.store(false, Ordering::Relaxed);
    let running = start(&store, &[("near", read())], "").await;
    let page = running.page(7).await;
    assert_eq!(page["websites"][0]["total"]["checks"], 30 + 4 * 24 * 60);
}

#[tokio::test]
async fn after_a_restart_what_only_a_missing_copy_checks_is_still_there() {
    let store = store();
    let site = |id: &str| Reading {
        missing: Vec::new(),
        site: id.to_owned(),
        name: id.to_owned(),
        team: String::new(),
        checks: Vec::new(),
        conditions: Vec::new(),
        certificate_until: None,
    };
    let ago = |hours| Timestamp::now() - SignedDuration::from_hours(hours);
    for (id, hours) in [("gone", 30), ("mail", 2)] {
        let kept = store.keep_checks("near", vec![site(id)], ago(hours));
        kept.await.unwrap();
    }
    let good = serve(&Gatus::new(10, 5, |_| true)).await;
    let read = format!("urls = [\"http://127.0.0.1:9\", \"{}\"]", good.uri());
    let running = start(&store, &[("near", Some(read))], "").await;
    let page = running.page(1).await;
    let websites = page["websites"].as_array().unwrap().iter();
    let mut names: Vec<_> = websites.map(|one| one["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, ["Shop", "mail"]);
}

#[tokio::test]
async fn a_name_can_have_an_address_for_each_copy() {
    let gatus = Gatus::new(30, 5, |_| true);
    let server = serve(&gatus).await;
    let port = server.address().port();
    let read = format!("url = \"http://localhost:{port}\"\ncopies = \"dns\"");
    let running = start(&store(), &[("near", Some(read))], "").await;
    let page = running.page(1).await;
    // It may also have one of IPv6, where nobody listens.
    assert!(
        page["watchers"][0]["read_at"].is_string(),
        "{}",
        page["watchers"]
    );
    assert_eq!(page["websites"][0]["state"], "up");
    assert_eq!(page["websites"][0]["total"]["checks"], 30);
}

#[tokio::test]
async fn nothing_is_read_unless_it_is_asked_for() {
    let gatus = Gatus::new(5, 5, |_| true);
    let server = serve(&gatus).await;
    let running = start(&store(), &[("near", None)], "").await;
    assert_eq!(running.get("/api/v1/overview").await["websites"], false);
    let page = running.page(1).await;
    assert_eq!(
        (&page["watchers"], &page["websites"]),
        (&json!([]), &json!([]))
    );

    let read = format!("url = \"{}\"", server.uri());
    let hidden = "[web.pages]\nwebsites = false";
    let running = start(&store(), &[("near", Some(read))], hidden).await;
    assert_eq!(running.get("/api/v1/overview").await["websites"], false);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        gatus.asked.lock().unwrap().is_empty(),
        "nobody would see it"
    );
}
