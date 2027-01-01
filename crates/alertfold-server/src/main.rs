use std::{
    error::Error, io::IsTerminal, net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc,
    time::Duration,
};

use alertfold::{
    app::{self, App},
    channels::telegram::onboarding,
    config::Config,
    demo, http,
    settings::{Destination, SourceKind},
    store::{Sqlite, Store},
    tls_check::{self, CheckTarget},
};
use tokio::{net::TcpListener, sync::watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
Usage: alertfold [check | unlink NAME] [--config FILE]
       alertfold check-tls [--config FILE] [--once] [--interval HOURS] [--url URL]
                           [--allow-http]
       alertfold demo [--listen ADDRESS]

  check          read the configuration and its secrets, and start nothing
  check-tls      probe configured TLS checks on `kind = \"tls\"` sources
  unlink NAME    forget the Telegram chat of a destination, to link another
  demo           try it with invented alerts: it needs no configuration, sends
                 nothing and starts over every 30 minutes
  --config FILE  the default is alertfold.toml
  --once         check-tls runs once and exits (default without --interval)
  --interval HOURS
                 check-tls repeats every HOURS hours until stopped
  --url URL      send check-tls results to POST URL/api/v1/sources/NAME/events
  --allow-http   let --url be http:// outside of this machine, as in a private
                 network: the tokens are sent without encryption
  --listen ADDRESS
                 where the demo is, 127.0.0.1:8080 by default
";

enum Command {
    Serve,
    Check,
    CheckTls,
    Unlink(String),
    Demo,
}

struct Arguments {
    command: Command,
    config: PathBuf,
    listen: SocketAddr,
    once: bool,
    interval_hours: Option<u64>,
    url: Option<String>,
    allow_http: bool,
}

fn arguments(mut given: impl Iterator<Item = String>) -> Option<Arguments> {
    let mut arguments = Arguments {
        command: Command::Serve,
        config: "alertfold.toml".into(),
        listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
        once: false,
        interval_hours: None,
        url: None,
        allow_http: false,
    };
    while let Some(argument) = given.next() {
        match argument.as_str() {
            "check" => arguments.command = Command::Check,
            "check-tls" => arguments.command = Command::CheckTls,
            "unlink" => arguments.command = Command::Unlink(given.next()?),
            "demo" => arguments.command = Command::Demo,
            "--once" => arguments.once = true,
            "--interval" => {
                let hours: u64 = given.next()?.parse().ok()?;
                if hours == 0 {
                    return None;
                }
                arguments.interval_hours = Some(hours);
            }
            "--url" => arguments.url = Some(given.next()?),
            "--allow-http" => arguments.allow_http = true,
            "--listen" => arguments.listen = given.next()?.parse().ok()?,
            "--config" => arguments.config = given.next()?.into(),
            _ => return None,
        }
    }
    if arguments.once && arguments.interval_hours.is_some() {
        return None;
    }
    Some(arguments)
}

#[tokio::main]
async fn main() -> ExitCode {
    let Some(arguments) = arguments(std::env::args().skip(1)) else {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let color = std::io::stdout().is_terminal();
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(color)
        .init();
    match run(arguments).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            error!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(arguments: Arguments) -> Result<(), Box<dyn Error>> {
    if let Command::Demo = arguments.command {
        return run_demo(arguments.listen).await;
    }
    let text = std::fs::read_to_string(&arguments.config)
        .map_err(|e| format!("{}: {e}", arguments.config.display()))?;
    let config = Config::parse(&text)?;
    if let Command::Check = arguments.command {
        let problems = app::check(&config.read_secrets()?)?;
        if !problems.is_empty() {
            return Err(problems.join("\n").into());
        }
        println!("{} is correct", arguments.config.display());
        return Ok(());
    }

    if let Command::CheckTls = arguments.command {
        if let Some(url) = &arguments.url {
            tls_check::check_url(url, arguments.allow_http)?;
        }
        return run_check_tls(config, arguments.url, arguments.interval_hours).await;
    }

    if let Command::Unlink(name) = arguments.command {
        let linkable =
            |d: &Destination<_>| d.telegram.as_ref().is_some_and(|t| t.chat_id.is_none());
        if !config
            .settings
            .destinations
            .iter()
            .any(|d| d.name == name && linkable(d))
        {
            return Err(format!("{name:?} is not a Telegram destination without chat_id").into());
        }
        let store = Sqlite::open(&config.database)?;
        onboarding::unlink(&store, &name).await?;
        println!("Forgotten. Alertfold shows a new link in less than a minute, or when it starts");
        return Ok(());
    }

    let config = config.read_secrets()?;
    // Before the database is updated, as the version before could not open it again.
    for problem in app::check(&config)? {
        warn!("{problem}");
    }
    let store: Arc<dyn Store> = Arc::new(Sqlite::open(&config.database)?);
    let listener = TcpListener::bind(config.listen).await?;
    if config.access.password.is_none() && !config.listen.ip().is_loopback() {
        warn!(
            "the web has no password: anyone who reaches {} can read it",
            config.listen
        );
    }
    let (stop, stopped) = watch::channel(false);
    let (app, mut tasks) = App::start(config.access, config.settings, store, &stopped).await?;
    info!("listening on {}", listener.local_addr()?);

    axum::serve(listener, http::router(app))
        .with_graceful_shutdown(terminated())
        .await?;
    info!("stopping");
    let _ = stop.send(true);
    let finish = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(20), finish)
        .await
        .is_err()
    {
        warn!("a delivery did not finish: it will be tried again on the next start");
    }
    Ok(())
}

async fn run_check_tls(
    config: Config<alertfold::config::SecretRef>,
    url: Option<String>,
    interval_hours: Option<u64>,
) -> Result<(), Box<dyn Error>> {
    let targets: Vec<CheckTarget> = if url.is_some() {
        let loaded = config.read_secrets()?;
        loaded
            .settings
            .sources
            .into_iter()
            .filter(|source| source.kind == SourceKind::Tls && !source.checks.is_empty())
            .map(|source| CheckTarget {
                source_name: source.name,
                token: Some(source.token.expose().to_owned()),
                checks: source.checks,
            })
            .collect()
    } else {
        config
            .settings
            .sources
            .into_iter()
            .filter(|source| source.kind == SourceKind::Tls && !source.checks.is_empty())
            .map(|source| CheckTarget {
                source_name: source.name,
                token: None,
                checks: source.checks,
            })
            .collect()
    };

    if targets.is_empty() {
        return Err("no `[[sources.checks]]` configured on any `kind = \"tls\"` source".into());
    }

    match interval_hours {
        None => {
            let has_failure = tls_check::run_once(&targets, url.as_deref()).await?;
            if url.is_none() && has_failure {
                return Err("one or more TLS endpoints are expired, invalid or unreachable".into());
            }
            Ok(())
        }
        Some(hours) => {
            let every = Duration::from_secs(hours.saturating_mul(3600));
            let shutdown = terminated();
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    done = tls_check::run_once(&targets, url.as_deref()) => {
                        if let Err(error) = done {
                            warn!("{error}");
                        }
                    }
                    () = &mut shutdown => return Ok(()),
                }
                tokio::select! {
                    () = tokio::time::sleep(every) => {}
                    () = &mut shutdown => return Ok(()),
                }
            }
        }
    }
}

async fn run_demo(listen: SocketAddr) -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind(listen).await?;
    let (stop, stopped) = watch::channel(false);
    let page = demo::page(listener.local_addr()?);
    let (router, mut tasks) = demo::router(page.clone(), stopped).await?;
    info!("the demo is on {page}");
    axum::serve(listener, router)
        .with_graceful_shutdown(terminated())
        .await?;
    let _ = stop.send(true);
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn terminated() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = interrupt => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = interrupt.await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = interrupt.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[&str]) -> Option<Arguments> {
        arguments(args.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn parses_check_tls_and_rejects_conflicting_flags() {
        let parsed = parse_args(&[
            "check-tls",
            "--config",
            "custom.toml",
            "--once",
            "--url",
            "http://127.0.0.1:8080",
        ])
        .expect("valid args");
        assert!(matches!(parsed.command, Command::CheckTls));
        assert_eq!(parsed.config, PathBuf::from("custom.toml"));
        assert!(parsed.once);
        assert_eq!(parsed.interval_hours, None);
        assert_eq!(parsed.url.as_deref(), Some("http://127.0.0.1:8080"));

        let periodic = parse_args(&["check-tls", "--interval", "6"]).expect("valid interval");
        assert_eq!(periodic.interval_hours, Some(6));
        assert!(!periodic.once);
        assert!(!periodic.allow_http);
        let private = parse_args(&["check-tls", "--allow-http"]).expect("valid flag");
        assert!(private.allow_http);

        assert!(parse_args(&["check-tls", "--interval", "0"]).is_none());
        assert!(parse_args(&["check-tls", "--once", "--interval", "6"]).is_none());
        assert!(parse_args(&["unknown"]).is_none());

        assert!(matches!(
            parse_args(&["check"]).expect("check").command,
            Command::Check
        ));
        assert!(matches!(
            parse_args(&["unlink", "ops"]).expect("unlink").command,
            Command::Unlink(_)
        ));
        let demo = parse_args(&["demo", "--listen", "127.0.0.1:9090"]).expect("demo");
        assert!(matches!(demo.command, Command::Demo));
        assert_eq!(demo.listen.port(), 9090);
    }

    #[tokio::test]
    async fn run_check_tls_errors_when_no_checks_configured() {
        let config = Config::parse("[web]\nno_password = true\n").expect("valid config");
        let err = run_check_tls(config, None, None)
            .await
            .expect_err("expected missing checks error");
        assert!(err.to_string().contains("sources.checks"));
    }
}
