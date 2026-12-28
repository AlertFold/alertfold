use std::{
    error::Error, io::IsTerminal, net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc,
    time::Duration,
};

use alertfold::{
    app::{self, App},
    channels::telegram::onboarding,
    config::Config,
    demo, http,
    settings::Destination,
    store::{Sqlite, Store},
};
use tokio::{net::TcpListener, sync::watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
Usage: alertfold [check | unlink NAME] [--config FILE]
       alertfold demo [--listen ADDRESS]

  check          read the configuration and its secrets, and start nothing
  unlink NAME    forget the Telegram chat of a destination, to link another
  demo           try it with invented alerts: it needs no configuration, sends
                 nothing and starts over every 30 minutes
  --config FILE  the default is alertfold.toml
  --listen ADDRESS
                 where the demo is, 127.0.0.1:8080 by default
";

enum Command {
    Serve,
    Check,
    Unlink(String),
    Demo,
}

struct Arguments {
    command: Command,
    config: PathBuf,
    listen: SocketAddr,
}

fn arguments(mut given: impl Iterator<Item = String>) -> Option<Arguments> {
    let mut arguments = Arguments {
        command: Command::Serve,
        config: "alertfold.toml".into(),
        listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
    };
    while let Some(argument) = given.next() {
        match argument.as_str() {
            "check" => arguments.command = Command::Check,
            "unlink" => arguments.command = Command::Unlink(given.next()?),
            "demo" => arguments.command = Command::Demo,
            "--listen" => arguments.listen = given.next()?.parse().ok()?,
            "--config" => arguments.config = given.next()?.into(),
            _ => return None,
        }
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
