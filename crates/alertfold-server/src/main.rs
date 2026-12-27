use std::{
    error::Error, io::IsTerminal, path::PathBuf, process::ExitCode, sync::Arc, time::Duration,
};

use alertfold::{
    app::{self, App},
    channels::telegram::onboarding,
    config::Config,
    http,
    settings::Destination,
    store::{Sqlite, Store},
};
use tokio::{net::TcpListener, sync::watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
Usage: alertfold [check | unlink NAME] [--config FILE]

  check          read the configuration and its secrets, and start nothing
  unlink NAME    forget the Telegram chat of a destination, to link another
  --config FILE  the default is alertfold.toml
";

enum Command {
    Serve,
    Check,
    Unlink(String),
}

struct Arguments {
    command: Command,
    config: PathBuf,
}

fn arguments(mut given: impl Iterator<Item = String>) -> Option<Arguments> {
    let mut arguments = Arguments {
        command: Command::Serve,
        config: "alertfold.toml".into(),
    };
    while let Some(argument) = given.next() {
        match argument.as_str() {
            "check" => arguments.command = Command::Check,
            "unlink" => arguments.command = Command::Unlink(given.next()?),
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
    let text = std::fs::read_to_string(&arguments.config)
        .map_err(|e| format!("{}: {e}", arguments.config.display()))?;
    let config = Config::parse(&text)?;
    if let Command::Check = arguments.command {
        app::check(&config.read_secrets()?)?;
        println!("{} is correct", arguments.config.display());
        return Ok(());
    }

    let store: Arc<dyn Store> = Arc::new(Sqlite::open(&config.database)?);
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
        onboarding::unlink(&*store, &name).await?;
        println!("Forgotten. Alertfold shows a new link in less than a minute, or when it starts");
        return Ok(());
    }

    let config = config.read_secrets()?;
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
