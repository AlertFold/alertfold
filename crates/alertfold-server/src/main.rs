use std::{error::Error, io::IsTerminal, path::PathBuf, process::ExitCode, time::Duration};

use alertfold::{
    app::{self, App},
    config::Config,
    http,
    store::Store,
};
use tokio::{net::TcpListener, sync::watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
Usage: alertfold [check] [--config FILE]

  check          read the configuration and its secrets, and start nothing
  --config FILE  the default is alertfold.toml
";

struct Arguments {
    check: bool,
    config: PathBuf,
}

fn arguments(mut given: impl Iterator<Item = String>) -> Option<Arguments> {
    let mut arguments = Arguments {
        check: false,
        config: "alertfold.toml".into(),
    };
    while let Some(argument) = given.next() {
        match argument.as_str() {
            "check" => arguments.check = true,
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
    if arguments.check {
        app::check_secrets(&config)?;
        println!("{} is correct", arguments.config.display());
        return Ok(());
    }

    let store = Store::open(&config.database)?;
    let listener = TcpListener::bind(config.listen).await?;
    if config.web.no_password && !config.listen.ip().is_loopback() {
        warn!(
            "the web has no password: anyone who reaches {} can read it",
            config.listen
        );
    }
    let (stop, stopped) = watch::channel(false);
    let (app, mut tasks) = App::start(config, store, &stopped)?;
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
