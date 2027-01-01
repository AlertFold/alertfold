//! The jobs that have to report every so often: a backup that stops running says
//! nothing, so somebody has to miss it.

use std::{collections::HashSet, sync::Arc, time::Duration};

use alertfold_sdk::{Details, Event, Nature};
use jiff::Timestamp;
use tokio::sync::{Mutex, watch};
use tracing::{info, warn};

use crate::{
    app::App,
    settings::{Job, Source, SourceKind},
    store::{Filter, Store, StoreError},
};

/// After it starts. What could not report because Alertfold was not there may be
/// trying again.
const SETTLE: Duration = Duration::from_secs(300);
const EVERY: Duration = Duration::from_secs(30);

/// Held while a job reports and while they are looked at. If not, one that reports
/// at the last moment could be missed right after.
#[derive(Default)]
pub struct Jobs {
    /// The ones that are missed, by source and name.
    missed: Mutex<HashSet<String>>,
}

/// The jobs are kept with the sources, as one of its own. The name of a source
/// cannot have a slash.
fn activity(source: &Source, job: &str) -> String {
    format!("{}/{job}", source.name)
}

/// When it was first expected, for one that has never reported.
fn expected(source: &Source, job: &str) -> String {
    format!("{}/expected", activity(source, job))
}

impl Jobs {
    /// Keeps what jobs say. The key of each event is the name of its job.
    pub async fn report(
        &self,
        app: &App,
        source: &Source,
        events: Vec<Event>,
    ) -> Result<(), StoreError> {
        let _missed = self.missed.lock().await;
        let reported: Vec<_> = events
            .iter()
            .filter(|event| !matches!(event, Event::Notice(_)))
            .map(|event| activity(source, event.key()))
            .collect();
        app.ingest(source, events).await?;
        // Last: if something fails, the job is told and tries again.
        for activity in reported {
            let now = Timestamp::now();
            app.store.ingest(&activity, Vec::new(), now).await?;
        }
        Ok(())
    }

    /// Opens an alert for each one that should have reported.
    async fn check(&self, app: &App, now: Timestamp) -> Result<(), StoreError> {
        let mut missed = self.missed.lock().await;
        for source in &app.settings.sources {
            for job in &source.jobs {
                let activity = activity(source, &job.name);
                let last = app.store.last_event(&activity).await?;
                let expected = expected(source, &job.name);
                let since = match last {
                    Some(last) => last,
                    None => match app.store.last_event(&expected).await? {
                        Some(since) => since,
                        None => {
                            app.store.ingest(&expected, Vec::new(), now).await?;
                            now
                        }
                    },
                };
                if now.duration_since(since) <= job.max_silence.duration() {
                    missed.remove(&activity);
                } else if !missed.contains(&activity) {
                    info!(source = source.name, job = job.name, "has not reported");
                    app.ingest(source, vec![quiet(source, job, last)]).await?;
                    missed.insert(activity);
                }
            }
        }
        Ok(())
    }
}

fn quiet(source: &Source, job: &Job, last: Option<Timestamp>) -> Event {
    let last = last.map_or_else(
        || "It has never reported".to_owned(),
        |at| format!("Last report: {}", at.strftime("%b %-d, %H:%M UTC")),
    );
    let details = Details::new(
        &job.name,
        source.nature.unwrap_or(Nature::Task),
        job.severity,
        format!("{} has not reported", job.name),
    )
    .summary(format!("{last}\nLongest silence: {}", job.max_silence))
    .service(&job.name);
    Event::Firing(job.runs_on(details).clamp())
}

/// When the last of its jobs reported. For its source, Alertfold missing one is
/// also something that happened.
pub async fn last_report(
    store: &dyn Store,
    source: &Source,
) -> Result<Option<Timestamp>, StoreError> {
    let mut last = None;
    for job in &source.jobs {
        last = last.max(store.last_event(&activity(source, &job.name)).await?);
    }
    Ok(last)
}

/// Closes the alerts of the jobs that are no longer in the configuration, because
/// nobody will.
async fn forget(app: &App) -> Result<(), StoreError> {
    let sources = &app.settings.sources;
    for source in sources.iter().filter(|s| s.kind == SourceKind::Jobs) {
        let filter = Filter {
            source: Some(source.name.clone()),
            ..Filter::default()
        };
        let open = app.store.incidents(true, filter, u32::MAX).await?;
        let gone: Vec<_> = open
            .into_iter()
            // It is also its key.
            .filter_map(|incident| incident.service)
            .filter(|name| source.jobs.iter().all(|job| job.name != *name))
            .map(Event::resolved)
            .collect();
        if !gone.is_empty() {
            app.ingest(source, gone).await?;
        }
    }
    Ok(())
}

pub async fn run(app: Arc<App>, mut stop: watch::Receiver<bool>) {
    if let Err(error) = forget(&app).await {
        warn!(%error, "cannot close the alerts of the jobs that are gone");
    }
    let mut wait = SETTLE;
    loop {
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = stop.changed() => return,
        }
        wait = EVERY;
        if let Err(error) = app.jobs.check(&app, Timestamp::now()).await {
            warn!(%error, "cannot look at the jobs");
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;
    use crate::{
        config::Config,
        incident::{Incident, Status},
        store::Sqlite,
    };

    /// With these jobs, and what stops it.
    async fn start(store: &Arc<dyn Store>, jobs: &[&str]) -> (Arc<App>, watch::Sender<bool>) {
        let jobs: String = jobs
            .iter()
            .map(|name| format!("[[sources.jobs]]\nname = \"{name}\"\nmax_silence = \"26h\"\n"))
            .collect();
        let config = Config::parse(&format!(
            "[web]\nno_password = true\n[[sources]]\nname = \"cron\"\nkind = \"jobs\"\n\
             token = {{ env = \"X\" }}\n{jobs}"
        ));
        let token = |_| Ok("jobs-token-0123456789-0123456789".into());
        let config = config.unwrap().with_secrets(token).unwrap();
        let (stop, stopped) = watch::channel(false);
        let app = App::start(config.access, config.settings, store.clone(), &stopped).await;
        (app.unwrap().0, stop)
    }

    fn store() -> Arc<dyn Store> {
        Arc::new(Sqlite::in_memory().unwrap())
    }

    async fn report(app: &App, event: Event) {
        let source = &app.settings.sources[0];
        app.jobs.report(app, source, vec![event]).await.unwrap();
    }

    async fn check(app: &App, hours: i64) {
        let now = Timestamp::now() + SignedDuration::from_hours(hours);
        app.jobs.check(app, now).await.unwrap();
    }

    async fn all(app: &App) -> Vec<Incident> {
        let mut all = Vec::new();
        for open in [true, false] {
            let found = app.store.incidents(open, Filter::default(), 10).await;
            all.extend(found.unwrap());
        }
        all
    }

    #[tokio::test]
    async fn a_job_is_missed_once_until_it_reports() {
        let (app, _stop) = start(&store(), &["backup-db-1"]).await;
        report(&app, Event::resolved("backup-db-1")).await;
        check(&app, 25).await;
        assert!(all(&app).await.is_empty());
        for hours in [27, 28] {
            check(&app, hours).await;
        }
        let [missed] = &all(&app).await[..] else {
            panic!()
        };
        assert_eq!(missed.title, "backup-db-1 has not reported");
        assert!(missed.summary.starts_with("Last report: "));
        assert!(missed.summary.ends_with("\nLongest silence: 26h"));
        assert_eq!((missed.status, missed.count), (Status::Open, 1));

        report(&app, Event::resolved("backup-db-1")).await;
        check(&app, 1).await;
        assert_eq!(all(&app).await[0].status, Status::Resolved);
        // And the next time it is another one.
        check(&app, 27).await;
        assert_eq!(all(&app).await.len(), 2);
    }

    #[tokio::test]
    async fn one_that_never_reports_is_missed_too() {
        let store = store();
        let (app, _stop) = start(&store, &["backup-db-1"]).await;
        check(&app, 0).await;
        check(&app, 25).await;
        assert!(all(&app).await.is_empty());
        // Starting again does not give it more time.
        let (app, _stop) = start(&store, &["backup-db-1"]).await;
        check(&app, 27).await;
        assert!(all(&app).await[0].summary.starts_with("It has never"));
        let source = &app.settings.sources[0];
        assert_eq!(last_report(&*store, source).await.unwrap(), None);
    }

    #[tokio::test]
    async fn one_that_fails_and_then_stops_is_the_same_alert() {
        let (app, _stop) = start(&store(), &["backup-db-1", "report"]).await;
        let source = &app.settings.sources[0];
        let failed = crate::sources::parse(source, None, b"job=backup-db-1&status=1");
        report(&app, failed.unwrap().remove(0)).await;
        check(&app, 25).await;
        assert_eq!(all(&app).await[0].title, "backup-db-1 failed");
        check(&app, 27).await;
        let all = all(&app).await;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].title, "backup-db-1 has not reported");
    }

    #[tokio::test]
    async fn the_alert_of_a_job_that_is_gone_is_closed() {
        let store = store();
        let (app, _stop) = start(&store, &["backup-db-1", "report"]).await;
        for hours in [0, 27] {
            check(&app, hours).await;
        }
        let (app, _stop) = start(&store, &["report"]).await;
        forget(&app).await.unwrap();
        let open = app.store.incidents(true, Filter::default(), 10).await;
        let open = open.unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].service.as_deref(), Some("report"));
    }
}
