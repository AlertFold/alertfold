//! The pages made for some kinds of sources. What those in `KINDS` send is only in them,
//! and not in the lists of all the alerts, where it would hide the rest.

pub mod attacks;
pub mod crowdsec;
pub mod software;
pub mod websites;

use crate::{
    incident::Incident,
    settings::{Settings, SourceKind},
    store::{Store, StoreError},
};

/// How many alerts are in memory at once when all of them are read.
const AT_ONCE: u32 = 500;

const KINDS: &[SourceKind] = &[SourceKind::Crowdsec, SourceKind::Fail2ban];

/// The names of the sources that have a page of their own.
pub fn sources(settings: &Settings) -> Vec<String> {
    let has = |kind| KINDS.contains(&kind);
    let sources = settings.sources.iter().filter(|source| has(source.kind));
    sources.map(|source| source.name.clone()).collect()
}

/// Gives all that is kept of these sources to `take`, the last one first. There can be a
/// lot of it, and between some and the next ones the store does other things.
pub async fn each(
    store: &dyn Store,
    sources: Vec<String>,
    mut take: impl FnMut(Incident),
) -> Result<(), StoreError> {
    let mut before = None;
    loop {
        let some = store.told_before(sources.clone(), before, AT_ONCE).await?;
        let Some(last) = some.last() else {
            return Ok(());
        };
        before = Some(last.id);
        some.into_iter().for_each(&mut take);
    }
}

#[cfg(test)]
mod tests {
    use alertfold_sdk::{Event, Severity};

    use super::*;
    use crate::store::{
        Routed, Sqlite,
        suite::{at, details},
    };

    #[tokio::test]
    async fn all_of_them_are_read_once_and_the_last_one_first() {
        let store = Sqlite::in_memory().unwrap();
        let routed = |n| Routed {
            copy: None,
            hosts: Default::default(),
            event: Event::Notice(details(&format!("n{n}"), Severity::Info)),
            destinations: vec![],
        };
        let events = (0..=2 * AT_ONCE).map(routed).collect();
        store.ingest("test", events, at(0)).await.unwrap();
        let mut ids = Vec::new();
        let read = each(&store, vec!["test".to_owned()], |one| ids.push(one.id));
        read.await.unwrap();
        assert_eq!(ids.len(), 2 * AT_ONCE as usize + 1);
        assert!(ids.is_sorted_by(|a, b| a > b));
    }
}
