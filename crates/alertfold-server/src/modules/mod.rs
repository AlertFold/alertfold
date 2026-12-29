//! The pages made for some kinds of sources. What those in `KINDS` send is only in them,
//! and not in the lists of all the alerts, where it would hide the rest.

pub mod attacks;
pub mod crowdsec;
pub mod software;
pub mod websites;

use crate::settings::{Settings, SourceKind};

const KINDS: &[SourceKind] = &[SourceKind::Crowdsec, SourceKind::Fail2ban];

/// The names of the sources that have a page of their own.
pub fn sources(settings: &Settings) -> Vec<String> {
    let has = |kind| KINDS.contains(&kind);
    let sources = settings.sources.iter().filter(|source| has(source.kind));
    sources.map(|source| source.name.clone()).collect()
}
