#![no_main]

use alertfold::settings::{Job, Silence, Source, SourceKind};
use alertfold_sdk::{Nature, Severity};
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

macro_rules! source_kinds {
    ($($variant:ident),+ $(,)?) => {
        const ALL_KINDS: &[SourceKind] = &[$(SourceKind::$variant),+];

        // Single source of truth: fails to compile if a SourceKind variant is added.
        const fn _assert_all_kinds(kind: SourceKind) {
            match kind {
                $(SourceKind::$variant => {})+
            }
        }
    };
}

source_kinds!(
    Events,
    Alertmanager,
    Gatus,
    Diun,
    Watchtower,
    Trivy,
    Crowdsec,
    Fail2ban,
    Beszel,
    Healthchecks,
    UptimeKuma,
    Jobs,
    Github,
    Tls,
    Proxmox,
    Pbs,
);

const GITHUB_EVENTS: &[&str] = &[
    "dependabot_alert",
    "code_scanning_alert",
    "secret_scanning_alert",
    "workflow_run",
    "ping",
];

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    kind_idx: u8,
    nature_idx: Option<u8>,
    allowed_natures_mask: Option<u8>,
    success_notices: bool,
    github_event_idx: Option<u8>,
    body: &'a [u8],
}

fuzz_target!(|input: Input<'_>| {
    let kind = ALL_KINDS[usize::from(input.kind_idx) % ALL_KINDS.len()];
    let nature = input
        .nature_idx
        .map(|idx| Nature::ALL[usize::from(idx) % Nature::ALL.len()]);
    const { assert!(Nature::ALL.len() <= u8::BITS as usize) };
    let allowed_natures = input.allowed_natures_mask.map(|mask| {
        Nature::ALL
            .iter()
            .copied()
            .enumerate()
            .filter(|(i, _)| (mask & (1 << i)) != 0)
            .map(|(_, n)| n)
            .collect()
    });
    let github_event = input
        .github_event_idx
        .map(|idx| GITHUB_EVENTS[usize::from(idx) % GITHUB_EVENTS.len()]);

    let jobs = if kind == SourceKind::Jobs {
        vec![Job {
            name: "backup".to_owned(),
            max_silence: Silence::try_from("26h".to_owned()).expect("valid silence"),
            severity: Severity::Warning,
            server: Some("db-1".to_owned()),
        }]
    } else {
        Vec::new()
    };

    let source = Source {
        name: "fuzz".to_owned(),
        kind,
        token: "fuzz-token-0123456789".into(),
        nature,
        allowed_natures,
        success_notices: input.success_notices
            && matches!(
                kind,
                SourceKind::Proxmox | SourceKind::Pbs | SourceKind::Jobs | SourceKind::Healthchecks
            ),
        allowed_destinations: None,
        stale_after_hours: None,
        metrics_url: None,
        read: None,
        jobs,
        checks: Vec::new(),
    };

    let _ = alertfold::sources::parse(&source, github_event, input.body);
});
