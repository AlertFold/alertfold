#![no_main]

use alertfold::settings::{Job, Silence, Source, SourceKind};
use alertfold_sdk::{Nature, Severity};
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

const ALL_KINDS: &[SourceKind] = &[
    SourceKind::Events,
    SourceKind::Alertmanager,
    SourceKind::Gatus,
    SourceKind::Diun,
    SourceKind::Watchtower,
    SourceKind::Trivy,
    SourceKind::Crowdsec,
    SourceKind::Fail2ban,
    SourceKind::Beszel,
    SourceKind::Healthchecks,
    SourceKind::UptimeKuma,
    SourceKind::Jobs,
    SourceKind::Github,
];

// Fails to compile if a new SourceKind variant is added without updating ALL_KINDS.
const fn _assert_all_kinds(kind: SourceKind) {
    match kind {
        SourceKind::Events
        | SourceKind::Alertmanager
        | SourceKind::Gatus
        | SourceKind::Diun
        | SourceKind::Watchtower
        | SourceKind::Trivy
        | SourceKind::Crowdsec
        | SourceKind::Fail2ban
        | SourceKind::Beszel
        | SourceKind::Healthchecks
        | SourceKind::UptimeKuma
        | SourceKind::Jobs
        | SourceKind::Github => {}
    }
}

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
        allowed_destinations: None,
        stale_after_hours: None,
        metrics_url: None,
        jobs,
    };

    let _ = alertfold::sources::parse(&source, github_event, input.body);
});
