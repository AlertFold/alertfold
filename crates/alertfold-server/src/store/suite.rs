//! What any [`Store`] has to do. `store_suite!` makes a test of each of these, with a
//! function that gives an empty store:
//!
//! ```ignore
//! async fn new() -> MyStore { ... }
//! alertfold::store_suite!(new);
//! ```
//!
//! A new one goes in the list too. None of them knows how a store numbers its
//! incidents.

#![allow(clippy::unwrap_used, reason = "it is test code")]

use std::{collections::BTreeSet, sync::Arc};

use alertfold_sdk::{Details, Event, Nature, Severity, SubjectKind};
use jiff::Timestamp;

use super::{
    Action, Filter, Health, MANY_ATTEMPTS, Next, Page, Pending, PendingGroup, RESET_AFTER, Routed,
    Sort, SortBy, Store, Target, Tells,
};
use crate::{
    checks::{Check, Condition, Minutes, Reading},
    grouping::GroupingConfig,
    incident::{ChangeKind, Incident, Related, Relatives, Status},
    settings::Server,
    subjects::Known,
};

#[macro_export]
macro_rules! store_suite {
    ($new:path) => {
        $crate::store_suite! { $new =>
            repeats_are_one_incident_and_one_delivery,
            what_is_not_repeated_is_closed_without_an_end,
            what_several_copies_report_ends_when_all_say_so,
            an_end_without_a_name_is_of_all_the_copies,
            it_is_as_bad_as_the_worst_that_a_copy_still_reports,
            what_a_copy_said_before_does_not_go_where_it_no_longer_may,
            an_alert_goes_where_the_copy_that_it_is_about_sends_it,
            the_end_of_another_time_is_not_of_this_one,
            who_has_an_alert_hears_of_it_until_it_ends,
            what_is_said_meanwhile_keeps_its_own_destinations,
            what_the_copies_said_gets_the_new_names_too,
            a_report_without_a_name_is_of_one_more_copy,
            a_copy_that_is_there_no_more_does_not_keep_it_open,
            what_is_over_for_nobody_does_not_wait_for_silent_copies,
            a_change_and_the_end_are_delivered,
            a_change_during_a_delivery_stays_pending,
            a_problem_that_comes_back_is_a_new_incident,
            a_notice_is_told_once,
            the_most_severe_goes_first,
            a_failure_waits_but_retries_continue_after_a_hundred_attempts,
            removed_destinations_cannot_pass_on_old_deliveries,
            what_was_for_somebody_else_is_only_told_if_it_is_reported_again,
            what_waits_is_only_for_who_may_hear_of_its_source,
            a_message_that_is_left_without_alerts_gets_no_new_ones,
            a_shared_message_goes_on_only_with_what_is_left,
            a_notice_that_changes_is_only_for_who_may_hear_of_it,
            only_what_ended_is_pruned,
            what_somebody_has_to_hear_of_is_not_pruned,
            a_group_that_waits_is_not_pruned,
            what_is_left_for_later_is_not_pruned,
            what_went_quiet_is_kept_from_when_it_was_closed,
            filters_combine,
            a_list_is_read_in_pages_and_in_any_order,
            only_an_open_incident_of_the_destination_can_be_acted_on,
            a_silenced_problem_that_comes_back_is_told_when_the_silence_ends,
            a_silence_does_not_hide_what_gets_worse,
            what_is_silenced_and_ends_on_its_way_is_told_only_if_it_arrived,
            what_is_told_again_on_its_way_is_a_new_message,
            who_may_not_hear_of_it_does_not_come_back_with_what_was_on_its_way,
            what_takes_the_place_of_another_has_its_message,
            what_takes_the_place_of_one_on_its_way_has_its_message,
            a_destination_that_comes_back_starts_again,
            one_on_its_way_has_its_message_after_two_changes,
            what_is_told_again_while_another_takes_its_place_is_told_once,
            cleanup_during_a_group_send_keeps_the_receipt,
            a_group_silenced_on_its_way_is_told_the_end,
            the_end_is_told_if_it_was_told_before_a_silence,
            the_history_says_what_happened,
            spans_are_those_going_on_since_then,
            what_is_open_or_recent_can_be_read_apart,
            some_sources_can_be_read_apart,
            a_lot_is_read_a_bit_at_a_time,
            a_destination_is_stuck_until_something_arrives,
            who_shares_a_message_can_be_chosen,
            what_is_known_to_be_the_same_can_share_a_message,
            what_others_say_of_the_same_thing_is_found,
            what_happens_near_is_found_only_if_it_was_then,
            an_attack_is_only_related_to_its_attacker,
            a_notice_told_again_is_not_near_what_came_in_between,
            a_server_can_get_its_name_later,
            a_message_does_not_take_more_than_it_may,
            the_first_one_can_wait_but_not_if_it_is_urgent,
            one_that_waits_is_told_at_once_when_it_becomes_urgent,
            one_that_ended_is_not_urgent,
            what_could_not_be_sent_goes_together,
            a_group_that_failed_is_tried_again_as_a_whole,
            repeats_after_a_long_outage_allow_at_most_one_early_retry,
            a_change_after_a_long_outage_hurries_the_whole_group,
            an_urgent_one_gets_one_early_attempt_for_its_group,
            one_that_becomes_urgent_gives_an_early_attempt_to_its_group,
            what_becomes_urgent_on_its_way_gives_an_early_attempt,
            what_gets_worse_is_news_even_if_it_was_already_urgent,
            what_failed_before_a_silence_does_not_hide_that_it_got_worse,
            the_end_of_a_silence_does_not_use_the_early_attempt,
            what_is_no_news_gives_no_early_attempt,
            what_happens_to_an_urgent_one_gives_no_other_early_attempt,
            one_that_comes_back_was_still_not_delivered,
            one_that_comes_back_does_not_use_the_early_attempt,
            one_that_comes_back_has_a_place_in_a_full_group,
            the_same_check_is_kept_once,
            a_website_is_down_since_the_last_time_that_it_was_up,
            a_check_from_long_ago_is_not_kept,
            one_that_comes_back_while_it_is_down_does_not_say_since_when,
            one_check_after_a_long_stop_is_not_true_for_days,
            each_copy_is_true_for_as_long_as_it_usually_is,
            one_that_seldom_checks_counts_for_as_long_as_it_usually_does,
            what_is_no_longer_kept_was_not_the_same_outage,
            this_hour_goes_on_without_new_checks,
            it_is_up_for_as_long_as_the_check_that_says_so,
            two_checks_do_not_say_that_it_is_checked_seldom,
            what_comes_later_says_how_often_it_was_checked,
            how_the_checks_arrive_does_not_change_what_is_known,
            copies_that_swap_their_addresses_are_not_counted_twice,
            what_it_met_never_says_the_opposite,
            one_that_is_checked_each_day_is_known,
            what_was_known_stays_when_a_late_check_comes_after_pruning,
            nobody_knows_how_it_was_while_nobody_checked_it,
            old_checks_that_are_far_apart_count_until_nothing_is_known,
            a_website_is_up_if_some_copy_or_place_reaches_it,
            a_copy_that_stops_leaves_no_gap,
            a_website_that_is_checked_seldom_is_still_known,
            an_hour_is_counted_again_once_it_is_over,
            two_copies_can_check_at_the_same_time,
            a_copy_with_another_address_is_not_counted_twice,
            what_another_source_says_of_an_old_hour_is_added,
            it_is_down_since_the_last_copy_stopped_reaching_it,
            old_checks_are_only_of_new_websites,
            checks_become_hours_and_hours_end,
            only_what_waits_after_a_failure_uses_the_early_attempt,
            another_try_by_hand_gives_another_early_attempt,
            a_button_of_a_group_is_for_the_ones_it_shows,
            a_recurring_alert_does_not_join_another_servers_message,
            renaming_a_server_keeps_its_group_retry_backoff,
            a_quietly_closed_alert_stays_related_to_overlapping_ones,
            a_website_named_like_a_server_gets_its_server_on_rename,
            a_website_that_moves_takes_its_alerts_to_the_other_server,
            a_website_that_moves_leaves_no_alert_in_both_servers,
            each_host_of_an_alert_changes_of_server_on_its_own,
            a_website_that_moves_goes_with_the_others_of_its_server,
            one_that_changes_of_server_while_it_waits_changes_of_message,
            what_a_sent_message_did_not_tell_changes_of_message,
            a_name_takes_what_was_not_told_out_of_a_sent_message,
            a_name_keeps_together_what_got_worse,
            a_name_and_another_server_at_once_do_not_mix,
            one_that_changes_of_server_while_it_is_sent_stays_in_its_message,
            what_leaves_a_message_that_failed_leaves_the_last_time_as_it_was,
            what_leaves_a_message_leaves_what_it_told_of_the_last_time,
            only_what_failed_takes_its_early_attempt_along,
            a_website_does_not_join_a_server_when_the_rules_change,
            one_that_leaves_an_urgent_message_waits_as_it_had_to,
            one_that_changes_of_server_after_a_failure_still_waits,
            one_that_waits_alone_takes_its_message_to_the_other_server,
            a_name_that_tells_apart_what_waits_splits_its_message,
            a_message_that_was_left_empty_takes_nobody,
            what_leaves_a_message_does_not_wait_again,
            what_waits_goes_together_once_it_has_the_same_name,
            what_leaves_a_message_after_a_failure_is_no_news,
            what_got_worse_since_it_failed_is_news_where_it_goes,
            one_that_goes_alone_finds_its_message_after_a_name,
            what_was_heard_does_not_go_with_a_name_to_another_server,
            what_waits_joins_the_sent_message_of_where_it_goes,
            what_got_worse_goes_with_the_others_of_its_message,
            whatever_happens_a_message_is_of_one_server_and_in_time,
        }
    };
    ($new:path => $($name:ident,)*) => {$(
        #[tokio::test]
        async fn $name() {
            $crate::store::suite::$name($new).await;
        }
    )*};
}

pub fn at(second: i64) -> Timestamp {
    Timestamp::from_second(1_800_000_000 + second).unwrap()
}

pub fn details(key: &str, severity: Severity) -> Details {
    Details::new(key, Nature::Outage, severity, format!("{key} is down"))
}

pub async fn send(store: &dyn Store, event: Event, second: i64) {
    let events = vec![Routed {
        copy: None,
        hosts: Default::default(),
        event,
        destinations: vec!["ops".into()],
    }];
    store.ingest("test", events, at(second)).await.unwrap();
}

pub async fn all(store: &dyn Store) -> Vec<Incident> {
    let mut all = Vec::new();
    for open in [true, false] {
        let found = store.incidents(open, Filter::default(), 100).await;
        all.extend(found.unwrap());
    }
    all
}

pub async fn pending(store: &dyn Store, second: i64) -> Option<Pending> {
    match store
        .next_pending("ops", Arc::default(), at(second))
        .await
        .unwrap()?
    {
        Next::One(pending) => Some(*pending),
        Next::Group(group) => panic!("{group:?}"),
    }
}

pub async fn repeats_are_one_incident_and_one_delivery<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for second in 0..3 {
        send(
            &store,
            Event::Firing(details("db-1", Severity::Critical)),
            second,
        )
        .await;
    }
    let [incident] = &all(&store).await[..] else {
        panic!()
    };
    assert_eq!(
        (incident.count, incident.first_seen, incident.last_seen),
        (3, at(0), at(2))
    );

    let first = pending(&store, 3).await.unwrap();
    assert_eq!((first.revision, first.told), (1, None));
    store
        .delivered("ops", &first, vec!["m1".into()])
        .await
        .unwrap();
    send(
        &store,
        Event::Firing(details("db-1", Severity::Critical)),
        4,
    )
    .await;
    assert!(pending(&store, 5).await.is_none());
}

pub async fn what_is_not_repeated_is_closed_without_an_end<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for key in ["db-1", "app-1"] {
        send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
    }
    store.ingest("other", vec![], at(0)).await.unwrap();
    send(
        &store,
        Event::Firing(details("app-1", Severity::Warning)),
        3_600,
    )
    .await;
    let close = async |source, now| {
        let before = at(now - 3_600);
        store.close_quiet(source, before, at(now)).await.unwrap()
    };
    assert_eq!(close("other", 3_600).await, 0);
    assert_eq!(close("test", 3_599).await, 0);
    assert_eq!(close("test", 3_600).await, 1);
    assert_eq!(close("test", 3_600).await, 0);

    let all = all(&store).await;
    let closed = all.iter().find(|i| i.title == "db-1 is down").unwrap();
    assert_eq!(closed.status, Status::Resolved);
    assert_eq!(closed.quiet().as_deref(), Some("1h 0m"));
    assert_eq!((closed.duration(), closed.last_seen), (None, at(0)));

    // If it was still going on, it is a new one.
    send(
        &store,
        Event::Firing(details("db-1", Severity::Warning)),
        3_700,
    )
    .await;
    let open = store.incidents(true, Filter::default(), 9).await.unwrap();
    assert_eq!(open.len(), 2);
}

async fn send_from(store: &dyn Store, copy: &str, event: Event, second: i64) {
    let events = vec![Routed {
        copy: Some(copy.into()),
        hosts: Default::default(),
        event,
        destinations: vec!["ops".into()],
    }];
    store.ingest("test", events, at(second)).await.unwrap();
}

fn down() -> Event {
    Event::Firing(details("db-1", Severity::Warning))
}

async fn copies_of(store: &dyn Store, id: i64) -> Vec<(String, bool, Timestamp)> {
    let copies = store.copies(id).await.unwrap().into_iter();
    copies
        .map(|copy| (copy.name, copy.failing, copy.at))
        .collect()
}

async fn none_open(store: &dyn Store) -> bool {
    let all = all(store).await;
    all.iter().all(|incident| incident.status != Status::Open)
}

pub async fn what_several_copies_report_ends_when_all_say_so<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let over = || Event::resolved("db-1");
    send_from(&store, "a", down(), 0).await;
    send_from(&store, "b", down(), 1).await;
    let first = pending(&store, 1).await.unwrap();
    let sent = store.delivered("ops", &first, vec!["m1".into()]);
    sent.await.unwrap();

    send_from(&store, "a", over(), 2).await;
    // One that did not report it, and the same one again.
    send_from(&store, "c", over(), 3).await;
    send_from(&store, "a", over(), 4).await;
    let [open] = &all(&store).await[..] else {
        panic!()
    };
    assert_eq!((open.status, open.count), (Status::Open, 2));
    assert!(pending(&store, 5).await.is_none(), "nothing to tell");
    let said = [("b".into(), true, at(1)), ("a".into(), false, at(2))];
    assert_eq!(copies_of(&store, open.id).await, said);

    // It fails for the first one again, so it waits for both.
    send_from(&store, "a", down(), 6).await;
    send_from(&store, "b", over(), 7).await;
    assert_eq!(all(&store).await[0].status, Status::Open);
    send_from(&store, "a", over(), 8).await;
    let ended = &all(&store).await[0];
    assert_eq!(ended.status, Status::Resolved);
    assert_eq!(ended.resolved_at, Some(at(8)));
    assert!(ended.quiet().is_none());
    assert!(copies_of(&store, ended.id).await.is_empty());
    let end = pending(&store, 9).await.unwrap();
    assert_eq!(end.incident.status, Status::Resolved);

    // The next time does not remember who reported the one before.
    send_from(&store, "a", down(), 10_000).await;
    send_from(&store, "a", over(), 10_001).await;
    assert!(none_open(&store).await);
}

pub async fn it_is_as_bad_as_the_worst_that_a_copy_still_reports<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let of = |severity, title: &str| {
        let mut details = details("db-1", severity);
        details.title = title.to_owned();
        details.about = vec![alertfold_sdk::Subject {
            kind: SubjectKind::Server,
            value: title.to_owned(),
        }];
        Event::Firing(details)
    };
    let over = || Event::resolved("db-1");
    // The first one may have no name.
    for first in [Some("a"), None] {
        let store = new().await;
        let say = async |copy: Option<&str>, event, second| match copy {
            Some(copy) => send_from(&store, copy, event, second).await,
            None => send(&store, event, second).await,
        };
        let now = async || {
            let one = all(&store).await.remove(0);
            (
                one.status,
                one.severity,
                one.title,
                one.count,
                one.last_seen,
            )
        };
        say(first, of(Severity::Critical, "all"), 0).await;
        say(Some("b"), of(Severity::Warning, "some"), 1).await;
        let bad = (Status::Open, Severity::Critical, "all".to_owned());
        let bad = (bad.0, bad.1, bad.2, 2, at(1));
        assert_eq!(now().await, bad, "{first:?}");
        say(Some("b"), over(), 2).await;
        assert_eq!(now().await, bad, "{first:?}");
    }

    // It gets better when the one that said the worst does, and is told.
    let store = new().await;
    send_from(&store, "a", of(Severity::Critical, "all"), 0).await;
    send_from(&store, "b", of(Severity::Warning, "some"), 1).await;
    let told = pending(&store, 1).await.unwrap();
    store
        .delivered("ops", &told, vec!["m1".into()])
        .await
        .unwrap();
    send_from(&store, "a", over(), 2).await;
    let left = all(&store).await.remove(0);
    assert_eq!(
        (left.severity, left.title.as_str()),
        (Severity::Warning, "some")
    );
    assert_eq!((left.count, left.last_seen), (2, at(1)));
    assert_eq!(left.about[0].value, "some");
    let told = pending(&store, 3).await.unwrap();
    assert_eq!(told.incident.severity, Severity::Warning);
    // And worse if that one says so.
    send_from(&store, "b", of(Severity::Critical, "all"), 4).await;
    assert_eq!(all(&store).await[0].severity, Severity::Critical);
    send_from(&store, "b", over(), 5).await;
    assert!(none_open(&store).await);
}

async fn route_again(store: &dyn Store, to: &str) {
    let all = store.reports().await.unwrap().into_iter();
    let all = all.map(|report| (report, vec![to.to_owned()]));
    store.send_reports(all.collect()).await.unwrap();
}

pub async fn what_a_copy_said_before_does_not_go_where_it_no_longer_may<S: Store>(
    new: impl AsyncFn() -> S,
) {
    // The first one may have no name.
    for first in [Some("a"), None] {
        let store = new().await;
        let say = async |copy: Option<&str>, event, to: &str, second| {
            let one = Routed {
                copy: copy.map(str::to_owned),
                event,
                hosts: Default::default(),
                destinations: vec![to.to_owned()],
            };
            store.ingest("test", vec![one], at(second)).await.unwrap();
        };
        let of = |severity| Event::Firing(details("db-1", severity));
        let next = async |destination: &str, second| {
            let next = store.next_pending(destination, Arc::default(), at(second));
            next.await.unwrap().is_some()
        };
        say(first, of(Severity::Critical), "ops", 0).await;
        assert!(next("ops", 0).await);
        // The configuration changes, and it starts again.
        let allowed = vec![("test".to_owned(), vec!["keep".to_owned()])];
        assert_eq!(store.retain_allowed(allowed).await.unwrap(), 1);
        // As the app does before one with a name speaks.
        let apart = store.set_apart("test", vec!["db-1".to_owned()], at(1));
        assert_eq!(apart.await.unwrap().len(), usize::from(first.is_none()));
        route_again(&store, "keep").await;
        say(Some("b"), of(Severity::Warning), "keep", 1).await;
        assert_eq!(all(&store).await[0].severity, Severity::Critical);
        assert!(next("keep", 1).await && !next("ops", 1).await);
        say(Some("b"), Event::resolved("db-1"), "keep", 2).await;
        assert!(next("keep", 2).await && !next("ops", 2).await);
    }
}

pub async fn an_alert_goes_where_the_copy_that_it_is_about_sends_it<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let say = async |copy: &str, event, to: &[&str], second| {
        let one = Routed {
            copy: Some(copy.to_owned()),
            event,
            hosts: Default::default(),
            destinations: to.iter().map(|to| (*to).to_owned()).collect(),
        };
        store.ingest("test", vec![one], at(second)).await.unwrap();
    };
    let of = |severity| Event::Firing(details("db-1", severity));
    let next = async |destination: &str, second| {
        let next = store.next_pending(destination, Arc::default(), at(second));
        next.await.unwrap().is_some()
    };
    say("a", of(Severity::Critical), &["security"], 0).await;
    say("b", of(Severity::Warning), &["outages", "gone"], 1).await;
    assert!(next("security", 1).await && !next("outages", 1).await);
    // It starts again, and each one goes to another place.
    let all_said = store.reports().await.unwrap().into_iter().map(|report| {
        let to = match report.details.severity {
            Severity::Critical => "security",
            _ => "outages",
        };
        (report, vec![to.to_owned()])
    });
    store.send_reports(all_said.collect()).await.unwrap();
    // Now it is about what the other one says.
    say("a", Event::resolved("db-1"), &[], 2).await;
    assert_eq!(all(&store).await[0].severity, Severity::Warning);
    assert!(next("outages", 2).await && !next("gone", 2).await);
}

pub async fn what_the_copies_said_gets_the_new_names_too<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::{Server as Machine, Site};
    let store = new().await;
    let of = |severity| {
        let details = details("db-1", severity).about(Machine, "10.20.0.11");
        Event::Firing(details.about(Site, "shop.example.com"))
    };
    send_from(&store, "a", of(Severity::Critical), 0).await;
    let server = Server {
        name: "edge-1".into(),
        aliases: vec!["10.20.0.11".into()],
        sites: vec!["shop.example.com".into()],
    };
    let known = Known::new(&[server]).unwrap();
    store.rename(known.clone()).await.unwrap();
    let about = async || {
        let mut about = all(&store).await.remove(0).about;
        about.sort();
        about
    };
    let renamed = about().await;
    assert!(renamed.iter().any(|one| one.value == "edge-1"));
    // The first one is still the worst, and it is told again as it was said.
    let event = of(Severity::Warning);
    let one = Routed {
        copy: Some("b".to_owned()),
        hosts: known.hosts_of(&event),
        event: known.read(event),
        destinations: vec!["ops".to_owned()],
    };
    store.ingest("test", vec![one], at(1)).await.unwrap();
    assert_eq!(all(&store).await[0].severity, Severity::Critical);
    assert_eq!(about().await, renamed);
}

pub async fn what_is_said_meanwhile_keeps_its_own_destinations<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let say = async |copy: Option<&str>, nature, severity, to: &str, second| {
        let mut details = details("db-1", severity);
        details.nature = nature;
        let one = Routed {
            copy: copy.map(str::to_owned),
            event: Event::Firing(details),
            hosts: Default::default(),
            destinations: vec![to.to_owned()],
        };
        store.ingest("test", vec![one], at(second)).await.unwrap();
    };
    say(None, Nature::Outage, Severity::Warning, "old", 0).await;
    let apart = store.set_apart("test", vec!["db-1".to_owned()], at(1));
    let apart = apart.await.unwrap();
    // It changes before anybody says where that goes.
    say(None, Nature::Task, Severity::Critical, "tasks", 1).await;
    let to = vec!["ops".to_owned()];
    let all = apart.into_iter().map(|report| (report, to.clone()));
    store.send_reports(all.collect()).await.unwrap();
    say(Some("a"), Nature::Outage, Severity::Warning, "old", 2).await;
    assert!(pending(&store, 2).await.is_none());
}

/// Routes say who receives it, and not who hears of what changes.
pub async fn who_has_an_alert_hears_of_it_until_it_ends<S: Store>(new: impl AsyncFn() -> S) {
    for (first, second) in [(None, None), (Some("a"), Some("b"))] {
        let store = new().await;
        let say = async |copy: Option<&str>, event, to: &[&str], second| {
            let one = Routed {
                copy: copy.map(str::to_owned),
                event,
                hosts: Default::default(),
                destinations: to.iter().map(|to| (*to).to_owned()).collect(),
            };
            store.ingest("test", vec![one], at(second)).await.unwrap();
        };
        let hears = async |destination: &str, second| {
            let next = store.next_pending(destination, Arc::default(), at(second));
            let Some(Next::One(one)) = next.await.unwrap() else {
                return None;
            };
            let refs = vec![destination.to_owned()];
            let told = store.delivered(destination, &one, refs);
            told.await.unwrap();
            Some((one.incident.status, one.incident.nature))
        };
        let of = |nature, severity| {
            let mut details = details("db-1", severity);
            details.nature = nature;
            Event::Firing(details)
        };
        let outage = of(Nature::Outage, Severity::Warning);
        say(first, outage, &["hook"], 0).await;
        assert_eq!(hears("hook", 0).await, Some((Status::Open, Nature::Outage)));
        let task = of(Nature::Task, Severity::Critical);
        say(second, task, &["ops"], 1).await;
        for destination in ["hook", "ops"] {
            let heard = hears(destination, 1).await;
            assert_eq!(heard, Some((Status::Open, Nature::Task)), "{destination}");
        }
        for (copy, second) in [(first, 2), (second, 3)] {
            say(copy, Event::resolved("db-1"), &[], second).await;
        }
        for destination in ["hook", "ops"] {
            let heard = hears(destination, 3).await;
            assert_eq!(
                heard,
                Some((Status::Resolved, Nature::Task)),
                "{destination}"
            );
        }
    }
}

pub async fn the_end_of_another_time_is_not_of_this_one<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send_from(&store, "a", down(), 0).await;
    // It comes late, and this one never reported it.
    send_from(&store, "b", Event::resolved("db-1"), 1).await;
    let open = all(&store).await[0].id;
    assert_eq!(copies_of(&store, open).await, [("a".into(), true, at(0))]);
    assert_eq!(store.close_left(at(100_000), at(200_000)).await.unwrap(), 0);
    assert!(!none_open(&store).await);
}

pub async fn an_end_without_a_name_is_of_all_the_copies<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send_from(&store, "a", down(), 0).await;
    send_from(&store, "b", down(), 1).await;
    send(&store, Event::resolved("db-1"), 2).await;
    assert_eq!(all(&store).await[0].status, Status::Resolved);
}

pub async fn a_report_without_a_name_is_of_one_more_copy<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let over = || Event::resolved("db-1");
    // Before the one with a name, after it, and when that one never reported it.
    let stories: [&[Option<&str>]; 3] = [&[None, Some("a")], &[Some("a"), None], &[None]];
    for (story, reports) in stories.into_iter().enumerate() {
        let start = 10_000 * i64::try_from(story).unwrap();
        let mut nameless = start;
        for (copy, second) in reports.iter().zip(start..) {
            match copy {
                Some(copy) => send_from(&store, copy, down(), second).await,
                None => {
                    send(&store, down(), second).await;
                    nameless = second;
                }
            }
        }
        send_from(&store, "a", over(), start + 5).await;
        assert!(!none_open(&store).await, "{reports:?}");
        let open = all(&store).await[0].id;
        let copies = copies_of(&store, open).await;
        assert_eq!(copies[0], (String::new(), true, at(nameless)));
        send(&store, over(), start + 6).await;
        assert!(none_open(&store).await, "{reports:?}");
    }

    // Without any name there is nothing to keep.
    send(&store, down(), 50_000).await;
    send(&store, down(), 50_001).await;
    let open = all(&store).await[0].id;
    assert!(copies_of(&store, open).await.is_empty());
}

pub async fn a_copy_that_is_there_no_more_does_not_keep_it_open<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let close = async |now: i64| {
        let closed = store.close_left(at(now - 3_600), at(now)).await;
        closed.unwrap()
    };
    send_from(&store, "a", down(), 0).await;
    send_from(&store, "b", down(), 0).await;
    // It had failed for long without saying it again, which is no reason to close it now.
    send_from(&store, "a", Event::resolved("db-1"), 10_000).await;
    assert_eq!(close(10_060).await, 0);
    // Saying again that it is over does not put it off.
    send_from(&store, "a", Event::resolved("db-1"), 13_000).await;
    assert_eq!(close(13_599).await, 0);
    assert_eq!(close(13_600).await, 1);
    assert_eq!(close(13_600).await, 0);
    let closed = &all(&store).await[0];
    assert_eq!(closed.status, Status::Resolved);
    assert!(closed.quiet().is_some(), "nobody said that it ended");

    // One that says it again is still there.
    send_from(&store, "a", down(), 20_000).await;
    send_from(&store, "b", down(), 20_000).await;
    send_from(&store, "a", Event::resolved("db-1"), 20_001).await;
    send_from(&store, "b", down(), 23_000).await;
    assert_eq!(close(26_599).await, 0);
    assert_eq!(close(26_600).await, 1);

    // Nor does it close what is still reported, if a copy lost its name.
    send_from(&store, "a", down(), 40_000).await;
    send_from(&store, "b", down(), 40_000).await;
    send_from(&store, "a", Event::resolved("db-1"), 40_001).await;
    send(&store, down(), 43_000).await;
    assert_eq!(close(46_599).await, 0);
    assert_eq!(close(46_600).await, 1);
}

pub async fn what_is_over_for_nobody_does_not_wait_for_silent_copies<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    send_from(&store, "a", down(), 0).await;
    send_from(&store, "b", down(), 0).await;
    assert_eq!(store.close_left(at(100_000), at(200_000)).await.unwrap(), 0);
    assert_eq!(all(&store).await[0].status, Status::Open);
}

pub async fn a_change_and_the_end_are_delivered<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    let first = pending(&store, 0).await.unwrap();
    store
        .delivered("ops", &first, vec!["m1".into()])
        .await
        .unwrap();

    send(
        &store,
        Event::Firing(details("db-1", Severity::Critical)),
        1,
    )
    .await;
    let change = pending(&store, 1).await.unwrap();
    assert_eq!(change.told, Some((Status::Open, Severity::Warning)));
    assert_eq!(change.refs, ["m1"]);
    store
        .delivered("ops", &change, change.refs.clone())
        .await
        .unwrap();

    send(&store, Event::resolved("db-1"), 61).await;
    let end = pending(&store, 61).await.unwrap();
    assert_eq!(end.incident.status, Status::Resolved);
    assert_eq!(end.incident.duration().as_deref(), Some("1m"));
}

/// A change that arrives while the message is on its way is not lost.
pub async fn a_change_during_a_delivery_stays_pending<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    let first = pending(&store, 0).await.unwrap();
    send(&store, Event::resolved("db-1"), 1).await;
    store
        .delivered("ops", &first, vec!["m1".into()])
        .await
        .unwrap();
    assert_eq!(
        pending(&store, 1).await.unwrap().incident.status,
        Status::Resolved
    );
}

pub async fn a_problem_that_comes_back_is_a_new_incident<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::resolved("db-1"), 0).await;
    assert!(all(&store).await.is_empty());
    for second in [1, 3] {
        send(
            &store,
            Event::Firing(details("db-1", Severity::Critical)),
            second,
        )
        .await;
        send(&store, Event::resolved("db-1"), second + 1).await;
    }
    assert_eq!(all(&store).await.len(), 2);
}

pub async fn a_notice_is_told_once<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Notice(details("nginx@1", Severity::Info)), 0).await;
    store
        .delivered("ops", &pending(&store, 0).await.unwrap(), vec![])
        .await
        .unwrap();
    send(&store, Event::Notice(details("nginx@1", Severity::Info)), 1).await;
    assert!(pending(&store, 1).await.is_none());
    assert_eq!(all(&store).await[0].status, Status::Notice);
}

pub async fn the_most_severe_goes_first<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for (key, severity) in [
        ("a", Severity::Info),
        ("b", Severity::Critical),
        ("c", Severity::Warning),
    ] {
        send(&store, Event::Firing(details(key, severity)), 0).await;
    }
    let mut order = Vec::new();
    while let Some(next) = pending(&store, 1).await {
        order.push(next.incident.severity);
        store.delivered("ops", &next, vec![]).await.unwrap();
    }
    assert_eq!(
        order,
        [Severity::Critical, Severity::Warning, Severity::Info]
    );
}

pub async fn a_failure_waits_but_retries_continue_after_a_hundred_attempts<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    let id = pending(&store, 0).await.unwrap().incident.id;
    store
        .failed("ops", vec![(id, Severity::Warning)], "no".into(), at(10))
        .await
        .unwrap();
    assert!(pending(&store, 9).await.is_none());
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(10)));
    assert_eq!(pending(&store, 10).await.unwrap().attempts, 1);
    let health = store.health("ops").await.unwrap();
    assert_eq!(
        health,
        Health {
            waiting: 1,
            last_error: Some("no".into())
        }
    );

    for _ in 1..101 {
        store
            .failed("ops", vec![(id, Severity::Warning)], "no".into(), at(10))
            .await
            .unwrap();
    }
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(10)));
    let retry = pending(&store, 1_000).await.unwrap();
    assert_eq!(retry.attempts, 101);
    assert!(retry.waits());
    store.delivered("ops", &retry, vec![]).await.unwrap();
    assert!(store.next_attempt("ops").await.unwrap().is_none());
    assert!(!store.stuck("ops").await.unwrap());
    send(&store, Event::resolved("db-1"), 1_000).await;
    assert!(pending(&store, 1_000).await.is_some());

    store
        .failed("ops", vec![(id, Severity::Warning)], "no".into(), at(5_000))
        .await
        .unwrap();
    store.retry_now("ops").await.unwrap();
    assert!(pending(&store, 1_000).await.is_some());
}

pub async fn what_waits_is_only_for_who_may_hear_of_its_source<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let routed = |event| Routed {
        copy: None,
        event,
        hosts: Default::default(),
        destinations: vec!["ops".into(), "keep".into()],
    };
    let firing = |key: &str| routed(Event::Firing(details(key, Severity::Warning)));
    let ingest = async |source: &str, events, second| {
        store.ingest(source, events, at(second)).await.unwrap();
    };
    let next = async |destination: &str, second| {
        let next = store.next_pending(destination, Arc::default(), at(second));
        match next.await.unwrap()? {
            Next::One(one) => Some(one),
            Next::Group(_) => panic!("nothing is grouped"),
        }
    };
    // One was told and is over, one was told and is open, and one waits.
    ingest("test", vec![firing("over"), firing("open")], 0).await;
    let resolved = Event::Resolved { key: "over".into() };
    ingest("test", vec![routed(resolved)], 1).await;
    for destination in ["ops", "keep"] {
        while let Some(one) = next(destination, 1).await {
            let told = store.delivered(destination, &one, vec!["m".into()]);
            told.await.unwrap();
        }
    }
    ingest("test", vec![firing("waits")], 2).await;
    ingest("another", vec![firing("other")], 2).await;

    let allowed = || vec![("test".to_owned(), vec!["keep".to_owned()])];
    assert_eq!(store.retain_allowed(allowed()).await.unwrap(), 2);
    assert_eq!(store.retain_allowed(allowed()).await.unwrap(), 0);
    // It hears no more of them, not even when they change or end.
    let mut changed = details("open", Severity::Critical);
    changed.title = "It is worse".into();
    let mut only_keep = routed(Event::Firing(changed));
    only_keep.destinations = vec!["keep".into()];
    ingest("test", vec![only_keep], 3).await;
    let other = next("ops", 3).await.unwrap();
    assert_eq!(other.incident.source, "another");
    let told = store.delivered("ops", &other, vec!["m".into()]);
    told.await.unwrap();
    assert!(next("ops", 3).await.is_none());
    // The others go on as before.
    assert_eq!(next("keep", 3).await.unwrap().incident.title, "It is worse");
}

pub async fn a_notice_that_changes_is_only_for_who_may_hear_of_it<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let notice = |title: &str| {
        let mut details = details("deploy", Severity::Info);
        details.title = title.to_owned();
        Event::Notice(details)
    };
    send(&store, notice("before"), 0).await;
    let one = pending(&store, 0).await.unwrap();
    let told = store.delivered("ops", &one, vec!["m".into()]);
    told.await.unwrap();
    let nobody = vec![("test".to_owned(), Vec::new())];
    assert_eq!(store.retain_allowed(nobody).await.unwrap(), 1);
    let changed = Routed {
        copy: None,
        event: notice("after"),
        hosts: Default::default(),
        destinations: Vec::new(),
    };
    store.ingest("test", vec![changed], at(1)).await.unwrap();
    assert!(pending(&store, 1).await.is_none());
}

pub async fn a_message_that_is_left_without_alerts_gets_no_new_ones<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    send(&store, Event::Firing(details("old", Severity::Warning)), 0).await;
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let old = group.id;
    let told = store.group_delivered("ops", group, vec!["m1".into()], at(0));
    told.await.unwrap();
    let nobody = vec![("test".to_owned(), Vec::new())];
    assert_eq!(store.retain_allowed(nobody).await.unwrap(), 1);
    let new = Routed {
        copy: None,
        event: Event::Firing(details("new", Severity::Warning)),
        hosts: Default::default(),
        destinations: vec!["ops".into()],
    };
    store.ingest("another", vec![new], at(1)).await.unwrap();
    share(&store, "", 1).await;
    let group = next_group(&store, 1).await.unwrap();
    assert_ne!(group.id, old);
    assert!(group.refs.is_empty());
}

pub async fn a_shared_message_goes_on_only_with_what_is_left<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let another = async |key: &str, second| {
        let new = Routed {
            copy: None,
            event: Event::Firing(details(key, Severity::Warning)),
            hosts: Default::default(),
            destinations: vec!["ops".into()],
        };
        store
            .ingest("another", vec![new], at(second))
            .await
            .unwrap();
    };
    let tell = async |second| {
        let mut group = next_group(&store, second).await.unwrap();
        group.grown = 4;
        let told = store.group_delivered("ops", group, vec!["m".into()], at(second));
        told.await.unwrap();
    };
    for key in ["over", "open", "open too"] {
        send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
    }
    another("stays", 0).await;
    share(&store, "", 0).await;
    tell(0).await;
    // The message told that this one is over.
    send(&store, Event::Resolved { key: "over".into() }, 1).await;
    tell(1).await;

    let nobody = vec![("test".to_owned(), Vec::new())];
    assert_eq!(store.retain_allowed(nobody).await.unwrap(), 3);
    another("new", 2).await;
    share(&store, "", 2).await;
    let group = next_group(&store, 2).await.unwrap();
    assert_eq!(group.refs, ["m"]);
    let left = group.members.iter().map(|m| m.incident.source.as_str());
    assert_eq!(left.collect::<Vec<_>>(), ["another", "another"]);
    // It grows from the one that is left.
    assert_eq!(group.grown, 1);
}

pub async fn removed_destinations_cannot_pass_on_old_deliveries<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    for name in ["ops", "keep"] {
        store
            .set_channel_state(name, "chat", Some("old".into()))
            .await
            .unwrap();
    }
    let event = Event::Firing(details("old", Severity::Warning));
    let routed = Routed {
        copy: None,
        hosts: Default::default(),
        event,
        destinations: vec!["ops".into(), "keep".into()],
    };
    store.ingest("test", vec![routed], at(0)).await.unwrap();
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let old_id = group.id;
    store
        .group_delivered("ops", group, vec!["old-message".into()], at(0))
        .await
        .unwrap();
    send(&store, Event::Notice(details("queued", Severity::Info)), 1).await;

    assert_eq!(
        store
            .retain_destinations(vec!["keep".into()])
            .await
            .unwrap(),
        2
    );
    assert_eq!(store.channel_state("ops", "chat").await.unwrap(), None);
    assert_eq!(
        store
            .channel_state("keep", "chat")
            .await
            .unwrap()
            .as_deref(),
        Some("old")
    );
    assert!(store.next_attempt("keep").await.unwrap().is_some());
    assert_eq!(all(&store).await.len(), 2);

    store
        .retain_destinations(vec!["keep".into(), "ops".into()])
        .await
        .unwrap();
    assert!(store.next_attempt("ops").await.unwrap().is_none());
    send(&store, Event::Firing(details("new", Severity::Warning)), 2).await;
    share(&store, "", 2).await;
    let fresh = next_group(&store, 2).await.unwrap();
    assert_ne!(fresh.id, old_id);
    assert!(fresh.refs.is_empty());
    assert_eq!(fresh.members.len(), 1);
    store.retain_destinations(vec![]).await.unwrap();
    assert!(store.next_attempt("keep").await.unwrap().is_none());
    assert!(store.next_attempt("ops").await.unwrap().is_none());
}

pub async fn what_was_for_somebody_else_is_only_told_if_it_is_reported_again<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let task = || {
        let title = "Backup failed";
        Event::Firing(Details::new(
            "backup",
            Nature::Task,
            Severity::Warning,
            title,
        ))
    };
    let outage = || Event::Firing(details("web", Severity::Warning));
    let to = |event, name: &str| Routed {
        copy: None,
        hosts: Default::default(),
        event,
        destinations: vec!["ops".into(), name.into()],
    };
    let both = vec![to(task(), "keep"), to(outage(), "keep")];
    store.ingest("test", both, at(0)).await.unwrap();
    share(&store, "", 0).await;
    let first = next_group(&store, 0).await.unwrap();
    // This one is on its way when it is for somebody else.
    let second = first.clone();
    assert_eq!(
        store
            .hand_over("ops", vec![Nature::Security])
            .await
            .unwrap(),
        0
    );
    let all = Nature::ALL.to_vec();
    assert_eq!(store.hand_over("ops", all.clone()).await.unwrap(), 2);
    let told = store.group_delivered("ops", second, vec!["old".into()], at(0));
    told.await.unwrap();
    assert!(store.next_attempt("ops").await.unwrap().is_none());
    assert!(store.next_attempt("keep").await.unwrap().is_some());

    send(&store, task(), 1).await;
    send(&store, outage(), 1).await;
    share(&store, "", 1).await;
    let natures = vec![Nature::Task];
    assert_eq!(store.hand_over("ops", natures).await.unwrap(), 1);
    let left = next_group(&store, 1).await.unwrap();
    assert!(left.refs.is_empty());
    let keys: Vec<_> = left.members.iter().map(|m| &m.incident.title).collect();
    assert_eq!(keys, ["web is down"]);
    // The history stays.
    assert_eq!(self::all(&store).await.len(), 2);
}

pub async fn only_what_ended_is_pruned<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(
        &store,
        Event::Firing(details("open", Severity::Critical)),
        0,
    )
    .await;
    send(&store, Event::Notice(details("old", Severity::Info)), 0).await;
    send(&store, Event::Notice(details("new", Severity::Info)), 100).await;
    while told(&store, 100).await.is_some() {}
    assert_eq!(store.prune(at(50)).await.unwrap(), 1);
    let titles: Vec<_> = all(&store).await.into_iter().map(|i| i.title).collect();
    assert_eq!(titles, ["open is down", "new is down"]);
}

pub async fn what_somebody_has_to_hear_of_is_not_pruned<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let to_both = async |event, second| {
        let routed = Routed {
            copy: None,
            hosts: Default::default(),
            event,
            destinations: vec!["ops".into(), "down".into()],
        };
        let sent = store.ingest("test", vec![routed], at(second)).await;
        sent.unwrap();
    };
    let next = async |second| {
        let next = store.next_pending("down", Arc::default(), at(second)).await;
        match next.unwrap()? {
            Next::One(one) => Some(*one),
            Next::Group(group) => panic!("{group:?}"),
        }
    };
    to_both(Event::Firing(details("end", Severity::Critical)), 0).await;
    let first = next(0).await.unwrap();
    store
        .delivered("down", &first, vec!["m1".into()])
        .await
        .unwrap();
    // From here on, it does not take anything.
    to_both(Event::resolved("end"), 1).await;
    to_both(Event::Firing(details("whole", Severity::Warning)), 1).await;
    to_both(Event::resolved("whole"), 2).await;
    to_both(Event::Notice(details("notice", Severity::Info)), 2).await;
    while let Some(one) = next(2).await {
        let of = vec![(one.incident.id, one.incident.severity)];
        let failed = store.failed("down", of, "no".into(), at(200));
        failed.await.unwrap();
    }
    while told(&store, 2).await.is_some() {}
    send(&store, Event::Notice(details("heard", Severity::Info)), 3).await;
    told(&store, 3).await.unwrap();

    assert_eq!(store.prune(at(100)).await.unwrap(), 1);
    assert_eq!(all(&store).await.len(), 3);
    let mut heard = Vec::new();
    while let Some(one) = next(200).await {
        store.delivered("down", &one, vec![]).await.unwrap();
        heard.push((one.incident.title, one.incident.status, one.told.is_some()));
        // Only what was told goes.
        assert_eq!(store.prune(at(100)).await.unwrap(), 1);
    }
    heard.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        heard,
        [
            ("end is down".to_owned(), Status::Resolved, true),
            ("notice is down".to_owned(), Status::Notice, false),
            ("whole is down".to_owned(), Status::Resolved, false),
        ]
    );
    assert!(all(&store).await.is_empty());

    // It does not wait for ever, but what is open stays.
    to_both(Event::Notice(details("lost", Severity::Info)), 300).await;
    to_both(Event::Notice(details("newer", Severity::Info)), 400).await;
    to_both(Event::Firing(details("open", Severity::Info)), 300).await;
    assert_eq!(store.prune(at(350)).await.unwrap(), 0);
    assert_eq!(store.give_up(at(350)).await.unwrap(), 1);
    let titles: Vec<_> = all(&store).await.into_iter().map(|i| i.title).collect();
    assert_eq!(titles, ["open is down", "newer is down"]);
}

pub async fn a_group_that_waits_is_not_pruned<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for key in ["db-1", "db-2"] {
        send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
    }
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let id = group.id;
    store
        .group_delivered("ops", group, vec!["m1".into()], at(0))
        .await
        .unwrap();
    for key in ["db-1", "db-2"] {
        send(&store, Event::resolved(key), 1).await;
    }
    assert_eq!(store.prune(at(10)).await.unwrap(), 0);
    let group = next_group(&store, 10).await.unwrap();
    assert_eq!((group.id, group.members.len()), (id, 2));
    assert_eq!(group.refs, ["m1"]);
    store
        .group_delivered("ops", group, vec!["m1".into()], at(10))
        .await
        .unwrap();
    assert_eq!(store.prune(at(10)).await.unwrap(), 2);
}

pub async fn what_is_left_for_later_is_not_pruned<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    told(&store, 0).await.unwrap();
    send(&store, Event::resolved("db-1"), 1).await;
    // It is unstable, so its end is only told if it lasts.
    let mut end = pending(&store, 1).await.unwrap();
    end.tell_at = Some(at(100));
    store
        .delivered("ops", &end, vec!["m1".into()])
        .await
        .unwrap();

    assert_eq!(store.prune(at(50)).await.unwrap(), 0);
    assert!(pending(&store, 99).await.is_none());
    let mut end = pending(&store, 100).await.unwrap();
    assert!(end.due);
    end.tell_at = None;
    store
        .delivered("ops", &end, vec!["m1".into()])
        .await
        .unwrap();
    assert_eq!(store.prune(at(50)).await.unwrap(), 1);
}

pub async fn what_went_quiet_is_kept_from_when_it_was_closed<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for key in ["quiet", "ended"] {
        send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
        told(&store, 0).await.unwrap();
    }
    send(&store, Event::resolved("ended"), 10).await;
    told(&store, 10).await.unwrap();
    assert_eq!(store.close_quiet("test", at(0), at(100)).await.unwrap(), 1);

    // What really ended counts from then, and the other from when it was closed.
    assert_eq!(store.prune(at(100)).await.unwrap(), 1);
    let [quiet] = &all(&store).await[..] else {
        panic!()
    };
    assert_eq!((quiet.last_seen, quiet.resolved_at), (at(0), Some(at(100))));
    assert_eq!(store.changes(quiet.id).await.unwrap().len(), 2);
    let end = told(&store, 100).await.unwrap();
    assert_eq!(end.incident.status, Status::Resolved);

    assert_eq!(store.prune(at(101)).await.unwrap(), 1);
    assert!(all(&store).await.is_empty());
}

pub async fn a_list_is_read_in_pages_and_in_any_order<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let told = [
        ("b", "m1", Severity::Info, Nature::Task),
        ("a", "m2", Severity::Critical, Nature::Outage),
        ("c", "m3", Severity::Warning, Nature::Security),
        ("a", "m4", Severity::Critical, Nature::Outage),
        ("B", "m5", Severity::Info, Nature::Task),
    ];
    let tell = async |index: usize, second| {
        let (source, key, severity, nature) = told[index];
        let event = Event::Firing(Details {
            nature,
            ..details(key, severity)
        });
        let routed = Routed {
            copy: None,
            hosts: Default::default(),
            event,
            destinations: vec![],
        };
        let told = store.ingest(source, vec![routed], at(second)).await;
        told.unwrap();
    };
    for index in 0..told.len() {
        tell(index, index as i64).await;
    }
    // This one is told twice, and is the last one that was.
    tell(0, 50).await;
    let read = async |sort: Option<(SortBy, bool)>, skip, limit| {
        let page = Page {
            sort: sort.map(|(by, descending)| Sort { by, descending }),
            skip,
            limit,
        };
        let found = store.page(true, Filter::default(), page).await.unwrap();
        let key = |one: Incident| one.title.chars().take(2).collect::<String>();
        found.into_iter().map(key).collect::<Vec<_>>()
    };
    // The worst first, and then the last that was told.
    let all = ["m4", "m2", "m3", "m1", "m5"];
    assert_eq!(read(None, 0, 9).await, all);
    for (skip, page) in all.chunks(2).enumerate() {
        assert_eq!(read(None, 2 * skip as u32, 2).await, page);
    }
    assert!(read(None, 5, 2).await.is_empty());

    let sorted = async |by, descending| read(Some((by, descending)), 0, 9).await;
    assert_eq!(sorted(SortBy::Severity, true).await, all);
    assert_eq!(
        sorted(SortBy::Severity, false).await,
        ["m1", "m5", "m3", "m4", "m2"]
    );
    assert_eq!(
        sorted(SortBy::Nature, false).await,
        ["m4", "m2", "m3", "m1", "m5"]
    );
    // By their bytes, in every store.
    assert_eq!(
        sorted(SortBy::Source, false).await,
        ["m5", "m4", "m2", "m1", "m3"]
    );
    assert_eq!(
        sorted(SortBy::Count, true).await,
        ["m1", "m4", "m2", "m3", "m5"]
    );
    assert_eq!(
        sorted(SortBy::When, false).await,
        ["m1", "m2", "m3", "m4", "m5"]
    );
    assert_eq!(read(Some((SortBy::When, true)), 1, 2).await, ["m4", "m3"]);

    let open = store.incidents(true, Filter::default(), 2).await.unwrap();
    for (one, action) in open
        .iter()
        .zip([Action::Acknowledge, Action::Silence(None)])
    {
        // From the pages.
        let target = Target::Incident(one.id);
        let acted = store.act(None, target, action, "Mira", at(60)).await;
        assert!(acted.unwrap());
    }
    assert_eq!(
        sorted(SortBy::Handled, false).await,
        ["m3", "m1", "m5", "m4", "m2"]
    );
}

pub async fn filters_combine<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("a", Severity::Critical)), 0).await;
    send(&store, Event::Firing(details("b", Severity::Info)), 0).await;
    send(&store, Event::Notice(details("c", Severity::Info)), 0).await;
    let any = Filter::default;
    let nature = |nature| Filter {
        nature: Some(nature),
        ..any()
    };
    let severity = |severity| Filter {
        severity: Some(severity),
        ..any()
    };
    let source = |source: &str| Filter {
        source: Some(source.to_owned()),
        ..any()
    };
    let status = |status| Filter {
        status: Some(status),
        ..any()
    };
    // Those that are open, and the others.
    let count = async |filter: Filter| {
        let open = store.incidents(true, filter.clone(), 10).await.unwrap();
        let others = store.incidents(false, filter, 10).await.unwrap();
        (open.len(), others.len())
    };
    assert_eq!(count(any()).await, (2, 1));
    assert_eq!(count(nature(Nature::Outage)).await, (2, 1));
    assert_eq!(count(nature(Nature::Task)).await, (0, 0));
    assert_eq!(count(severity(Severity::Critical)).await, (1, 0));
    assert_eq!(count(severity(Severity::Info)).await, (1, 1));
    assert_eq!(count(source("test")).await, (2, 1));
    assert_eq!(count(source("other")).await, (0, 0));
    assert_eq!(count(status(Status::Notice)).await, (0, 1));
    let both = Filter {
        severity: Some(Severity::Critical),
        ..status(Status::Notice)
    };
    assert_eq!(count(both).await, (0, 0));

    let open = store.incidents(true, any(), 10).await.unwrap();
    let critical = open
        .iter()
        .find(|i| i.severity == Severity::Critical)
        .unwrap();
    let info = open.iter().find(|i| i.severity == Severity::Info).unwrap();
    assert!(act(&store, critical.id, Action::Acknowledge, 1).await);
    assert!(act(&store, info.id, Action::Silence(None), 1).await);

    let acknowledged = |value| Filter {
        acknowledged: Some(value),
        ..any()
    };
    let silenced = |value| Filter {
        silenced: Some(value),
        ..any()
    };
    assert_eq!(count(acknowledged(true)).await, (1, 0));
    assert_eq!(count(acknowledged(false)).await, (1, 1));
    assert_eq!(count(silenced(true)).await, (1, 0));
    assert_eq!(count(silenced(false)).await, (1, 1));
    let unhandled_unsilenced = Filter {
        acknowledged: Some(false),
        silenced: Some(false),
        ..any()
    };
    assert_eq!(count(unhandled_unsilenced).await, (0, 1));
    let spans = |filter: Filter| {
        let store = &store;
        async move { store.spans(at(0), filter, 10).await.unwrap().len() }
    };
    assert_eq!(spans(acknowledged(true)).await, 1);
    assert_eq!(spans(acknowledged(false)).await, 2);
    assert_eq!(spans(silenced(true)).await, 1);
    assert_eq!(spans(silenced(false)).await, 2);

    let tallies = store.tallies().await.unwrap();
    assert_eq!(tallies.iter().map(|tally| tally.count).sum::<usize>(), 3);
    assert_eq!(tallies.len(), 3);
    assert!(
        tallies
            .iter()
            .any(|t| t.severity == Severity::Critical && t.acknowledged && !t.silenced)
    );
    assert!(tallies.iter().any(|t| t.severity == Severity::Info
        && t.status == Status::Open
        && !t.acknowledged
        && t.silenced));
    assert!(
        tallies
            .iter()
            .any(|t| t.status == Status::Notice && !t.acknowledged && !t.silenced)
    );

    // Both flags on the same alert, and independent combinations.
    assert!(act(&store, critical.id, Action::Silence(None), 2).await);
    let state = |ack, sil| Filter {
        acknowledged: Some(ack),
        silenced: Some(sil),
        ..any()
    };
    assert_eq!(count(state(true, true)).await, (1, 0));
    assert_eq!(count(state(true, false)).await, (0, 0));
    assert_eq!(count(state(false, true)).await, (1, 0));
    assert_eq!(count(state(false, false)).await, (0, 1));
    assert_eq!(spans(state(true, true)).await, 1);
    assert_eq!(spans(state(false, true)).await, 1);

    // Releasing and unsilencing move the alert back.
    assert!(act(&store, critical.id, Action::Release, 3).await);
    assert_eq!(count(acknowledged(true)).await, (0, 0));
    assert_eq!(count(silenced(true)).await, (2, 0));
    assert!(act(&store, critical.id, Action::Unsilence, 4).await);
    assert_eq!(count(silenced(true)).await, (1, 0));
    assert_eq!(count(state(false, false)).await, (1, 1));

    // A silence at info no longer covers the alert once it escalates.
    send(&store, Event::Firing(details("b", Severity::Critical)), 5).await;
    assert_eq!(count(silenced(true)).await, (0, 0));
    assert_eq!(count(silenced(false)).await, (2, 1));
    let tallies = store.tallies().await.unwrap();
    assert!(tallies.iter().all(|t| !t.silenced));

    // A resolved alert keeps who was on it, but is no longer silenced.
    assert!(act(&store, info.id, Action::Acknowledge, 6).await);
    assert!(act(&store, info.id, Action::Silence(None), 6).await);
    send(&store, Event::resolved("b"), 7).await;
    assert_eq!(count(acknowledged(true)).await, (0, 1));
    assert_eq!(count(silenced(true)).await, (0, 0));
    assert_eq!(spans(acknowledged(true)).await, 1);
    assert_eq!(spans(silenced(true)).await, 0);
    let tallies = store.tallies().await.unwrap();
    assert!(
        tallies
            .iter()
            .any(|t| t.status == Status::Resolved && t.acknowledged && !t.silenced)
    );
}

pub async fn act(store: &dyn Store, id: i64, action: Action, second: i64) -> bool {
    store
        .act(
            Some("ops"),
            Target::Incident(id),
            action,
            "Mira",
            at(second),
        )
        .await
        .unwrap()
}

pub async fn told(store: &dyn Store, second: i64) -> Option<Pending> {
    let next = pending(store, second).await?;
    store
        .delivered("ops", &next, vec!["m1".into()])
        .await
        .unwrap();
    Some(next)
}

pub async fn only_an_open_incident_of_the_destination_can_be_acted_on<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    let id = told(&store, 0).await.unwrap().incident.id;
    let other = store.act(
        Some("other"),
        Target::Incident(id),
        Action::Acknowledge,
        "Teo",
        at(1),
    );
    assert!(!other.await.unwrap());
    assert!(!act(&store, id + 1, Action::Acknowledge, 1).await);

    assert!(act(&store, id, Action::Acknowledge, 1).await);
    let next = told(&store, 1).await.unwrap().incident;
    assert_eq!(next.acknowledged_by.as_deref(), Some("Mira"));
    assert!(act(&store, id, Action::Release, 2).await);
    let next = told(&store, 2).await.unwrap().incident;
    assert_eq!(next.acknowledged_by, None);

    let page = |second| {
        let target = Target::Incident(id);
        store.act(None, target, Action::Acknowledge, "Teo", at(second))
    };
    assert!(page(2).await.unwrap());
    let next = told(&store, 2).await.unwrap().incident;
    assert_eq!(next.acknowledged_by.as_deref(), Some("Teo"));

    send(&store, Event::resolved("db-1"), 3).await;
    assert!(!act(&store, id, Action::Acknowledge, 4).await);
    assert!(!page(4).await.unwrap());
}

pub async fn a_silenced_problem_that_comes_back_is_told_when_the_silence_ends<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    let id = told(&store, 0).await.unwrap().incident.id;
    act(&store, id, Action::Silence(Some(3_600)), 1).await;
    let silence = told(&store, 1).await.unwrap().incident.silenced.unwrap();
    assert_eq!(
        (silence.by.as_str(), silence.until),
        ("Mira", Some(at(3_601)))
    );
    send(&store, Event::resolved("db-1"), 2).await;
    assert_eq!(
        told(&store, 2).await.unwrap().incident.status,
        Status::Resolved
    );

    // Again and gone: nobody hears of either.
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 3).await;
    assert!(pending(&store, 3).await.is_none());
    assert_eq!(store.health("ops").await.unwrap().waiting, 0);
    send(&store, Event::resolved("db-1"), 4).await;
    assert!(pending(&store, 4).await.is_none());

    // Again, and still there when the silence ends.
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 5).await;
    assert_eq!(store.wake(at(3_600)).await.unwrap(), 0);
    assert!(pending(&store, 3_600).await.is_none());
    assert_eq!(store.wake(at(3_601)).await.unwrap(), 1);
    let next = told(&store, 3_601).await.unwrap();
    assert_eq!((next.told, next.incident.silenced), (None, None));
}

pub async fn a_silence_does_not_hide_what_gets_worse<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    let id = told(&store, 0).await.unwrap().incident.id;
    act(&store, id, Action::Silence(None), 1).await;
    told(&store, 1).await.unwrap();
    send(
        &store,
        Event::Firing(details("db-1", Severity::Critical)),
        2,
    )
    .await;
    assert_eq!(told(&store, 2).await.unwrap().incident.silenced, None);

    // Until it ends means that the next time it is told.
    act(&store, id, Action::Silence(None), 3).await;
    assert!(told(&store, 3).await.unwrap().incident.silenced.is_some());
    send(&store, Event::resolved("db-1"), 4).await;
    told(&store, 4).await.unwrap();
    send(
        &store,
        Event::Firing(details("db-1", Severity::Critical)),
        5,
    )
    .await;
    assert_eq!(told(&store, 5).await.unwrap().incident.silenced, None);
}

pub async fn what_is_silenced_and_ends_on_its_way_is_told_only_if_it_arrived<S: Store>(
    new: impl AsyncFn() -> S,
) {
    for arrives in [true, false] {
        let store = new().await;
        send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
        let first = pending(&store, 0).await.unwrap();
        let id = first.incident.id;
        assert!(act(&store, id, Action::Silence(None), 1).await);
        send(&store, Event::resolved("db-1"), 2).await;
        if arrives {
            let refs = vec!["m1".into()];
            store.delivered("ops", &first, refs).await.unwrap();
            let end = told(&store, 2).await.unwrap();
            assert_eq!(end.incident.status, Status::Resolved);
            assert_eq!(end.told, Some((Status::Open, Severity::Warning)));
            assert_eq!(end.refs, ["m1"]);
        } else {
            let failed = store.failed("ops", vec![(id, Severity::Warning)], "no".into(), at(2));
            failed.await.unwrap();
        }
        assert!(pending(&store, 9).await.is_none());
        assert_eq!(store.next_attempt("ops").await.unwrap(), None);
    }

    // One that was deleted in the meantime does not come back.
    let store = new().await;
    send(&store, Event::Notice(details("n", Severity::Info)), 0).await;
    let notice = pending(&store, 0).await.unwrap();
    assert_eq!(store.give_up(at(1)).await.unwrap(), 1);
    store
        .delivered("ops", &notice, vec!["m1".into()])
        .await
        .unwrap();
    assert!(pending(&store, 1).await.is_none());
}

pub async fn what_is_told_again_on_its_way_is_a_new_message<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let event = |title: &str| {
        let mut details = details("db-1", Severity::Warning);
        details.title = title.into();
        Event::Firing(details)
    };
    let tells = || Tells {
        many: 1,
        again: vec!["ops".into()],
    };
    let again = |title: &str| Routed {
        copy: None,
        event: event(title),
        hosts: Default::default(),
        destinations: vec!["ops".into()],
    };
    send(&store, event("one"), 0).await;
    told(&store, 0).await.unwrap();
    // An edit is on its way when it has to be told again.
    send(&store, event("two"), 1).await;
    let edit = pending(&store, 1).await.unwrap();
    assert!(edit.told.is_some());
    store
        .ingest_instead("test", again("three"), vec![], tells(), at(2))
        .await
        .unwrap();
    store
        .delivered("ops", &edit, vec!["m1".into()])
        .await
        .unwrap();
    let new = told(&store, 2).await.unwrap();
    assert_eq!((new.told, new.incident.title.as_str()), (None, "three"));
    // It counts once.
    send(&store, event("four"), 3).await;
    assert!(told(&store, 3).await.unwrap().told.is_some());
    // Who is on it hears nothing new.
    assert!(act(&store, new.incident.id, Action::Acknowledge, 4).await);
    told(&store, 4).await;
    store
        .ingest_instead("test", again("five"), vec![], tells(), at(5))
        .await
        .unwrap();
    assert!(told(&store, 5).await.unwrap().told.is_some());
}

pub async fn who_may_not_hear_of_it_does_not_come_back_with_what_was_on_its_way<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let event = |title: &str| {
        let mut details = details("db-1", Severity::Warning);
        details.title = title.into();
        Event::Firing(details)
    };
    send(&store, event("one"), 0).await;
    let first = pending(&store, 0).await.unwrap();
    store
        .only_for(vec![(first.incident.id, vec!["other".into()])])
        .await
        .unwrap();
    store
        .delivered("ops", &first, vec!["m1".into()])
        .await
        .unwrap();
    let elsewhere = Routed {
        copy: None,
        event: event("two"),
        hosts: Default::default(),
        destinations: vec!["other".into()],
    };
    store.ingest("test", vec![elsewhere], at(1)).await.unwrap();
    assert!(pending(&store, 1).await.is_none());
    // Until it may again.
    send(&store, event("three"), 2).await;
    let again = told(&store, 2).await.unwrap();
    assert_eq!((again.told, again.incident.title.as_str()), (None, "three"));
    send(&store, event("four"), 3).await;
    assert!(told(&store, 3).await.unwrap().told.is_some());
}

pub async fn what_takes_the_place_of_one_on_its_way_has_its_message<S: Store>(
    new: impl AsyncFn() -> S,
) {
    for again in [false, true] {
        let store = new().await;
        send(&store, Event::Firing(details("old", Severity::Warning)), 0).await;
        // Its first message is on its way.
        let first = pending(&store, 0).await.unwrap();
        let event = Routed {
            copy: None,
            event: Event::Firing(details("new", Severity::Warning)),
            hosts: Default::default(),
            destinations: vec!["ops".into()],
        };
        let of = vec![first.incident.id];
        let tells = Tells {
            many: 1,
            again: again.then(|| "ops".into()).into_iter().collect(),
        };
        store
            .ingest_instead("test", event, of, tells, at(1))
            .await
            .unwrap();
        store
            .delivered("ops", &first, vec!["m1".into()])
            .await
            .unwrap();
        let next = pending(&store, 1).await.unwrap();
        assert_eq!(next.refs, ["m1"]);
        // It is another message only if it had to be told again.
        assert_eq!(next.told.is_none(), again);
    }
}

pub async fn one_on_its_way_has_its_message_after_two_changes<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("one", Severity::Warning)), 0).await;
    let first = pending(&store, 0).await.unwrap();
    let mut last = first.incident.id;
    for (key, second) in [("two", 1), ("three", 2)] {
        let event = Routed {
            copy: None,
            event: Event::Firing(details(key, Severity::Warning)),
            hosts: Default::default(),
            destinations: vec!["ops".into()],
        };
        let tells = Tells::default();
        let done = store.ingest_instead("test", event, vec![last], tells, at(second));
        done.await.unwrap();
        last = pending(&store, second).await.unwrap().incident.id;
    }
    let done = store.delivered("ops", &first, vec!["m1".into()]);
    done.await.unwrap();
    let next = pending(&store, 3).await.unwrap();
    assert_eq!((next.incident.id, next.refs), (last, vec!["m1".to_owned()]));
}

pub async fn what_is_told_again_while_another_takes_its_place_is_told_once<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let event = |key: &str| Routed {
        copy: None,
        event: Event::Firing(details(key, Severity::Warning)),
        hosts: Default::default(),
        destinations: vec!["ops".into()],
    };
    send(&store, Event::Firing(details("old", Severity::Warning)), 0).await;
    let old = told(&store, 0).await.unwrap().incident.id;
    let tells = Tells {
        many: 2,
        again: vec!["ops".into()],
    };
    let done = store.ingest_instead("test", event("old"), vec![], tells, at(1));
    done.await.unwrap();
    // It is on its way when the other one takes its place.
    let again = pending(&store, 1).await.unwrap();
    assert!(again.told.is_none() && !again.refs.is_empty());
    let done = store.ingest_instead("test", event("new"), vec![old], Tells::default(), at(2));
    done.await.unwrap();
    let done = store.delivered("ops", &again, vec!["m2".into()]);
    done.await.unwrap();
    let next = pending(&store, 3).await.unwrap();
    assert_eq!(
        (next.incident.id != old, next.refs),
        (true, vec!["m2".to_owned()])
    );
    assert!(next.told.is_some());
}

pub async fn a_destination_that_comes_back_starts_again<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for source in ["alertfold/attacks/ops", "alertfold/attacks/old", "test"] {
        store.ingest(source, vec![], at(0)).await.unwrap();
    }
    store.retain_destinations(vec!["ops".into()]).await.unwrap();
    for (source, known) in [
        ("alertfold/attacks/ops", true),
        ("alertfold/attacks/old", false),
        ("test", true),
    ] {
        assert_eq!(
            store.last_event(source).await.unwrap().is_some(),
            known,
            "{source}"
        );
    }
}

pub async fn what_takes_the_place_of_another_has_its_message<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("old", Severity::Warning)), 0).await;
    let old = pending(&store, 0).await.unwrap();
    store
        .delivered("ops", &old, vec!["m1".into()])
        .await
        .unwrap();
    // A change of the old one is on its way.
    let mut changed = details("old", Severity::Warning);
    changed.title = "changed".into();
    send(&store, Event::Firing(changed), 1).await;
    let late = pending(&store, 1).await.unwrap();
    let event = Routed {
        copy: None,
        event: Event::Firing(details("new", Severity::Warning)),
        hosts: Default::default(),
        destinations: vec!["ops".into()],
    };
    let of = vec![old.incident.id];
    store
        .ingest_instead("test", event, of, Tells::default(), at(2))
        .await
        .unwrap();
    store
        .delivered("ops", &late, vec!["m1".into()])
        .await
        .unwrap();
    let new = told(&store, 2).await.unwrap();
    assert_ne!(new.incident.id, old.incident.id);
    assert_eq!(new.told, Some((Status::Open, Severity::Warning)));
    assert_eq!(new.refs, ["m1"]);
    // Nothing else is told of the old one, not even its end.
    send(&store, Event::resolved("old"), 3).await;
    assert!(pending(&store, 3).await.is_none());
}

pub async fn cleanup_during_a_group_send_keeps_the_receipt<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    share(&store, "", 0).await;

    // The destination comes back after more than a day.
    let day = 24 * 60 * 60;
    let now = day + 3600;
    let group = next_group(&store, now).await.unwrap();
    let id = group.members[0].incident.id;
    assert!(act(&store, id, Action::Silence(None), now + 1).await);
    send(&store, Event::resolved("db-1"), now + 2).await;

    // Cleanup runs before the worker saves the ID of the accepted message.
    assert_eq!(store.prune(at(now + 3 - day)).await.unwrap(), 0);
    store
        .group_delivered("ops", group, vec!["m1".into()], at(now + 4))
        .await
        .unwrap();
    // A new alert does not join a message that only waits for its end.
    send(
        &store,
        Event::Firing(details("app-1", Severity::Warning)),
        now + 4,
    )
    .await;
    share(&store, "", now + 4).await;
    let end = next_group(&store, now + 4).await.unwrap();
    assert_eq!(end.refs, ["m1"]);
    assert_eq!(end.members.len(), 1);
    assert_eq!(end.members[0].incident.status, Status::Resolved);
}

pub async fn a_group_silenced_on_its_way_is_told_the_end<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for key in ["a", "b"] {
        send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
    }
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let (id, a) = (group.id, group.members[0].incident.id);
    assert!(act(&store, a, Action::Silence(None), 1).await);
    send(&store, Event::resolved("a"), 2).await;
    store
        .group_delivered("ops", group, vec!["m1".into()], at(2))
        .await
        .unwrap();

    // It is still in the same message.
    let group = next_group(&store, 2).await.unwrap();
    assert_eq!((group.id, group.refs.as_slice()), (id, &["m1".into()][..]));
    let members: Vec<_> = group
        .members
        .iter()
        .map(|m| (m.incident.title.as_str(), m.incident.status))
        .collect();
    assert_eq!(
        members,
        [("b is down", Status::Open), ("a is down", Status::Resolved)]
    );
}

/// When a silence ends it is told as if it was new, but its message is there.
pub async fn the_end_is_told_if_it_was_told_before_a_silence<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    let id = told(&store, 0).await.unwrap().incident.id;
    act(&store, id, Action::Silence(Some(10)), 1).await;
    told(&store, 1).await.unwrap();
    assert_eq!(store.wake(at(11)).await.unwrap(), 1);
    act(&store, id, Action::Silence(None), 12).await;
    send(&store, Event::resolved("db-1"), 13).await;
    let end = told(&store, 13).await.unwrap();
    assert_eq!(end.incident.status, Status::Resolved);
    assert_eq!(end.refs, ["m1"]);
}

pub async fn the_history_says_what_happened<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let firing = |severity| Event::Firing(details("db-1", severity));
    send(&store, firing(Severity::Warning), 0).await;
    let id = pending(&store, 0).await.unwrap().incident.id;
    send(&store, firing(Severity::Warning), 60).await;
    send(&store, firing(Severity::Warning), 120).await;
    // Too late to go with the others.
    send(&store, firing(Severity::Warning), 3_700).await;
    send(&store, firing(Severity::Critical), 3_800).await;
    assert!(act(&store, id, Action::Acknowledge, 3_900).await);
    send(&store, Event::resolved("db-1"), 4_000).await;

    let changes = store.changes(id).await.unwrap();
    let kinds: Vec<_> = changes.iter().map(|c| (c.kind, c.count)).collect();
    assert_eq!(
        kinds,
        [
            (ChangeKind::Opened, 1),
            (ChangeKind::Repeated, 2),
            (ChangeKind::Repeated, 1),
            (ChangeKind::Severity, 1),
            (ChangeKind::Acknowledged, 1),
            (ChangeKind::Resolved, 1),
        ]
    );
    assert_eq!((changes[1].at, changes[1].last_at), (at(60), at(120)));
    assert_eq!(changes[2].severity, Severity::Warning);
    assert_eq!(changes[3].severity, Severity::Critical);
    assert!(changes[4].author.is_some());

    // It goes with its incident.
    store.give_up(at(5_000)).await.unwrap();
    assert!(store.changes(id).await.unwrap().is_empty());
}

pub async fn spans_are_those_going_on_since_then<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for (key, start) in [("old", 0), ("late", 10), ("open", 20)] {
        send(
            &store,
            Event::Firing(details(key, Severity::Warning)),
            start,
        )
        .await;
    }
    send(&store, Event::resolved("old"), 50).await;
    send(&store, Event::resolved("late"), 150).await;
    send(&store, Event::Notice(details("n", Severity::Info)), 160).await;

    let spans = store.spans(at(100), Filter::default(), 10).await.unwrap();
    let found: Vec<_> = spans
        .iter()
        .map(|s| (s.title.as_str(), s.start, s.end))
        .collect();
    assert_eq!(
        found,
        [
            ("open is down", at(20), None),
            ("n is down", at(160), None),
            ("late is down", at(10), Some(at(150)))
        ]
    );
    let filter = Filter {
        status: Some(Status::Notice),
        ..Filter::default()
    };
    assert_eq!(store.spans(at(0), filter, 10).await.unwrap().len(), 1);
}

pub async fn what_is_open_or_recent_can_be_read_apart<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let down = |key| Event::Firing(details(key, Severity::Warning));
    let notice = |key| Event::Notice(details(key, Severity::Info));
    for (event, second) in [
        (down("open"), 0),
        (down("ended"), 1),
        (down("over"), 2),
        (Event::resolved("over"), 3),
        (notice("again"), 4),
        (notice("old"), 5),
        (Event::resolved("ended"), 10),
        // It is still the same one.
        (notice("again"), 11),
        (notice("new"), 12),
    ] {
        send(&store, event, second).await;
    }
    let current = async |source: &str| -> Vec<String> {
        let found = store.current(vec![source.into()], at(10)).await.unwrap();
        found.into_iter().map(|incident| incident.title).collect()
    };
    assert_eq!(
        current("test").await,
        [
            "new is down",
            "again is down",
            "ended is down",
            "open is down"
        ]
    );
    assert!(current("another").await.is_empty());
    // Without the one that is only open.
    let heard = store.heard(vec!["test".into()], at(10)).await.unwrap();
    let heard: Vec<_> = heard.into_iter().map(|one| one.title).collect();
    assert_eq!(heard, ["new is down", "again is down", "ended is down"]);
    assert!(store.current(vec![], at(0)).await.unwrap().is_empty());
}

pub async fn a_lot_is_read_a_bit_at_a_time<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let tell = async |source, key: &str, second| {
        let routed = Routed {
            copy: None,
            hosts: Default::default(),
            event: Event::Notice(details(key, Severity::Info)),
            destinations: vec![],
        };
        let told = store.ingest(source, vec![routed], at(second)).await;
        told.unwrap();
    };
    for (second, source) in ["a", "b", "a", "c", "a", "b"].into_iter().enumerate() {
        tell(source, &format!("n{second}"), second as i64).await;
    }
    let both = || vec!["a".to_owned(), "b".to_owned()];
    let (mut before, mut titles) = (None, Vec::new());
    for expected in [2, 2, 1, 0] {
        let some = store.told_before(both(), before, 2).await.unwrap();
        assert_eq!(some.len(), expected);
        before = some.last().map(|last| last.id).or(before);
        titles.extend(some.into_iter().map(|one| one.title));
        // What comes in meanwhile is not in what is left.
        tell("a", &format!("late{expected}"), 90).await;
    }
    let all = ["n5", "n4", "n2", "n1", "n0"].map(|key| format!("{key} is down"));
    assert_eq!(titles, all);
    assert!(store.told_before(vec![], None, 9).await.unwrap().is_empty());
}

pub async fn some_sources_can_be_read_apart<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for (source, key, second) in [
        ("a", "old", 0),
        ("a", "x", 10),
        ("b", "y", 20),
        ("a", "z", 30),
    ] {
        let events = vec![Routed {
            copy: None,
            hosts: Default::default(),
            event: Event::Notice(details(key, Severity::Info)),
            destinations: vec![],
        }];
        store.ingest(source, events, at(second)).await.unwrap();
    }
    let titles = |found: Vec<Incident>| -> Vec<_> { found.into_iter().map(|i| i.title).collect() };
    let of_a = store.since(vec!["a".into()], at(10)).await.unwrap();
    assert_eq!(titles(of_a), ["z is down", "x is down"]);
    assert!(store.since(vec![], at(0)).await.unwrap().is_empty());

    let others = Filter {
        except: vec!["a".into()],
        ..Filter::default()
    };
    let found = store.incidents(false, others.clone(), 10).await.unwrap();
    assert_eq!(titles(found), ["y is down"]);
    assert_eq!(store.spans(at(0), others, 10).await.unwrap().len(), 1);
}

pub async fn a_destination_is_stuck_until_something_arrives<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("db-1", Severity::Warning)), 0).await;
    let id = pending(&store, 0).await.unwrap().incident.id;
    for _ in 0..MANY_ATTEMPTS {
        assert!(!store.stuck("ops").await.unwrap());
        store
            .failed("ops", vec![(id, Severity::Warning)], "no".into(), at(0))
            .await
            .unwrap();
    }
    assert!(store.stuck("ops").await.unwrap());
    assert!(!store.stuck("other").await.unwrap());
    told(&store, 0).await.unwrap();
    assert!(!store.stuck("ops").await.unwrap());
}

pub async fn share(store: &dyn Store, config: &str, second: i64) {
    let config: GroupingConfig = toml::from_str(config).unwrap();
    let grouping = Arc::new(config.rules(true));
    // Which looks for what may share before it says what is next.
    let next = store.next_pending("ops", grouping, at(second));
    next.await.unwrap();
}

pub async fn next_group(store: &dyn Store, second: i64) -> Option<PendingGroup> {
    match store
        .next_pending("ops", Arc::default(), at(second))
        .await
        .unwrap()?
    {
        Next::Group(group) => Some(group),
        Next::One(one) => panic!("{one:?}"),
    }
}

/// Tells the next group, and says what is in it.
pub async fn keys(store: &dyn Store, second: i64) -> Vec<String> {
    let Some(group) = next_group(store, second).await else {
        return Vec::new();
    };
    let titles = group.members.iter().map(|m| m.incident.title.clone());
    let titles = titles.collect();
    store
        .group_delivered("ops", group, vec!["m1".into()], at(second))
        .await
        .unwrap();
    titles
}

/// Two alerts with these seconds between them: how many messages they get.
pub async fn messages<S: Store>(
    new: &impl AsyncFn() -> S,
    config: &str,
    seconds: i64,
    change: impl Fn(&mut Details),
) -> usize {
    let store = new().await;
    let mut second = details("b", Severity::Warning);
    change(&mut second);
    let mut ids = BTreeSet::new();
    let first = details("a", Severity::Warning).service("shop");
    for (at, details) in [(0, first), (seconds, second)] {
        send(&store, Event::Firing(details), at).await;
        share(&store, config, at).await;
        match store
            .next_pending("ops", Arc::default(), self::at(at))
            .await
            .unwrap()
            .unwrap()
        {
            Next::Group(group) => {
                ids.insert(group.id);
                store
                    .group_delivered("ops", group, vec![], self::at(at))
                    .await
                    .unwrap();
            }
            Next::One(one) => {
                ids.insert(-one.incident.id);
                store.delivered("ops", &one, vec![]).await.unwrap();
            }
        }
    }
    ids.len()
}

pub async fn who_shares_a_message_can_be_chosen<S: Store>(new: impl AsyncFn() -> S) {
    let same = |_: &mut Details| {};
    assert_eq!(messages(&new, "", 60, same).await, 1);
    assert_eq!(messages(&new, "", 121, same).await, 2);
    assert_eq!(messages(&new, "window_seconds = 300", 121, same).await, 1);
    let short = "window_seconds = 300\nmax_minutes = 1";
    assert_eq!(messages(&new, short, 121, same).await, 2);
    assert_eq!(messages(&new, "enabled = false", 0, same).await, 2);
    assert_eq!(
        messages(&new, "natures.outage.enabled = false", 0, same).await,
        2
    );
    assert_eq!(
        messages(&new, "natures.task.enabled = false", 0, same).await,
        1
    );

    assert_eq!(messages(&new, "", 0, |d| d.nature = Nature::Task).await, 2);
    let critical = |d: &mut Details| d.severity = Severity::Critical;
    assert_eq!(messages(&new, "", 0, critical).await, 1);
    assert_eq!(
        messages(&new, "alone_from = \"critical\"", 0, critical).await,
        2
    );
    assert_eq!(messages(&new, "by = [\"severity\"]", 0, critical).await, 2);
    assert_eq!(messages(&new, "by = [\"source\"]", 0, same).await, 1);
    assert_eq!(messages(&new, "by = [\"service\"]", 0, same).await, 2);
    let shop = |d: &mut Details| d.service = Some("shop".into());
    assert_eq!(messages(&new, "by = [\"service\"]", 0, shop).await, 1);
    let team = |d: &mut Details| {
        d.labels.insert("team".into(), "shop".into());
    };
    assert_eq!(messages(&new, "by = [\"labels.team\"]", 0, same).await, 1);
    assert_eq!(messages(&new, "by = [\"labels.team\"]", 0, team).await, 2);
}

pub async fn what_is_known_to_be_the_same_can_share_a_message<S: Store>(new: impl AsyncFn() -> S) {
    let by = "by = [\"server\"]";
    // It is not known where they are, so nothing says that they go together.
    assert_eq!(messages(&new, by, 0, |_| {}).await, 2);

    for (server, expected) in [("db-1", 1), ("db-2", 2)] {
        let store = new().await;
        for (key, server) in [("a", "db-1"), ("b", server)] {
            let details = details(key, Severity::Warning).about(SubjectKind::Server, server);
            send(&store, Event::Firing(details), 0).await;
        }
        share(&store, by, 0).await;
        let mut messages = 0;
        while !keys(&store, 0).await.is_empty() {
            messages += 1;
        }
        assert_eq!(messages, expected, "{server}");
    }
}

/// What is related to the alert of this key, by title.
async fn related(store: &dyn Store, key: &str) -> (Vec<String>, Vec<String>) {
    let title = format!("{key} is down");
    let all = all(store).await;
    let one = all.iter().find(|incident| incident.title == title).unwrap();
    let Related { same, nearby } = store.related(one.id).await.unwrap();
    let titles = |found: Relatives| found.some.into_iter().map(|one| one.title).collect();
    (titles(same), titles(nearby))
}

async fn tell(store: &dyn Store, key: &str, second: i64, about: &[(SubjectKind, &str)]) {
    let mut details = details(key, Severity::Warning);
    for (kind, value) in about {
        details = details.about(*kind, *value);
    }
    send(store, Event::Firing(details), second).await;
}

pub async fn what_others_say_of_the_same_thing_is_found<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::{Advisory, Image, Server};
    let store = new().await;
    let flaws = [(Advisory, "CVE-2"), (Advisory, "CVE-1"), (Image, "nginx")];
    tell(&store, "old", 0, &[(Image, "nginx")]).await;
    send(&store, Event::resolved("old"), 1).await;
    tell(&store, "scan", 2, &flaws).await;
    tell(
        &store,
        "code",
        3,
        &[(Advisory, "CVE-2"), (Advisory, "CVE-1")],
    )
    .await;
    tell(&store, "other", 4, &[(Image, "redis"), (Server, "nginx")]).await;
    // The open ones first, whatever how long ago the others were.
    let (same, nearby) = related(&store, "scan").await;
    assert_eq!(same, ["code is down", "old is down"]);
    assert!(nearby.is_empty());

    let scan = all(&store).await;
    let scan = scan.iter().find(|one| one.title == "scan is down").unwrap();
    assert_eq!(scan.about.len(), 3);
    let same = store.related(scan.id).await.unwrap().same;
    assert_eq!((same.total, same.some[0].shared.len()), (2, 2));

    // What is no longer about it is not, and the same problem is not another one.
    tell(&store, "code", 5, &[]).await;
    send(&store, Event::resolved("scan"), 6).await;
    tell(&store, "scan", 7, &flaws).await;
    assert_eq!(related(&store, "scan").await.0, ["old is down"]);

    for n in 0..12 {
        tell(&store, &format!("more-{n}"), 8, &[(Image, "nginx")]).await;
    }
    let scan = all(&store).await;
    let scan = scan.iter().find(|one| one.title == "scan is down").unwrap();
    let same = store.related(scan.id).await.unwrap().same;
    assert_eq!((same.total, same.some.len()), (13, 5));

    // The image goes before what is wrong with it.
    let store = new().await;
    tell(&store, "scan", 0, &flaws).await;
    tell(&store, "twin", 0, &flaws).await;
    let scan = all(&store).await.remove(0);
    let same = store.related(scan.id).await.unwrap().same;
    let shared: Vec<_> = same.some[0].shared.iter().map(|one| &*one.value).collect();
    assert_eq!(shared, ["nginx", "CVE-1", "CVE-2"]);
    assert_eq!(scan.about, same.some[0].shared);
}

pub async fn what_happens_near_is_found_only_if_it_was_then<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::{Server, Site};
    const HOUR: i64 = 3_600;
    let store = new().await;
    let here = [(Server, "db-1")];
    tell(&store, "long-ago", 0, &here).await;
    send(&store, Event::resolved("long-ago"), 60).await;
    tell(&store, "still-open", 61, &here).await;
    tell(&store, "just-before", 9 * HOUR, &here).await;
    send(&store, Event::resolved("just-before"), 10 * HOUR - 60).await;
    tell(&store, "elsewhere", 10 * HOUR, &[(Server, "db-10")]).await;
    let both = [(Server, "db-1"), (Site, "shop.example.com")];
    tell(&store, "shop", 10 * HOUR, &both).await;
    tell(&store, "shop-too", 10 * HOUR, &both).await;
    let (same, nearby) = related(&store, "shop").await;
    assert_eq!(same, ["shop-too is down"]);
    assert_eq!(nearby, ["still-open is down", "just-before is down"]);
    // It ended long before the others began.
    assert_eq!(related(&store, "long-ago").await.1, ["still-open is down"]);
}

pub async fn a_notice_told_again_is_not_near_what_came_in_between<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let store = new().await;
    let backup = || Event::Notice(details("backup", Severity::Info).about(Server, "db-1"));
    let minute = 60;
    send(&store, backup(), 0).await;
    tell(&store, "soon", 10 * minute, &[(Server, "db-1")]).await;
    send(&store, Event::resolved("soon"), 11 * minute).await;
    tell(&store, "between", 60 * minute, &[(Server, "db-1")]).await;
    send(&store, Event::resolved("between"), 61 * minute).await;
    send(&store, backup(), 120 * minute).await;
    assert_eq!(related(&store, "backup").await.1, ["soon is down"]);
    assert!(related(&store, "between").await.1.is_empty());
}

pub async fn an_attack_is_only_related_to_its_attacker<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::{Address, Server, Site};
    let store = new().await;
    let edge = [(Server, "edge-1"), (Site, "shop.example.com")];
    let from = |ip| [edge[0], edge[1], (Address, ip)];
    tell(&store, "shop", 0, &edge).await;
    tell(&store, "attack", 0, &from("198.51.100.23")).await;
    tell(&store, "again", 1, &from("198.51.100.23")).await;
    tell(&store, "another", 2, &from("198.51.100.24")).await;
    let none = Vec::<String>::new();
    assert_eq!(related(&store, "shop").await, (none.clone(), none.clone()));
    let again = vec!["again is down".to_owned()];
    assert_eq!(related(&store, "attack").await, (again, none));
}

pub async fn a_server_can_get_its_name_later<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::{Server as Machine, Site};
    let store = new().await;
    tell(&store, "a", 0, &[(Machine, "10.20.0.11")]).await;
    tell(&store, "b", 0, &[(Site, "shop.example.com")]).await;
    // It already has both names.
    tell(
        &store,
        "c",
        0,
        &[(Machine, "10.20.0.11"), (Machine, "edge-1")],
    )
    .await;
    assert_eq!(related(&store, "a").await.1, ["c is down"]);
    let server = Server {
        name: "edge-1".into(),
        aliases: vec!["10.20.0.11".into()],
        sites: vec!["shop.example.com".into()],
    };
    for _ in 0..2 {
        let known = Known::new(std::slice::from_ref(&server)).unwrap();
        store.rename(known).await.unwrap();
        assert_eq!(related(&store, "a").await.1, ["c is down", "b is down"]);
        let about = all(&store).await.into_iter().map(|one| one.about.len());
        assert_eq!(about.sum::<usize>(), 4);
    }

    // The server takes the place of another thing if there are too many.
    let store = new().await;
    let mut full = details("full", Severity::Warning).about(Site, "shop.example.com");
    for n in 1..Details::MAX_ABOUT {
        full = full.about(SubjectKind::Advisory, format!("CVE-2099-{n}"));
    }
    send(&store, Event::Firing(full), 0).await;
    let known = Known::new(&[server]).unwrap();
    store.rename(known).await.unwrap();
    let about = all(&store).await.remove(0).about;
    assert_eq!(about.len(), Details::MAX_ABOUT);
    let is = |kind| about.iter().filter(|one| one.kind == kind).count();
    assert_eq!((is(Machine), is(Site)), (1, 1));
}

pub async fn a_message_does_not_take_more_than_it_may<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for key in ["a", "b", "c"] {
        send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
    }
    share(&store, "max_alerts = 2", 0).await;
    assert_eq!(keys(&store, 0).await, ["a is down", "b is down"]);
    assert_eq!(keys(&store, 0).await, ["c is down"]);
    assert!(keys(&store, 0).await.is_empty());
}

pub async fn the_first_one_can_wait_but_not_if_it_is_urgent<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let wait = "wait_seconds = 30";
    send(&store, Event::Firing(details("a", Severity::Warning)), 0).await;
    share(&store, wait, 0).await;
    assert!(next_group(&store, 29).await.is_none());
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(30)));
    assert!(next_group(&store, 30).await.is_some());

    send(&store, Event::Firing(details("b", Severity::Critical)), 5).await;
    share(&store, wait, 5).await;
    assert_eq!(keys(&store, 5).await, ["b is down", "a is down"]);
}

pub async fn one_that_waits_is_told_at_once_when_it_becomes_urgent<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let wait = "wait_seconds = 300";
    // What is told at 5, after going from one severity to another.
    let told = async |more: &str, from, to| {
        let store = new().await;
        let config = format!("{wait}\n{more}");
        for key in ["a", "b"] {
            send(&store, Event::Firing(details(key, from)), 0).await;
        }
        share(&store, &config, 0).await;
        assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(300)));
        send(&store, Event::Firing(details("a", to)), 5).await;
        share(&store, &config, 5).await;
        keys(&store, 5).await
    };
    let (info, warning, critical) = (Severity::Info, Severity::Warning, Severity::Critical);
    let both = ["a is down", "b is down"];
    assert_eq!(told("", warning, critical).await, both);
    assert!(told("", info, warning).await.is_empty());
    let from_warning = "tell_from = \"warning\"";
    assert_eq!(told(from_warning, info, warning).await, both);
    let never = "tell_from = \"never\"";
    assert!(told(never, warning, critical).await.is_empty());
    // The rules are those of its nature.
    let own = "natures.outage.tell_from = \"never\"";
    assert!(told(own, warning, critical).await.is_empty());

    // Silenced before it gets worse, which the silence does not cover, or after.
    for (silenced, expected) in [(1, 2), (6, 0)] {
        let store = new().await;
        for key in ["a", "b"] {
            send(&store, Event::Firing(details(key, warning)), 0).await;
        }
        share(&store, wait, 0).await;
        let id = all(&store)
            .await
            .iter()
            .find(|i| i.title == "a is down")
            .unwrap()
            .id;
        let worse = Event::Firing(details("a", critical));
        if silenced < 5 {
            assert!(act(&store, id, Action::Silence(None), silenced).await);
            send(&store, worse, 5).await;
        } else {
            send(&store, worse, 5).await;
            assert!(act(&store, id, Action::Silence(None), silenced).await);
        }
        share(&store, wait, 7).await;
        assert_eq!(keys(&store, 7).await.len(), expected);
    }
}

pub async fn one_that_ended_is_not_urgent<S: Store>(new: impl AsyncFn() -> S) {
    let wait = "wait_seconds = 300";
    let firing = |key, severity| Event::Firing(details(key, severity));
    let (warning, critical) = (Severity::Warning, Severity::Critical);
    // "a" was already waiting, and "b" joins.
    for key in ["a", "b"] {
        for another in [false, true] {
            let what = format!("{key}, {another}");
            let store = new().await;
            send(&store, firing("a", warning), 0).await;
            share(&store, wait, 0).await;
            send(&store, firing(key, critical), 5).await;
            send(&store, Event::resolved(key), 6).await;
            if another {
                send(&store, firing("c", critical), 6).await;
            }
            share(&store, wait, 7).await;
            let next = store.next_attempt("ops").await.unwrap();
            assert_eq!(next, Some(at(if another { 7 } else { 300 })), "{what}");
        }
    }

    // Nor does it start a message at once.
    let store = new().await;
    send(&store, firing("a", critical), 0).await;
    send(&store, Event::resolved("a"), 1).await;
    share(&store, wait, 2).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(302)));
}

pub async fn what_could_not_be_sent_goes_together<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for (key, second) in [("a", 0), ("b", 1_000), ("c", 5_000)] {
        let event = Event::Firing(details(key, Severity::Warning));
        send(&store, event, second).await;
        share(&store, "", second).await;
    }
    assert_eq!(keys(&store, 5_000).await.len(), 3);
}

pub async fn a_group_that_failed_is_tried_again_as_a_whole<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    send(&store, Event::Firing(details("a", Severity::Warning)), 0).await;
    share(&store, "", 0).await;
    let a = next_group(&store, 0).await.unwrap().members[0].incident.id;
    store
        .failed("ops", vec![(a, Severity::Warning)], "no".into(), at(10))
        .await
        .unwrap();
    send(&store, Event::Firing(details("b", Severity::Warning)), 5).await;
    share(&store, "", 5).await;
    assert!(next_group(&store, 9).await.is_none());
    // If it said now, the worker would ask again without a pause.
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(10)));

    // The messages of others do not wait for it.
    let mut other = details("c", Severity::Warning);
    other.nature = Nature::Task;
    send(&store, Event::Firing(other), 6).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(6)));
    let alone = pending(&store, 6).await.unwrap();
    store.delivered("ops", &alone, vec![]).await.unwrap();

    assert_eq!(keys(&store, 10).await, ["a is down", "b is down"]);
    assert_eq!(store.next_attempt("ops").await.unwrap(), None);

    // One that is up to date does not hold back the rest.
    let failed = store.failed("ops", vec![(a, Severity::Warning)], "no".into(), at(99));
    failed.await.unwrap();
    send(&store, Event::resolved("b"), 11).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(10)));
    assert_eq!(keys(&store, 11).await, ["a is down", "b is down"]);
}

pub async fn repeats_after_a_long_outage_allow_at_most_one_early_retry<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let keys = ["db-1", "app-1", "app-2"];
    let warning = |key| Event::Firing(details(key, Severity::Warning));
    for key in keys {
        send(&store, warning(key), 0).await;
    }
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let ids: Vec<_> = group
        .members
        .iter()
        .map(|m| (m.incident.id, m.incident.severity))
        .collect();
    let fail = async |retry| {
        store
            .failed("ops", ids.clone(), "offline".into(), at(retry))
            .await
            .unwrap();
    };
    let delay = 15 * 60;
    for attempt in 1..=RESET_AFTER {
        fail(attempt * delay).await;
    }

    // Let the worker try between reports. Each failure should start a fresh wait.
    let now = (RESET_AFTER - 1) * delay + 1;
    let mut retries = 0;
    for key in keys {
        send(&store, warning(key), now).await;
        if next_group(&store, now).await.is_some() {
            retries += 1;
            fail(now + delay).await;
        }
    }
    assert!(retries <= 1, "{retries} retries in one second");
    // It is still down, and the check of the deliveries has to say so.
    assert!(store.stuck("ops").await.unwrap());
}

pub async fn a_change_after_a_long_outage_hurries_the_whole_group<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    for key in ["a", "b"] {
        send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
    }
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let ids: Vec<_> = group
        .members
        .iter()
        .map(|m| (m.incident.id, m.incident.severity))
        .collect();
    let fail = async || {
        let failed = store.failed("ops", ids.clone(), "no".into(), at(900));
        failed.await.unwrap();
    };
    fail().await;
    send(&store, Event::Firing(details("a", Severity::Info)), 1).await;
    assert!(next_group(&store, 1).await.is_none());

    for _ in 1..RESET_AFTER {
        fail().await;
    }
    send(&store, Event::Firing(details("a", Severity::Warning)), 2).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(2)));
    assert_eq!(keys(&store, 2).await, ["a is down", "b is down"]);
}

pub async fn an_urgent_one_gets_one_early_attempt_for_its_group<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let (warning, critical) = (Severity::Warning, Severity::Critical);
    // Fails all that waits, as the worker does.
    let fail = async |store: &S, second, next| {
        let group = next_group(store, second).await.unwrap();
        let waiting = group.members.iter().filter(|member| member.waits());
        let ids = waiting
            .map(|member| (member.incident.id, member.incident.severity))
            .collect();
        let failed = store.failed("ops", ids, "no".into(), at(next));
        failed.await.unwrap();
    };
    let join = async |store: &S, config, key, severity, second| {
        send(store, Event::Firing(details(key, severity)), second).await;
        share(store, config, second).await;
    };

    let store = new().await;
    join(&store, "", "a", warning, 0).await;
    fail(&store, 0, 900).await;
    join(&store, "", "b", critical, 5).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(5)));
    fail(&store, 5, 905).await;

    // The next ones wait, however many they are.
    for (key, second) in [("c", 6), ("d", 7)] {
        join(&store, "", key, critical, second).await;
        assert!(next_group(&store, second).await.is_none());
        assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(905)));
    }
    assert_eq!(keys(&store, 905).await.len(), 4);

    // Something arrived, so there is another attempt for the next outage.
    let config = "window_seconds = 3000\nmax_minutes = 60";
    join(&store, config, "e", warning, 906).await;
    fail(&store, 906, 1_800).await;
    join(&store, config, "f", critical, 910).await;
    assert_eq!(keys(&store, 910).await.len(), 6);

    // What is urgent can be chosen.
    for (config, first, severity, early) in [
        ("tell_from = \"never\"", Severity::Info, critical, false),
        ("tell_from = \"warning\"", Severity::Info, warning, true),
        ("", Severity::Info, warning, false),
        // The first failure was not an early attempt.
        ("", critical, critical, true),
    ] {
        let store = new().await;
        join(&store, config, "a", first, 0).await;
        fail(&store, 0, 900).await;
        join(&store, config, "b", severity, 5).await;
        assert_eq!(next_group(&store, 5).await.is_some(), early, "{config}");
    }
}

/// Fails all that waits of the next group, as the worker does.
async fn fail_group(store: &dyn Store, second: i64, next: i64) {
    let group = next_group(store, second).await.unwrap();
    let waiting = group.members.iter().filter(|member| member.waits());
    let tried = waiting.map(|member| (member.incident.id, member.incident.severity));
    let failed = store.failed("ops", tried.collect(), "no".into(), at(next));
    failed.await.unwrap();
}

pub async fn one_that_becomes_urgent_gives_an_early_attempt_to_its_group<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let firing = |key, severity| Event::Firing(details(key, severity));
    let (warning, critical) = (Severity::Warning, Severity::Critical);
    // Also if the message was sent, and what failed is a change.
    for sent in [false, true] {
        let store = new().await;
        for key in ["a", "b", "c"] {
            send(&store, firing(key, warning), 0).await;
        }
        share(&store, "", 0).await;
        if sent {
            assert_eq!(keys(&store, 0).await.len(), 3);
            send(&store, firing("d", warning), 1).await;
            share(&store, "", 1).await;
        }
        fail_group(&store, 1, 900).await;

        send(&store, firing("a", critical), 5).await;
        share(&store, "", 5).await;
        let next = store.next_attempt("ops").await.unwrap();
        assert_eq!(next, Some(at(5)), "sent: {sent}");
        fail_group(&store, 5, 905).await;

        // The next ones wait, whether they join or were there.
        for (key, second) in [("b", 6), ("c", 7), ("e", 8)] {
            send(&store, firing(key, critical), second).await;
            share(&store, "", second).await;
            assert!(next_group(&store, second).await.is_none());
            let next = store.next_attempt("ops").await.unwrap();
            assert_eq!(next, Some(at(905)), "sent: {sent}");
        }
        assert_eq!(keys(&store, 905).await.len(), if sent { 5 } else { 4 });
    }
}

pub async fn what_becomes_urgent_on_its_way_gives_an_early_attempt<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    send(&store, Event::Firing(details("a", Severity::Warning)), 0).await;
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    // The message that fails still says that it is a warning.
    send(&store, Event::Firing(details("a", Severity::Critical)), 1).await;
    let tried = vec![(group.members[0].incident.id, Severity::Warning)];
    let failed = store.failed("ops", tried, "no".into(), at(900));
    failed.await.unwrap();
    share(&store, "", 2).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(2)));
}

pub async fn what_gets_worse_is_news_even_if_it_was_already_urgent<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let config = "tell_from = \"warning\"";
    let firing = |severity| Event::Firing(details("a", severity));
    let store = new().await;
    send(&store, firing(Severity::Warning), 0).await;
    share(&store, config, 0).await;
    fail_group(&store, 0, 900).await;
    share(&store, config, 1).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(900)));
    send(&store, firing(Severity::Critical), 5).await;
    share(&store, config, 5).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(5)));
}

pub async fn what_failed_before_a_silence_does_not_hide_that_it_got_worse<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let firing = |key, severity| Event::Firing(details(key, severity));
    let (warning, critical) = (Severity::Warning, Severity::Critical);
    let store = new().await;
    send(&store, firing("a", critical), 0).await;
    send(&store, firing("b", warning), 0).await;
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let a = group
        .members
        .iter()
        .find(|m| m.incident.title == "a is down");
    let a = a.unwrap().incident.id;
    fail_group(&store, 0, 900).await;
    // The silence is of a warning, so it does not cover that it is critical again.
    send(&store, firing("a", warning), 1).await;
    assert!(act(&store, a, Action::Silence(None), 2).await);
    share(&store, "", 3).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(900)));
    send(&store, firing("a", critical), 5).await;
    share(&store, "", 5).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(5)));
}

pub async fn the_end_of_a_silence_does_not_use_the_early_attempt<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let firing = |key, severity| Event::Firing(details(key, severity));
    let store = new().await;
    send(&store, firing("a", Severity::Critical), 0).await;
    send(&store, firing("b", Severity::Warning), 0).await;
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let a = group
        .members
        .iter()
        .find(|m| m.incident.title == "a is down");
    let a = a.unwrap().incident.id;
    fail_group(&store, 0, 900).await;
    assert!(act(&store, a, Action::Silence(Some(60)), 1).await);
    assert_eq!(store.wake(at(61)).await.unwrap(), 1);
    share(&store, "", 62).await;
    // It had already failed as critical.
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(900)));
    send(&store, firing("c", Severity::Critical), 70).await;
    share(&store, "", 70).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(70)));
}

pub async fn what_is_no_news_gives_no_early_attempt<S: Store>(new: impl AsyncFn() -> S) {
    let firing = |key, severity| Event::Firing(details(key, severity));
    let (warning, critical) = (Severity::Warning, Severity::Critical);
    let waits = async |store: &S, config, second, what| {
        share(store, config, second).await;
        let next = store.next_attempt("ops").await.unwrap();
        assert_eq!(next, Some(at(900)), "{what}");
    };

    // It was told as critical before it was a warning for a while.
    let store = new().await;
    send(&store, firing("a", critical), 0).await;
    share(&store, "", 0).await;
    keys(&store, 0).await;
    send(&store, firing("a", warning), 1).await;
    fail_group(&store, 1, 900).await;
    send(&store, firing("a", critical), 2).await;
    send(&store, firing("b", warning), 2).await;
    waits(&store, "", 2, "told").await;

    // It was already critical when it failed.
    let store = new().await;
    send(&store, firing("a", critical), 0).await;
    share(&store, "", 0).await;
    fail_group(&store, 0, 900).await;
    waits(&store, "", 1, "failed").await;
    send(&store, firing("b", critical), 2).await;
    share(&store, "", 2).await;
    // What it did not use is for the next one.
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(2)));

    let failed = async |other: bool| {
        let store = new().await;
        send(&store, firing("a", warning), 0).await;
        if other {
            send(&store, firing("b", warning), 0).await;
        }
        share(&store, "", 0).await;
        let id = next_group(&store, 0).await.unwrap().members[0].incident.id;
        fail_group(&store, 0, 900).await;
        send(&store, firing("a", critical), 1).await;
        (store, id)
    };
    // Somebody silenced it once it was critical, or it ended.
    let (store, id) = failed(true).await;
    assert!(act(&store, id, Action::Silence(None), 2).await);
    waits(&store, "", 3, "silenced").await;
    let (store, _) = failed(true).await;
    send(&store, Event::resolved("a"), 2).await;
    waits(&store, "", 3, "ended").await;
    // Or that is not urgent there.
    let (store, _) = failed(false).await;
    waits(&store, "tell_from = \"never\"", 3, "never").await;
}

pub async fn what_happens_to_an_urgent_one_gives_no_other_early_attempt<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let firing = |key, severity| Event::Firing(details(key, severity));
    let (warning, critical) = (Severity::Warning, Severity::Critical);
    for changes in [
        vec![firing("b", warning)],
        vec![Event::resolved("b")],
        vec![Event::resolved("b"), firing("b", warning)],
        vec![Event::resolved("b"), firing("b", critical)],
    ] {
        let store = new().await;
        for (key, severity, second) in [("a", warning, 0), ("b", critical, 5)] {
            send(&store, firing(key, severity), second).await;
            share(&store, "", second).await;
            let group = next_group(&store, second).await.unwrap();
            let ids = group
                .members
                .iter()
                .map(|m| (m.incident.id, m.incident.severity))
                .collect();
            let failed = store.failed("ops", ids, "no".into(), at(second + 900));
            failed.await.unwrap();
        }
        let what = format!("{changes:?}");
        for event in changes {
            send(&store, event, 6).await;
            share(&store, "", 6).await;
        }
        send(&store, firing("c", critical), 7).await;
        share(&store, "", 7).await;
        assert!(next_group(&store, 7).await.is_none(), "{what}");
        let next = store.next_attempt("ops").await.unwrap();
        assert_eq!(next, Some(at(905)), "{what}");
    }
}

pub async fn one_that_comes_back_was_still_not_delivered<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let warning = || Event::Firing(details("a", Severity::Warning));
    send(&store, warning(), 0).await;
    share(&store, "", 0).await;
    let id = next_group(&store, 0).await.unwrap().members[0].incident.id;
    let failed = store.failed(
        "ops",
        vec![(id, Severity::Warning)],
        "offline".into(),
        at(900),
    );
    failed.await.unwrap();
    send(&store, Event::resolved("a"), 1).await;
    send(&store, warning(), 2).await;
    share(&store, "", 2).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(900)));
    let health = store.health("ops").await.unwrap();
    assert_eq!(health.last_error.as_deref(), Some("offline"));
    let group = next_group(&store, 900).await.unwrap();
    assert_eq!((group.members.len(), group.members[0].attempts), (1, 1));
}

pub async fn one_that_comes_back_does_not_use_the_early_attempt<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let firing = |key, severity| Event::Firing(details(key, severity));
    let (warning, critical) = (Severity::Warning, Severity::Critical);
    // If it is urgent only now, it is news.
    for (before, early) in [(critical, false), (warning, true)] {
        let store = new().await;
        send(&store, firing("a", before), 0).await;
        share(&store, "", 0).await;
        let id = next_group(&store, 0).await.unwrap().members[0].incident.id;
        let failed = store.failed("ops", vec![(id, before)], "no".into(), at(900));
        failed.await.unwrap();
        send(&store, Event::resolved("a"), 5).await;
        send(&store, firing("a", critical), 6).await;
        share(&store, "", 6).await;
        let next = store.next_attempt("ops").await.unwrap();
        assert_eq!(next, Some(at(if early { 6 } else { 900 })), "{before:?}");
        // What it did not use is for the next one.
        if !early {
            send(&store, firing("b", critical), 7).await;
            share(&store, "", 7).await;
            assert_eq!(keys(&store, 7).await.len(), 2);
        }
    }

    // It is news too if the destination knew that it had ended.
    let store = new().await;
    send(&store, firing("a", critical), 0).await;
    share(&store, "", 0).await;
    keys(&store, 0).await;
    send(&store, Event::resolved("a"), 1).await;
    keys(&store, 1).await;
    send(&store, firing("b", warning), 2).await;
    share(&store, "", 2).await;
    let group = next_group(&store, 2).await.unwrap();
    let waiting = group.members.iter().filter(|member| member.waits());
    let ids = waiting
        .map(|member| (member.incident.id, member.incident.severity))
        .collect();
    let failed = store.failed("ops", ids, "no".into(), at(900));
    failed.await.unwrap();
    send(&store, firing("a", critical), 3).await;
    share(&store, "", 3).await;
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(3)));
}

pub async fn one_that_comes_back_has_a_place_in_a_full_group<S: Store>(new: impl AsyncFn() -> S) {
    let config = "max_alerts = 2";
    let warning = |key| Event::Firing(details(key, Severity::Warning));
    // With "c" there is a newer group, which is not the one of "a".
    for another in [false, true] {
        let store = new().await;
        for key in ["a", "b"] {
            send(&store, warning(key), 0).await;
        }
        share(&store, config, 0).await;
        let group = next_group(&store, 0).await.unwrap();
        let ids = group
            .members
            .iter()
            .map(|m| (m.incident.id, m.incident.severity))
            .collect();
        let failed = store.failed("ops", ids, "no".into(), at(900));
        failed.await.unwrap();
        if another {
            send(&store, warning("c"), 1).await;
            share(&store, config, 1).await;
            assert_eq!(keys(&store, 1).await, ["c is down"]);
        }
        send(&store, Event::resolved("a"), 1).await;
        send(&store, warning("a"), 2).await;
        share(&store, config, 2).await;
        assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(900)));
        let group = next_group(&store, 900).await.unwrap();
        assert_eq!(group.members.len(), 2);
        assert!(
            group
                .members
                .iter()
                .all(|m| m.incident.status == Status::Open)
        );
    }
}

pub async fn only_what_waits_after_a_failure_uses_the_early_attempt<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let critical = |key| Event::Firing(details(key, Severity::Critical));
    let fail = async |store: &S, second, next| {
        let group = next_group(store, second).await.unwrap();
        let ids = group
            .members
            .iter()
            .map(|m| (m.incident.id, m.incident.severity))
            .collect::<Vec<_>>();
        let failed = store.failed("ops", ids.clone(), "no".into(), at(next));
        failed.await.unwrap();
        ids
    };

    // A silenced one does not hold back the group.
    let store = new().await;
    send(&store, Event::Firing(details("a", Severity::Warning)), 0).await;
    share(&store, "", 0).await;
    let a = fail(&store, 0, 900).await[0];
    assert!(act(&store, a.0, Action::Silence(None), 1).await);
    send(&store, critical("b"), 5).await;
    share(&store, "", 5).await;
    fail(&store, 5, 905).await;
    send(&store, critical("c"), 6).await;
    share(&store, "", 6).await;
    assert!(next_group(&store, 6).await.is_some());

    // Nor does one that arrived just after the worker looked at the time.
    let store = new().await;
    send(&store, critical("a"), 1).await;
    share(&store, "", 0).await;
    fail(&store, 1, 900).await;
    send(&store, critical("b"), 5).await;
    share(&store, "", 5).await;
    assert!(next_group(&store, 5).await.is_some());
}

pub async fn another_try_by_hand_gives_another_early_attempt<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let fail = async |second, next| {
        let group = next_group(&store, second).await.unwrap();
        let ids = group
            .members
            .iter()
            .map(|m| (m.incident.id, m.incident.severity))
            .collect();
        let failed = store.failed("ops", ids, "no".into(), at(next));
        failed.await.unwrap();
    };
    for (key, second) in [("a", 0), ("b", 5)] {
        send(
            &store,
            Event::Firing(details(key, Severity::Critical)),
            second,
        )
        .await;
        share(&store, "", second).await;
        fail(second, second + 900).await;
    }
    store.retry_now("ops").await.unwrap();
    fail(6, 906).await;
    send(&store, Event::Firing(details("c", Severity::Critical)), 7).await;
    share(&store, "", 7).await;
    assert!(next_group(&store, 7).await.is_some());
}

pub async fn a_button_of_a_group_is_for_the_ones_it_shows<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    for key in ["a", "b", "c"] {
        send(&store, Event::Firing(details(key, Severity::Warning)), 0).await;
    }
    share(&store, "", 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let id = group.id;
    let told = store.group_delivered("ops", group, vec!["m1".into()], at(0));
    told.await.unwrap();
    send(&store, Event::resolved("a"), 1).await;
    send(&store, Event::Firing(details("late", Severity::Warning)), 1).await;
    share(&store, "", 1).await;

    let ack = |destination, id| {
        let target = Target::Group(id);
        store.act(
            Some(destination),
            target,
            Action::Acknowledge,
            "Mira",
            at(1),
        )
    };
    assert!(!ack("other", id).await.unwrap());
    assert!(!ack("ops", id + 1).await.unwrap());
    assert!(ack("ops", id).await.unwrap());
    for incident in all(&store).await {
        let expected = ["b is down", "c is down"].contains(&incident.title.as_str());
        assert_eq!(incident.acknowledged_by.is_some(), expected, "{incident:?}");
        // The history of each one has it.
        let changes = store.changes(incident.id).await.unwrap();
        let kept = changes.iter().any(|c| c.kind == ChangeKind::Acknowledged);
        assert_eq!(kept, expected, "{incident:?}");
    }
}

pub async fn a_recurring_alert_does_not_join_another_servers_message<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let store = new().await;
    let rules = "by = [\"server\"]";
    let mut second = 0;
    for _ in 0..3 {
        tell(&store, "a", second, &[(Server, "db-1")]).await;
        share(&store, rules, second).await;
        if let Some(group) = next_group(&store, second).await {
            let told = store.group_delivered("ops", group, vec!["m1".into()], at(second));
            told.await.unwrap();
        }
        second += 1;
        send(&store, Event::resolved("a"), second).await;
        second += 1;
    }
    // Keep another alert open in db-1's message.
    tell(&store, "b", second, &[(Server, "db-1")]).await;
    share(&store, rules, second).await;
    let db_group = next_group(&store, second).await.unwrap();
    assert!(
        db_group
            .members
            .iter()
            .any(|m| m.incident.title == "b is down")
    );
    let db_id = db_group.id;
    let told = store.group_delivered("ops", db_group, vec!["m1".into()], at(second));
    told.await.unwrap();

    // Reopen A on app-1: it must get its own message instead of joining db-1's.
    second += 1;
    tell(&store, "a", second, &[(Server, "app-1")]).await;
    share(&store, rules, second).await;
    let app_group = next_group(&store, second).await.unwrap();
    assert_ne!(app_group.id, db_id);
    assert_eq!(
        app_group
            .members
            .iter()
            .map(|m| m.incident.title.as_str())
            .collect::<Vec<_>>(),
        ["a is down"]
    );
}

pub async fn renaming_a_server_keeps_its_group_retry_backoff<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::Server as Machine;
    let store = new().await;
    let rules = "by = [\"server\"]";
    tell(&store, "a", 0, &[(Machine, "10.20.0.11")]).await;
    share(&store, rules, 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let ids = group
        .members
        .iter()
        .map(|m| (m.incident.id, m.incident.severity))
        .collect();
    store
        .failed("ops", ids, "down".into(), at(900))
        .await
        .unwrap();

    let server = Server {
        name: "edge-1".into(),
        aliases: vec!["10.20.0.11".into()],
        sites: Vec::new(),
    };
    let known = Known::new(&[server]).unwrap();
    store.rename(known).await.unwrap();

    tell(&store, "b", 5, &[(Machine, "edge-1")]).await;
    share(&store, rules, 5).await;
    assert!(next_group(&store, 5).await.is_none());
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(900)));
    let group = next_group(&store, 900).await.unwrap();
    let titles: Vec<_> = group
        .members
        .iter()
        .map(|m| m.incident.title.as_str())
        .collect();
    assert_eq!(titles, ["a is down", "b is down"]);
}

pub async fn a_quietly_closed_alert_stays_related_to_overlapping_ones<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let store = new().await;
    tell(&store, "disk", 0, &[(Server, "db-1")]).await;
    tell(&store, "backup", 58 * 60, &[(Server, "db-1")]).await;
    assert_eq!(
        store.close_quiet("test", at(0), at(60 * 60)).await.unwrap(),
        1
    );
    assert_eq!(related(&store, "disk").await.1, ["backup is down"]);
    assert_eq!(related(&store, "backup").await.1, ["disk is down"]);
}

/// As it comes in, with the servers that are known.
async fn tell_as(
    store: &impl Store,
    known: &Known,
    key: &str,
    about: &[(SubjectKind, &str)],
    second: i64,
) {
    let mut details = details(key, Severity::Warning);
    for (kind, value) in about {
        details = details.about(*kind, *value);
    }
    let event = Event::Firing(details);
    let events = vec![Routed {
        copy: None,
        hosts: known.hosts_of(&event),
        event: known.read(event),
        destinations: vec!["ops".into()],
    }];
    store.ingest("test", events, at(second)).await.unwrap();
}

pub async fn a_website_that_moves_takes_its_alerts_to_the_other_server<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server as Machine, Site};
    let on = |name: &str| known(&[(name, "10.20.0.31", &["shop.example.com"])]);
    let store = new().await;
    let servers = async || {
        let mut found = Vec::new();
        for one in all(&store).await {
            let names = one.about.iter().filter(|one| one.kind == Machine);
            let names: Vec<_> = names.map(|one| one.value.clone()).collect();
            found.push(format!("{} {}", &one.title[..1], names.join("+")));
        }
        found.sort();
        found
    };
    let shop = (Site, "shop.example.com");
    let one = on("edge-1");
    store.rename(one.clone()).await.unwrap();
    // Of the second one, somebody says on which server it is, and of the last one later.
    tell_as(&store, &one, "a", &[shop], 0).await;
    tell_as(&store, &one, "b", &[shop, (Machine, "edge-1")], 0).await;
    tell_as(&store, &one, "c", &[shop], 0).await;
    tell_as(&store, &one, "c", &[shop, (Machine, "edge-1")], 1).await;
    assert_eq!(servers().await, ["a edge-1", "b edge-1", "c edge-1"]);

    let two = on("edge-2");
    for _ in 0..2 {
        store.rename(two.clone()).await.unwrap();
        let expected = ["a edge-2", "b edge-1+edge-2", "c edge-1+edge-2"];
        assert_eq!(servers().await, expected);
    }
    // One that is on no server anymore stays, with the name that the server has now.
    let gone = known(&[("web-2", "edge-2", &[])]);
    store.rename(gone).await.unwrap();
    let expected = ["a web-2", "b edge-1+web-2", "c edge-1+web-2"];
    assert_eq!(servers().await, expected);
    store.rename(on("edge-3")).await.unwrap();
    assert_eq!(servers().await[0], "a edge-3");
}

pub async fn a_website_that_moves_leaves_no_alert_in_both_servers<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server as Machine, Site};
    let known = |edge_1: &[&str], edge_2: &[&str]| {
        known(&[
            ("edge-1", "10.20.0.11", edge_1),
            ("edge-2", "10.20.0.12", edge_2),
        ])
    };
    let shop = "shop.example.com";
    for about in [
        // As a check without a page says it, which only knows the name of the website.
        [(Machine, shop), (Site, shop)],
        // Somebody already said on which one it is.
        [(Machine, "edge-2"), (Site, shop)],
        // As Prometheus says it, without its scheme.
        [(Machine, "shop.example.com:443"), (Machine, shop)],
    ] {
        let store = new().await;
        tell_as(&store, &known(&[shop], &[]), "a", &about, 0).await;
        for _ in 0..2 {
            store.rename(known(&[], &[shop])).await.unwrap();
            let all = all(&store).await;
            let servers = all[0].about.iter().filter(|one| one.kind == Machine);
            let servers: Vec<_> = servers.map(|one| &*one.value).collect();
            assert_eq!(servers, ["edge-2"], "{about:?}");
        }
    }
}

pub async fn each_host_of_an_alert_changes_of_server_on_its_own<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server as Machine, Site};
    let known = |edge_1: &[&str], edge_2: &[&str]| {
        known(&[
            ("edge-1", "10.20.0.11", edge_1),
            ("edge-2", "10.20.0.12", edge_2),
        ])
    };
    let (shop, blog) = ("shop.example.com", "blog.example.com");
    let store = new().await;
    let about = [(Site, shop), (Site, blog), (Machine, "10.20.0.31")];
    tell_as(&store, &known(&[shop], &[]), "a", &about, 0).await;
    let servers = async || {
        let all = all(&store).await;
        let servers = all[0].about.iter().filter(|one| one.kind == Machine);
        let servers: Vec<_> = servers.map(|one| one.value.clone()).collect();
        servers.join("+")
    };
    assert_eq!(servers().await, "10.20.0.31+edge-1");
    // One website is on no server now, and it is known where the other one is.
    store.rename(known(&[], &[blog])).await.unwrap();
    assert_eq!(servers().await, "10.20.0.31+edge-1+edge-2");
    // The address was given to the wrong server, and then to the right one.
    for name in ["db-1", "db-2"] {
        let known = self::known(&[(name, "10.20.0.31", &[])]);
        store.rename(known).await.unwrap();
        assert_eq!(servers().await, format!("{name}+edge-1+edge-2"));
    }
}

pub async fn a_website_that_moves_goes_with_the_others_of_its_server<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server as Machine, Site};
    let rules = "by = [\"server\"]\nwait_seconds = 10";
    let on = |name: &str| known(&[(name, "10.20.0.31", &["shop.example.com"])]);
    let store = new().await;
    tell_as(&store, &on("edge-1"), "a", &[(Site, "shop.example.com")], 0).await;
    share(&store, rules, 0).await;
    let two = on("edge-2");
    store.rename(two.clone()).await.unwrap();
    tell_as(&store, &two, "b", &[(Machine, "edge-1")], 1).await;
    tell_as(&store, &two, "c", &[(Machine, "edge-2")], 1).await;
    share(&store, rules, 1).await;
    let expected = vec![vec!["a is down", "c is down"], vec!["b is down"]];
    assert_eq!(messages_at(&store, rules, 20).await, expected);
}

pub async fn a_website_named_like_a_server_gets_its_server_on_rename<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server as Machine, Site};
    let store = new().await;
    tell(&store, "site", 0, &[(Site, "edge.example.com")]).await;
    let server = Server {
        name: "edge.example.com".into(),
        aliases: Vec::new(),
        sites: Vec::new(),
    };
    let known = Known::new(&[server]).unwrap();
    store.rename(known.clone()).await.unwrap();
    let event = known.read(Event::Firing(
        details("new-site", Severity::Warning).about(Site, "edge.example.com"),
    ));
    send(&store, event, 1).await;

    let all = all(&store).await;
    let existing = all.iter().find(|i| i.title == "site is down").unwrap();
    let fresh = all.iter().find(|i| i.title == "new-site is down").unwrap();
    assert_eq!(existing.about, fresh.about);
    assert!(
        existing
            .about
            .iter()
            .any(|s| s.kind == Machine && s.value == "edge.example.com")
    );
}

/// The titles of each message that is sent at this time.
async fn messages_at<S: Store>(store: &S, rules: &str, second: i64) -> Vec<Vec<String>> {
    share(store, rules, second).await;
    let mut messages = Vec::new();
    while let Some(group) = next_group(store, second).await {
        let titles = group.members.iter().map(|m| m.incident.title.clone());
        messages.push(titles.collect());
        let refs = vec![format!("m{}", group.id)];
        let told = store.group_delivered("ops", group, refs, at(second));
        told.await.unwrap();
    }
    messages.sort();
    messages
}

pub async fn one_that_changes_of_server_while_it_waits_changes_of_message<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Image, Server};
    let rules = "by = [\"server\"]\nwait_seconds = 10";
    // Another image does not matter.
    for (about, expected) in [
        (
            vec![(Server, "app-1")],
            vec![vec!["a is down"], vec!["b is down", "c is down"]],
        ),
        (
            vec![(Server, "db-1"), (Image, "nginx")],
            vec![vec!["a is down", "b is down", "c is down"]],
        ),
    ] {
        let store = new().await;
        tell(&store, "a", 0, &[(Server, "db-1")]).await;
        tell(&store, "b", 0, &[(Server, "db-1")]).await;
        share(&store, rules, 0).await;
        tell(&store, "a", 1, &about).await;
        tell(&store, "c", 2, &[(Server, "db-1")]).await;
        share(&store, rules, 2).await;
        assert_eq!(messages_at(&store, rules, 60).await, expected);
    }

    // As it was alone, the message is now about the other one.
    let store = new().await;
    tell(&store, "a", 0, &[(Server, "db-1")]).await;
    share(&store, rules, 0).await;
    tell(&store, "a", 1, &[(Server, "app-1")]).await;
    tell(&store, "b", 2, &[(Server, "db-1")]).await;
    share(&store, rules, 2).await;
    let expected = vec![vec!["a is down"], vec!["b is down"]];
    assert_eq!(messages_at(&store, rules, 60).await, expected);
}

pub async fn what_a_sent_message_did_not_tell_changes_of_message<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]";
    let store = new().await;
    tell(&store, "a", 0, &[(Server, "db-1")]).await;
    assert_eq!(messages_at(&store, rules, 0).await, [["a is down"]]);
    tell(&store, "b", 1, &[(Server, "db-1")]).await;
    share(&store, rules, 1).await;
    for key in ["a", "b"] {
        tell(&store, key, 2, &[(Server, "app-1")]).await;
    }
    share(&store, rules, 2).await;
    // The first one was told, so it stays.
    let group = next_group(&store, 2).await.unwrap();
    assert!(group.refs.is_empty(), "{group:?}");
    assert_eq!(group.members.len(), 1);
    assert_eq!(group.members[0].incident.title, "b is down");
}

pub async fn one_that_changes_of_server_while_it_is_sent_stays_in_its_message<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server as Machine;
    let rules = "by = [\"server\"]";
    for named in [false, true] {
        let store = new().await;
        tell(&store, "a", 0, &[(Machine, "10.20.0.31")]).await;
        share(&store, rules, 0).await;
        let group = next_group(&store, 0).await.unwrap();
        let id = group.id;
        tell(&store, "a", 1, &[(Machine, "app-1")]).await;
        if named {
            let known = known(&[("app-2", "app-1", &[])]);
            store.rename(known).await.unwrap();
        }
        let told = store.group_delivered("ops", group, vec!["m1".into()], at(1));
        told.await.unwrap();
        share(&store, rules, 2).await;
        send(&store, Event::resolved("a"), 3).await;
        share(&store, rules, 3).await;
        // Its end is told where it was.
        let group = next_group(&store, 3).await.unwrap();
        assert_eq!((group.id, group.refs.as_slice()), (id, &["m1".into()][..]));
        assert_eq!(group.members[0].incident.status, Status::Resolved);
    }
}

pub async fn what_leaves_a_message_that_failed_leaves_the_last_time_as_it_was<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]";
    let store = new().await;
    tell(&store, "a", 0, &[(Server, "db-1")]).await;
    assert_eq!(messages_at(&store, rules, 0).await, [["a is down"]]);
    // It takes the place of the last time, and could not be told.
    send(&store, Event::resolved("a"), 1).await;
    tell(&store, "a", 2, &[(Server, "db-1")]).await;
    share(&store, rules, 2).await;
    let group = next_group(&store, 2).await.unwrap();
    let (id, ids) = (
        group.id,
        group
            .members
            .iter()
            .map(|m| (m.incident.id, m.incident.severity))
            .collect(),
    );
    let failed = store.failed("ops", ids, "down".into(), at(900));
    failed.await.unwrap();
    tell(&store, "a", 3, &[(Server, "app-1")]).await;
    assert!(messages_at(&store, rules, 3).await.is_empty());
    let mut found = false;
    while let Some(group) = next_group(&store, 900).await {
        assert!(group.members.iter().all(|m| m.attempts == 1), "{group:?}");
        found |= group.id == id;
        let refs = vec!["m1".into()];
        let told = store.group_delivered("ops", group, refs, at(900));
        told.await.unwrap();
    }
    assert!(found);
}

pub async fn what_leaves_a_message_leaves_what_it_told_of_the_last_time<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]";
    let store = new().await;
    tell(&store, "a", 0, &[(Server, "db-1")]).await;
    share(&store, rules, 0).await;
    let mut group = next_group(&store, 0).await.unwrap();
    group.members[0].heard = Some(Severity::Warning);
    group.members[0].knows = true;
    let id = group.id;
    let told = store.group_delivered("ops", group, vec!["m1".into()], at(0));
    told.await.unwrap();
    // It ends and comes back twice, but the message only told that it was open.
    for second in [1, 3] {
        send(&store, Event::resolved("a"), second).await;
        tell(&store, "a", second + 1, &[(Server, "db-1")]).await;
        share(&store, rules, second + 1).await;
    }
    tell(&store, "a", 5, &[(Server, "app-1")]).await;
    share(&store, rules, 5).await;
    let mut last = None;
    while let Some(group) = next_group(&store, 5).await {
        if group.id == id {
            last = Some(group.members[0].clone());
        }
        let refs = vec!["m2".into()];
        let told = store.group_delivered("ops", group, refs, at(5));
        told.await.unwrap();
    }
    let last = last.unwrap();
    assert_eq!(last.incident.status, Status::Resolved);
    assert_eq!(last.told, Some((Status::Open, Severity::Warning)));
    assert_eq!((last.heard, last.knows), (Some(Severity::Warning), true));
}

pub async fn only_what_failed_takes_its_early_attempt_along<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]";
    let store = new().await;
    let critical = |key: &str, server: &str| {
        Event::Firing(details(key, Severity::Critical).about(Server, server))
    };
    let fail = async |second, next| {
        let group = next_group(&store, second).await.unwrap();
        let ids = group
            .members
            .iter()
            .map(|m| (m.incident.id, m.incident.severity))
            .collect();
        let failed = store.failed("ops", ids, "down".into(), at(next));
        failed.await.unwrap();
    };
    send(&store, critical("a", "db-1"), 0).await;
    share(&store, rules, 0).await;
    fail(0, 900).await;
    // This one uses the early attempt, which fails before the last one comes.
    send(&store, critical("b", "db-1"), 1).await;
    share(&store, rules, 1).await;
    fail(1, 901).await;
    tell(&store, "c", 2, &[(Server, "db-1")]).await;
    share(&store, rules, 2).await;
    tell(&store, "c", 3, &[(Server, "app-1")]).await;
    share(&store, rules, 3).await;
    fail(3, 903).await;
    // Nobody used the one of the new message.
    send(&store, critical("d", "app-1"), 4).await;
    share(&store, rules, 4).await;
    let group = next_group(&store, 4).await.unwrap();
    assert_eq!(group.members.len(), 2, "{group:?}");
}

pub async fn a_website_does_not_join_a_server_when_the_rules_change<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server, Site};
    let store = new().await;
    tell(&store, "a", 0, &[(Server, "shop.example.com")]).await;
    share(&store, "by = [\"server\"]\nwait_seconds = 10", 0).await;
    tell(&store, "b", 1, &[(Site, "shop.example.com")]).await;
    let rules = "by = [\"site\"]\nwait_seconds = 10";
    let expected = vec![vec!["a is down"], vec!["b is down"]];
    assert!(messages_at(&store, rules, 1).await.is_empty());
    assert_eq!(messages_at(&store, rules, 60).await, expected);
}

pub async fn a_name_takes_what_was_not_told_out_of_a_sent_message<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server as Machine, Site};
    let rules = "by = [\"server\"]";
    let names = known(&[
        ("db-1", "10.20.0.31", &[]),
        ("app-1", "10.20.0.21", &["shop.example.com"]),
    ]);
    // The name that they share may be another one too.
    for alias in ["db-1", "10.20.0.31"] {
        let store = new().await;
        tell(&store, "a", 0, &[(Machine, alias)]).await;
        assert_eq!(messages_at(&store, rules, 0).await, [["a is down"]]);
        let shop = [(Machine, alias), (Site, "shop.example.com")];
        tell(&store, "b", 1, &shop).await;
        tell(&store, "c", 1, &[(Machine, alias)]).await;
        share(&store, rules, 1).await;
        store.rename(names.clone()).await.unwrap();
        let expected = vec![vec!["a is down", "c is down"], vec!["b is down"]];
        assert_eq!(messages_at(&store, rules, 2).await, expected, "{alias}");
    }

    // With nobody else in it, one that comes back is still in its message.
    let store = new().await;
    tell(&store, "a", 0, &[(Machine, "10.20.0.31")]).await;
    assert_eq!(messages_at(&store, rules, 0).await, [["a is down"]]);
    send(&store, Event::resolved("a"), 1).await;
    tell(&store, "a", 2, &[(Machine, "10.20.0.31")]).await;
    share(&store, rules, 2).await;
    store.rename(names).await.unwrap();
    share(&store, rules, 3).await;
    let group = next_group(&store, 3).await.unwrap();
    assert!(!group.refs.is_empty(), "{group:?}");
}

pub async fn a_name_keeps_together_what_got_worse<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::Server as Machine;
    let rules = "by = [\"server\", \"severity\"]";
    for sent in [true, false] {
        let store = new().await;
        for key in ["a", "b"] {
            tell(&store, key, 0, &[(Machine, "10.20.0.31")]).await;
        }
        share(&store, rules, 0).await;
        if sent {
            assert_eq!(messages_at(&store, rules, 0).await.len(), 1);
        }
        let worse = details("a", Severity::Critical).about(Machine, "10.20.0.31");
        send(&store, Event::Firing(worse), 1).await;
        tell(&store, "c", 1, &[(Machine, "10.20.0.31")]).await;
        share(&store, rules, 1).await;
        store
            .rename(known(&[("db-1", "10.20.0.31", &[])]))
            .await
            .unwrap();
        // It is still the message of the warnings.
        tell(&store, "d", 2, &[(Machine, "db-1")]).await;
        let all = ["a", "b", "c", "d"].map(|key| format!("{key} is down"));
        assert_eq!(messages_at(&store, rules, 2).await, [all], "{sent}");
    }
}

pub async fn a_name_and_another_server_at_once_do_not_mix<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::Server as Machine;
    let rules = "by = [\"server\"]\nwait_seconds = 10";
    // Whichever is first.
    for (moves, stay) in [("a", ["b", "c"]), ("c", ["a", "b"])] {
        let store = new().await;
        for key in ["a", "b", "c"] {
            tell(&store, key, 0, &[(Machine, "10.20.0.31")]).await;
        }
        share(&store, rules, 0).await;
        let id = |group: PendingGroup| group.id;
        let before = next_group(&store, 10).await.map(id);
        let known = known(&[("db-1", "10.20.0.31", &[])]);
        store.rename(known).await.unwrap();
        tell(&store, moves, 1, &[(Machine, "app-1")]).await;
        share(&store, rules, 1).await;
        let mut found = Vec::new();
        while let Some(group) = next_group(&store, 10).await {
            let titles = group.members.iter().map(|m| m.incident.title.clone());
            let titles: Vec<_> = titles.collect();
            // The ones that only got a name keep their message.
            assert_eq!(Some(group.id) == before, titles.len() == 2, "{group:?}");
            found.push(titles);
            let told = store.group_delivered("ops", group, vec!["m".into()], at(10));
            told.await.unwrap();
        }
        found.sort_by_key(Vec::len);
        let stay = stay.map(|key| format!("{key} is down")).to_vec();
        assert_eq!(found, [vec![format!("{moves} is down")], stay]);
    }
}

pub async fn one_that_leaves_an_urgent_message_waits_as_it_had_to<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]\nwait_seconds = 10";
    let store = new().await;
    tell(&store, "a", 0, &[(Server, "db-1")]).await;
    share(&store, rules, 0).await;
    let urgent = details("b", Severity::Critical).about(Server, "db-1");
    send(&store, Event::Firing(urgent), 1).await;
    tell(&store, "c", 1, &[(Server, "app-1")]).await;
    share(&store, rules, 1).await;
    tell(&store, "a", 1, &[(Server, "app-1")]).await;
    assert_eq!(messages_at(&store, rules, 2).await, [["b is down"]]);
    assert!(messages_at(&store, rules, 9).await.is_empty());
    let expected = vec![vec!["a is down", "c is down"]];
    assert_eq!(messages_at(&store, rules, 10).await, expected);
}

pub async fn one_that_changes_of_server_after_a_failure_still_waits<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]";
    let store = new().await;
    for key in ["a", "b"] {
        tell(&store, key, 0, &[(Server, "db-1")]).await;
    }
    share(&store, rules, 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let ids = group
        .members
        .iter()
        .map(|m| (m.incident.id, m.incident.severity))
        .collect();
    let failed = store.failed("ops", ids, "down".into(), at(900));
    failed.await.unwrap();
    tell(&store, "a", 1, &[(Server, "app-1")]).await;
    assert!(messages_at(&store, rules, 2).await.is_empty());
    assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(900)));
    let expected = vec![vec!["a is down"], vec!["b is down"]];
    assert_eq!(messages_at(&store, rules, 900).await, expected);
}

pub async fn one_that_waits_alone_takes_its_message_to_the_other_server<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]\nwait_seconds = 10";
    let store = new().await;
    // It changes all the time, and is told when it had to be.
    for second in 0..10 {
        let server = ["db-1", "app-1"][second as usize % 2];
        tell(&store, "a", second, &[(Server, server)]).await;
        assert!(messages_at(&store, rules, second).await.is_empty());
    }
    assert_eq!(messages_at(&store, rules, 10).await, [["a is down"]]);
}

pub async fn a_name_that_tells_apart_what_waits_splits_its_message<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server as Machine, Site};
    let rules = "by = [\"server\"]";
    // The name that they share may be another one too.
    for alias in ["db-1", "10.20.0.31"] {
        let store = new().await;
        tell(&store, "a", 0, &[(Machine, alias)]).await;
        let shop = [(Machine, alias), (Site, "shop.example.com")];
        tell(&store, "b", 0, &shop).await;
        share(&store, rules, 0).await;
        let group = next_group(&store, 0).await.unwrap();
        let ids: Vec<_> = group
            .members
            .iter()
            .map(|m| (m.incident.id, m.incident.severity))
            .collect();
        assert_eq!(ids.len(), 2);
        let failed = store.failed("ops", ids, "down".into(), at(900));
        failed.await.unwrap();

        let server = |name: &str, alias: &str, sites: &[&str]| Server {
            name: name.into(),
            aliases: vec![alias.into()],
            sites: sites.iter().map(|&site| site.into()).collect(),
        };
        let known = Known::new(&[
            server("db-1", "10.20.0.31", &[]),
            server("app-1", "10.20.0.21", &["shop.example.com"]),
        ]);
        store.rename(known.unwrap()).await.unwrap();
        tell(&store, "c", 5, &[(Machine, "db-1")]).await;
        assert!(messages_at(&store, rules, 5).await.is_empty(), "{alias}");
        assert_eq!(store.next_attempt("ops").await.unwrap(), Some(at(900)));
        let expected = vec![vec!["a is down", "c is down"], vec!["b is down"]];
        assert_eq!(messages_at(&store, rules, 900).await, expected, "{alias}");
    }
}

pub async fn a_message_that_was_left_empty_takes_nobody<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]\nwait_seconds = 10";
    // It goes to the message of the other server, or ends while it is silenced.
    for moves in [true, false] {
        let store = new().await;
        tell(&store, "a", 0, &[(Server, "db-1")]).await;
        tell(&store, "b", 0, &[(Server, "app-1")]).await;
        share(&store, rules, 0).await;
        if moves {
            tell(&store, "a", 1, &[(Server, "app-1")]).await;
        } else {
            let all = all(&store).await;
            let a = all.iter().find(|one| one.title == "a is down").unwrap();
            assert!(act(&store, a.id, Action::Silence(None), 1).await);
            send(&store, Event::resolved("a"), 1).await;
        }
        assert_eq!(messages_at(&store, rules, 60).await.len(), 1, "{moves}");
        tell(&store, "c", 3_600, &[(Server, "db-1")]).await;
        assert!(
            messages_at(&store, rules, 3_600).await.is_empty(),
            "{moves}"
        );
        assert_eq!(messages_at(&store, rules, 3_610).await, [["c is down"]]);
    }
}

fn known(servers: &[(&str, &str, &[&str])]) -> Known {
    let servers: Vec<_> = servers
        .iter()
        .map(|(name, alias, sites)| Server {
            name: (*name).into(),
            aliases: vec![(*alias).into()],
            sites: sites.iter().map(|&site| site.into()).collect(),
        })
        .collect();
    Known::new(&servers).unwrap()
}

pub async fn what_leaves_a_message_does_not_wait_again<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::{Server as Machine, Site};
    let rules = "by = [\"server\"]\nwait_seconds = 10";
    let expected = vec![vec!["a is down"], vec!["b is down"]];
    for renamed in [true, false] {
        let store = new().await;
        tell(&store, "a", 0, &[(Machine, "db-1")]).await;
        let shop = [(Machine, "db-1"), (Site, "shop.example.com")];
        tell(&store, "b", 0, &shop).await;
        share(&store, rules, 0).await;
        if renamed {
            let known = known(&[("app-1", "10.20.0.21", &["shop.example.com"])]);
            store.rename(known).await.unwrap();
        } else {
            tell(&store, "b", 5, &[(Machine, "app-1")]).await;
        }
        assert!(messages_at(&store, rules, 6).await.is_empty(), "{renamed}");
        assert_eq!(messages_at(&store, rules, 10).await, expected, "{renamed}");
    }
}

pub async fn what_waits_goes_together_once_it_has_the_same_name<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server as Machine;
    // The first one began to wait before, and there may be no place for all.
    for (most, expected) in [
        (10, vec![vec!["a is down", "b is down", "c is down"]]),
        (2, vec![vec!["a is down", "b is down"], vec!["c is down"]]),
    ] {
        let rules = &format!("by = [\"server\"]\nwait_seconds = 10\nmax_alerts = {most}");
        for names in [["10.20.0.31", "db-1"], ["db-1", "10.20.0.31"]] {
            let store = new().await;
            tell(&store, "a", 0, &[(Machine, names[0])]).await;
            share(&store, rules, 0).await;
            for key in ["b", "c"] {
                tell(&store, key, 5, &[(Machine, names[1])]).await;
            }
            share(&store, rules, 5).await;
            let known = known(&[("db-1", "10.20.0.31", &[])]);
            store.rename(known).await.unwrap();
            assert!(messages_at(&store, rules, 9).await.is_empty());
            let mut all = messages_at(&store, rules, 10).await;
            all.extend(messages_at(&store, rules, 15).await);
            let count: usize = all.iter().map(Vec::len).sum();
            assert_eq!((count, all.len()), (3, expected.len()), "{names:?} {all:?}");
            assert!(all.iter().all(|one| one.len() <= most));
        }
    }

    // One of them failed, so the message waits until it can be tried again.
    let rules = "by = [\"server\"]";
    let store = new().await;
    tell(&store, "a", 0, &[(Machine, "10.20.0.31")]).await;
    share(&store, rules, 0).await;
    let group = next_group(&store, 0).await.unwrap();
    let ids = group
        .members
        .iter()
        .map(|m| (m.incident.id, m.incident.severity))
        .collect();
    let failed = store.failed("ops", ids, "down".into(), at(900));
    failed.await.unwrap();
    tell(&store, "b", 1, &[(Machine, "db-1")]).await;
    share(&store, rules, 1).await;
    let known = known(&[("db-1", "10.20.0.31", &[])]);
    store.rename(known).await.unwrap();
    assert!(messages_at(&store, rules, 2).await.is_empty());
    let expected = vec![vec!["a is down", "b is down"]];
    assert_eq!(messages_at(&store, rules, 900).await, expected);
}

pub async fn what_leaves_a_message_after_a_failure_is_no_news<S: Store>(new: impl AsyncFn() -> S) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]";
    let store = new().await;
    let critical = |server: &str| {
        let details = details("a", Severity::Critical).about(Server, server);
        Event::Firing(details)
    };
    send(&store, critical("db-1"), 0).await;
    tell(&store, "b", 0, &[(Server, "app-1")]).await;
    share(&store, rules, 0).await;
    while let Some(group) = next_group(&store, 0).await {
        let ids = group
            .members
            .iter()
            .map(|m| (m.incident.id, m.incident.severity))
            .collect();
        let failed = store.failed("ops", ids, "down".into(), at(900));
        failed.await.unwrap();
    }
    // A critical one that joins skips the wait, but this one already failed.
    send(&store, critical("app-1"), 1).await;
    assert!(messages_at(&store, rules, 2).await.is_empty());
    let expected = vec![vec!["a is down", "b is down"]];
    assert_eq!(messages_at(&store, rules, 900).await, expected);
}

pub async fn what_got_worse_since_it_failed_is_news_where_it_goes<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server;
    let rules = "by = [\"server\"]";
    // Even if it did while its message was on its way.
    for meanwhile in [false, true] {
        let store = new().await;
        tell(&store, "a", 0, &[(Server, "db-1")]).await;
        tell(&store, "b", 0, &[(Server, "app-1")]).await;
        share(&store, rules, 0).await;
        let worse = details("a", Severity::Critical).about(Server, "app-1");
        let worse = Event::Firing(worse);
        while let Some(group) = next_group(&store, 0).await {
            if meanwhile && group.members[0].incident.title == "a is down" {
                send(&store, worse.clone(), 0).await;
            }
            let ids = group.members.iter();
            let ids = ids.map(|m| (m.incident.id, m.incident.severity)).collect();
            let failed = store.failed("ops", ids, "down".into(), at(900));
            failed.await.unwrap();
        }
        send(&store, worse, 1).await;
        let expected = vec![vec!["a is down", "b is down"]];
        assert_eq!(messages_at(&store, rules, 2).await, expected, "{meanwhile}");
    }
}

pub async fn one_that_goes_alone_finds_its_message_after_a_name<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server as Machine;
    // Its website is not known.
    let rules = "by = [\"server\", \"site\"]";
    let store = new().await;
    tell(&store, "a", 0, &[(Machine, "10.20.0.31")]).await;
    assert_eq!(messages_at(&store, rules, 0).await, [["a is down"]]);
    let known = known(&[("db-1", "10.20.0.31", &[])]);
    store.rename(known).await.unwrap();
    send(&store, Event::resolved("a"), 1).await;
    assert_eq!(messages_at(&store, rules, 1).await, [["a is down"]]);
    tell(&store, "a", 2, &[(Machine, "db-1")]).await;
    share(&store, rules, 2).await;
    let group = next_group(&store, 2).await.unwrap();
    assert!(!group.refs.is_empty(), "{group:?}");
}

pub async fn what_was_heard_does_not_go_with_a_name_to_another_server<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server as Machine, Site};
    // Each time has its own message, which waits.
    let rules = "by = [\"server\"]\nwindow_seconds = 1\nwait_seconds = 10";
    // It does not matter which one is first.
    let (shop, wiki) = ("shop.example.com", "wiki.example.com");
    let critical = Some(Severity::Critical);
    for (site, expected, order) in [
        (shop, None, ["c", "a"]),
        (shop, None, ["a", "c"]),
        (wiki, critical, ["c", "a"]),
        (wiki, critical, ["a", "c"]),
    ] {
        let store = new().await;
        let on = |key: &str, severity| {
            let details = details(key, severity).about(Machine, "10.20.0.31");
            Event::Firing(if key == "a" {
                details.about(Site, site)
            } else {
                details
            })
        };
        // With another one, so its message is still of the first server.
        for key in ["b", "a"] {
            send(&store, on(key, Severity::Critical), 0).await;
        }
        share(&store, rules, 0).await;
        let mut group = next_group(&store, 10).await.unwrap();
        for member in &mut group.members {
            member.heard = Some(Severity::Critical);
        }
        let told = store.group_delivered("ops", group, vec!["m1".into()], at(10));
        told.await.unwrap();
        send(&store, Event::resolved("a"), 11).await;
        messages_at(&store, rules, 11).await;
        for key in order {
            send(&store, on(key, Severity::Warning), 60).await;
        }
        share(&store, rules, 60).await;
        let known = known(&[
            ("db-1", "10.20.0.31", &[]),
            ("app-1", "10.20.0.21", &["shop.example.com"]),
        ]);
        store.rename(known).await.unwrap();
        share(&store, rules, 61).await;
        let mut heard = Vec::new();
        while let Some(group) = next_group(&store, 70).await {
            let a = group
                .members
                .iter()
                .filter(|m| m.incident.title == "a is down" && m.incident.status == Status::Open);
            heard.extend(a.map(|member| member.heard));
            let told = store.group_delivered("ops", group, vec!["m2".into()], at(70));
            told.await.unwrap();
        }
        assert_eq!(heard, [expected], "{site} {order:?}");
    }
}

pub async fn what_waits_joins_the_sent_message_of_where_it_goes<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::{Server as Machine, Site};
    let rules = "by = [\"server\"]\nwait_seconds = 10\nwindow_seconds = 60";
    for named in [false, true] {
        let store = new().await;
        let both = [(Machine, "app-1"), (Machine, "db-1")];
        tell(&store, "a", 0, &both).await;
        share(&store, rules, 0).await;
        assert_eq!(messages_at(&store, rules, 10).await, [["a is down"]]);
        let shop = [(Machine, "db-1"), (Site, "shop.example.com")];
        tell(&store, "b", 11, &shop).await;
        share(&store, rules, 11).await;
        if named {
            let known = known(&[("app-1", "10.20.0.21", &["shop.example.com"])]);
            store.rename(known).await.unwrap();
        } else {
            tell(&store, "b", 12, &both).await;
        }
        let expected = vec![vec!["a is down", "b is down"]];
        assert_eq!(messages_at(&store, rules, 30).await, expected, "{named}");
    }
}

pub async fn what_got_worse_goes_with_the_others_of_its_message<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use SubjectKind::Server as Machine;
    let rules = "by = [\"server\", \"severity\"]\nwait_seconds = 10";
    let store = new().await;
    for key in ["a", "b"] {
        tell(&store, key, 0, &[(Machine, "10.20.0.31")]).await;
    }
    tell(&store, "c", 0, &[(Machine, "db-1")]).await;
    share(&store, rules, 0).await;
    let worse = details("a", Severity::Critical).about(Machine, "10.20.0.31");
    send(&store, Event::Firing(worse), 1).await;
    let known = known(&[("db-1", "10.20.0.31", &[])]);
    store.rename(known).await.unwrap();
    let expected = vec![vec!["a is down", "b is down", "c is down"]];
    assert_eq!(messages_at(&store, rules, 10).await, expected);
}

/// Many times, what happens at random: alerts that come, change of server, get worse or
/// get a name, and messages that fail.
pub async fn whatever_happens_a_message_is_of_one_server_and_in_time<S: Store>(
    new: impl AsyncFn() -> S,
) {
    use std::collections::BTreeMap;

    use SubjectKind::{Server as Machine, Site};
    const WAIT: i64 = 10;
    const RETRY: i64 = 40;
    const MOST: usize = 3;
    let rules = &format!("by = [\"server\"]\nwait_seconds = {WAIT}\nmax_alerts = {MOST}");
    let names = known(&[
        ("db-1", "10.20.0.31", &[]),
        ("app-1", "10.20.0.21", &["shop.example.com"]),
    ]);
    let places = [
        (Machine, "db-1"),
        (Machine, "10.20.0.31"),
        (Machine, "app-1"),
        (Site, "shop.example.com"),
    ];
    for seed in 1..=30_u64 {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut any = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let fails = seed % 2 == 0;
        let store = new().await;
        let mut known = Known::default();
        // When each one that was not told has to be.
        let mut untold: BTreeMap<String, i64> = BTreeMap::new();
        for second in 0..60 {
            if second == 20 {
                known = names.clone();
                store.rename(known.clone()).await.unwrap();
            }
            if second < 40 && any(2) == 0 {
                let key = format!("k{}", any(6));
                let severity = [Severity::Warning, Severity::Critical][usize::from(any(8) == 0)];
                let mut details = details(&key, severity);
                // It is always known on which server it is.
                details = details.about(Machine, places[any(3) as usize].1);
                if any(3) == 0 {
                    details = details.about(places[3].0, places[3].1);
                }
                let title = details.title.clone();
                let new = all(&store).await.iter().all(|one| one.title != title);
                if new {
                    untold.insert(title, second + WAIT);
                }
                send(&store, known.read(Event::Firing(details)), second).await;
            }
            share(&store, rules, second).await;
            while let Some(group) = next_group(&store, second).await {
                let what = format!("seed {seed}, second {second}: {group:?}");
                let first = group.refs.is_empty();
                if first {
                    assert!(group.members.len() <= MOST, "{what}");
                    let servers = |one: &Pending| {
                        let about = one.incident.about.iter();
                        let servers = about.filter(|one| one.kind == Machine);
                        servers.map(|one| one.value.clone()).collect::<Vec<_>>()
                    };
                    let one = servers(&group.members[0]);
                    let same = group.members.iter().all(|member| servers(member) == one);
                    assert!(same, "{what}");
                }
                // It may change while the message is on its way.
                if second < 40 && any(4) == 0 {
                    let one = &group.members[0].incident;
                    let key = one.title.trim_end_matches(" is down");
                    let details = details(key, one.severity);
                    let details = details.about(Machine, places[any(3) as usize].1);
                    send(&store, known.read(Event::Firing(details)), second).await;
                }
                if fails && first && any(3) == 0 {
                    let next = second + RETRY;
                    let ids = group
                        .members
                        .iter()
                        .map(|m| (m.incident.id, m.incident.severity))
                        .collect();
                    let failed = store.failed("ops", ids, "down".into(), at(next));
                    failed.await.unwrap();
                    continue;
                }
                for member in &group.members {
                    untold.remove(&member.incident.title);
                }
                let refs = vec![format!("m{}", group.id)];
                let told = store.group_delivered("ops", group, refs, at(second));
                told.await.unwrap();
            }
            // One that failed holds the others of its message.
            if !fails {
                let late = untold.iter().find(|(_, until)| **until <= second);
                assert_eq!(late, None, "seed {seed}, second {second}");
            }
        }
        // Nothing is ever lost.
        for second in [100, 150, 200] {
            messages_at(&store, rules, second).await;
        }
        let left = store.next_attempt("ops").await.unwrap();
        assert_eq!(left, None, "seed {seed}");
        // And the end of each one is told where it was.
        for key in 0..6 {
            send(&store, Event::resolved(format!("k{key}")), 300).await;
        }
        share(&store, rules, 300).await;
        while let Some(group) = next_group(&store, 300).await {
            assert!(!group.refs.is_empty(), "seed {seed}: {group:?}");
            let refs = group.refs.clone();
            let told = store.group_delivered("ops", group, refs, at(300));
            told.await.unwrap();
        }
    }
}

/// What the copies of a source say of a website, each minute from an hour.
fn reading(checks: impl IntoIterator<Item = (i64, &'static str, bool)>) -> Reading {
    let check = |(minute, copy, ok): (i64, &str, bool)| Check {
        at: minute_of(minute),
        copy: copy.to_owned(),
        ok,
        took: 100 + minute % 60,
        why: if ok {
            String::new()
        } else {
            "refused".to_owned()
        },
    };
    Reading {
        missing: Vec::new(),
        site: "apps_shop".into(),
        name: "Shop".into(),
        team: "Apps".into(),
        checks: checks.into_iter().map(check).collect(),
        conditions: Vec::new(),
        certificate_until: None,
    }
}

/// From the start of an hour.
fn minute_of(minute: i64) -> Timestamp {
    Timestamp::from_second(1_800_000_000 + minute * 60).unwrap()
}

async fn hour_of(store: &dyn Store, hour: i64) -> (Minutes, i64) {
    let from = minute_of(hour * 60);
    let parts = store.site_parts(None, from, 1, 1).await.unwrap();
    let checks = parts.checks.values().map(|totals| totals.checks).sum();
    let minutes = parts.minutes.values().next().copied();
    (minutes.unwrap_or_default(), checks)
}

pub async fn a_website_is_down_since_the_last_time_that_it_was_up<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let since = async |checks: std::ops::Range<i64>| {
        let now = minute_of(checks.end);
        let read = reading(checks.map(|minute| (minute, "a", (10..50).contains(&minute))));
        store.keep_checks("eu", vec![read], now).await.unwrap();
        let sites = store.sites().await.unwrap();
        sites[0].last.as_ref().map(|last| (last.ok, last.since))
    };
    assert_eq!(since(0..5).await, Some((false, minute_of(0))));
    assert_eq!(since(5..8).await, Some((false, minute_of(0))));
    // Nobody read it while it was up.
    assert_eq!(since(8..55).await, Some((false, minute_of(50))));
    assert_eq!(since(55..58).await, Some((false, minute_of(50))));
}

pub async fn a_check_from_long_ago_is_not_kept<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let mut read = reading([(0, "a", true), (59, "a", true)]);
    read.checks[0].at = Timestamp::UNIX_EPOCH;
    let kept = store.keep_checks("eu", vec![read], minute_of(60));
    kept.await.unwrap();
    let parts = store.site_parts(None, Timestamp::UNIX_EPOCH, 24 * 365, 100);
    let parts = parts.await.unwrap();
    assert_eq!(
        parts.checks.values().map(|part| part.checks).sum::<i64>(),
        1
    );
}

pub async fn old_checks_that_are_far_apart_count_until_nothing_is_known<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    // Every six hours for half a day, and nothing else until a year later.
    let year = 365 * 24 * 60;
    let read = reading([0, 360, 720, year].map(|minute| (minute, "a", true)));
    let kept = store.keep_checks("eu", vec![read], minute_of(year + 1));
    kept.await.unwrap();
    let parts = store.site_parts(None, minute_of(0), 24, 4).await.unwrap();
    let known: i64 = parts.minutes.values().map(|minutes| minutes.known).sum();
    // The later ones say how often it is checked. The last one before the year is true for
    // three times as long as there is between them.
    assert_eq!(known, 2 * 360 + 3 * 360);

    // One that is read for the first time some hours after its last check.
    let store = new().await;
    let read = reading([0, 360, 720].map(|minute| (minute, "a", true)));
    let kept = store.keep_checks("eu", vec![read], minute_of(960));
    kept.await.unwrap();
    let parts = store.site_parts(None, minute_of(0), 24, 1).await.unwrap();
    let known: i64 = parts.minutes.values().map(|minutes| minutes.known).sum();
    assert_eq!(known, 960);
}

pub async fn one_that_comes_back_while_it_is_down_does_not_say_since_when<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    // One stops while it is up, and is back when it had been down for two hours.
    let one = (0..60).map(|minute| (minute, "a", true));
    let back = (240..250).map(|minute| (minute, "a", false));
    let other = (0..250).map(|minute| (minute, "b", minute < 120));
    // And another one is new.
    let last = (245..250).map(|minute| (minute, "c", false));
    let read = reading(one.chain(back).chain(other).chain(last));
    let kept = store.keep_checks("eu", vec![read], minute_of(250));
    kept.await.unwrap();
    let last = store.sites().await.unwrap()[0].last.clone().unwrap();
    assert_eq!((last.ok, last.since), (false, minute_of(120)));
    assert_eq!(last.reached, Some(minute_of(119)));
}

pub async fn one_check_after_a_long_stop_is_not_true_for_days<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let back = 40 * 60;
    let checks = (0..60).chain([back]).map(|minute| (minute, "a", true));
    let kept = store.keep_checks("eu", vec![reading(checks)], minute_of(back + 1));
    kept.await.unwrap();
    let last = store.sites().await.unwrap()[0].last.clone().unwrap();
    assert_eq!(last.gap, 60_000);
}

pub async fn each_copy_is_true_for_as_long_as_it_usually_is<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    // The one that reached it stops, and the other one checks it seldom.
    let often = (0..=50).map(|minute| (minute, "a", true));
    let seldom = [0, 30, 60].map(|minute| (minute, "b", false));
    let read = reading(often.chain(seldom));
    let state = async |read: Reading, now: i64| {
        let kept = store.keep_checks("eu", vec![read], minute_of(now));
        kept.await.unwrap();
        let last = store.sites().await.unwrap()[0].last.clone().unwrap();
        (last.ok, last.since)
    };
    assert_eq!(state(read, 60).await, (false, minute_of(55)));
    assert_eq!(hour_of(&store, 0).await.0, Minutes { known: 60, up: 55 });

    // Also between two checks of the one that is left.
    let store = new().await;
    let often = (0..=58).map(|minute| (minute, "a", true));
    let read = reading(often.chain(seldom));
    let kept = store.keep_checks("eu", vec![read], minute_of(60));
    kept.await.unwrap();
    assert!(store.sites().await.unwrap()[0].last.as_ref().unwrap().ok);
    let kept = store.keep_checks("eu", vec![reading([])], minute_of(66));
    kept.await.unwrap();
    assert!(!store.sites().await.unwrap()[0].last.as_ref().unwrap().ok);
}

pub async fn what_comes_later_says_how_often_it_was_checked<S: Store>(new: impl AsyncFn() -> S) {
    // Every six hours, all at once or one by one.
    let checks: Vec<_> = (0..6).map(|n| (n * 6 * 60, "a", true)).collect();
    for size in [checks.len(), 1] {
        let store = new().await;
        for some in checks.chunks(size) {
            let now = minute_of(some.last().unwrap().0);
            let read = vec![reading(some.iter().copied())];
            store.keep_checks("eu", read, now).await.unwrap();
        }
        for hour in 0..30 {
            let known = hour_of(&store, hour).await.0;
            assert_eq!(known, Minutes { known: 60, up: 60 }, "{size}: hour {hour}");
        }
    }
}

pub async fn how_the_checks_arrive_does_not_change_what_is_known<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let checks = [0, 360, 420, 780, 840, 900, 1260].map(|minute| (minute, "a", true));
    let mut all = Vec::new();
    for size in 1..=checks.len() {
        let store = new().await;
        for some in checks.chunks(size) {
            let now = minute_of(some.last().unwrap().0);
            let read = vec![reading(some.iter().copied())];
            store.keep_checks("eu", read, now).await.unwrap();
        }
        let mut hours = Vec::new();
        for hour in 0..21 {
            hours.push(hour_of(&store, hour).await);
        }
        all.push(hours);
    }
    for (one, size) in all.iter().zip(1..) {
        assert_eq!(*one, all[0], "{size} at once");
    }
}

pub async fn copies_that_swap_their_addresses_are_not_counted_twice<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let of = |copy, minutes: std::ops::Range<i64>, ok| minutes.map(move |at| (at, copy, ok));
    // The first one stopped long ago, and the other two go on.
    let read = reading(of("a", 0..2, true).chain(of("b", 2..40, true)));
    let kept = store.keep_checks("eu", vec![read], minute_of(40));
    kept.await.unwrap();
    // All start again: what was "b" has the address of the first one, and another one has its.
    let read = reading(of("a", 2..50, true).chain(of("b", 40..50, false)));
    let kept = store.keep_checks("eu", vec![read], minute_of(50));
    kept.await.unwrap();
    assert_eq!(hour_of(&store, 0).await.1, 60);
}

pub async fn one_that_seldom_checks_counts_for_as_long_as_it_usually_does<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let end = 15 * 60 + 59;
    let seldom = || [0, 6 * 60, 12 * 60].map(|minute| (minute, "a", true));
    let often = |end: i64| (0..=end).map(|minute| (minute, "b", false));
    // From another place.
    let store = new().await;
    for (source, read) in [("eu", reading(seldom())), ("us", reading(often(end)))] {
        let kept = store.keep_checks(source, vec![read], minute_of(end + 1));
        kept.await.unwrap();
        for hour in [13, 15] {
            let whole = Minutes { known: 60, up: 60 };
            assert_eq!(hour_of(&store, hour).await.0, whole, "{source} {hour}");
        }
    }
    // Or a copy of the same one.
    let store = new().await;
    let read = reading(seldom().into_iter().chain(often(end)));
    let kept = store.keep_checks("eu", vec![read], minute_of(end + 1));
    kept.await.unwrap();
    assert!(store.sites().await.unwrap()[0].last.as_ref().unwrap().ok);
    // Until it should have checked it again some times.
    let end = 31 * 60;
    let read = reading(often(end));
    let kept = store.keep_checks("eu", vec![read], minute_of(end));
    kept.await.unwrap();
    let last = store.sites().await.unwrap()[0].last.clone().unwrap();
    assert_eq!((last.ok, last.since), (false, minute_of(30 * 60)));
}

pub async fn what_is_no_longer_kept_was_not_the_same_outage<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let keep = async |minutes: [i64; 2]| {
        let now = minute_of(minutes[1]);
        let read = reading(minutes.map(|minute| (minute, "a", false)));
        store.keep_checks("eu", vec![read], now).await.unwrap();
        store.sites().await.unwrap()[0].last.clone().unwrap().since
    };
    assert_eq!(keep([0, 1]).await, minute_of(0));
    // Longer than any check is kept.
    let back = 6 * 24 * 60;
    let pruned = store.prune_checks(minute_of(-1), minute_of(back));
    pruned.await.unwrap();
    assert_eq!(keep([back, back + 1]).await, minute_of(back));
}

pub async fn this_hour_goes_on_without_new_checks<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let read = reading([(0, "a", true), (30, "a", false)]);
    let kept = store.keep_checks("eu", vec![read], minute_of(30));
    kept.await.unwrap();
    let kept = store.keep_checks("eu", vec![reading([])], minute_of(59));
    kept.await.unwrap();
    let all = Minutes { known: 59, up: 30 };
    assert_eq!(hour_of(&store, 0).await.0, all);
}

pub async fn it_is_up_for_as_long_as_the_check_that_says_so<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    // And then nobody asks again.
    let read = reading([(0, "a", true), (3, "b", false), (4, "b", false)]);
    let kept = store.keep_checks("eu", vec![read], minute_of(4));
    kept.await.unwrap();
    let last = store.sites().await.unwrap()[0].last.clone().unwrap();
    assert!(last.ok);
    assert_eq!((last.at, last.until), (minute_of(4), minute_of(5)));
    let is_fresh = |minute: i64| last.is_fresh(minute_of(minute), std::time::Duration::ZERO);
    assert!(is_fresh(5) && !is_fresh(6));
}

pub async fn what_it_met_never_says_the_opposite<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let keep = async |checks: &[(i64, &'static str, bool)], of: &[(&str, bool)], now| {
        let mut read = reading(checks.iter().copied());
        read.conditions = of
            .iter()
            .map(|(copy, ok)| {
                let text = format!("{copy} [STATUS] == 200");
                ((*copy).to_owned(), vec![Condition { text, ok: *ok }])
            })
            .collect();
        let kept = store.keep_checks("eu", vec![read], minute_of(now));
        kept.await.unwrap();
        let seen = store.sites().await.unwrap().remove(0);
        let met = seen.conditions.iter();
        let met: Vec<_> = met.map(|one| (one.text[..1].to_owned(), one.ok)).collect();
        (seen.last.unwrap().ok, met)
    };
    // The one that reached it did so before the other one.
    let new = keep(&[(0, "a", true), (1, "b", false)], &[("b", false)], 1).await;
    assert_eq!(new, (true, vec![]));
    let of = |copy: &str, ok| vec![(copy.to_owned(), ok)];
    let both = [("b", false), ("a", true)];
    let new = keep(&[(2, "a", true)], &both, 2).await;
    assert_eq!(new, (true, of("a", true)));
    // What was known stays while it is the same.
    let new = keep(&[(3, "b", false)], &both[..1], 3).await;
    assert_eq!(new, (true, of("a", true)));
    assert_eq!(keep(&[], &[], 3).await, (true, of("a", true)));
    // One that stopped long ago still says that it was well.
    let checks: Vec<_> = (4..30).map(|minute| (minute, "b", false)).collect();
    assert_eq!(keep(&checks, &both, 30).await, (false, of("b", false)));
}

pub async fn two_checks_do_not_say_that_it_is_checked_seldom<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let back = 40 * 60;
    // One was stopped between its only two checks, and stops again.
    let one = [0, back].map(|minute| (minute, "a", true));
    let other = (back..=back + 200).map(|minute| (minute, "b", false));
    let read = reading(one.into_iter().chain(other));
    let kept = store.keep_checks("eu", vec![read], minute_of(back + 200));
    kept.await.unwrap();
    let last = store.sites().await.unwrap()[0].last.clone().unwrap();
    assert_eq!((last.ok, last.since), (false, minute_of(back + 180)));
    let up = async |hour| hour_of(&store, hour).await.0.up;
    // Nor was it up all the time that it was stopped.
    assert_eq!((up(20).await, up(42).await, up(43).await), (0, 60, 0));
}

pub async fn one_that_is_checked_each_day_is_known<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let day = 24 * 60;
    let read = reading((0..=5).map(|n| (n * day, "a", true)));
    let kept = store.keep_checks("eu", vec![read], minute_of(5 * day + 90));
    kept.await.unwrap();
    for hour in [4 * 24 + 12, 5 * 24] {
        let whole = Minutes { known: 60, up: 60 };
        assert_eq!(hour_of(&store, hour).await.0, whole, "{hour}");
    }
}

pub async fn what_was_known_stays_when_a_late_check_comes_after_pruning<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let day = 24 * 60;
    // One that is checked every 20 minutes, 50 minutes and six hours.
    for every in [20, 50, 6 * 60] {
        let store = new().await;
        let now = minute_of(4 * day);
        let checks = (0..=4 * day / every).map(|n| (n * every, "a", true));
        let kept = store.keep_checks("eu", vec![reading(checks)], now);
        kept.await.unwrap();
        store.prune_checks(minute_of(-day), now).await.unwrap();
        // The first hours that are still taken.
        for hour in [48, 49, 53] {
            let whole = Minutes { known: 60, up: 60 };
            assert_eq!(hour_of(&store, hour).await.0, whole);
            let late = reading([(hour * 60 + 59, "b", true)]);
            store.keep_checks("eu", vec![late], now).await.unwrap();
            assert_eq!(hour_of(&store, hour).await.0, whole, "{every} {hour}");
        }
    }
}

pub async fn nobody_knows_how_it_was_while_nobody_checked_it<S: Store>(new: impl AsyncFn() -> S) {
    // Read as it happens, or all at once.
    for steps in [&[&[0, 1][..], &[600], &[601]][..], &[&[0, 1, 600, 601]]] {
        let store = new().await;
        for step in steps {
            let read = reading(step.iter().map(|minute| (*minute, "a", false)));
            let now = minute_of(step[step.len() - 1]);
            store.keep_checks("eu", vec![read], now).await.unwrap();
        }
        let last = store.sites().await.unwrap()[0].last.clone().unwrap();
        assert_eq!((last.since, last.gap), (minute_of(600), 60_000));
    }
    // A short one is the same outage.
    let store = new().await;
    let read = reading([0, 1, 2, 40, 41].map(|minute| (minute, "a", false)));
    let kept = store.keep_checks("eu", vec![read], minute_of(41));
    kept.await.unwrap();
    let last = store.sites().await.unwrap()[0].last.clone().unwrap();
    assert_eq!(last.since, minute_of(0));
}

pub async fn the_same_check_is_kept_once<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let first = reading((0..40).map(|minute| (minute, "a", true)));
    let again = reading((20..60).map(|minute| (minute, "a", minute != 50)));
    for (reading, now) in [
        (first.clone(), 40),
        (first, 41),
        (again.clone(), 60),
        (again, 61),
    ] {
        let kept = store.keep_checks("eu", vec![reading], minute_of(now));
        kept.await.unwrap();
    }
    let (minutes, checks) = hour_of(&store, 0).await;
    assert_eq!((minutes, checks), (Minutes { known: 60, up: 59 }, 60));
    let failures = store
        .failures("apps_shop", &["eu".to_owned()], 10)
        .await
        .unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].at, minute_of(50));
    assert_eq!(failures[0].why, "refused");
    let last = store.last_checks("eu").await.unwrap();
    assert_eq!(last, [("apps_shop".into(), "a".into(), minute_of(59))]);
    let part = store.site_parts(Some("other".into()), minute_of(0), 1, 1);
    assert!(part.await.unwrap().checks.is_empty());
}

pub async fn a_website_is_up_if_some_copy_or_place_reaches_it<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let now = minute_of(60);
    let eu = reading((0..60).flat_map(|m| [(m, "a", m < 30), (m, "b", m < 50)]));
    // Two copies never check at exactly the same time.
    let mut eu = eu;
    for check in eu.checks.iter_mut().filter(|check| check.copy == "b") {
        check.at += jiff::SignedDuration::from_micros(7);
    }
    store.keep_checks("eu", vec![eu], now).await.unwrap();
    assert_eq!(
        hour_of(&store, 0).await,
        (Minutes { known: 60, up: 50 }, 120)
    );
    let sites = store.sites().await.unwrap();
    let last = sites[0].last.clone().unwrap();
    assert!(!last.ok);
    assert_eq!((last.why.as_str(), last.took), ("refused", None));
    assert_eq!(last.since, minute_of(50));

    let us = reading((0..60).map(|minute| (minute, "c", minute >= 45)));
    store.keep_checks("us", vec![us], now).await.unwrap();
    assert_eq!(
        hour_of(&store, 0).await,
        (Minutes { known: 60, up: 60 }, 180)
    );
    let sites = store.sites().await.unwrap();
    assert_eq!(sites.len(), 2);
    assert_eq!(sites[1].last.clone().unwrap().since, minute_of(45));
}

pub async fn a_copy_that_stops_leaves_no_gap<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    // One stops after 20 minutes, when it could not reach the website.
    let one = reading((0..20).map(|minute| (minute, "a", minute < 19)));
    let other = reading((0..60).map(|minute| (minute, "b", true)));
    let mut both = one;
    both.checks
        .extend(other.checks.into_iter().map(|mut check| {
            check.at += jiff::SignedDuration::from_secs(20);
            check
        }));
    store
        .keep_checks("eu", vec![both], minute_of(60))
        .await
        .unwrap();
    assert_eq!(
        hour_of(&store, 0).await,
        (Minutes { known: 60, up: 60 }, 80)
    );
    let last = store.sites().await.unwrap()[0].last.clone().unwrap();
    assert!(last.ok);
    assert_eq!(last.took, Some(159));
}

pub async fn a_website_that_is_checked_seldom_is_still_known<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let checks = reading((0..4).map(|time| (time * 6 * 60, "a", true)));
    let now = minute_of(18 * 60 + 1);
    store.keep_checks("eu", vec![checks], now).await.unwrap();
    let last = store.sites().await.unwrap()[0].last.clone().unwrap();
    let every = std::time::Duration::from_secs(60);
    assert_eq!(last.gap, 6 * 3_600_000);
    assert!(last.is_fresh(minute_of(24 * 60), every));
    assert!(!last.is_fresh(minute_of(3 * 24 * 60), every));
    // Also in the hours without any check.
    let whole = Minutes { known: 60, up: 60 };
    assert_eq!(hour_of(&store, 12).await, (whole, 1));
    assert_eq!(hour_of(&store, 14).await, (whole, 0));
}

pub async fn two_copies_can_check_at_the_same_time<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let both = reading((0..60).flat_map(|m| [(m, "a", false), (m, "b", true)]));
    let kept = store.keep_checks("eu", vec![both], minute_of(60));
    kept.await.unwrap();
    let whole = Minutes { known: 60, up: 60 };
    assert_eq!(hour_of(&store, 0).await, (whole, 120));
}

pub async fn a_copy_with_another_address_is_not_counted_twice<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let of = |copy, to| reading((0..to).map(move |minute| (minute, copy, minute != 7)));
    for (reading, now) in [(of("a", 30), 30), (of("b", 60), 60)] {
        let kept = store.keep_checks("eu", vec![reading], minute_of(now));
        kept.await.unwrap();
    }
    let (minutes, checks) = hour_of(&store, 0).await;
    assert_eq!((minutes, checks), (Minutes { known: 60, up: 59 }, 60));
    assert_eq!(
        store
            .failures("apps_shop", &["eu".to_owned()], 9)
            .await
            .unwrap()
            .len(),
        1
    );
}

pub async fn what_another_source_says_of_an_old_hour_is_added<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let day = 24 * 60;
    let first = reading((0..60).map(|minute| (minute, "a", minute < 30)));
    store
        .keep_checks("eu", vec![first], minute_of(60))
        .await
        .unwrap();
    let now = minute_of(5 * day);
    store.prune_checks(minute_of(-day), now).await.unwrap();
    assert_eq!(hour_of(&store, 0).await.0, Minutes { known: 60, up: 30 });
    let second = reading((0..60).map(|minute| (minute, "b", minute >= 30)));
    store.keep_checks("us", vec![second], now).await.unwrap();
    assert_eq!(
        hour_of(&store, 0).await,
        (Minutes { known: 60, up: 60 }, 120)
    );
}

pub async fn an_hour_is_counted_again_once_it_is_over<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let now = |seconds: i64| minute_of(59) + jiff::SignedDuration::from_secs(seconds);
    let first = reading((0..60).map(|minute| (minute, "a", minute < 59)));
    store.keep_checks("eu", vec![first], now(5)).await.unwrap();
    assert_eq!(hour_of(&store, 0).await.0, Minutes { known: 59, up: 59 });
    let next = reading([(60, "a", false)]);
    store.keep_checks("eu", vec![next], now(65)).await.unwrap();
    assert_eq!(hour_of(&store, 0).await.0, Minutes { known: 60, up: 59 });
}

pub async fn it_is_down_since_the_last_copy_stopped_reaching_it<S: Store>(
    new: impl AsyncFn() -> S,
) {
    let store = new().await;
    let checks = reading([
        (0, "a", true),
        (5, "b", true),
        (10, "a", false),
        (15, "b", false),
    ]);
    store
        .keep_checks("eu", vec![checks], minute_of(16))
        .await
        .unwrap();
    let last = store.sites().await.unwrap()[0].last.clone().unwrap();
    assert_eq!((last.ok, last.since), (false, minute_of(15)));
}

pub async fn old_checks_are_only_of_new_websites<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let day = 24 * 60;
    let of = |from: i64| reading((from..from + 60).map(|minute| (minute, "a", true)));
    // The first time, all that there was.
    let now = minute_of(7 * day);
    store.keep_checks("eu", vec![of(0)], now).await.unwrap();
    assert_eq!(hour_of(&store, 0).await.1, 60);
    // Then what is so old was already counted, or is lost.
    store
        .keep_checks("eu", vec![of(day), of(6 * day)], now)
        .await
        .unwrap();
    assert_eq!(hour_of(&store, 24).await.1, 0);
    assert_eq!(hour_of(&store, 6 * 24).await.1, 60);
}

pub async fn checks_become_hours_and_hours_end<S: Store>(new: impl AsyncFn() -> S) {
    let store = new().await;
    let day = 24 * 60;
    let of = |from: i64| reading((from..from + 60).map(|minute| (minute, "a", minute % 60 > 5)));
    let now = minute_of(5 * day);
    store
        .keep_checks("eu", vec![of(0), of(5 * day - 60)], now)
        .await
        .unwrap();
    store.prune_checks(minute_of(-day), now).await.unwrap();
    let failures = store
        .failures("apps_shop", &["eu".to_owned()], 100)
        .await
        .unwrap();
    assert_eq!(failures.len(), 6, "only those of the last days");
    let whole = (Minutes { known: 60, up: 54 }, 60);
    assert_eq!(hour_of(&store, 0).await, whole);
    store.prune_checks(minute_of(day), now).await.unwrap();
    assert_eq!(hour_of(&store, 0).await, (Minutes::default(), 0));
    assert_eq!(hour_of(&store, 5 * 24 - 1).await, whole);
    let parts = store.site_parts(None, minute_of(0), 24, 5).await.unwrap();
    assert_eq!(
        parts
            .checks
            .keys()
            .map(|(.., part)| *part)
            .collect::<Vec<_>>(),
        [4]
    );
    store.prune_checks(minute_of(6 * day), now).await.unwrap();
    assert!(store.sites().await.unwrap().is_empty());
}
