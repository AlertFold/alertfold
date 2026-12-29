//! What a tool that checks websites says of each one, whichever tool it is. The store
//! keeps each check for some days, and then only what each hour was like.

use std::{collections::BTreeMap, time::Duration};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

pub const HOUR: i64 = 3_600_000;
const MINUTE: i64 = 60_000;
/// How long each check is kept. Those from before are only read of a website that is new.
pub const KEPT: SignedDuration = SignedDuration::from_hours(48);
/// How far back anything is taken of a website that is new. A clock that was once wrong would
/// have every hour since 1970 counted.
pub const OLDEST: SignedDuration = SignedDuration::from_hours(400 * 24);
/// The clock of who checks may be a bit ahead. What is later than this is not kept.
pub const AHEAD: SignedDuration = SignedDuration::from_mins(10);
/// If nobody checks for longer than this, whatever was wrong before is not known to be the
/// same as what is wrong after it.
pub const SILENCE: i64 = HOUR;
/// How far before an hour to look for the check that was still true when it began.
pub const BEFORE: i64 = 2 * HOUR;
/// The usual time between two checks, if there is only one to tell from.
const USUAL_GAP: i64 = MINUTE;
/// The longest that is taken for usual from two checks alone.
const LONG_GAP: i64 = HOUR;
/// A check is true until the next one, but not for longer than this many times the usual
/// time between them: if the tool stops, nothing is known.
const LATE: i64 = 3;
/// However often it is checked, as it may not be read more often than this.
const LATE_LEAST: i64 = 5 * MINUTE;

/// A website, as one source sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    /// The same in all the sources that check it.
    pub site: String,
    pub name: String,
    pub team: String,
    /// In any order. None if there is nothing new.
    pub checks: Vec<Check>,
    /// What each copy met in its last check.
    pub conditions: Vec<(String, Vec<Condition>)>,
    pub certificate_until: Option<Timestamp>,
    /// Since when the checks of a copy may be missing, or none if they are all there.
    pub missing: Vec<(String, Option<Timestamp>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub at: Timestamp,
    /// Which of the programs that answer for the source did it.
    pub copy: String,
    pub ok: bool,
    /// In milliseconds.
    pub took: i64,
    /// What went wrong. Empty if nothing did.
    pub why: String,
}

/// Something that has to be so, such as "[STATUS] == 200".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Condition {
    pub text: String,
    pub ok: bool,
}

/// How a website was the last time that a source said it.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub site: String,
    pub source: String,
    pub name: String,
    pub team: String,
    pub read_at: Timestamp,
    /// None if it has not been checked yet.
    pub last: Option<Last>,
    pub conditions: Vec<Condition>,
    pub certificate_until: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Last {
    pub at: Timestamp,
    /// Whether any of the copies reached it.
    pub ok: bool,
    pub since: Timestamp,
    /// The last time that any of them did, if there was one.
    pub reached: Option<Timestamp>,
    pub took: Option<i64>,
    pub why: String,
    /// In milliseconds.
    pub gap: i64,
    /// Until when what those that say this saw is true. Others may have checked it later, and
    /// say something else.
    pub until: Timestamp,
}

impl Last {
    /// Until when it was up for them, if they last reached it then.
    pub fn up_until(&self, reached: Timestamp) -> Timestamp {
        if self.ok {
            return self.until;
        }
        let lasts = SignedDuration::from_millis(lasts(self.gap));
        let until = reached.checked_add(lasts).unwrap_or(reached);
        until.min(self.since)
    }

    /// Whether it still says how the website is. The next one may be there already, and
    /// not be read until `every` has passed.
    pub fn is_fresh(&self, now: Timestamp, every: Duration) -> bool {
        let every = i64::try_from(every.as_millis()).unwrap_or(i64::MAX);
        let now = now.as_millisecond().saturating_sub(every);
        now <= self.until.as_millisecond()
    }
}

/// What some equal parts of time were like.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Parts {
    /// By website and part.
    pub minutes: BTreeMap<(String, usize), Minutes>,
    /// By website, source and part.
    pub checks: BTreeMap<(String, String, usize), Totals>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Minutes {
    pub known: i64,
    /// Those in which some source reached it.
    pub up: i64,
}

/// Which minutes of an hour they are: a bit for each one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Which {
    pub known: i64,
    pub up: i64,
}

impl Which {
    /// With those of others too.
    pub fn and(self, other: Self) -> Self {
        Self {
            known: self.known | other.known,
            up: self.up | other.up,
        }
    }

    pub fn count(self) -> Minutes {
        Minutes {
            known: self.known.count_ones().into(),
            up: self.up.count_ones().into(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub checks: i64,
    pub ok: i64,
    /// Of those that went well: all their time, and that of the slowest.
    pub took: i64,
    pub slowest: i64,
}

/// A check that went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub at: Timestamp,
    pub source: String,
    pub copy: String,
    pub why: String,
}

/// The same with only what is needed to know how an hour was. All in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    pub at: i64,
    pub ok: bool,
}

pub fn hour(at: i64) -> i64 {
    at.div_euclid(HOUR) * HOUR
}

/// For how long one is true if there is no other.
pub fn lasts(gap: i64) -> i64 {
    (LATE * gap).max(LATE_LEAST)
}

/// Whether a check from `at` still says how the website is.
pub fn is_true(at: i64, gap: i64, now: i64) -> bool {
    now - at <= lasts(gap)
}

/// The usual time between some checks, which are in order. The shorter one if there is a
/// doubt: the other may be because it was stopped. And so may the only one, if it is long.
pub fn gap(checks: &[Moment]) -> i64 {
    if let [one, other] = checks {
        return (other.at - one.at).min(LONG_GAP);
    }
    let mut gaps: Vec<_> = checks.windows(2).map(|two| two[1].at - two[0].at).collect();
    gaps.sort_unstable();
    let middle = gaps.len().saturating_sub(1) / 2;
    gaps.get(middle).copied().unwrap_or(USUAL_GAP)
}

/// How an hour was until now. Each one of `lines` is what one copy of a source saw, in
/// order and from some time before.
///
/// Each minute is what was known in the middle of it, so a check that fails counts for as
/// long as it was the last one.
pub fn minutes(lines: &[Vec<Moment>], hour: i64, now: i64) -> Which {
    let gaps: Vec<_> = lines.iter().map(|line| gap(line)).collect();
    let mut found = Which::default();
    for minute in 0..60 {
        let at = hour + minute * MINUTE + MINUTE / 2;
        if at > now {
            break;
        }
        let said = lines.iter().zip(&gaps).filter_map(|(line, gap)| {
            let next = line.partition_point(|check| check.at <= at);
            let last = line.get(next.checked_sub(1)?)?;
            is_true(last.at, *gap, at).then_some(last.ok)
        });
        let said: Vec<_> = said.collect();
        found.known |= i64::from(!said.is_empty()) << minute;
        found.up |= i64::from(said.contains(&true)) << minute;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each minute from the start of the hour.
    fn line(checks: impl IntoIterator<Item = (i64, bool)>) -> Vec<Moment> {
        let checks = checks.into_iter();
        checks
            .map(|(minute, ok)| Moment {
                at: minute * MINUTE,
                ok,
            })
            .collect()
    }

    #[test]
    fn a_minute_is_up_if_somebody_reached_it() {
        let one = line((0..60).map(|minute| (minute, minute >= 10)));
        let other = line((0..60).map(|minute| (minute, !(5..20).contains(&minute))));
        let whole = |lines: &[Vec<Moment>]| minutes(lines, 0, HOUR).count();
        assert_eq!(
            whole(std::slice::from_ref(&one)),
            Minutes { known: 60, up: 50 }
        );
        assert_eq!(
            whole(std::slice::from_ref(&other)),
            Minutes { known: 60, up: 45 }
        );
        // Both failed only from 5 to 10.
        assert_eq!(whole(&[one, other]), Minutes { known: 60, up: 55 });
    }

    #[test]
    fn without_checks_nothing_is_known() {
        let stops = line((0..10).map(|minute| (minute, true)));
        // The last one was at 9, and is true for five minutes.
        assert_eq!(
            minutes(&[stops], 0, HOUR).count(),
            Minutes { known: 14, up: 14 }
        );
        assert_eq!(minutes(&[], 0, HOUR).count(), Minutes::default());
        assert_eq!(minutes(&[Vec::new()], 0, HOUR).count(), Minutes::default());
    }

    #[test]
    fn what_was_known_before_the_hour_counts() {
        let slow = line([(-40, true), (-20, true), (0, false), (20, true), (40, true)]);
        assert_eq!(
            minutes(&[slow], 0, HOUR).count(),
            Minutes { known: 60, up: 40 }
        );
    }

    #[test]
    fn what_is_read_seldom_is_still_fresh() {
        let at = |minute: i64| Timestamp::from_second(minute * 60).unwrap();
        let last = Last {
            at: at(0),
            ok: true,
            since: at(0),
            reached: None,
            took: None,
            why: String::new(),
            gap: MINUTE,
            until: at(5),
        };
        let every = |minutes: u64| Duration::from_secs(minutes * 60);
        assert!(last.is_fresh(at(6), every(1)));
        assert!(!last.is_fresh(at(7), every(1)));
        assert!(last.is_fresh(at(60), every(60)));
    }

    #[test]
    fn what_has_not_happened_does_not_count() {
        let checks = line((0..60).map(|minute| (minute, true)));
        let half = Minutes { known: 30, up: 30 };
        assert_eq!(minutes(&[checks], 0, HOUR / 2).count(), half);
    }
}
