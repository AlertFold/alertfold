//! What the CrowdSec of the demo would say, in the format of the real one.

use std::fmt::Write;

use jiff::{SignedDuration, Timestamp};

use crate::modules::crowdsec::health::Engine;

/// The servers that ask what to block. The last one stopped some hours ago.
const SERVERS: &[&str] = &["edge-1", "edge-2", "app-1", "app-3", "app-2"];
const STOPPED: SignedDuration = SignedDuration::from_hours(5);
/// As often as the points of the page.
const STEP: SignedDuration = SignedDuration::from_mins(10);

#[derive(Default)]
pub struct Meter {
    /// Lines read since CrowdSec started.
    lines: u64,
    asked: u64,
    /// When the server that stopped still asked.
    asked_before: u64,
    started: i64,
}

impl Meter {
    pub fn day_before(&mut self, engine: &Engine, now: Timestamp) {
        self.started = (now - SignedDuration::from_hours(9 * 24)).as_second();
        self.lines = 1_842_113;
        self.asked = 77_000;
        let mut at = now - SignedDuration::from_hours(24);
        while at < now {
            self.advance(at, 10);
            if now.duration_since(at) > STOPPED {
                self.asked_before = self.asked;
            }
            engine.take(&self.text(), at);
            at += STEP;
        }
        self.minute(engine, now);
    }

    pub fn minute(&mut self, engine: &Engine, now: Timestamp) {
        self.advance(now, 1);
        engine.take(&self.text(), now);
    }

    /// More by day than by night, and never quite the same.
    fn advance(&mut self, at: Timestamp, minutes: u64) {
        let day = at.as_second().rem_euclid(86_400) as f64 / 86_400.0;
        let busy = 1.0 - (day * std::f64::consts::TAU).cos();
        let odd = (at.as_second() / 60 * 7_919).rem_euclid(97) as f64 / 97.0;
        let each = 60.0 + 70.0 * busy + 45.0 * odd;
        self.lines += (each as u64) * minutes;
        self.asked += 6 * minutes;
    }

    fn text(&self) -> String {
        let mut text = format!(
            "cs_info{{version=\"v1.8.3-demo\"}} 1\nprocess_start_time_seconds {}\n",
            self.started
        );
        // Of a hundred lines, how many are of each kind and how many it understands.
        for (kind, part, understood) in [("traefik", 71, 99), ("syslog", 24, 83), ("nginx", 5, 97)]
        {
            let read = self.lines * part / 100;
            let good = read * understood / 100;
            let _ = writeln!(
                text,
                "cs_parser_hits_ok_total{{acquis_type=\"{kind}\"}} {good}\n\
                 cs_parser_hits_ko_total{{acquis_type=\"{kind}\"}} {}",
                read - good
            );
        }
        let _ = writeln!(text, "cs_node_wl_hits_ok_total {}", self.lines / 580);
        for (n, rule) in super::story::RULES.iter().enumerate() {
            let _ = writeln!(
                text,
                "cs_buckets{{name=\"{rule}\"}} {}\ncs_alerts{{reason=\"{rule}\"}} {}",
                9_usize.saturating_sub(n),
                240 >> n
            );
        }
        for (origin, count) in [("CAPI", 14_893), ("crowdsec", 61), ("cscli", 2)] {
            let _ = writeln!(text, "cs_active_decisions{{origin=\"{origin}\"}} {count}");
        }
        for (n, server) in SERVERS.iter().enumerate() {
            let asked = if n + 1 == SERVERS.len() {
                self.asked_before
            } else {
                self.asked
            };
            let _ = writeln!(
                text,
                "cs_lapi_bouncer_requests_total{{bouncer=\"{server}\"}} {asked}"
            );
        }
        text
    }
}
