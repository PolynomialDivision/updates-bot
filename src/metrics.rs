//! The status file's values (U3a's labelled gauges): components per state, open findings per
//! level, the oldest finding's age, the last complete round, each source, stale stacks,
//! components whose advisories were not read, possible advisories, and a row per component for the dashboard's table. No digests, URLs or free text as labels.

use mxbot_common::status::{self, Gauge, LabelledGauge};
use updates_engine::{
    check::{ComponentReport, Snapshot, Status},
    clock::Timestamp,
    store::Slot,
    versions::Change,
};

use crate::view::{self, short_commit};

/// The families, made once at the start (registration looks them up by name).
#[derive(Clone)]
pub struct Metrics {
    components: LabelledGauge<1>,
    findings: LabelledGauge<1>,
    source_up: LabelledGauge<1>,
    source_failed: LabelledGauge<1>,
    component: LabelledGauge<5>,
    oldest: Gauge,
    last_complete: Gauge,
    stale: Gauge,
    advisories_unread: Gauge,
    possible: Gauge,
}

/// Open findings per level, in this order.
pub const LEVELS: &[&str] = &["security", "upgrade", "update", "rebuild", "commits"];

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Metrics {
        Metrics {
            components: status::labelled_gauge("components", ["state"]),
            findings: status::labelled_gauge("open_findings", ["level"]),
            source_up: status::labelled_gauge("source_up", ["host"]),
            source_failed: status::labelled_gauge("source_failed_checks", ["host"]),
            component: status::labelled_gauge(
                "component",
                ["stack", "component", "installed", "available", "level"],
            ),
            oldest: status::gauge("oldest_open_finding_age_seconds"),
            last_complete: status::gauge("last_complete_round_timestamp_seconds"),
            stale: status::gauge("stale_stacks"),
            advisories_unread: status::gauge("advisories_unread_components"),
            possible: status::gauge("possible_advisories"),
        }
    }

    pub fn publish(&self, snapshot: &Snapshot, now: Timestamp) {
        let values = Values::of(snapshot, now);
        self.components
            .replace(values.states.iter().map(|(s, n)| ([*s], *n as f64)));
        self.findings
            .replace(values.levels.iter().map(|(l, n)| ([*l], *n as f64)));
        self.source_up.replace(
            values
                .sources
                .iter()
                .map(|(h, up, _)| ([h.as_str()], if *up { 1.0 } else { 0.0 })),
        );
        self.source_failed.replace(
            values
                .sources
                .iter()
                .map(|(h, _, failed)| ([h.as_str()], *failed as f64)),
        );
        self.component.replace(values.rows.iter().map(|r| {
            (
                [
                    r.stack.as_str(),
                    r.component.as_str(),
                    r.installed.as_str(),
                    r.available.as_str(),
                    r.level,
                ],
                1.0,
            )
        }));
        self.oldest.set(values.oldest as f64);
        if let Some(at) = values.last_complete {
            self.last_complete.set(at as f64);
        }
        self.stale.set(values.stale as f64);
        self.advisories_unread.set(values.advisories_unread as f64);
        self.possible.set(values.possible as f64);
    }
}

/// What goes into the status file, worked out from a snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct Values {
    pub states: Vec<(&'static str, usize)>,
    pub levels: Vec<(&'static str, usize)>,
    /// Seconds.
    pub oldest: i64,
    pub last_complete: Option<Timestamp>,
    /// host, reachable, checks failing because of it
    pub sources: Vec<(String, bool, usize)>,
    pub stale: usize,
    /// Components whose advisories could not be read: "not read", never "none" (U4b).
    pub advisories_unread: usize,
    /// Advisories that might concern a component, not confirmed.
    pub possible: usize,
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub stack: String,
    pub component: String,
    pub installed: String,
    pub available: String,
    pub level: &'static str,
}

impl Values {
    pub fn of(snapshot: &Snapshot, now: Timestamp) -> Values {
        let states = view::STATES
            .iter()
            .map(|state| {
                let n = if *state == "absent" {
                    snapshot
                        .stacks
                        .iter()
                        .filter(|s| s.absent_since.is_some())
                        .count()
                        + snapshot.away.len()
                } else {
                    snapshot
                        .components
                        .iter()
                        .filter(|c| view::state(c) == *state)
                        .count()
                };
                (*state, n)
            })
            .collect();
        let findings: Vec<_> = snapshot
            .components
            .iter()
            .flat_map(|c| &c.findings)
            .collect();
        let levels = LEVELS
            .iter()
            .map(|level| {
                (
                    *level,
                    findings
                        .iter()
                        .filter(|f| level_of(f.slot) == *level)
                        .count(),
                )
            })
            .collect();
        let oldest = findings
            .iter()
            .map(|f| now - f.first_seen)
            .max()
            .unwrap_or(0)
            .max(0);
        let sources = snapshot
            .sources
            .iter()
            .map(|s| {
                let failed = snapshot
                    .components
                    .iter()
                    .filter(|c| matches!(&c.status, Status::Unavailable { host, .. } if *host == s.host))
                    .count();
                (s.host.clone(), s.failing_since.is_none(), failed)
            })
            .collect();
        Values {
            states,
            levels,
            oldest,
            last_complete: snapshot.last_complete.and_then(|r| r.finished_at),
            sources,
            stale: snapshot.stacks.iter().filter(|s| s.stale.is_some()).count(),
            advisories_unread: snapshot
                .components
                .iter()
                .filter(|c| c.advisories.as_ref().is_some_and(|a| a.failure.is_some()))
                .count(),
            possible: snapshot
                .components
                .iter()
                .filter(|c| !view::ignored_completely(snapshot, &c.id))
                .filter_map(|c| c.advisories.as_ref())
                .map(|a| a.possible.len())
                .sum(),
            rows: snapshot.components.iter().map(row).collect(),
        }
    }
}

fn level_of(slot: Slot) -> &'static str {
    match slot {
        Slot::Security => "security",
        Slot::NextSeries | Slot::Upgrade => "upgrade",
        Slot::Update => "update",
        Slot::Rebuild => "rebuild",
        Slot::Commits => "commits",
    }
}

/// A component's row: what it runs, the most pressing target, its state.
fn row(c: &ComponentReport) -> Row {
    let mut findings: Vec<_> = c.findings.iter().collect();
    // security first, then the newest series, then the update
    findings.sort_by_key(|f| match f.slot {
        Slot::Security => 0,
        Slot::Upgrade => 1,
        Slot::NextSeries => 2,
        Slot::Update => 3,
        Slot::Rebuild => 4,
        Slot::Commits => 5,
    });
    let available = findings.first().map_or(String::new(), |f| match f.slot {
        Slot::Security => f
            .detail
            .advisory
            .as_ref()
            .and_then(|a| a.installable.clone().or_else(|| a.fixed.clone()))
            .unwrap_or_default(),
        Slot::Commits => f
            .detail
            .head
            .as_deref()
            .map(|h| short_commit(h).to_owned())
            .unwrap_or_default(),
        Slot::Rebuild => "rebuild".to_owned(),
        // a device's flag: an update, its version unknown
        _ if f.change == Change::Flag => "update".to_owned(),
        _ => f.target.clone(),
    });
    Row {
        stack: c.stack.clone(),
        component: c.id.clone(),
        installed: short_commit(&c.installed).to_owned(),
        available,
        level: view::state(c),
    }
}
