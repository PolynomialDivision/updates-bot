//! The bot's work between the engine and the room: rounds, what a round makes the bot say,
//! the weekly report, urgent messages and the 🔕 on them.
//!
//! What is sent when:
//! - the first round over everything that ended (directory read, something checked): the
//!   "first inventory", once;
//! - the weekly slot: a report when a finding came up that no message showed (or a possible
//!   advisory no report counted), a reminder when nothing did but findings are open and the
//!   last report is `reminder_weeks` old, else nothing;
//! - an urgent finding (a security fix ready to install, from `URGENT_FROM`): one message
//!   per round for all that no message told, within the urgent hours, once per finding;
//! - nothing else: a restart, a deploy, a source down or a stack away for a while change no
//!   finding, so they say nothing.
//!
//! Every method takes the time it acts at: the tests move a clock.

use std::{collections::HashSet, path::PathBuf, sync::Arc};

use anyhow::Result;
use chrono::{DateTime, Utc};
use mxbot_common::{
    clock::Zone,
    config::TimeOfDay,
    matrix_sdk::{
        ruma::{OwnedRoomId, OwnedUserId},
        Client,
    },
    reaction,
    schedule::{Outcome, Slot},
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use updates_engine::{
    check::{Snapshot, Status},
    clock::{Clock, Timestamp},
    store::{self, Decided, NewDecision, RoundRow},
    Engine, RoundReport,
};

use crate::{
    messages::{self, Heading},
    metrics::Metrics,
    sent::{Key, Kind, Sent, Telling, Told},
    view::{self, Board},
};

/// The key of the first inventory: there is only one.
pub const FIRST: &str = "first-inventory";
/// The admins' "seen" on an urgent message.
pub const MUTE: &str = "🔕";
/// A `!updates check` right after a round answers with that round.
pub const MIN_GAP: Timestamp = 5 * 60;

/// What the bot works with.
pub struct Core {
    pub engine: Engine,
    pub sent: Sent,
    pub room: OwnedRoomId,
    pub software: PathBuf,
    pub clock: Arc<dyn Clock>,
    pub zone: Zone,
    pub reminder_weeks: u32,
    pub urgent_hours: (TimeOfDay, TimeOfDay),
    /// Between two rounds (the loop varies it by a tenth).
    pub interval: std::time::Duration,
    /// Reads the reactions on urgent messages (`None`: no Matrix, `--once`).
    pub client: Option<Client>,
    pub admins: HashSet<OwnedUserId>,
    pub metrics: Option<Metrics>,
    round_lock: tokio::sync::Mutex<()>,
    last: std::sync::Mutex<Option<Summary>>,
    next: std::sync::Mutex<Option<Timestamp>>,
}

/// A round, briefly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub checked: usize,
    pub unchecked: usize,
    /// Over everything, to the end, the directory read, something checked.
    pub complete: bool,
    /// Every source asked was down: nothing could be checked.
    pub unavailable: bool,
}

impl Summary {
    fn of(report: &RoundReport, partial: bool) -> Summary {
        let checked = report
            .components
            .iter()
            .filter(|c| matches!(c.status, Status::Current | Status::Behind))
            .count();
        let unchecked = report
            .components
            .iter()
            .filter(|c| view::is_unchecked(c))
            .count();
        Summary {
            started_at: report.started_at,
            finished_at: report.finished_at,
            checked,
            unchecked,
            complete: !partial
                && !report.interrupted
                && report.inventory_error.is_none()
                && checked > 0,
            unavailable: checked == 0 && !report.outages.is_empty(),
        }
    }
}

pub struct CoreParts {
    pub engine: Engine,
    pub sent: Sent,
    pub room: OwnedRoomId,
    pub software: PathBuf,
    pub clock: Arc<dyn Clock>,
    pub zone: Zone,
    pub reminder_weeks: u32,
    pub urgent_hours: (TimeOfDay, TimeOfDay),
    pub interval: std::time::Duration,
    pub client: Option<Client>,
    pub admins: HashSet<OwnedUserId>,
    pub metrics: Option<Metrics>,
}

impl Core {
    pub fn new(parts: CoreParts) -> Core {
        Core {
            engine: parts.engine,
            sent: parts.sent,
            room: parts.room,
            software: parts.software,
            clock: parts.clock,
            zone: parts.zone,
            reminder_weeks: parts.reminder_weeks,
            urgent_hours: parts.urgent_hours,
            interval: parts.interval,
            client: parts.client,
            admins: parts.admins,
            metrics: parts.metrics,
            round_lock: tokio::sync::Mutex::new(()),
            last: std::sync::Mutex::new(None),
            next: std::sync::Mutex::new(None),
        }
    }

    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        Ok(self.engine.snapshot(self.now())?)
    }

    /// The board now: what is open and not hidden, new against what was told.
    pub async fn board(&self, now: Timestamp) -> Result<(Snapshot, Board, Told)> {
        let snapshot = self.engine.snapshot(now)?;
        let told = self.told().await?;
        let board = Board::of(&snapshot, &told, now);
        Ok((snapshot, board, told))
    }

    /// What the reports and urgent messages showed, against what ended since.
    pub async fn told(&self) -> Result<Told> {
        Ok(Told::new(
            self.sent.told().await?,
            self.engine.store().ended()?,
        ))
    }

    /// What the urgent messages (and the first inventory) showed as urgent.
    async fn urgent_told(&self) -> Result<Told> {
        Ok(Told::new(
            self.sent.urgent_told().await?,
            self.engine.store().ended()?,
        ))
    }

    pub fn last_summary(&self) -> Option<Summary> {
        *self.last.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_next_round(&self, at: Option<Timestamp>) {
        *self.next.lock().unwrap_or_else(|e| e.into_inner()) = at;
    }

    /// When the next round starts: the round loop's plan while it lies ahead, else (a round
    /// running, or no plan yet after a start) `interval` after the last round began, and at
    /// the earliest in two minutes, as the loop would plan it.
    pub fn next_round(&self, last: Option<&RoundRow>, now: Timestamp) -> Timestamp {
        let planned = *self.next.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(at) = planned.filter(|at| *at > now) {
            return at;
        }
        let due = last.map_or(now, |r| r.started_at + self.interval.as_secs() as i64);
        due.max(now + 120)
    }

    /// Wait for a round that runs to end (the stop's last step).
    pub async fn round_ended(&self) {
        let _ = self.round_lock.lock().await;
    }

    // ── rounds ─────────────────────────────────────────────────────────────────────────

    /// A round over everything (`only`: these components), then what it makes the bot say.
    /// One at a time: a second waits for the first.
    pub async fn round(
        &self,
        only: Option<Vec<String>>,
        cancel: &CancellationToken,
    ) -> Result<(Summary, RoundReport)> {
        let _one = self.round_lock.lock().await;
        let report = self
            .engine
            .round_of(&self.software, only.as_deref(), cancel)
            .await?;
        let summary = Summary::of(&report, only.is_some());
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(summary);
        info!(
            checked = summary.checked,
            unchecked = summary.unchecked,
            interrupted = report.interrupted,
            "Round done"
        );
        if !report.interrupted {
            self.after_round(summary, self.now()).await?;
        }
        if let Some(metrics) = &self.metrics {
            metrics.publish(&self.engine.snapshot(self.now())?, self.now());
        }
        Ok((summary, report))
    }

    /// After a round: the first inventory once, or the urgent findings no message told.
    pub async fn after_round(&self, summary: Summary, now: Timestamp) -> Result<()> {
        if !self.sent.has(FIRST).await? {
            if summary.complete {
                self.first_inventory(now).await?;
            }
            return Ok(());
        }
        self.tell_urgent(now).await
    }

    async fn first_inventory(&self, now: Timestamp) -> Result<()> {
        let (_, board, _) = self.board(now).await?;
        let urgent = board
            .lines
            .iter()
            .filter(|l| l.urgent)
            .flat_map(|l| l.findings.iter().map(Key::of))
            .collect();
        let telling = Telling {
            key: FIRST.to_owned(),
            kind: Kind::First,
            findings: board.told(),
            urgent,
            message: messages::report(&board, Heading::First),
        };
        if self.sent.tell(&self.room, telling, now).await? {
            info!(lines = board.lines.len(), "First inventory queued");
        }
        Ok(())
    }

    /// The urgent findings no message told, in one message, within the urgent hours.
    pub async fn tell_urgent(&self, now: Timestamp) -> Result<()> {
        if !self.sent.has(FIRST).await? || !self.in_urgent_hours(now) {
            return Ok(());
        }
        let (_, board, _) = self.board(now).await?;
        let done = self.urgent_told().await?;
        let lines: Vec<_> = board
            .lines
            .iter()
            .filter(|l| l.urgent && l.findings.iter().any(|f| !done.has(f)))
            .collect();
        if lines.is_empty() {
            return Ok(());
        }
        let findings: Vec<Key> = lines
            .iter()
            .flat_map(|l| l.findings.iter().map(Key::of))
            .collect();
        // the time makes it unique: the same findings may end and come back
        let telling = Telling {
            key: format!("urgent:{now}"),
            kind: Kind::Urgent,
            findings: findings.clone(),
            urgent: findings,
            message: messages::urgent(&lines),
        };
        if self.sent.tell(&self.room, telling, now).await? {
            info!(lines = lines.len(), "Urgent message queued");
        }
        Ok(())
    }

    pub fn in_urgent_hours(&self, now: Timestamp) -> bool {
        let local = self.zone.local(utc(now)).time();
        let (from, until) = self.urgent_hours;
        let (from, until) = (
            mxbot_common::clock::naive_time(from),
            mxbot_common::clock::naive_time(until),
        );
        if from < until {
            from <= local && local < until
        } else {
            local >= from || local < until
        }
    }

    /// When the urgent hours begin next (now, when they have begun).
    pub fn urgent_hours_from(&self, now: Timestamp) -> Timestamp {
        if self.in_urgent_hours(now) {
            return now;
        }
        self.zone.next(self.urgent_hours.0, utc(now)).timestamp()
    }

    // ── the weekly report ──────────────────────────────────────────────────────────────

    /// The weekly slot: a report when a finding came up since the last one, a reminder when
    /// none did but some are open and the last report is old, else nothing.
    pub async fn weekly(&self, slot: &Slot, now: Timestamp) -> Outcome {
        match self.weekly_report(slot, now).await {
            Ok(outcome) => outcome,
            Err(error) => {
                warn!("The weekly report failed: {error:#}");
                Outcome::RetryIn(std::time::Duration::from_secs(10 * 60))
            }
        }
    }

    async fn weekly_report(&self, slot: &Slot, now: Timestamp) -> Result<Outcome> {
        if !self.sent.has(FIRST).await? {
            info!("No weekly report before the first inventory");
            return Ok(Outcome::Skipped);
        }
        let key = format!("weekly:{}", slot.key());
        if self.sent.has(&key).await? {
            // decided before a stop that kept the ledger from knowing it
            return Ok(Outcome::Done);
        }
        self.learn_acknowledgements(now).await;
        let (_, board, _) = self.board(now).await?;
        // a new possible advisory is something new for the report, never for an urgent
        // message (U4c)
        let kind = if board.new_lines() > 0 || board.possible_new > 0 {
            Kind::Weekly
        } else {
            let last = self.sent.last_report().await?.map_or(0, |r| r.at);
            // a day's slack: the report of four weeks ago went out a little after its slot
            let due = slot.at.timestamp() - i64::from(self.reminder_weeks) * 7 * 86_400 + 86_400;
            if board.lines.is_empty() || last > due {
                info!(slot = %slot.key(), "Nothing new: no weekly report");
                return Ok(Outcome::Skipped);
            }
            Kind::Reminder
        };
        let heading = match kind {
            Kind::Reminder => Heading::Reminder,
            _ => Heading::Weekly,
        };
        let telling = Telling {
            key,
            kind,
            findings: board.told(),
            urgent: Vec::new(),
            message: messages::report(&board, heading),
        };
        if self.sent.tell(&self.room, telling, now).await? {
            info!(slot = %slot.key(), kind = kind.as_str(), "Weekly report queued");
        }
        Ok(Outcome::Done)
    }

    // ── 🔕 on urgent messages ──────────────────────────────────────────────────────────

    /// An admin's 🔕 on an urgent message: its findings are seen, no more reminders. Read
    /// from the server when it matters (so also a 🔕 given while the bot was away); a message
    /// whose reactions cannot be read keeps what was learnt before.
    pub async fn learn_acknowledgements(&self, now: Timestamp) {
        let Some(client) = &self.client else { return };
        let Some(room) = client.get_room(&self.room) else {
            return;
        };
        let messages = match self.sent.urgent_messages().await {
            Ok(messages) => messages,
            Err(error) => {
                warn!("Could not read the urgent messages: {error:#}");
                return;
            }
        };
        let Ok(snapshot) = self.engine.snapshot(now) else {
            return;
        };
        // the 🔕 covers the security findings; an update to the same release that the message
        // showed with them stays in the reports like any other
        let open: Vec<&store::Finding> = snapshot
            .components
            .iter()
            .flat_map(|c| c.findings.iter())
            .filter(|f| f.slot == store::Slot::Security)
            .collect();
        // a 🔕 from before an admin's `resume` stays on the message, but no longer counts
        let resumed = match self.engine.store().resumed() {
            Ok(resumed) => resumed,
            Err(error) => {
                warn!("Could not read the resumed components: {error}");
                return;
            }
        };
        let seen: HashSet<i64> = snapshot
            .decisions
            .iter()
            .filter_map(|d| match d.what {
                Decided::Acknowledge { finding } => Some(finding),
                _ => None,
            })
            .collect();
        for (event, keys) in messages {
            // the message's findings as the engine has them now (by content: a message told
            // before the engine's database was replaced still means its findings)
            let waiting: Vec<i64> = open
                .iter()
                .filter(|f| keys.contains(&Key::of(f)) && !seen.contains(&f.id))
                .map(|f| f.id)
                .collect();
            if waiting.is_empty() {
                continue;
            }
            let collected = match reaction::collect(&room, &event).await {
                Ok(collected) => collected,
                Err(error) => {
                    warn!(event_id = %event, "Could not read the reactions: {error}");
                    continue;
                }
            };
            let mutes: Vec<_> = collected
                .taps
                .iter()
                .filter(|t| Some(&t.sender) != collected.own.as_ref())
                .filter(|t| reaction::is_one_of(&t.key, &[MUTE]))
                .filter(|t| self.admins.contains(&t.sender))
                .collect();
            for finding in waiting {
                let Some(component) = snapshot
                    .components
                    .iter()
                    .find(|c| c.findings.iter().any(|f| f.id == finding))
                else {
                    continue;
                };
                let after = resumed.get(&component.id).copied();
                let Some(tap) = mutes
                    .iter()
                    .find(|t| after.is_none_or(|after| i64::from(t.at.as_secs()) > after))
                else {
                    continue;
                };
                let decision = NewDecision {
                    component_id: component.id.clone(),
                    what: Decided::Acknowledge { finding },
                    made_by: tap.sender.to_string(),
                    made_at: now,
                };
                match self.engine.store().decide(&decision) {
                    Ok(()) => info!(finding, by = %tap.sender, "Urgent finding seen"),
                    Err(error) => warn!("Could not keep a 🔕: {error}"),
                }
            }
        }
    }
}

pub fn utc(t: Timestamp) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(t, 0).unwrap_or_default()
}
