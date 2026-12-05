//! What the bot told, in its own database (`bot.sqlite`): every report and urgent message
//! with the findings it showed, and the outbox that sends them.
//!
//! A message is decided, written here and queued in the outbox in one transaction, its
//! content made then and its transaction ID chosen then: a stop between the send and the
//! next step sends it again under the same ID, and the homeserver answers with the event it
//! has. Which findings were told is what "new" is measured against.
//!
//! A finding is remembered by what it is (component, slot, target), not by its row in the
//! engine's database (U3c): the two databases can be lost or restored one without the other,
//! and row ids would then point at other findings (something new taken as told and kept
//! quiet, something old told again as new). By content, a finding the engine finds again
//! after losing its database is the one told before; a finding that ended after it was told
//! and came back (a rollback, a device that updated and has the next update) is new again.
//! The possible advisories a report counted are kept the same way (slot `possible`, U4c): a
//! report counts only the new ones.
//! A lost `bot.sqlite` has no first inventory: the next round sends one, labelled so.

use std::collections::HashMap;

use anyhow::Result;
use mxbot_common::{
    format::Message,
    matrix_sdk::ruma::{OwnedEventId, RoomId},
    outbox::{self, sqlite::SqliteStore, Outbox, Outgoing, Policy},
    sqlite::{rusqlite::params, Db, Migrations, Options},
};
use serde::{Deserialize, Serialize};
use updates_engine::{
    clock::Timestamp,
    store::{Finding, Slot},
};

static MIGRATIONS: &Migrations = &[(1, SCHEMA_V1), (2, outbox::sqlite::SCHEMA)];

const SCHEMA_V1: &str = "
CREATE TABLE reports (
    key      TEXT PRIMARY KEY,
    kind     TEXT NOT NULL,
    sent_at  INTEGER NOT NULL,
    findings TEXT NOT NULL
);
CREATE TABLE told (
    component_id TEXT NOT NULL,
    slot         TEXT NOT NULL,
    target       TEXT NOT NULL,
    key          TEXT NOT NULL,
    at           INTEGER NOT NULL,
    PRIMARY KEY (component_id, slot, target)
);
CREATE TABLE urgent (
    component_id TEXT NOT NULL,
    slot         TEXT NOT NULL,
    target       TEXT NOT NULL,
    key          TEXT NOT NULL,
    at           INTEGER NOT NULL,
    PRIMARY KEY (component_id, slot, target)
);
";

/// A finding as a message showed it: component, slot and target. The same in every copy of
/// the engine's database, which its row id is not.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Key(pub String, pub String, pub String);

impl Key {
    pub fn of(finding: &Finding) -> Key {
        Key(
            finding.component_id.clone(),
            finding.slot.as_str().to_owned(),
            finding.target.clone(),
        )
    }

    fn with_slot(component: String, slot: Slot, target: String) -> Key {
        Key(component, slot.as_str().to_owned(), target)
    }

    /// A possible advisory a report counted (U4c): new ones are said, once.
    pub fn possible(component: &str, advisory: &str) -> Key {
        Key(
            component.to_owned(),
            POSSIBLE.to_owned(),
            advisory.to_owned(),
        )
    }
}

/// The slot of a possible advisory's key: none of the findings' slots.
const POSSIBLE: &str = "possible";

/// What was told, against what the engine says ended since.
#[derive(Debug, Clone, Default)]
pub struct Told {
    /// When each finding was last shown.
    at: HashMap<Key, Timestamp>,
    /// When a finding with that key last ended.
    ended: HashMap<Key, Timestamp>,
}

impl Told {
    /// `at` as [`Sent::told`] or [`Sent::urgent_told`] has it, `ended` as
    /// [`updates_engine::store::Store::ended`].
    pub fn new(at: HashMap<Key, Timestamp>, ended: Vec<(String, Slot, String, Timestamp)>) -> Told {
        Told {
            at,
            ended: ended
                .into_iter()
                .map(|(c, slot, t, when)| (Key::with_slot(c, slot, t), when))
                .collect(),
        }
    }

    /// Findings shown at `at`.
    #[cfg(test)]
    pub fn shown(findings: impl IntoIterator<Item = Key>, at: Timestamp) -> Told {
        Told {
            at: findings.into_iter().map(|k| (k, at)).collect(),
            ended: HashMap::new(),
        }
    }

    /// Whether a report counted this possible advisory of the component.
    pub fn has_possible(&self, component: &str, advisory: &str) -> bool {
        self.at.contains_key(&Key::possible(component, advisory))
    }

    /// Whether a message showed this finding: its key was told, and no finding with that key
    /// ended after (this one is not one that came back).
    pub fn has(&self, finding: &Finding) -> bool {
        let key = Key::of(finding);
        self.at
            .get(&key)
            .is_some_and(|at| self.ended.get(&key).is_none_or(|ended| ended <= at))
    }
}

/// What a message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    First,
    Weekly,
    Reminder,
    Urgent,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::First => "first",
            Kind::Weekly => "weekly",
            Kind::Reminder => "reminder",
            Kind::Urgent => "urgent",
        }
    }
}

/// A message to send, with the findings it tells.
pub struct Telling {
    pub key: String,
    pub kind: Kind,
    pub findings: Vec<Key>,
    /// Urgent findings this message counts as told at once (the first inventory's).
    pub urgent: Vec<Key>,
    pub message: Message,
}

/// The bot's database and its outbox.
#[derive(Clone)]
pub struct Sent {
    db: Db,
    pub outbox: std::sync::Arc<Outbox<SqliteStore>>,
}

/// The rows of a report or urgent message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub key: String,
    pub kind: String,
    pub at: Timestamp,
}

impl Sent {
    pub async fn open(path: &std::path::Path) -> Result<Sent> {
        let db = Db::open(path, MIGRATIONS, Options::default()).await?;
        let outbox = Outbox::new("updates messages", SqliteStore(db.clone())).with_policy(Policy {
            // a report must go out however late; what was sent is kept for the reactions on
            // urgent messages (a few rows a week)
            max_attempts: None,
            keep_sent: std::time::Duration::MAX,
            max_sent: 10_000,
            ..Policy::default()
        });
        outbox.reconcile().await?;
        Ok(Sent {
            db,
            outbox: std::sync::Arc::new(outbox),
        })
    }

    /// Keep `telling` and queue its message for `room`, in one transaction: whether it is new
    /// (a key told before changes nothing).
    pub async fn tell(&self, room: &RoomId, telling: Telling, now: Timestamp) -> Result<bool> {
        let mut outgoing = Outgoing::new(telling.key.clone(), room, &telling.message);
        if telling.kind == Kind::Urgent {
            outgoing = outgoing.follow_up();
        }
        let new = self
            .db
            .run(move |c| {
                let tx = c.transaction()?;
                let findings = serde_json::to_string(&telling.findings)?;
                let new = tx.execute(
                    "INSERT OR IGNORE INTO reports (key, kind, sent_at, findings)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![telling.key, telling.kind.as_str(), now, findings],
                )? == 1;
                if new {
                    for (table, keys) in [("told", &telling.findings), ("urgent", &telling.urgent)]
                    {
                        for Key(component, slot, target) in keys {
                            tx.execute(
                                &format!(
                                    "INSERT INTO {table} (component_id, slot, target, key, at)
                                     VALUES (?1, ?2, ?3, ?4, ?5)
                                     ON CONFLICT (component_id, slot, target)
                                     DO UPDATE SET key = ?4, at = MAX(at, ?5)"
                                ),
                                params![component, slot, target, telling.key, now],
                            )?;
                        }
                    }
                    outbox::sqlite::enqueue(&tx, &outgoing)?;
                }
                tx.commit()?;
                Ok(new)
            })
            .await?;
        if new {
            self.outbox.wake();
        }
        Ok(new)
    }

    /// Every finding a report or urgent message showed, and when last.
    pub async fn told(&self) -> Result<HashMap<Key, Timestamp>> {
        self.keys("SELECT component_id, slot, target, at FROM told")
            .await
    }

    /// Every urgent finding told (at once, or in the first inventory), and when last.
    pub async fn urgent_told(&self) -> Result<HashMap<Key, Timestamp>> {
        self.keys("SELECT component_id, slot, target, at FROM urgent")
            .await
    }

    async fn keys(&self, sql: &'static str) -> Result<HashMap<Key, Timestamp>> {
        self.db
            .run(move |c| {
                let mut stmt = c.prepare(sql)?;
                let rows = stmt.query_map([], |r| {
                    Ok((Key(r.get(0)?, r.get(1)?, r.get(2)?), r.get(3)?))
                })?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .await
    }

    /// The last report (not an urgent message), if any.
    pub async fn last_report(&self) -> Result<Option<Report>> {
        self.db
            .run(|c| {
                let mut stmt = c.prepare(
                    "SELECT key, kind, sent_at FROM reports WHERE kind != 'urgent'
                     ORDER BY sent_at DESC, rowid DESC LIMIT 1",
                )?;
                let mut rows = stmt.query_map([], |r| {
                    Ok(Report {
                        key: r.get(0)?,
                        kind: r.get(1)?,
                        at: r.get(2)?,
                    })
                })?;
                Ok(rows.next().transpose()?)
            })
            .await
    }

    pub async fn has(&self, key: &str) -> Result<bool> {
        let key = key.to_owned();
        self.db
            .run(move |c| {
                Ok(c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM reports WHERE key = ?1)",
                    [key],
                    |r| r.get(0),
                )?)
            })
            .await
    }

    /// The urgent messages that went out, with the findings each told.
    pub async fn urgent_messages(&self) -> Result<Vec<(OwnedEventId, Vec<Key>)>> {
        let keyed: Vec<(String, String)> = self
            .db
            .run(|c| {
                let mut stmt = c.prepare(
                    "SELECT key, findings FROM reports WHERE kind = 'urgent' ORDER BY key",
                )?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .await?;
        let mut out = Vec::new();
        for (key, findings) in keyed {
            let db = self.db.clone();
            let row = db.run(move |c| outbox::sqlite::by_key(c, &key)).await?;
            if let Some(event) = row.and_then(|r| r.event_id) {
                out.push((event, serde_json::from_str(&findings).unwrap_or_default()));
            }
        }
        Ok(out)
    }
}
