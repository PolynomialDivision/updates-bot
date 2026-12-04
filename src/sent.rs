//! What the bot told, in its own database (`bot.sqlite`): every report and urgent message
//! with the findings it showed, and the outbox that sends them.
//!
//! A message is decided, written here and queued in the outbox in one transaction, its
//! content made then and its transaction ID chosen then: a stop between the send and the
//! next step sends it again under the same ID, and the homeserver answers with the event it
//! has. Which findings were told is what "new" is measured against.

use std::collections::HashSet;

use anyhow::Result;
use mxbot_common::{
    format::Message,
    matrix_sdk::ruma::{OwnedEventId, RoomId},
    outbox::{self, sqlite::SqliteStore, Outbox, Outgoing, Policy},
    sqlite::{rusqlite::params, Db, Migrations, Options},
};
use updates_engine::clock::Timestamp;

static MIGRATIONS: &Migrations = &[(1, SCHEMA_V1), (2, outbox::sqlite::SCHEMA)];

const SCHEMA_V1: &str = "
CREATE TABLE reports (
    key      TEXT PRIMARY KEY,
    kind     TEXT NOT NULL,
    sent_at  INTEGER NOT NULL,
    findings TEXT NOT NULL
);
CREATE TABLE told (
    finding_id INTEGER PRIMARY KEY,
    key        TEXT NOT NULL,
    at         INTEGER NOT NULL
);
CREATE TABLE urgent (
    finding_id INTEGER PRIMARY KEY,
    key        TEXT NOT NULL,
    at         INTEGER NOT NULL
);
";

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
    pub findings: Vec<i64>,
    /// Urgent findings this message counts as told at once (the first inventory's).
    pub urgent: Vec<i64>,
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
pub struct Told {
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
                    for id in &telling.findings {
                        tx.execute(
                            "INSERT OR IGNORE INTO told (finding_id, key, at) VALUES (?1, ?2, ?3)",
                            params![id, telling.key, now],
                        )?;
                    }
                    for id in &telling.urgent {
                        tx.execute(
                            "INSERT OR IGNORE INTO urgent (finding_id, key, at) VALUES (?1, ?2, ?3)",
                            params![id, telling.key, now],
                        )?;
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

    /// Every finding a report or urgent message showed.
    pub async fn told(&self) -> Result<HashSet<i64>> {
        self.ids("SELECT finding_id FROM told").await
    }

    /// Every urgent finding told (at once, or in the first inventory).
    pub async fn urgent_told(&self) -> Result<HashSet<i64>> {
        self.ids("SELECT finding_id FROM urgent").await
    }

    async fn ids(&self, sql: &'static str) -> Result<HashSet<i64>> {
        self.db
            .run(move |c| {
                let mut stmt = c.prepare(sql)?;
                let rows = stmt.query_map([], |r| r.get(0))?;
                Ok(rows.collect::<Result<_, _>>()?)
            })
            .await
    }

    /// The last report (not an urgent message), if any.
    pub async fn last_report(&self) -> Result<Option<Told>> {
        self.db
            .run(|c| {
                let mut stmt = c.prepare(
                    "SELECT key, kind, sent_at FROM reports WHERE kind != 'urgent'
                     ORDER BY sent_at DESC, rowid DESC LIMIT 1",
                )?;
                let mut rows = stmt.query_map([], |r| {
                    Ok(Told {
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
    pub async fn urgent_messages(&self) -> Result<Vec<(OwnedEventId, Vec<i64>)>> {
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
