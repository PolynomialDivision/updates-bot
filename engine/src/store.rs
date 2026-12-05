//! The engine's durable state (SQLite): the deployed components as last read, every source's
//! last success and failure per component, the findings, and what registries say for good
//! (manifests and image configurations by digest, ETags).
//!
//! The rules the state keeps, whatever happens around it:
//! - A failed or incomplete check changes no finding ([`Store::record_check`] with a
//!   failure touches only the check's own row).
//! - A finding ends only when the installed version has reached it ([`Store::resolve`] with
//!   `installed`, decided by the round) or a successful check no longer shows it
//!   (`superseded` by another target in its slot, or `gone`), or its component was removed by
//!   a successful read of its stack (`removed`).
//! - Age counts from the engine's own first sighting (`first_seen`), not from an image's date.
//! - Every change of one component is one transaction: a round stopped in the middle leaves
//!   each component as it was before or after its check, never between.
//!
//! The migrations are numbered and recorded in `schema_migrations` as mxbot-common's SQLite
//! module records them (the same table), and a database a newer version migrated is refused.

use std::{collections::HashSet, fmt, path::Path, sync::Mutex};

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};

use crate::clock::Timestamp;
use crate::inventory::{Component, Deployed, DirError, Inventory, StackRead};
use crate::versions::Change;

/// Never edit a migration that has shipped: add the next.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, SCHEMA_V1),
    (2, SCHEMA_V2),
    (3, SCHEMA_V3),
    (4, SCHEMA_V4),
];

const SCHEMA_V1: &str = "
CREATE TABLE stacks (
    stack        TEXT PRIMARY KEY,
    release      TEXT,
    read_at      INTEGER,
    stale_since  INTEGER,
    stale_reason TEXT,
    absent_since INTEGER
);
CREATE TABLE components (
    id          TEXT PRIMARY KEY,
    stack       TEXT NOT NULL,
    kind        TEXT NOT NULL,
    name        TEXT NOT NULL,
    version     TEXT NOT NULL,
    digest      TEXT,
    runs        INTEGER NOT NULL DEFAULT 1,
    datasource  TEXT,
    first_seen  INTEGER NOT NULL,
    changed_at  INTEGER NOT NULL,
    removed_at  INTEGER
);
CREATE TABLE checks (
    component_id  TEXT PRIMARY KEY REFERENCES components (id),
    last_success  INTEGER,
    last_failure  INTEGER,
    failure       TEXT,
    failure_host  TEXT,
    outage        INTEGER,
    failing_since INTEGER
);
CREATE TABLE findings (
    id           INTEGER PRIMARY KEY,
    component_id TEXT NOT NULL REFERENCES components (id),
    slot         TEXT NOT NULL,
    target       TEXT NOT NULL,
    change       TEXT NOT NULL,
    digest       TEXT,
    detail       TEXT NOT NULL DEFAULT '{}',
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    resolved_at  INTEGER,
    resolution   TEXT
);
CREATE UNIQUE INDEX findings_open ON findings (component_id, slot, target)
    WHERE resolved_at IS NULL;
CREATE TABLE http_cache (
    url       TEXT PRIMARY KEY,
    etag      TEXT NOT NULL,
    link      TEXT,
    body      BLOB NOT NULL,
    stored_at INTEGER NOT NULL
);
CREATE TABLE manifests (
    digest     TEXT PRIMARY KEY,
    media_type TEXT NOT NULL,
    body       BLOB NOT NULL
);
CREATE TABLE image_configs (
    digest       TEXT PRIMARY KEY,
    os           TEXT,
    architecture TEXT,
    source       TEXT,
    revision     TEXT,
    version      TEXT
);
CREATE TABLE rounds (
    id          INTEGER PRIMARY KEY,
    started_at  INTEGER NOT NULL,
    finished_at INTEGER,
    interrupted INTEGER NOT NULL DEFAULT 0
);
";

/// The bot's needs: what a check found besides its offers (shown after a restart), partial
/// rounds (`!updates check <name>`), each source host's state, and the admins' decisions.
const SCHEMA_V2: &str = "
ALTER TABLE checks ADD COLUMN source TEXT;
ALTER TABLE checks ADD COLUMN pending TEXT;
ALTER TABLE rounds ADD COLUMN partial INTEGER NOT NULL DEFAULT 0;
CREATE TABLE sources (
    host          TEXT PRIMARY KEY,
    last_ok       INTEGER,
    failing_since INTEGER,
    reason        TEXT,
    remaining     INTEGER,
    reset_at      INTEGER,
    seen_at       INTEGER NOT NULL
);
CREATE TABLE decisions (
    id           INTEGER PRIMARY KEY,
    component_id TEXT NOT NULL,
    kind         TEXT NOT NULL,
    version      TEXT,
    finding_id   INTEGER,
    until        INTEGER,
    made_by      TEXT NOT NULL,
    made_at      INTEGER NOT NULL
);
CREATE INDEX decisions_component ON decisions (component_id);
";

/// Observed components (contract 3) are away one by one (a device missing from its query's
/// answer), not by stack.
const SCHEMA_V3: &str = "
ALTER TABLE components ADD COLUMN absent_since INTEGER;
";

/// Security advisories (U4b): each repository's list as last read (the daily read survives a
/// restart), and per component what the last comparison left besides findings.
const SCHEMA_V4: &str = "
CREATE TABLE advisory_lists (
    repository TEXT PRIMARY KEY,
    fetched_at INTEGER NOT NULL,
    advisories TEXT NOT NULL
);
ALTER TABLE checks ADD COLUMN advisories TEXT;
";

/// The table of applied migrations, as mxbot-common's SQLite module writes it.
const SCHEMA_MIGRATIONS: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
             version     INTEGER PRIMARY KEY,
             applied_at  TEXT NOT NULL
         );";

/// A database problem: the round cannot go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError(e.to_string())
    }
}

type Result<T> = std::result::Result<T, StoreError>;

/// What a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Slot {
    /// A new image under the installed tag.
    Rebuild,
    /// A newer version in the installed series: the next update run applies it.
    Update,
    /// The next series (stepwise components), when it is not the newest.
    NextSeries,
    /// The newest series: needs a decision.
    Upgrade,
    /// The followed branch has commits the deployment lacks.
    Commits,
    /// A published advisory covers the installed version (target: the advisory's id).
    Security,
}

impl Slot {
    pub fn as_str(self) -> &'static str {
        match self {
            Slot::Rebuild => "rebuild",
            Slot::Update => "update",
            Slot::NextSeries => "next-series",
            Slot::Upgrade => "upgrade",
            Slot::Commits => "commits",
            Slot::Security => "security",
        }
    }

    fn parse(text: &str) -> Option<Slot> {
        [
            Slot::Rebuild,
            Slot::Update,
            Slot::NextSeries,
            Slot::Upgrade,
            Slot::Commits,
            Slot::Security,
        ]
        .into_iter()
        .find(|s| s.as_str() == text)
    }
}

fn change_from(text: &str) -> Change {
    [
        Change::Rebuild,
        Change::Patch,
        Change::Minor,
        Change::Major,
        Change::Commits,
        Change::Flag,
    ]
    .into_iter()
    .find(|c| c.as_str() == text)
    .unwrap_or(Change::Patch)
}

/// What a finding adds for people: where to read about it, how far behind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<String>,
    /// The followed branch's head commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    /// Commits the deployment lacks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commits: Option<u64>,
    /// The deployed commit is not on the branch.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub diverged: bool,
    /// What a security finding is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<Advisory>,
    /// The release's notes name security fixes (a rule's `security_notes`): a hint, not an
    /// advisory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub security_fixes: bool,
}

/// An advisory that covers the installed version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub severity: Severity,
    /// Where to read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The first version without it, when the advisory names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    /// The tag that has the fix and can be installed now (an image for the platform exists).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installable: Option<String>,
    /// To be said at once: installable, and severe enough (decided by the check, from
    /// `advisories.urgent_from`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub urgent: bool,
    /// The advisory's title, as written (data, never markup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// An advisory's severity, as GitHub's advisories write it (`medium` is moderate). An
/// advisory that states none is never urgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Unknown,
    Low,
    #[serde(alias = "medium")]
    Moderate,
    High,
    Critical,
}

impl Severity {
    /// As an advisory states it; anything else is unknown.
    pub fn from_advisory(text: Option<&str>) -> Severity {
        match text.map(str::to_ascii_lowercase).as_deref() {
            Some("low") => Severity::Low,
            Some("medium" | "moderate") => Severity::Moderate,
            Some("high") => Severity::High,
            Some("critical") => Severity::Critical,
            _ => Severity::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Unknown => "severity unknown",
            Severity::Low => "low",
            Severity::Moderate => "moderate",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// One thing a successful check found to move to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Offer {
    pub slot: Slot,
    pub change: Change,
    /// The tag or version (the branch for commits).
    pub target: String,
    /// The image the tag points at (images only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub detail: Detail,
}

/// A finding as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub id: i64,
    pub component_id: String,
    pub slot: Slot,
    pub change: Change,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    pub detail: Detail,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
}

impl Finding {
    /// A security finding whose fix can be installed now, severe enough to be said at once
    /// (the check decides, [`Advisory::urgent`]).
    pub fn is_urgent(&self) -> bool {
        self.slot == Slot::Security
            && self
                .detail
                .advisory
                .as_ref()
                .is_some_and(|a| a.urgent && a.installable.is_some())
    }
}

/// A candidate that is not installable yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub target: String,
    pub reason: String,
}

/// The result of one component's check, as the store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckRecord {
    /// Complete: these are the offers now (none: up to date).
    Success(Vec<Offer>),
    /// Complete except the advisories: every finding but the security ones follows the
    /// offers.
    WithoutAdvisories(Vec<Offer>),
    /// Not complete; findings stay as they are.
    Failure {
        outage: bool,
        host: Option<String>,
        reason: String,
    },
}

/// The last success and failure of a component's check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CheckState {
    pub last_success: Option<Timestamp>,
    pub last_failure: Option<Timestamp>,
    pub failure: Option<String>,
    pub failing_since: Option<Timestamp>,
    /// The host of a failure: an outage when set, else the component cannot be checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_host: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub outage: bool,
    /// From the last success: the source repository and the candidates that wait.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<Pending>,
    /// The advisories' side of the last checks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisories: Option<AdvisoryState>,
}

/// A component's advisories besides its security findings: where they come from, what may
/// concern it, and whether the last attempt to read them failed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryState {
    /// `<owner>/<name>` on GitHub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// When the list last compared was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<Timestamp>,
    /// Advisories that might concern the installed version, and why they are not confirmed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub possible: Vec<crate::advisories::Assessed>,
    /// Not compared at all, and why (an installed version that is no plain version, or one
    /// less exact than the advisories' ranges need: a tag `9`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncompared: Option<String>,
    /// The last attempt to read them failed: the security findings stay as they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_since: Option<Timestamp>,
}

/// What the advisories of one check came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisoryOutcome {
    /// None for this component (no repository, off by a rule, no advisory source).
    NotAsked,
    Checked(AdvisoryState),
    /// Not read: why. The security findings and the possible list stay.
    Failed(String),
}

/// A round as kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RoundRow {
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub interrupted: bool,
    /// Only some components (`!updates check <name>`).
    pub partial: bool,
}

/// A source host as the rounds saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceState {
    pub host: String,
    pub last_ok: Option<Timestamp>,
    /// Unreachable since then (an outage), and why.
    pub failing_since: Option<Timestamp>,
    pub reason: Option<String>,
    /// What the host said is left of its rate limit, and when it fills again.
    pub remaining: Option<i64>,
    pub reset_at: Option<Timestamp>,
}

/// One host after a round: answered, or unreachable (an outage) and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSeen {
    pub host: String,
    pub outage: Option<String>,
    pub remaining: Option<i64>,
    pub reset_at: Option<Timestamp>,
}

/// An image configuration, by its digest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageInfo {
    pub os: Option<String>,
    pub architecture: Option<String>,
    /// `org.opencontainers.image.source`
    pub source: Option<String>,
    pub revision: Option<String>,
    pub version: Option<String>,
}

/// A kept answer with its validator.
#[derive(Debug, Clone)]
pub struct CachedAnswer {
    pub etag: String,
    pub link: Option<String>,
    pub body: Vec<u8>,
}

/// A component as last read, and whether its stack's file could be read this time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub component: Component,
    pub first_seen: Timestamp,
    /// The stack's file could not be read: since when, and why.
    pub stale: Option<(Timestamp, String)>,
}

/// A stack as the store knows it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StackState {
    pub stack: String,
    /// None while nothing valid was ever read (a new stack whose file is broken).
    pub release: Option<String>,
    /// Its file is there but could not be used: since when, and why.
    pub stale: Option<(Timestamp, String)>,
    /// Its file is gone (the stack is not deployed): since when.
    pub absent_since: Option<Timestamp>,
}

/// How long the state of a stack that is not deployed is kept: 30 days.
pub const ABSENT_KEPT: Timestamp = 30 * 86_400;

/// What a read of the directory changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Synced {
    /// Components whose pin changed: id, and the version and digest before.
    pub changed: Vec<(String, String, Option<String>)>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// The store. One connection, used briefly from the round's tasks.
pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let conn = Connection::open(path)
            .map_err(|e| StoreError(format!("opening {}: {e}", path.display())))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )?;
        Self::migrated(conn)
    }

    pub fn open_in_memory() -> Result<Store> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        Self::migrated(conn)
    }

    fn migrated(mut conn: Connection) -> Result<Store> {
        migrate(&mut conn)?;
        Ok(Store {
            conn: Mutex::new(conn),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut conn)
    }

    // ── what registries say for good ───────────────────────────────────────────────────

    pub fn manifest(&self, digest: &str) -> Result<Option<(String, Vec<u8>)>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT media_type, body FROM manifests WHERE digest = ?1",
                [digest],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })
    }

    pub fn put_manifest(&self, digest: &str, media_type: &str, body: &[u8]) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR IGNORE INTO manifests (digest, media_type, body) VALUES (?1, ?2, ?3)",
                params![digest, media_type, body],
            )?;
            Ok(())
        })
    }

    pub fn image_info(&self, digest: &str) -> Result<Option<ImageInfo>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT os, architecture, source, revision, version FROM image_configs
                 WHERE digest = ?1",
                [digest],
                |r| {
                    Ok(ImageInfo {
                        os: r.get(0)?,
                        architecture: r.get(1)?,
                        source: r.get(2)?,
                        revision: r.get(3)?,
                        version: r.get(4)?,
                    })
                },
            )
            .optional()?)
        })
    }

    pub fn put_image_info(&self, digest: &str, info: &ImageInfo) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR IGNORE INTO image_configs
                     (digest, os, architecture, source, revision, version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    digest,
                    info.os,
                    info.architecture,
                    info.source,
                    info.revision,
                    info.version
                ],
            )?;
            Ok(())
        })
    }

    pub fn etag(&self, url: &str) -> Result<Option<CachedAnswer>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT etag, link, body FROM http_cache WHERE url = ?1",
                [url],
                |r| {
                    Ok(CachedAnswer {
                        etag: r.get(0)?,
                        link: r.get(1)?,
                        body: r.get(2)?,
                    })
                },
            )
            .optional()?)
        })
    }

    pub fn put_etag(&self, url: &str, etag: &str, link: Option<&str>, body: &[u8]) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO http_cache (url, etag, link, body, stored_at)
                 VALUES (?1, ?2, ?3, ?4, strftime('%s', 'now'))
                 ON CONFLICT (url) DO UPDATE SET etag = ?2, link = ?3, body = ?4,
                     stored_at = strftime('%s', 'now')",
                params![url, etag, link, body],
            )?;
            Ok(())
        })
    }

    // ── what is deployed ───────────────────────────────────────────────────────────────

    /// Bring the components in line with a read of the directory. Stacks that could not be
    /// read keep their components and become stale; a component disappears only when its
    /// stack's file was read without it.
    pub fn sync_inventory(
        &self,
        read: std::result::Result<&Inventory, &DirError>,
        now: Timestamp,
    ) -> Result<Synced> {
        self.with(|c| {
            let tx = c.transaction()?;
            let mut synced = Synced::default();
            let known: Vec<String> = {
                let mut stmt = tx.prepare("SELECT stack FROM stacks")?;
                let rows = stmt.query_map([], |r| r.get(0))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            let inventory = match read {
                Ok(inventory) => inventory,
                Err(error) => {
                    for stack in &known {
                        mark_stale(&tx, stack, &format!("directory unreadable: {error}"), now)?;
                    }
                    tx.commit()?;
                    return Ok(synced);
                }
            };
            let mut listed = HashSet::new();
            for entry in &inventory.stacks {
                match entry {
                    StackRead::Unreadable { stack, reason } => {
                        listed.insert(stack.clone());
                        mark_stale(&tx, stack, reason, now)?;
                    }
                    StackRead::Read(stack) => {
                        listed.insert(stack.stack.clone());
                        tx.execute(
                            "INSERT INTO stacks (stack, release, read_at) VALUES (?1, ?2, ?3)
                             ON CONFLICT (stack) DO UPDATE SET release = ?2, read_at = ?3,
                                 stale_since = NULL, stale_reason = NULL, absent_since = NULL",
                            params![stack.stack, stack.release, now],
                        )?;
                        let mut present = HashSet::new();
                        for component in &stack.components {
                            present.insert(component.id.clone());
                            upsert_component(&tx, component, now, &mut synced)?;
                        }
                        let ids: Vec<String> = {
                            let mut stmt = tx.prepare(
                                "SELECT id FROM components WHERE stack = ?1 AND removed_at IS NULL",
                            )?;
                            let rows = stmt.query_map([&stack.stack], |r| r.get(0))?;
                            rows.collect::<rusqlite::Result<_>>()?
                        };
                        for id in ids.into_iter().filter(|id| !present.contains(id)) {
                            remove_component(&tx, &id, now)?;
                            synced.removed.push(id);
                        }
                    }
                }
            }
            // No file in a readable directory: the stack is not deployed. Its components are
            // left alone (not checked, not counted) and forgotten only after ABSENT_KEPT.
            for stack in known.iter().filter(|s| !listed.contains(*s)) {
                tx.execute(
                    "UPDATE stacks SET absent_since = COALESCE(absent_since, ?2),
                         stale_since = NULL, stale_reason = NULL
                     WHERE stack = ?1",
                    params![stack, now],
                )?;
            }
            let expired: Vec<String> = {
                let mut stmt = tx.prepare("SELECT stack FROM stacks WHERE absent_since <= ?1")?;
                let rows = stmt.query_map([now - ABSENT_KEPT], |r| r.get(0))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            for stack in expired {
                let ids: Vec<String> = {
                    let mut stmt = tx.prepare(
                        "SELECT id FROM components WHERE stack = ?1 AND removed_at IS NULL",
                    )?;
                    let rows = stmt.query_map([&stack], |r| r.get(0))?;
                    rows.collect::<rusqlite::Result<_>>()?
                };
                for id in ids {
                    remove_component(&tx, &id, now)?;
                    synced.removed.push(id);
                }
                tx.execute("DELETE FROM stacks WHERE stack = ?1", [&stack])?;
            }
            tx.commit()?;
            Ok(synced)
        })
    }

    /// Bring the observed components (contract 3) in line with what each entry's query saw:
    /// `seen` per configured entry, `Err` when it could not be asked (its components stay as
    /// they were). A component missing from a successful answer, or of an entry no longer
    /// configured, is away: not checked, not counted, and forgotten after [`ABSENT_KEPT`].
    pub fn sync_observed(
        &self,
        seen: &[(String, Option<Vec<Component>>)],
        now: Timestamp,
    ) -> Result<Synced> {
        self.with(|c| {
            let tx = c.transaction()?;
            let mut synced = Synced::default();
            let of_entry = |tx: &Transaction<'_>, entry: &str| -> Result<Vec<String>> {
                let mut stmt = tx.prepare(
                    "SELECT id FROM components WHERE kind = 'observed' AND datasource = ?1
                         AND removed_at IS NULL AND absent_since IS NULL",
                )?;
                let rows = stmt.query_map([entry], |r| r.get(0))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            };
            for (entry, components) in seen {
                let Some(components) = components else {
                    continue;
                };
                let before = of_entry(&tx, entry)?;
                let mut present = HashSet::new();
                for component in components {
                    present.insert(component.id.clone());
                    upsert_component(&tx, component, now, &mut synced)?;
                    tx.execute(
                        "UPDATE components SET absent_since = NULL WHERE id = ?1",
                        [&component.id],
                    )?;
                }
                for id in before.into_iter().filter(|id| !present.contains(id)) {
                    tx.execute(
                        "UPDATE components SET absent_since = ?2 WHERE id = ?1",
                        params![id, now],
                    )?;
                }
            }
            let configured: HashSet<&str> = seen.iter().map(|(e, _)| e.as_str()).collect();
            let entries: Vec<String> = {
                let mut stmt = tx.prepare(
                    "SELECT DISTINCT datasource FROM components WHERE kind = 'observed'
                         AND removed_at IS NULL AND absent_since IS NULL",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, Option<String>>(0))?;
                rows.filter_map(|r| r.transpose())
                    .collect::<rusqlite::Result<_>>()?
            };
            for entry in entries.iter().filter(|e| !configured.contains(e.as_str())) {
                tx.execute(
                    "UPDATE components SET absent_since = ?2 WHERE kind = 'observed'
                         AND datasource = ?1 AND removed_at IS NULL AND absent_since IS NULL",
                    params![entry, now],
                )?;
            }
            let expired: Vec<String> = {
                let mut stmt = tx.prepare(
                    "SELECT id FROM components WHERE kind = 'observed' AND removed_at IS NULL
                         AND absent_since <= ?1",
                )?;
                let rows = stmt.query_map([now - ABSENT_KEPT], |r| r.get(0))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            for id in expired {
                remove_component(&tx, &id, now)?;
                tx.execute(
                    "UPDATE components SET absent_since = NULL WHERE id = ?1",
                    [&id],
                )?;
                synced.removed.push(id);
            }
            tx.commit()?;
            Ok(synced)
        })
    }

    /// Observed components that are away, and since when.
    pub fn absent_components(&self) -> Result<Vec<(String, Timestamp)>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT id, absent_since FROM components
                 WHERE removed_at IS NULL AND absent_since IS NOT NULL ORDER BY id",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Every stack known: deployed, stale or away.
    pub fn stacks(&self) -> Result<Vec<StackState>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT stack, release, stale_since, stale_reason, absent_since FROM stacks
                 ORDER BY stack",
            )?;
            let rows = stmt.query_map([], |r| {
                let stale_since: Option<Timestamp> = r.get(2)?;
                let reason: Option<String> = r.get(3)?;
                Ok(StackState {
                    stack: r.get(0)?,
                    release: r.get(1)?,
                    stale: stale_since.map(|since| (since, reason.unwrap_or_default())),
                    absent_since: r.get(4)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Every component of a deployed stack (stale ones too), with its stack's staleness.
    pub fn components(&self) -> Result<Vec<Known>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT c.id, c.stack, c.kind, c.name, c.version, c.digest, c.runs, c.datasource,
                        c.first_seen, s.stale_since, s.stale_reason
                 FROM components c LEFT JOIN stacks s ON s.stack = c.stack
                 WHERE c.removed_at IS NULL AND c.absent_since IS NULL
                     AND s.absent_since IS NULL
                 ORDER BY c.id",
            )?;
            let rows = stmt.query_map([], |r| {
                let kind: String = r.get(2)?;
                let name: String = r.get(3)?;
                let version: String = r.get(4)?;
                let what = match kind.as_str() {
                    "package" => Deployed::Package {
                        datasource: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                        name,
                        version,
                    },
                    "source" => Deployed::Source {
                        repository: name,
                        commit: version,
                    },
                    "observed" => Deployed::Observed {
                        entry: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                        name,
                        version,
                    },
                    _ => Deployed::Image {
                        name,
                        tag: version,
                        digest: r.get(5)?,
                        runs: r.get(6)?,
                    },
                };
                let stale_since: Option<Timestamp> = r.get(9)?;
                let stale_reason: Option<String> = r.get(10)?;
                Ok(Known {
                    component: Component {
                        id: r.get(0)?,
                        stack: r.get(1)?,
                        what,
                    },
                    first_seen: r.get(8)?,
                    stale: stale_since.map(|since| (since, stale_reason.unwrap_or_default())),
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    // ── findings ───────────────────────────────────────────────────────────────────────

    /// Keep the result of one component's check: a success reconciles its findings with the
    /// offers, a failure only notes itself.
    pub fn record_check(&self, id: &str, record: &CheckRecord, now: Timestamp) -> Result<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            match record {
                CheckRecord::Failure {
                    outage,
                    host,
                    reason,
                } => {
                    tx.execute(
                        "INSERT INTO checks (component_id, last_failure, failure, failure_host,
                                             outage, failing_since)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?2)
                         ON CONFLICT (component_id) DO UPDATE SET last_failure = ?2,
                             failure = ?3, failure_host = ?4, outage = ?5,
                             failing_since = COALESCE(failing_since, ?2)",
                        params![id, now, reason, host, outage],
                    )?;
                }
                CheckRecord::Success(offers) | CheckRecord::WithoutAdvisories(offers) => {
                    tx.execute(
                        "INSERT INTO checks (component_id, last_success) VALUES (?1, ?2)
                         ON CONFLICT (component_id) DO UPDATE SET last_success = ?2,
                             failure = NULL, failure_host = NULL, outage = NULL,
                             failing_since = NULL",
                        params![id, now],
                    )?;
                    let keep_security = matches!(record, CheckRecord::WithoutAdvisories(_));
                    reconcile(&tx, id, offers, keep_security, now)?;
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// End a finding (`installed`, decided by the round from the new pin).
    pub fn resolve(&self, finding: i64, resolution: &str, now: Timestamp) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE findings SET resolved_at = ?2, resolution = ?3
                 WHERE id = ?1 AND resolved_at IS NULL",
                params![finding, now, resolution],
            )?;
            Ok(())
        })
    }

    /// The open findings, of one component or of all.
    /// The open findings, of one component or of all present ones (a stack that is not
    /// deployed keeps its findings, but they do not count while it is away).
    pub fn open_findings(&self, component: Option<&str>) -> Result<Vec<Finding>> {
        self.findings_where(
            "resolved_at IS NULL AND (?1 IS NOT NULL AND component_id = ?1
                 OR ?1 IS NULL AND component_id IN (
                     SELECT c.id FROM components c LEFT JOIN stacks s ON s.stack = c.stack
                     WHERE c.removed_at IS NULL AND c.absent_since IS NULL
                         AND s.absent_since IS NULL))",
            component,
        )
    }

    /// When a finding of each (component, slot, target) last ended: what a reader keyed by
    /// content instead of by row id (the bot's record of what it told) needs to tell a finding
    /// that came back from the one it told.
    pub fn ended(&self) -> Result<Vec<(String, Slot, String, Timestamp)>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT component_id, slot, target, MAX(resolved_at) FROM findings
                 WHERE resolved_at IS NOT NULL GROUP BY component_id, slot, target",
            )?;
            let rows = stmt.query_map([], |r| {
                let slot: String = r.get(1)?;
                Ok((
                    r.get(0)?,
                    Slot::parse(&slot).unwrap_or(Slot::Update),
                    r.get(2)?,
                    r.get(3)?,
                ))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Every finding of a component, ended ones too, oldest first.
    pub fn history(&self, component: &str) -> Result<Vec<Finding>> {
        self.findings_where("component_id = ?1", Some(component))
    }

    fn findings_where(&self, condition: &str, component: Option<&str>) -> Result<Vec<Finding>> {
        self.with(|c| {
            let mut stmt = c.prepare(&format!(
                "SELECT id, component_id, slot, change, target, digest, detail, first_seen,
                        last_seen, resolved_at, resolution
                 FROM findings WHERE {condition} ORDER BY component_id, id"
            ))?;
            let rows = stmt.query_map([component], |r| {
                let slot: String = r.get(2)?;
                let change: String = r.get(3)?;
                let detail: String = r.get(6)?;
                Ok(Finding {
                    id: r.get(0)?,
                    component_id: r.get(1)?,
                    slot: Slot::parse(&slot).unwrap_or(Slot::Update),
                    change: change_from(&change),
                    target: r.get(4)?,
                    digest: r.get(5)?,
                    detail: serde_json::from_str(&detail).unwrap_or_default(),
                    first_seen: r.get(7)?,
                    last_seen: r.get(8)?,
                    resolved_at: r.get(9)?,
                    resolution: r.get(10)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn check_state(&self, component: &str) -> Result<CheckState> {
        Ok(self.check_states()?.remove(component).unwrap_or_default())
    }

    /// The check state of every component that was ever checked.
    pub fn check_states(&self) -> Result<std::collections::HashMap<String, CheckState>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT component_id, last_success, last_failure, failure, failing_since,
                        failure_host, outage, source, pending, advisories FROM checks",
            )?;
            let rows = stmt.query_map([], |r| {
                let pending: Option<String> = r.get(8)?;
                Ok((
                    r.get::<_, String>(0)?,
                    CheckState {
                        last_success: r.get(1)?,
                        last_failure: r.get(2)?,
                        failure: r.get(3)?,
                        failing_since: r.get(4)?,
                        failure_host: r.get(5)?,
                        outage: r.get::<_, Option<bool>>(6)?.unwrap_or(false),
                        source: r.get(7)?,
                        pending: pending
                            .and_then(|p| serde_json::from_str(&p).ok())
                            .unwrap_or_default(),
                        advisories: r
                            .get::<_, Option<String>>(9)?
                            .and_then(|a| serde_json::from_str(&a).ok()),
                    },
                ))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// What a successful check found besides its offers.
    pub fn note_check(&self, id: &str, source: Option<&str>, pending: &[Pending]) -> Result<()> {
        let pending = serde_json::to_string(pending).unwrap_or_else(|_| "[]".into());
        self.with(|c| {
            c.execute(
                "UPDATE checks SET source = ?2, pending = ?3 WHERE component_id = ?1",
                params![id, source, pending],
            )?;
            Ok(())
        })
    }

    /// What a successful check's advisories came to: replaced when they were read, the
    /// failure added to what was there when not.
    pub fn note_advisories(
        &self,
        id: &str,
        outcome: &AdvisoryOutcome,
        now: Timestamp,
    ) -> Result<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            let kept: Option<AdvisoryState> = tx
                .query_row(
                    "SELECT advisories FROM checks WHERE component_id = ?1",
                    [id],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()?
                .flatten()
                .and_then(|a| serde_json::from_str(&a).ok());
            let state = match outcome {
                AdvisoryOutcome::NotAsked => None,
                AdvisoryOutcome::Checked(state) => Some(state.clone()),
                AdvisoryOutcome::Failed(reason) => {
                    let mut state = kept.unwrap_or_default();
                    state.failing_since = state.failing_since.or(Some(now));
                    state.failure = Some(reason.clone());
                    Some(state)
                }
            };
            let json = state.map(|s| serde_json::to_string(&s).unwrap_or_else(|_| "{}".into()));
            tx.execute(
                "UPDATE checks SET advisories = ?2 WHERE component_id = ?1",
                params![id, json],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// A repository's advisories as last read.
    pub fn advisory_list(
        &self,
        repository: &str,
    ) -> Result<Option<crate::advisories::AdvisoryList>> {
        self.with(|c| {
            let row: Option<(Timestamp, String)> = c
                .query_row(
                    "SELECT fetched_at, advisories FROM advisory_lists WHERE repository = ?1",
                    [repository],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            Ok(row.and_then(|(fetched_at, json)| {
                // a list this version cannot read is read again
                let advisories = serde_json::from_str(&json).ok()?;
                Some(crate::advisories::AdvisoryList {
                    repository: repository.to_owned(),
                    fetched_at,
                    advisories,
                })
            }))
        })
    }

    pub fn put_advisory_list(&self, list: &crate::advisories::AdvisoryList) -> Result<()> {
        let json =
            serde_json::to_string(&list.advisories).map_err(|e| StoreError(e.to_string()))?;
        self.with(|c| {
            c.execute(
                "INSERT INTO advisory_lists (repository, fetched_at, advisories) VALUES (?1, ?2, ?3)
                 ON CONFLICT (repository) DO UPDATE SET fetched_at = ?2, advisories = ?3",
                params![list.repository, list.fetched_at, json],
            )?;
            Ok(())
        })
    }

    // ── sources ────────────────────────────────────────────────────────────────────────

    /// Keep what a round saw of each host it asked.
    pub fn record_sources(&self, seen: &[SourceSeen], now: Timestamp) -> Result<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            for host in seen {
                match &host.outage {
                    None => tx.execute(
                        "INSERT INTO sources (host, last_ok, remaining, reset_at, seen_at)
                         VALUES (?1, ?2, ?3, ?4, ?2)
                         ON CONFLICT (host) DO UPDATE SET last_ok = ?2, failing_since = NULL,
                             reason = NULL, remaining = COALESCE(?3, remaining),
                             reset_at = COALESCE(?4, reset_at), seen_at = ?2",
                        params![host.host, now, host.remaining, host.reset_at],
                    )?,
                    Some(reason) => tx.execute(
                        "INSERT INTO sources (host, failing_since, reason, remaining, reset_at,
                                              seen_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?2)
                         ON CONFLICT (host) DO UPDATE SET
                             failing_since = COALESCE(failing_since, ?2), reason = ?3,
                             remaining = COALESCE(?4, remaining),
                             reset_at = COALESCE(?5, reset_at), seen_at = ?2",
                        params![host.host, now, reason, host.remaining, host.reset_at],
                    )?,
                };
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// Every host a round asked, by name.
    pub fn sources(&self) -> Result<Vec<SourceState>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT host, last_ok, failing_since, reason, remaining, reset_at FROM sources
                 ORDER BY host",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(SourceState {
                    host: r.get(0)?,
                    last_ok: r.get(1)?,
                    failing_since: r.get(2)?,
                    reason: r.get(3)?,
                    remaining: r.get(4)?,
                    reset_at: r.get(5)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    // ── decisions ──────────────────────────────────────────────────────────────────────

    /// Keep an admin's decision. A snooze or an ignore replaces the component's earlier one of
    /// the same kind (and version); an acknowledgement is kept once per finding.
    pub fn decide(&self, decision: &NewDecision) -> Result<()> {
        let (kind, version, finding, until) = decision.what.columns();
        self.with(|c| {
            let tx = c.transaction()?;
            tx.execute(
                "DELETE FROM decisions WHERE component_id = ?1 AND kind = ?2
                     AND version IS ?3 AND finding_id IS ?4",
                params![decision.component_id, kind, version, finding],
            )?;
            tx.execute(
                "INSERT INTO decisions (component_id, kind, version, finding_id, until, made_by,
                                        made_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    decision.component_id,
                    kind,
                    version,
                    finding,
                    until,
                    decision.made_by,
                    decision.made_at
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// The decisions in force at `now` (a snooze that ran out is dropped).
    pub fn decisions(&self, now: Timestamp) -> Result<Vec<Decision>> {
        self.with(|c| {
            c.execute(
                "DELETE FROM decisions WHERE kind = 'snooze' AND until <= ?1",
                [now],
            )?;
            let mut stmt = c.prepare(
                "SELECT id, component_id, kind, version, finding_id, until, made_by, made_at
                 FROM decisions WHERE kind != 'resumed' ORDER BY component_id, id",
            )?;
            let rows = stmt.query_map([], |r| {
                let kind: String = r.get(2)?;
                let what = match kind.as_str() {
                    "snooze" => Decided::Snooze {
                        until: r.get::<_, Option<Timestamp>>(5)?.unwrap_or(0),
                    },
                    "acknowledge" => Decided::Acknowledge {
                        finding: r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                    },
                    "ignore-advisory" => Decided::IgnoreAdvisory {
                        advisory: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    },
                    _ => Decided::Ignore { version: r.get(3)? },
                };
                Ok(Decision {
                    id: r.get(0)?,
                    component_id: r.get(1)?,
                    what,
                    made_by: r.get(6)?,
                    made_at: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Lift every decision about a component (snoozes, ignores, possible advisories ticked off
    /// and the 🔕 on its urgent findings: U3c, one command for "report it again"): how many
    /// there were. When it was
    /// resumed is kept, so that a 🔕 given before is not learnt again from the message that
    /// still carries it ([`Store::resumed`]).
    pub fn resume(&self, component: &str, made_by: &str, now: Timestamp) -> Result<usize> {
        self.with(|c| {
            let tx = c.transaction()?;
            let lifted = tx.execute(
                "DELETE FROM decisions WHERE component_id = ?1
                     AND kind IN ('snooze', 'ignore', 'acknowledge', 'ignore-advisory')",
                [component],
            )?;
            tx.execute(
                "DELETE FROM decisions WHERE component_id = ?1 AND kind = 'resumed'",
                [component],
            )?;
            tx.execute(
                "INSERT INTO decisions (component_id, kind, made_by, made_at)
                 VALUES (?1, 'resumed', ?2, ?3)",
                params![component, made_by, now],
            )?;
            tx.commit()?;
            Ok(lifted)
        })
    }

    /// When each component was last resumed: a 🔕 from before does not count again.
    pub fn resumed(&self) -> Result<std::collections::HashMap<String, Timestamp>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT component_id, MAX(made_at) FROM decisions WHERE kind = 'resumed'
                 GROUP BY component_id",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    // ── rounds ─────────────────────────────────────────────────────────────────────────

    /// A round begins; `partial`: over some components only.
    pub fn begin_round(&self, now: Timestamp, partial: bool) -> Result<i64> {
        self.with(|c| {
            c.execute(
                "INSERT INTO rounds (started_at, partial) VALUES (?1, ?2)",
                params![now, partial],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    /// The last round, and the last one that went over everything to the end.
    pub fn last_rounds(&self) -> Result<(Option<RoundRow>, Option<RoundRow>)> {
        self.with(|c| {
            let row = |r: &rusqlite::Row<'_>| {
                Ok(RoundRow {
                    started_at: r.get(0)?,
                    finished_at: r.get(1)?,
                    interrupted: r.get(2)?,
                    partial: r.get(3)?,
                })
            };
            let last = c
                .query_row(
                    "SELECT started_at, finished_at, interrupted, partial FROM rounds
                     ORDER BY id DESC LIMIT 1",
                    [],
                    row,
                )
                .optional()?;
            let complete = c
                .query_row(
                    "SELECT started_at, finished_at, interrupted, partial FROM rounds
                     WHERE finished_at IS NOT NULL AND NOT interrupted AND NOT partial
                     ORDER BY id DESC LIMIT 1",
                    [],
                    row,
                )
                .optional()?;
            Ok((last, complete))
        })
    }

    pub fn finish_round(&self, round: i64, now: Timestamp, interrupted: bool) -> Result<()> {
        self.with(|c| {
            c.execute(
                "UPDATE rounds SET finished_at = ?2, interrupted = ?3 WHERE id = ?1",
                params![round, now, interrupted],
            )?;
            Ok(())
        })
    }
}

/// An admin's decision about a component, to keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDecision {
    pub component_id: String,
    pub what: Decided,
    pub made_by: String,
    pub made_at: Timestamp,
}

/// An admin's decision in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub id: i64,
    pub component_id: String,
    pub what: Decided,
    pub made_by: String,
    pub made_at: Timestamp,
}

/// What was decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Decided {
    /// Do not report the component's findings until then; an urgent security finding still
    /// is.
    Snooze { until: Timestamp },
    /// Never report this target (`None`: the component at all, security included).
    Ignore { version: Option<String> },
    /// An urgent finding was seen: no more reminders of it.
    Acknowledge { finding: i64 },
    /// A possible advisory ticked off (U4c): left out of the possible list. Never hides a
    /// finding: confirmed, the advisory is reported (🔕 and `ignore … all` are for that).
    #[serde(rename = "ignore-advisory")]
    IgnoreAdvisory { advisory: String },
}

impl Decided {
    /// kind, version, finding, until
    fn columns(&self) -> (&'static str, Option<&str>, Option<i64>, Option<Timestamp>) {
        match self {
            Decided::Snooze { until } => ("snooze", None, None, Some(*until)),
            Decided::Ignore { version } => ("ignore", version.as_deref(), None, None),
            Decided::Acknowledge { finding } => ("acknowledge", None, Some(*finding), None),
            Decided::IgnoreAdvisory { advisory } => {
                ("ignore-advisory", Some(advisory.as_str()), None, None)
            }
        }
    }
}

impl Decision {
    /// Whether this decision keeps `finding` out of reports at `now`.
    pub fn hides(&self, finding: &Finding, now: Timestamp) -> bool {
        if self.component_id != finding.component_id {
            return false;
        }
        match &self.what {
            Decided::IgnoreAdvisory { .. } => false,
            Decided::Ignore { version: None } => true,
            Decided::Acknowledge { finding: id } => *id == finding.id,
            // an urgent security finding breaks through a snooze and an ignored version
            _ if finding.is_urgent() => false,
            Decided::Snooze { until } => *until > now,
            Decided::Ignore { version: Some(v) } => *v == finding.target,
        }
    }
}

/// A component gone from its stack's file: its open findings end as `removed`.
fn remove_component(tx: &Transaction<'_>, id: &str, now: Timestamp) -> Result<()> {
    tx.execute(
        "UPDATE components SET removed_at = ?2 WHERE id = ?1",
        params![id, now],
    )?;
    tx.execute(
        "UPDATE findings SET resolved_at = ?2, resolution = 'removed'
         WHERE component_id = ?1 AND resolved_at IS NULL",
        params![id, now],
    )?;
    Ok(())
}

fn mark_stale(tx: &Transaction<'_>, stack: &str, reason: &str, now: Timestamp) -> Result<()> {
    tx.execute(
        "INSERT INTO stacks (stack, stale_since, stale_reason) VALUES (?1, ?2, ?3)
         ON CONFLICT (stack) DO UPDATE SET stale_since = COALESCE(stale_since, ?2),
             stale_reason = ?3, absent_since = NULL",
        params![stack, now, reason],
    )?;
    Ok(())
}

/// A component row as stored: kind, name, version, digest, runs, datasource, removed_at.
type StoredPin = (
    String,
    String,
    String,
    Option<String>,
    bool,
    Option<String>,
    Option<Timestamp>,
);

fn upsert_component(
    tx: &Transaction<'_>,
    component: &Component,
    now: Timestamp,
    synced: &mut Synced,
) -> Result<()> {
    let (kind, name, version, digest, runs, datasource) = match &component.what {
        Deployed::Image {
            name,
            tag,
            digest,
            runs,
        } => ("image", name, tag, digest.clone(), *runs, None),
        Deployed::Package {
            datasource,
            name,
            version,
        } => (
            "package",
            name,
            version,
            None,
            true,
            Some(datasource.clone()),
        ),
        Deployed::Source { repository, commit } => ("source", repository, commit, None, true, None),
        Deployed::Observed {
            entry,
            name,
            version,
        } => ("observed", name, version, None, true, Some(entry.clone())),
    };
    let before: Option<StoredPin> = tx
        .query_row(
            "SELECT kind, name, version, digest, runs, datasource, removed_at FROM components
             WHERE id = ?1",
            [&component.id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    match before {
        None => {
            tx.execute(
                "INSERT INTO components (id, stack, kind, name, version, digest, runs, datasource,
                                         first_seen, changed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    component.id,
                    component.stack,
                    kind,
                    name,
                    version,
                    digest,
                    runs,
                    datasource,
                    now
                ],
            )?;
            synced.added.push(component.id.clone());
        }
        Some((k, n, v, d, r, ds, removed)) => {
            let same = k == kind
                && &n == name
                && &v == version
                && d == digest
                && r == runs
                && ds == datasource;
            if same && removed.is_none() {
                return Ok(());
            }
            tx.execute(
                "UPDATE components SET kind = ?2, name = ?3, version = ?4, digest = ?5, runs = ?6,
                     datasource = ?7, changed_at = ?8, removed_at = NULL
                 WHERE id = ?1",
                params![
                    component.id,
                    kind,
                    name,
                    version,
                    digest,
                    runs,
                    datasource,
                    now
                ],
            )?;
            if removed.is_some() {
                synced.added.push(component.id.clone());
            } else if !(v == *version && d == digest) || k != kind || &n != name {
                synced.changed.push((component.id.clone(), v, d));
            }
        }
    }
    Ok(())
}

/// The findings of a component after a successful check: what it shows is open (and seen
/// now), what it no longer shows ends.
fn reconcile(
    tx: &Transaction<'_>,
    id: &str,
    offers: &[Offer],
    keep_security: bool,
    now: Timestamp,
) -> Result<()> {
    let open: Vec<(i64, String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT id, slot, target FROM findings WHERE component_id = ?1 AND resolved_at IS NULL",
        )?;
        let rows = stmt.query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for (finding, slot, target) in &open {
        if offers
            .iter()
            .any(|o| o.slot.as_str() == slot && &o.target == target)
        {
            continue;
        }
        // advisories not read: "no advisories" is not what that means
        if keep_security && slot == Slot::Security.as_str() {
            continue;
        }
        // one advisory never supersedes another: it is gone (withdrawn, or the version out
        // of its range)
        let resolution =
            if slot != Slot::Security.as_str() && offers.iter().any(|o| o.slot.as_str() == slot) {
                "superseded"
            } else {
                "gone"
            };
        tx.execute(
            "UPDATE findings SET resolved_at = ?2, resolution = ?3 WHERE id = ?1",
            params![finding, now, resolution],
        )?;
    }
    for offer in offers {
        let detail = serde_json::to_string(&offer.detail).unwrap_or_else(|_| "{}".into());
        let updated = tx.execute(
            "UPDATE findings SET last_seen = ?4, change = ?5, digest = ?6, detail = ?7
             WHERE component_id = ?1 AND slot = ?2 AND target = ?3 AND resolved_at IS NULL",
            params![
                id,
                offer.slot.as_str(),
                offer.target,
                now,
                offer.change.as_str(),
                offer.digest,
                detail
            ],
        )?;
        if updated == 0 {
            tx.execute(
                "INSERT INTO findings (component_id, slot, target, change, digest, detail,
                                       first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                params![
                    id,
                    offer.slot.as_str(),
                    offer.target,
                    offer.change.as_str(),
                    offer.digest,
                    detail,
                    now
                ],
            )?;
        }
    }
    Ok(())
}

fn migrate(conn: &mut Connection) -> Result<()> {
    let kept: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master
                       WHERE type = 'table' AND name = 'schema_migrations')",
        [],
        |r| r.get(0),
    )?;
    let done: Vec<i64> = if kept {
        let mut stmt = conn.prepare("SELECT version FROM schema_migrations")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    } else {
        Vec::new()
    };
    let known = MIGRATIONS.last().map_or(0, |(v, _)| *v);
    if let Some(newest) = done.iter().max().filter(|n| **n > known) {
        return Err(StoreError(format!(
            "the database is from a newer version (migration {newest}, this one knows up to \
             {known}): run the newer version, or restore a backup from before it"
        )));
    }
    for (version, sql) in MIGRATIONS {
        if done.contains(version) {
            continue;
        }
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_MIGRATIONS)?;
        tx.execute_batch(sql)
            .map_err(|e| StoreError(format!("applying migration {version}: {e}")))?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at)
             VALUES (?1, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
            [version],
        )?;
        tx.commit()?;
    }
    Ok(())
}
