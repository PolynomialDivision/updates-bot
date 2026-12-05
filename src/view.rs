//! What is open, as people read it: one line per release (the same pin across stacks, and
//! the images of one `group`, share a line), sorted by what to do about it.
//!
//! The sections follow the offer's slot, not Renovate's `change`: authentik 2026.8 →
//! 2026.11 is a "minor" change but an upgrade into a new series (U2's review).

use std::collections::{BTreeMap, BTreeSet};

use updates_engine::{
    advisories::Assessed,
    check::{ComponentReport, Snapshot, Status},
    clock::Timestamp,
    store::{Advisory, Decided, Decision, Finding, Slot},
    versions::Change,
};

use crate::sent::{Key, Told};

/// Where a line goes in the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Section {
    Security,
    /// What the next update run applies: a rebuild, a patch or minor in the series.
    NextRun,
    /// Upgrades: a new series.
    Decision,
    /// Devices and operating systems (contract 3): updated by hand, not by the update run.
    ByHand,
    /// Own builds behind their branch.
    Branch,
}

impl Section {
    pub fn of(slot: Slot) -> Section {
        match slot {
            Slot::Security => Section::Security,
            Slot::Rebuild | Slot::Update => Section::NextRun,
            Slot::NextSeries | Slot::Upgrade => Section::Decision,
            Slot::Commits => Section::Branch,
        }
    }
}

/// One release: what moves, from where to where, on how many components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub section: Section,
    pub name: String,
    pub installed: String,
    /// The tag to move to (the next step of a stepwise upgrade; a security fix's tag).
    pub target: String,
    pub slot: Slot,
    pub change: Change,
    /// A stepwise upgrade's newest series, besides the next step.
    pub newest: Option<String>,
    /// Release notes, compare view or advisory: https only.
    pub link: Option<String>,
    pub advisory: Option<(String, Advisory)>,
    pub commits: Option<u64>,
    pub diverged: bool,
    pub components: BTreeSet<String>,
    pub stacks: BTreeSet<String>,
    pub findings: Vec<Finding>,
    pub first_seen: Timestamp,
    /// Shown in no report before.
    pub new: bool,
    pub urgent: bool,
    /// The release notes have a security heading (a rule's `security_notes`): no advisory.
    pub security_fixes: bool,
}

/// What is open, for a report or `!updates`.
#[derive(Debug, Clone, Default)]
pub struct Board {
    pub lines: Vec<Line>,
    /// Components with a finding kept out by a decision.
    pub hidden: usize,
    /// Components that could not be checked (unknown, a source down, the round ended first;
    /// not those a rule turns off).
    pub unchecked: usize,
    /// Advisories that might concern a component, not confirmed (`!updates security`).
    pub possible: usize,
    /// Of those, the ones no report counted yet (U4c).
    pub possible_new: usize,
    /// Their keys, for the report that counts them.
    pub possible_keys: Vec<Key>,
    /// Components whose advisories could not be read last time.
    pub advisories_unread: usize,
}

impl Board {
    /// The board of `snapshot` at `now`: what its decisions do not hide, `told` the findings
    /// shown before.
    pub fn of(snapshot: &Snapshot, told: &Told, now: Timestamp) -> Board {
        let mut board = Board::default();
        let mut lines: BTreeMap<(Section, String, String, String, String), Line> = BTreeMap::new();
        for component in &snapshot.components {
            if is_unchecked(component) {
                board.unchecked += 1;
            }
            if !ignored_completely(snapshot, &component.id) {
                if let Some(state) = &component.advisories {
                    board.advisories_unread += usize::from(state.failure.is_some());
                }
            }
            let (mut shown, hidden): (Vec<&Finding>, Vec<&Finding>) = component
                .findings
                .iter()
                .partition(|f| !snapshot.decisions.iter().any(|d| d.hides(f, now)));
            // the next step before the newest: the newest joins the next step's line
            shown.sort_by_key(|f| (f.slot, f.id));
            if !hidden.is_empty() {
                board.hidden += 1;
            }
            let name = display_name(component);
            let newest = shown
                .iter()
                .find(|f| f.slot == Slot::Upgrade)
                .map(|f| f.target.clone());
            let has_next = shown.iter().any(|f| f.slot == Slot::NextSeries);
            for finding in shown {
                // a stepwise upgrade is one line: the next step, and the newest after it
                if finding.slot == Slot::Upgrade && has_next {
                    if let Some(line) = lines.values_mut().find(|l| {
                        l.components.contains(&component.id) && l.slot == Slot::NextSeries
                    }) {
                        line.findings.push((*finding).clone());
                        line.new |= !told.has(finding);
                        continue;
                    }
                }
                let line = Line::of(component, &name, finding, told);
                let newest = (finding.slot == Slot::NextSeries)
                    .then(|| newest.clone())
                    .flatten();
                let key = (
                    line.section,
                    name.clone(),
                    line.installed.clone(),
                    line.target.clone(),
                    match &line.advisory {
                        Some((id, _)) => id.clone(),
                        None => newest.clone().unwrap_or_default(),
                    },
                );
                let entry = lines.entry(key).or_insert_with(|| Line {
                    newest,
                    ..line.clone()
                });
                entry.components.insert(component.id.clone());
                entry.stacks.insert(component.stack.clone());
                if !entry.findings.iter().any(|f| f.id == finding.id) {
                    entry.findings.push((*finding).clone());
                }
                entry.new |= line.new;
                entry.urgent |= line.urgent;
                entry.security_fixes |= line.security_fixes;
                entry.first_seen = entry.first_seen.min(line.first_seen);
            }
        }
        for (component, assessed) in possible(snapshot) {
            board.possible += 1;
            board.possible_new += usize::from(!told.has_possible(&component.id, &assessed.ghsa_id));
            board
                .possible_keys
                .push(Key::possible(&component.id, &assessed.ghsa_id));
        }
        board.lines = one_line_per_release(lines.into_values().collect());
        board
            .lines
            .sort_by(|a, b| (a.section, !a.new, &a.name).cmp(&(b.section, !b.new, &b.name)));
        board
    }

    pub fn new_lines(&self) -> usize {
        self.lines.iter().filter(|l| l.new).count()
    }

    /// The findings the board shows, as a message keeps them.
    pub fn findings(&self) -> Vec<Key> {
        self.lines
            .iter()
            .flat_map(|l| l.findings.iter().map(Key::of))
            .collect()
    }

    /// What a report tells: its findings, and the possible advisories it counts.
    pub fn told(&self) -> Vec<Key> {
        let mut keys = self.findings();
        keys.extend(self.possible_keys.iter().cloned());
        keys
    }

    pub fn in_section(&self, section: Section) -> Vec<&Line> {
        self.lines.iter().filter(|l| l.section == section).collect()
    }
}

/// A security fix and the update to the same release are one line, under Security.
fn one_line_per_release(lines: Vec<Line>) -> Vec<Line> {
    let (mut security, rest): (Vec<Line>, Vec<Line>) = lines
        .into_iter()
        .partition(|l| l.section == Section::Security);
    let mut kept = Vec::new();
    for line in rest {
        let same = security.iter_mut().find(|s| {
            !s.target.is_empty()
                && s.name == line.name
                && s.installed == line.installed
                && s.target == line.target
                && s.components == line.components
        });
        match same {
            Some(fix) => {
                fix.findings.extend(line.findings);
                fix.new |= line.new;
                if fix.link.is_none() {
                    fix.link = line.link;
                }
            }
            None => kept.push(line),
        }
    }
    security.extend(kept);
    security
}

impl Line {
    fn of(component: &ComponentReport, name: &str, finding: &Finding, told: &Told) -> Line {
        let advisory = finding.detail.advisory.clone();
        let target = match (&advisory, finding.slot) {
            (Some(a), _) => a
                .installable
                .clone()
                .or_else(|| a.fixed.clone())
                .unwrap_or_default(),
            (None, Slot::Commits) => finding
                .detail
                .head
                .as_deref()
                .map(short_commit)
                .unwrap_or(&finding.target)
                .to_owned(),
            _ => finding.target.clone(),
        };
        let link = match &advisory {
            Some(a) => a.url.clone(),
            None => finding.detail.notes.clone(),
        }
        .filter(|url| is_link(url));
        // a device's security fix is still a security line
        let section = match Section::of(finding.slot) {
            Section::Security => Section::Security,
            _ if is_observed(component) => Section::ByHand,
            other => other,
        };
        Line {
            section,
            name: name.to_owned(),
            installed: clip(&component.installed),
            target: clip(&target),
            slot: finding.slot,
            change: finding.change,
            newest: None,
            link,
            advisory: advisory.map(|a| (finding.target.clone(), a)),
            commits: finding.detail.commits,
            diverged: finding.detail.diverged,
            components: BTreeSet::from([component.id.clone()]),
            stacks: BTreeSet::from([component.stack.clone()]),
            findings: vec![finding.clone()],
            first_seen: finding.first_seen,
            new: !told.has(finding),
            urgent: finding.is_urgent(),
            security_fixes: finding.detail.security_fixes,
        }
    }
}

/// Unknown, a source down, or not checked for a reason that is not a rule's (nor an
/// observed component's missing source: that is by design).
pub fn is_unchecked(component: &ComponentReport) -> bool {
    match &component.status {
        Status::Unknown { .. } | Status::Unavailable { .. } => true,
        Status::NotChecked { reason } => reason != "disabled by a rule",
        Status::Current | Status::Behind | Status::NoSource { .. } => false,
    }
}

/// `ignore <name> all`: nothing of the component is reported, its advisories neither.
pub fn ignored_completely(snapshot: &Snapshot, id: &str) -> bool {
    snapshot
        .decisions
        .iter()
        .any(|d| d.component_id == id && matches!(d.what, Decided::Ignore { version: None }))
}

/// The possible advisories the lists show and count: not those of a component ignored
/// completely, nor those ticked off one by one (`ignore <name> <GHSA-…>`, U4c).
pub fn possible(snapshot: &Snapshot) -> Vec<(&ComponentReport, &Assessed)> {
    snapshot
        .components
        .iter()
        .filter(|c| !ignored_completely(snapshot, &c.id))
        .flat_map(|c| {
            c.advisories
                .iter()
                .flat_map(|a| &a.possible)
                .filter(|p| !ticked_off(snapshot, &c.id, &p.ghsa_id))
                .map(move |p| (c, p))
        })
        .collect()
}

/// How many possible advisories are ticked off: on a list, but left out.
pub fn possible_ticked_off(snapshot: &Snapshot) -> usize {
    snapshot
        .components
        .iter()
        .filter(|c| !ignored_completely(snapshot, &c.id))
        .flat_map(|c| {
            c.advisories
                .iter()
                .flat_map(|a| &a.possible)
                .filter(|p| ticked_off(snapshot, &c.id, &p.ghsa_id))
        })
        .count()
}

/// Whether the possible advisory `ghsa` of a component is ticked off.
fn ticked_off(snapshot: &Snapshot, id: &str, ghsa: &str) -> bool {
    snapshot.decisions.iter().any(|d| {
        d.component_id == id
            && matches!(&d.what, Decided::IgnoreAdvisory { advisory } if advisory == ghsa)
    })
}

/// A device or operating system (contract 3).
pub fn is_observed(component: &ComponentReport) -> bool {
    component.kind == "observed"
}

/// Image paths whose last part says nothing on its own (`goauthentik/server`): the
/// component's own name is used instead.
const GENERIC: &[&str] = &[
    "server", "web", "app", "api", "core", "backend", "frontend", "base", "image", "main",
];

/// How people call a component: its rule's group, else the last part of its image or
/// repository name, else (a generic name) its key within the stack.
pub fn display_name(component: &ComponentReport) -> String {
    if let Some(group) = &component.group {
        return clip(group);
    }
    // a device's name is written for people already ("UniFi U6 Lite")
    if is_observed(component) {
        return clip(&component.name);
    }
    let last = component
        .name
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(&component.name);
    if GENERIC.contains(&last) || last.is_empty() {
        let own = component.id.rsplit('/').next().unwrap_or(&component.id);
        return clip(own);
    }
    clip(last)
}

/// The most characters of a value from outside in a line.
pub const MAX_VALUE: usize = 64;

/// `text` cut to [`MAX_VALUE`] characters, `…` where it was cut.
pub fn clip(text: &str) -> String {
    if text.chars().count() <= MAX_VALUE {
        return text.to_owned();
    }
    let mut cut: String = text.chars().take(MAX_VALUE - 1).collect();
    cut.push('…');
    cut
}

/// A link that may go into a message: https, nothing that would break out of it.
pub fn is_link(url: &str) -> bool {
    url.starts_with("https://")
        && url.len() <= 500
        && !url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>\"'`()[]".contains(c))
}

pub fn short_commit(commit: &str) -> &str {
    if commit.len() > 12 && commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        &commit[..12]
    } else {
        commit
    }
}

/// A digest shortened for people: `sha256:0123456789ab`.
pub fn short_digest(digest: &str) -> &str {
    match digest.split_once(':') {
        Some((algorithm, hex)) if hex.len() > 12 => &digest[..algorithm.len() + 1 + 12],
        _ => digest,
    }
}

/// The components a name means: the key (`stack/name`), else everything the name, image or
/// group says, else the stack's.
pub fn find<'a>(components: &'a [ComponentReport], name: &str) -> Vec<&'a ComponentReport> {
    let name = name.trim();
    let same = |a: &str| a.eq_ignore_ascii_case(name);
    let by_key: Vec<_> = components.iter().filter(|c| same(&c.id)).collect();
    if !by_key.is_empty() {
        return by_key;
    }
    let by_name: Vec<_> = components
        .iter()
        .filter(|c| {
            same(&display_name(c))
                || same(&c.name)
                || c.name.rsplit('/').next().is_some_and(same)
                || c.group.as_deref().is_some_and(same)
        })
        .collect();
    if !by_name.is_empty() {
        return by_name;
    }
    components.iter().filter(|c| same(&c.stack)).collect()
}

/// Whether one decision may cover all of `found`: the same release line (one display name
/// and pin), as a report shows it.
pub fn one_release(found: &[&ComponentReport]) -> bool {
    let names: BTreeSet<(String, &str)> = found
        .iter()
        .map(|c| (display_name(c), c.installed.as_str()))
        .collect();
    names.len() == 1
}

/// A component's state for the status counts and the metrics.
pub fn state(component: &ComponentReport) -> &'static str {
    match &component.status {
        Status::Unknown { .. } => "unknown",
        Status::Unavailable { .. } => "unavailable",
        Status::NotChecked { .. } | Status::NoSource { .. } => "not_checked",
        Status::Current | Status::Behind => {
            let slots: Vec<Slot> = component.findings.iter().map(|f| f.slot).collect();
            if slots.contains(&Slot::Security) {
                "security"
            } else if slots
                .iter()
                .any(|s| matches!(s, Slot::Upgrade | Slot::NextSeries))
            {
                "upgrade"
            } else if slots.is_empty() {
                "current"
            } else {
                "update"
            }
        }
    }
}

/// The states in the order they are listed.
pub const STATES: &[&str] = &[
    "current",
    "update",
    "upgrade",
    "security",
    "unknown",
    "unavailable",
    "not_checked",
    "absent",
];

/// The decisions about `component`.
pub fn decisions_of<'a>(snapshot: &'a Snapshot, component: &str) -> Vec<&'a Decision> {
    snapshot
        .decisions
        .iter()
        .filter(|d| d.component_id == component)
        .collect()
}
