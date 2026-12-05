//! Every text the bot sends. Values from outside (tags, names, reasons, URLs) only ever go in
//! as text through `format::Text`, never as markup.

use chrono::{DateTime, Utc};
use mxbot_common::{
    clock::Zone,
    format::{Message, Text},
};
use updates_engine::{
    advisories::{Assessed, Found},
    check::{ComponentReport, Snapshot, Status},
    clock::Timestamp,
    store::{AdvisoryState, Decided, Finding, Slot},
    versions::Change,
};

use crate::{
    sent::Told,
    view::{self, Board, Line, Section},
};

/// Lines a report shows at most (section titles and items); the rest is "and n more".
pub const MAX_LINES: usize = 25;

/// Which report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heading {
    First,
    Weekly,
    Reminder,
    /// `!updates`: everything, nothing cut.
    Now,
}

const SECTIONS: [(Section, &str); 4] = [
    (Section::Security, "Security"),
    (Section::NextRun, "With the next update run"),
    (Section::Decision, "Needs a decision"),
    (Section::ByHand, "By hand"),
];

pub fn report(board: &Board, heading: Heading) -> Message {
    Message::markdown(report_text(board, heading))
}

fn report_text(board: &Board, heading: Heading) -> Text {
    let open = board.lines.len();
    let new = board.new_lines();
    let mut text = Text::new().markup("**Software updates**");
    text = match heading {
        Heading::First => text.markup(" · first inventory"),
        Heading::Reminder => text.markup(" · reminder"),
        Heading::Weekly | Heading::Now => text,
    };
    text = if open == 0 {
        text.markup(" · nothing open")
    } else if new > 0 && heading != Heading::First {
        text.push(format!(" · {new} new, {open} open"))
    } else {
        text.push(format!(" · {open} open"))
    };
    let shown = shares(board, heading);
    let mut cut = 0;
    for ((section, title), show) in SECTIONS.into_iter().zip(shown) {
        let lines = board.in_section(section);
        if lines.is_empty() {
            continue;
        }
        text = text
            .markup("\n\n")
            .bold(title)
            .push(format!(" ({})", lines.len()));
        cut += lines.len() - show;
        for line in lines.into_iter().take(show) {
            text = item(text.markup("\n- "), line, heading != Heading::First);
        }
    }
    let branch = board.in_section(Section::Branch);
    if !branch.is_empty() {
        text = text.markup("\n\n").push("Behind their branch: ");
        for (n, line) in branch.iter().enumerate() {
            if n > 0 {
                text = text.push(", ");
            }
            text = text.push(format!(
                "{} {}",
                line.name,
                commits(line.commits, line.diverged)
            ));
        }
    }
    if cut > 0 {
        text = text
            .markup("\n\n")
            .push(format!("and {cut} more: "))
            .markup("`!updates`");
    }
    let mut footer = Vec::new();
    if board.unchecked > 0 {
        footer.push((
            format!("{} could not be checked · ", board.unchecked),
            "`!updates status`",
        ));
    }
    if board.hidden > 0 {
        footer.push((
            format!("{} snoozed or ignored · ", board.hidden),
            "`!updates ignored`",
        ));
    }
    // possible advisories are counted, never listed in a report (U4b); a weekly report
    // counts the new ones only, the first inventory and `!updates` all (U4c: "41 possible
    // advisories" in every report was noise)
    let possible = match heading {
        Heading::Weekly | Heading::Reminder if board.possible_new > 0 => Some(format!(
            "{} new possible {} · ",
            board.possible_new,
            advisories(board.possible_new)
        )),
        Heading::Weekly | Heading::Reminder => None,
        Heading::Now if board.possible_new > 0 => Some(format!(
            "{} possible {}, {} new · ",
            board.possible,
            advisories(board.possible),
            board.possible_new
        )),
        Heading::First | Heading::Now if board.possible > 0 => Some(format!(
            "{} possible {} · ",
            board.possible,
            advisories(board.possible)
        )),
        Heading::First | Heading::Now => None,
    };
    if let Some(words) = possible {
        footer.push((words, "`!updates security`"));
    }
    if board.advisories_unread > 0 {
        footer.push((
            format!(
                "advisories of {} not read · ",
                plural(board.advisories_unread, "component")
            ),
            "`!updates status`",
        ));
    }
    for (n, (words, command)) in footer.into_iter().enumerate() {
        text = text.markup(if n == 0 { "\n\n" } else { "  \n" });
        text = text.push(words).markup(command);
    }
    text
}

/// How many lines of each section a report shows: every security line, then at least a few
/// of each other section, then more in order, within [`MAX_LINES`] (titles count).
fn shares(board: &Board, heading: Heading) -> [usize; SECTIONS.len()] {
    let sizes = SECTIONS.map(|(section, _)| board.in_section(section).len());
    if heading == Heading::Now {
        return sizes;
    }
    let titles = sizes.iter().filter(|n| **n > 0).count();
    let mut shown = sizes.map(|n| n.min(3));
    shown[0] = sizes[0];
    let mut left = MAX_LINES.saturating_sub(titles + shown.iter().sum::<usize>());
    for n in 1..SECTIONS.len() {
        let more = (sizes[n] - shown[n]).min(left);
        shown[n] += more;
        left -= more;
    }
    shown
}

/// `advisory`, `advisories`.
fn advisories(n: usize) -> &'static str {
    if n == 1 {
        "advisory"
    } else {
        "advisories"
    }
}

/// `1 component`, `2 components`.
fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

fn commits(commits: Option<u64>, diverged: bool) -> String {
    let mut text = match commits {
        Some(1) => "1 commit".to_owned(),
        Some(n) => format!("{n} commits"),
        None => "behind".to_owned(),
    };
    if diverged {
        text.push_str(", diverged");
    }
    text
}

/// One release line: `name installed → target · what · [link] · ×n · new`; a device's flag:
/// `name installed ×n · firmware update available · new`.
fn item(mut text: Text, line: &Line, mark_new: bool) -> Text {
    text = text.push(format!("{} {}", line.name, line.installed));
    if line.change == Change::Flag && line.slot != Slot::Security {
        if line.components.len() > 1 {
            text = text.push(format!(" ×{}", line.components.len()));
        }
        text = text.push(" · firmware update available");
        if mark_new && line.new {
            text = text.push(" · new");
        }
        return text;
    }
    match line.slot {
        Slot::Rebuild => text = text.push(" · rebuilt"),
        Slot::Security => {
            let (id, advisory) = line.advisory.as_ref().expect("a security line");
            match (&advisory.installable, &advisory.fixed) {
                (Some(tag), _) => text = text.push(format!(" → {tag}")),
                (None, Some(fixed)) => {
                    text = text.push(format!(" · fixed in {fixed}, no image yet"));
                }
                (None, None) => text = text.push(" · no fix yet"),
            }
            text = text.push(format!(" · {id}, {}", advisory.severity.as_str()));
        }
        _ => text = text.push(format!(" → {}", line.target)),
    }
    if line.security_fixes && line.slot != Slot::Security {
        text = text.push(" · security fixes");
    }
    if matches!(line.slot, Slot::NextSeries | Slot::Upgrade) {
        text = text.push(if line.change == Change::Major {
            " · major"
        } else {
            " · new series"
        });
        if let Some(newest) = &line.newest {
            text = text.push(format!(", newest {newest}"));
        }
    }
    if let Some(url) = &line.link {
        let label = if line.slot == Slot::Security {
            "advisory"
        } else {
            "notes"
        };
        text = text.push(" · ").link(label, url);
    }
    if line.components.len() > 1 {
        text = text.push(if line.stacks.len() > 1 {
            format!(" · {} stacks", line.stacks.len())
        } else {
            format!(" · ×{}", line.components.len())
        });
    }
    if mark_new && line.new {
        text = text.push(" · new");
    }
    text
}

/// An urgent message: the security fixes ready to install that no message told yet.
pub fn urgent(lines: &[&Line]) -> Message {
    let mut text = Text::new()
        .markup("**Security fix ready to install**")
        .push(if lines.len() > 1 {
            format!(" ({})", lines.len())
        } else {
            String::new()
        });
    for line in lines {
        text = item(text.markup("\n- "), line, false);
    }
    Message::markdown(text)
}

// ── answers ────────────────────────────────────────────────────────────────────────────

pub struct Times(pub Zone);

impl Times {
    pub fn at(&self, t: Timestamp) -> String {
        self.local(t).format("%Y-%m-%d %H:%M").to_string()
    }

    pub fn day(&self, t: Timestamp) -> String {
        self.local(t).format("%Y-%m-%d").to_string()
    }

    fn local(&self, t: Timestamp) -> chrono::NaiveDateTime {
        self.0
            .local(DateTime::<Utc>::from_timestamp(t, 0).unwrap_or_default())
    }
}

/// `!updates <name>` for one component.
pub fn component(
    snapshot: &Snapshot,
    c: &ComponentReport,
    told: &Told,
    times: &Times,
    now: Timestamp,
) -> Message {
    let mut text = Text::new()
        .bold(view::display_name(c))
        .push(format!(" · {}", c.id));
    text = text
        .markup("  \n")
        .push(format!("Installed {}", view::clip(&c.installed)));
    if let Some(digest) = &c.digest {
        text = text.push(format!(" ({})", view::short_digest(digest)));
    }
    if c.stateful {
        text = text.push(" · migrates its data on start");
    }
    let mut findings: Vec<_> = c.findings.iter().collect();
    findings.sort_by_key(|f| (f.slot, f.id));
    for f in findings {
        text = text.markup("  \n");
        let hidden = snapshot.decisions.iter().any(|d| d.hides(f, now));
        text = match f.slot {
            Slot::Rebuild => text.push("Rebuilt under the same tag"),
            Slot::Update if f.change == Change::Flag => {
                text.push("Firmware update available (the device names no version)")
            }
            Slot::Update => text.push(format!("Update {}", view::clip(&f.target))),
            Slot::NextSeries => text.push(format!("Upgrade, next step {}", view::clip(&f.target))),
            Slot::Upgrade => text.push(format!("Upgrade, newest {}", view::clip(&f.target))),
            Slot::Commits => text.push(format!(
                "{} on {}",
                commits(f.detail.commits, f.detail.diverged),
                f.target
            )),
            Slot::Security => {
                let advisory = f.detail.advisory.as_ref();
                let mut words = format!(
                    "Security {}, {}",
                    f.target,
                    advisory.map_or("unknown", |a| a.severity.as_str())
                );
                match advisory.map(|a| (&a.installable, &a.fixed)) {
                    Some((Some(tag), _)) => words.push_str(&format!(", fixed in {tag}")),
                    Some((None, Some(fixed))) => {
                        words.push_str(&format!(", fixed in {fixed} (no image yet)"));
                    }
                    _ => words.push_str(", no fix yet"),
                }
                text.push(words)
            }
        };
        if matches!(f.slot, Slot::NextSeries | Slot::Upgrade) && f.change == Change::Major {
            text = text.push(" (major)");
        }
        if f.detail.security_fixes && f.slot != Slot::Security {
            text = text.push(" · security fixes");
        }
        text = text.push(format!(" · seen since {}", times.day(f.first_seen)));
        let link = match &f.detail.advisory {
            Some(a) => a.url.clone(),
            None => f.detail.notes.clone(),
        };
        if let Some(url) = link.filter(|u| view::is_link(u)) {
            let label = match f.slot {
                Slot::Security => "advisory",
                Slot::Commits => "compare",
                _ => "notes",
            };
            text = text.push(" · ").link(label, url);
        }
        if hidden {
            text = text.push(" · hidden");
        } else if !told.has(f) {
            text = text.push(" · new");
        }
    }
    for pending in &c.pending {
        text = text.markup("  \n").push(format!(
            "Waiting: {}, {}",
            view::clip(&pending.target),
            pending.reason
        ));
    }
    text = text.markup("  \n").push(match &c.status {
        Status::Current => "Up to date".to_owned(),
        Status::Behind => match c.checked_at {
            Some(at) => format!("Checked {}", times.at(at)),
            None => "Checked".to_owned(),
        },
        Status::Unknown { reason } => format!("Cannot be checked: {reason}"),
        Status::Unavailable { host, reason } => format!("{host} did not answer: {reason}"),
        Status::NotChecked { reason } | Status::NoSource { reason } => {
            format!("Not checked: {reason}")
        }
    });
    if c.status == Status::Current {
        if let Some(at) = c.checked_at {
            text = text.push(format!(", checked {}", times.at(at)));
        }
    }
    if let Some(source) = c.source.as_ref().filter(|s| view::is_link(s)) {
        text = text.push(" · ").link("source", source);
    }
    if let Some(stale) = &c.stale {
        text = text
            .markup("  \n")
            .push(format!("Inventory stale: {stale}"));
    }
    if let Some(notes) = &c.notes {
        text = text.markup("  \n").push(format!("Rule: {notes}"));
    }
    for decision in view::decisions_of(snapshot, &c.id) {
        text = text
            .markup("  \n")
            .push(decided(&decision.what, times, Some(c)));
    }
    Message::markdown(text).notice()
}

/// A decision for people. `c`: its component, when it is known.
fn decided(what: &Decided, times: &Times, c: Option<&ComponentReport>) -> String {
    match what {
        Decided::Snooze { until } => format!("Snoozed until {}", times.at(*until)),
        // a device's flag names no version: it is ignored at the version the device reports
        // (the flag's target), and holds until the device reports another
        Decided::Ignore { version: Some(v) }
            if c.is_some_and(|c| c.kind == "observed" && c.installed == *v) =>
        {
            format!("Ignored: the firmware update offered at {v}")
        }
        Decided::Ignore { version: Some(v) } => format!("Ignored: {v}"),
        Decided::Ignore { version: None } => "Ignored completely".to_owned(),
        Decided::Acknowledge { .. } => "Security finding seen (🔕)".to_owned(),
        Decided::IgnoreAdvisory { advisory } => format!("Ignored: possible advisory {advisory}"),
    }
}

/// A name that means several components: they are listed.
pub fn several(name: &str, found: &[&ComponentReport], why: Option<&str>) -> Message {
    let mut text = Text::new().push(format!("{name:?} means {} components", found.len()));
    if let Some(why) = why {
        text = text.push(format!(": {why}"));
    }
    text = text.push(":");
    for c in found.iter().take(30) {
        text = text.markup("\n- ").push(format!(
            "{} · {} {}",
            c.id,
            view::display_name(c),
            view::clip(&c.installed)
        ));
        if !c.findings.is_empty() {
            text = text.push(format!(" · {} open", c.findings.len()));
        }
    }
    if found.len() > 30 {
        text = text
            .markup("\n")
            .push(format!("and {} more", found.len() - 30));
    }
    Message::markdown(text).notice()
}

pub fn unknown_name(name: &str) -> Message {
    Message::markdown(
        Text::new()
            .push(format!("Nothing is called {name:?}. "))
            .markup("`!updates`")
            .push(" lists what is open; a name is a key (stack/name), an image or a stack."),
    )
    .notice()
}

/// What `!updates status` says.
pub struct StatusInput<'a> {
    pub snapshot: &'a Snapshot,
    pub next_round: Timestamp,
    pub times: &'a Times,
}

pub fn status(input: &StatusInput<'_>) -> Message {
    let StatusInput {
        snapshot,
        next_round,
        times,
    } = input;
    let mut text = Text::new().markup("**Status**");
    text = text.markup("  \n");
    text = match snapshot.last_round {
        Some(round) => {
            let mut words = format!("Last round {}", times.at(round.started_at));
            if round.interrupted {
                words.push_str(" (stopped before the end)");
            } else if round.partial {
                words.push_str(" (some components)");
            } else if round.finished_at.is_none() {
                words.push_str(" (running)");
            }
            if let (Some(complete), true) =
                (snapshot.last_complete, round.partial || round.interrupted)
            {
                words.push_str(&format!(
                    ", last complete {}",
                    times.at(complete.started_at)
                ));
            }
            text.push(words)
        }
        None => text.push("No round yet"),
    };
    text = text.push(format!(" · next about {}", times.at(*next_round)));
    let mut counts = Vec::new();
    // stacks that are not deployed have a line of their own below
    for state in view::STATES.iter().filter(|s| **s != "absent") {
        let n = snapshot
            .components
            .iter()
            .filter(|c| view::state(c) == *state)
            .count();
        if n > 0 {
            let label = match *state {
                "not_checked" => "not checked",
                other => other,
            };
            counts.push(format!("{n} {label}"));
        }
    }
    text = text.markup("  \n").push(format!(
        "{} components: {}",
        snapshot.components.len(),
        if counts.is_empty() {
            "none".to_owned()
        } else {
            counts.join(", ")
        }
    ));
    if !snapshot.sources.is_empty() {
        text = text.markup("\n\n").bold("Sources");
        for source in &snapshot.sources {
            let mut words = source.host.clone();
            match (source.failing_since, &source.reason) {
                (Some(since), reason) => {
                    words.push_str(&format!(" not answering since {}", times.at(since)));
                    if let Some(reason) = reason {
                        words.push_str(&format!(": {reason}"));
                    }
                }
                (None, _) => words.push_str(" ok"),
            }
            if let Some(left) = source.remaining {
                words.push_str(&format!(" · {left} requests left"));
                if let Some(reset) = source.reset_at {
                    words.push_str(&format!(" until {}", times.at(reset)));
                }
            }
            text = text.markup("\n- ").push(words);
        }
    }
    let unchecked: Vec<_> = snapshot
        .components
        .iter()
        .filter(|c| view::is_unchecked(c))
        .collect();
    if !unchecked.is_empty() {
        text = text
            .markup("\n\n")
            .bold("Could not be checked")
            .push(format!(" ({})", unchecked.len()));
        for c in unchecked {
            let why = match &c.status {
                Status::Unknown { reason } | Status::NotChecked { reason } => reason.clone(),
                Status::Unavailable { host, reason } => format!("{host}: {reason}"),
                _ => String::new(),
            };
            text = text.markup("\n- ").push(format!("{}: {why}", c.id));
        }
    }
    // no source for the newest version, by design: one line per reason
    let mut no_source: Vec<(&str, Vec<&str>)> = Vec::new();
    for c in &snapshot.components {
        if let Status::NoSource { reason } = &c.status {
            match no_source.iter_mut().find(|(r, _)| r == reason) {
                Some((_, ids)) => ids.push(&c.id),
                None => no_source.push((reason, vec![&c.id])),
            }
        }
    }
    if !no_source.is_empty() {
        let n: usize = no_source.iter().map(|(_, ids)| ids.len()).sum();
        text = text
            .markup("\n\n")
            .bold("Not checked")
            .push(format!(" ({n})"));
        for (reason, ids) in no_source {
            let mut words = ids.iter().take(10).copied().collect::<Vec<_>>().join(", ");
            if ids.len() > 10 {
                words.push_str(&format!(" and {} more", ids.len() - 10));
            }
            text = text.markup("\n- ").push(format!("{words}: {reason}"));
        }
    }
    text = advisories_status(text, snapshot, times);
    let stale: Vec<_> = snapshot
        .stacks
        .iter()
        .filter(|s| s.stale.is_some())
        .collect();
    if !stale.is_empty() {
        text = text.markup("\n\n").bold("Inventory stale");
        for stack in stale {
            let (since, reason) = stack.stale.as_ref().expect("filtered");
            text = text.markup("\n- ").push(format!(
                "{} since {}: {reason}",
                stack.stack,
                times.at(*since)
            ));
        }
    }
    let absent: Vec<_> = snapshot
        .stacks
        .iter()
        .filter_map(|s| s.absent_since.map(|since| (s, since)))
        .collect();
    if !absent.is_empty() {
        text = text.markup("\n\n").push("Not deployed (kept 30 days): ");
        let names: Vec<String> = absent
            .iter()
            .map(|(s, since)| format!("{} since {}", s.stack, times.day(*since)))
            .collect();
        text = text.push(names.join(", "));
    }
    if !snapshot.away.is_empty() {
        text = text
            .markup(if absent.is_empty() { "\n\n" } else { "  \n" })
            .push("Away (kept 30 days): ");
        let mut names: Vec<String> = snapshot
            .away
            .iter()
            .take(10)
            .map(|(id, since)| format!("{id} since {}", times.day(*since)))
            .collect();
        if snapshot.away.len() > 10 {
            names.push(format!("and {} more", snapshot.away.len() - 10));
        }
        text = text.push(names.join(", "));
    }
    let (mut snoozed, mut ignored, mut seen) = (0, 0, 0);
    for d in &snapshot.decisions {
        match d.what {
            Decided::Snooze { .. } => snoozed += 1,
            Decided::Ignore { .. } | Decided::IgnoreAdvisory { .. } => ignored += 1,
            Decided::Acknowledge { .. } => seen += 1,
        }
    }
    if snoozed + ignored + seen > 0 {
        text = text
            .markup("\n\n")
            .push(format!(
                "{snoozed} snoozed, {ignored} ignored, {seen} seen · "
            ))
            .markup("`!updates ignored`");
    }
    Message::markdown(text).notice()
}

/// `!updates ignored`
pub fn ignored(snapshot: &Snapshot, times: &Times) -> Message {
    if snapshot.decisions.is_empty() {
        return Message::markdown(Text::new().push("Nothing is snoozed or ignored.")).notice();
    }
    let mut text = Text::new().markup("**Snoozed and ignored**");
    for d in &snapshot.decisions {
        let what = decided(
            &d.what,
            times,
            snapshot.components.iter().find(|c| c.id == d.component_id),
        );
        // the sentence's first letter only: an advisory's id or a tag keeps its case
        let mut chars = what.chars();
        let what: String = chars
            .next()
            .map(|c| c.to_lowercase().chain(chars).collect())
            .unwrap_or_default();
        let mut words = format!("{} · {what}", d.component_id);
        if let Decided::Acknowledge { finding } = d.what {
            if let Some(f) = snapshot
                .components
                .iter()
                .flat_map(|c| &c.findings)
                .find(|f| f.id == finding)
            {
                words = format!("{} · {} seen (🔕)", d.component_id, f.target);
            }
        }
        words.push_str(&format!(" · by {} on {}", d.made_by, times.day(d.made_at)));
        text = text.markup("\n- ").push(words);
    }
    Message::markdown(text).notice()
}

/// The status's advisories: how many repositories, when read, and what could not be read:
/// "not read" is said, never taken for "none" (U4b).
fn advisories_status(mut text: Text, snapshot: &Snapshot, times: &Times) -> Text {
    let states: Vec<(&ComponentReport, &AdvisoryState)> = snapshot
        .components
        .iter()
        .filter_map(|c| c.advisories.as_ref().map(|a| (c, a)))
        .collect();
    if states.is_empty() {
        return text;
    }
    let mut repositories: Vec<&str> = states
        .iter()
        .filter_map(|(_, a)| a.repository.as_deref())
        .collect();
    repositories.sort_unstable();
    repositories.dedup();
    let oldest = states.iter().filter_map(|(_, a)| a.read_at).min();
    let mut words = format!(
        "{} of {}",
        plural(states.len(), "component"),
        plural(repositories.len(), "repository").replace("repositorys", "repositories")
    );
    if let Some(oldest) = oldest {
        words.push_str(&format!(", oldest list read {}", times.at(oldest)));
    }
    text = text
        .markup("\n\n")
        .bold("Advisories")
        .markup("  \n")
        .push(words);
    // not read: one line per reason
    let mut unread: Vec<(&str, Vec<&str>, Timestamp)> = Vec::new();
    for (c, a) in &states {
        if let (Some(reason), Some(since)) = (&a.failure, a.failing_since) {
            match unread.iter_mut().find(|(r, _, _)| r == reason) {
                Some((_, ids, first)) => {
                    ids.push(&c.id);
                    *first = (*first).min(since);
                }
                None => unread.push((reason, vec![&c.id], since)),
            }
        }
    }
    for (reason, ids, since) in unread {
        let mut names = ids.iter().take(10).copied().collect::<Vec<_>>().join(", ");
        if ids.len() > 10 {
            names.push_str(&format!(" and {} more", ids.len() - 10));
        }
        text = text.markup("\n- ").push(format!(
            "not read since {}: {names}: {reason}",
            times.at(since)
        ));
    }
    text
}

/// `!updates security`: every security finding, and every advisory that only might concern
/// a component, with why it is not confirmed; those no report counted yet first and marked
/// new, those ticked off counted at the end (U4c). Components ignored completely are left out.
pub fn security(snapshot: &Snapshot, told: &Told, times: &Times) -> Message {
    let shown: Vec<&ComponentReport> = snapshot
        .components
        .iter()
        .filter(|c| !view::ignored_completely(snapshot, &c.id))
        .collect();
    let confirmed: Vec<(&ComponentReport, &Finding)> = shown
        .iter()
        .flat_map(|c| {
            c.findings
                .iter()
                .filter(|f| f.slot == Slot::Security)
                .map(move |f| (*c, f))
        })
        .collect();
    let mut possible: Vec<(&ComponentReport, &Assessed, bool)> = view::possible(snapshot)
        .into_iter()
        .map(|(c, p)| (c, p, !told.has_possible(&c.id, &p.ghsa_id)))
        .collect();
    possible.sort_by_key(|(_, _, new)| !new);
    let mut text = Text::new().markup("**Security advisories**");
    if confirmed.is_empty() && possible.is_empty() {
        text = text.push(" · none open");
    } else {
        text = text.push(format!(
            " · {} confirmed, {} possible",
            confirmed.len(),
            possible.len()
        ));
    }
    if !confirmed.is_empty() {
        text = text.markup("\n\n").bold("Confirmed");
        for (c, f) in &confirmed {
            text = text.markup("\n- ").push(format!(
                "{} {} · {}",
                c.id,
                view::clip(&c.installed),
                f.target
            ));
            if let Some(a) = &f.detail.advisory {
                text = text.push(format!(", {}", a.severity.as_str()));
                text = text.push(match (&a.installable, &a.fixed) {
                    (Some(tag), _) => format!(" · fixed in {}", view::clip(tag)),
                    (None, Some(fixed)) => format!(" · fixed in {fixed}, no image yet"),
                    (None, None) => " · no fix yet".to_owned(),
                });
                if let Some(url) = a.url.as_ref().filter(|u| view::is_link(u)) {
                    text = text.push(" · ").link("advisory", url);
                }
            }
        }
    }
    const MAX_POSSIBLE: usize = 40;
    if !possible.is_empty() {
        text = text
            .markup("\n\n")
            .bold("Possible")
            .push(" (not confirmed: no message is sent for these)");
        for (c, p, new) in possible.iter().take(MAX_POSSIBLE) {
            text = text.markup("\n- ").push(format!(
                "{} {} · {}, {} · {}",
                c.id,
                view::clip(&c.installed),
                p.ghsa_id,
                p.severity.as_str(),
                match &p.found {
                    Found::Possible { reason } => view::clip(reason),
                    Found::Confirmed { .. } | Found::Inexact => String::new(),
                }
            ));
            if let Some(url) = p.url.as_ref().filter(|u| view::is_link(u)) {
                text = text.push(" · ").link("advisory", url);
            }
            if *new {
                text = text.push(" · new");
            }
        }
        if possible.len() > MAX_POSSIBLE {
            text = text
                .markup("\n\n")
                .push(format!("and {} more", possible.len() - MAX_POSSIBLE));
        }
    }
    let notes: Vec<String> = shown
        .iter()
        .filter_map(|c| {
            let a = c.advisories.as_ref()?;
            match (&a.failure, &a.uncompared) {
                (Some(reason), _) => Some(format!(
                    "{}: not read since {}: {reason}",
                    c.id,
                    a.failing_since.map_or_else(String::new, |t| times.at(t))
                )),
                (None, Some(why)) => Some(format!("{}: {why}", c.id)),
                (None, None) => None,
            }
        })
        .collect();
    if !notes.is_empty() {
        text = text.markup("\n\n").bold("Not read or not compared");
        for note in notes {
            text = text.markup("\n- ").push(note);
        }
    }
    let ticked = view::possible_ticked_off(snapshot);
    if ticked > 0 {
        text = text
            .markup("\n\n")
            .push(format!(
                "{ticked} possible {} ignored · ",
                advisories(ticked)
            ))
            .markup("`!updates ignored`");
    }
    Message::markdown(text).notice()
}

// ── short answers ─────────────────────────────────────────────────────────────────────

pub fn note(words: impl Into<String>) -> Message {
    Message::markdown(Text::new().push(words)).notice()
}

pub fn help(commands: &str) -> Message {
    // the table's own help, generated: the bot's text, no value from outside
    Message::plain(commands).notice()
}

pub fn snoozed(names: &[&ComponentReport], until: Timestamp, times: &Times) -> Message {
    note(format!(
        "Snoozed until {}: {}. An urgent security fix still breaks through.",
        times.at(until),
        ids(names)
    ))
}

pub fn ignoring(names: &[&ComponentReport], what: &[Option<String>]) -> Message {
    let what: Vec<String> = what
        .iter()
        .map(|v| v.clone().unwrap_or_else(|| "everything".to_owned()))
        .collect();
    note(format!("Ignored for {}: {}.", ids(names), what.join(", ")))
}

/// `ignore <name> <GHSA-…>` for an advisory confirmed for the component.
pub fn advisory_confirmed(id: &str, names: &[&ComponentReport]) -> Message {
    note(format!(
        "{id} is confirmed for {}, not only possible: it stays in the reports. A 🔕 on its \
         message stops the reminders; ignore <name> all ignores the component.",
        ids(names)
    ))
}

/// `ignore <name> <GHSA-…>`: ticked off, or not on the list.
pub fn advisory_ignored(
    id: &str,
    names: &[&ComponentReport],
    ignored: &[&ComponentReport],
) -> Message {
    note(if ignored.is_empty() {
        format!(
            "{id} is not among the possible advisories of {}: !updates security lists them.",
            ids(names)
        )
    } else {
        format!(
            "Ignored for {}: the possible advisory {id}. Confirmed, it is reported all the same; \
             resume lists it again.",
            ids(ignored)
        )
    })
}

pub fn resumed(names: &[&ComponentReport], lifted: usize) -> Message {
    note(match lifted {
        0 => format!(
            "Nothing was snoozed, ignored or muted (🔕) for {}.",
            ids(names)
        ),
        n => format!("Reported again: {} ({n} lifted).", ids(names)),
    })
}

fn ids(found: &[&ComponentReport]) -> String {
    let ids: Vec<&str> = found.iter().map(|c| c.id.as_str()).collect();
    ids.join(", ")
}

/// What a round asked from `!updates check` came to.
pub fn checked(
    took: i64,
    checked: usize,
    unchecked: usize,
    new: usize,
    ago: Option<i64>,
) -> Message {
    let mut words = match ago {
        Some(minutes) => format!("A round finished {minutes} min ago: "),
        None => format!("Round done in {took} s: "),
    };
    words.push_str(&format!("{checked} checked"));
    if unchecked > 0 {
        words.push_str(&format!(", {unchecked} could not be"));
    }
    words.push_str(&match new {
        0 => ", nothing new.".to_owned(),
        n => format!(", {n} not reported yet."),
    });
    note(words)
}
