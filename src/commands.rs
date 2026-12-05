//! `!updates`: reading for the room's members, changing for admins. The help is made from
//! the table.

use std::sync::Arc;

use anyhow::Result;
use mxbot_common::{
    command::{Commands, Spec},
    dispatch::Call,
    format::Message,
};
use tokio_util::sync::CancellationToken;
use updates_engine::{
    check::ComponentReport,
    clock::Timestamp,
    store::{Decided, NewDecision, Slot},
};

use crate::{
    config::parse_duration,
    messages::{self, Heading, StatusInput, Times},
    service::{Core, MIN_GAP},
    view,
};

pub const COMMANDS: Commands = Commands::family(
    "updates",
    &[
        Spec::new("", "", "what is open, in full; with a name: one component").usage("[name]"),
        Spec::new("status", "", "rounds, sources, what could not be checked"),
        Spec::new(
            "security",
            "",
            "security advisories: confirmed, and those that only might concern us",
        ),
        Spec::new("ignored", "", "what is snoozed or ignored"),
        Spec::new("check", "", "a round now (one at a time)")
            .usage("[name]")
            .admin(),
        Spec::new("snooze", "", "not in reports until then (7d, 4w)")
            .usage("<name> <duration>")
            .admin(),
        Spec::new(
            "ignore",
            "",
            "never report this version (default: what is open now), a possible advisory, or the component at all",
        )
        .usage("<name> [version|GHSA-…|all]")
        .admin(),
        Spec::new(
            "resume",
            "",
            "report it again (lifts snooze, ignore and 🔕)",
        )
        .usage("<name>")
        .admin(),
        Spec::new("help", "", "this help").aliases(&["?"]).hidden(),
    ],
);

/// The longest snooze.
const MAX_SNOOZE: i64 = 52 * 7 * 86_400;

/// What a command is answered with. `text`: the command as written; `sender`: who asked
/// (kept with a decision).
pub async fn answer(core: &Core, call: &Call, text: &str, sender: &str) -> Result<Option<Message>> {
    let now = core.now();
    let times = Times(core.zone);
    let (spec, rest) = match call {
        Call::Refused(_) => return Ok(Some(messages::note("Only an admin can do that."))),
        // `!updates <name>`: the table knows no such verb, the bot reads it as a name
        // all of it: a device's name has blanks (`!updates UniFi U6 Lite`)
        Call::Unknown(word) => {
            let name = text
                .split_once(char::is_whitespace)
                .map_or(word.as_str(), |(_, name)| name.trim());
            return one(core, name, now).await.map(Some);
        }
        Call::Run { spec, rest, .. } => (spec.name, rest.trim()),
    };
    let message = match spec {
        "" if rest.is_empty() => {
            core.learn_acknowledgements(now).await;
            let (_, board, _) = core.board(now).await?;
            messages::report(&board, Heading::Now).notice()
        }
        "" => one(core, rest, now).await?,
        "status" => {
            let snapshot = core.engine.snapshot(now)?;
            messages::status(&StatusInput {
                next_round: core.next_round(snapshot.last_round.as_ref(), now),
                snapshot: &snapshot,
                times: &times,
            })
        }
        "security" => messages::security(&core.engine.snapshot(now)?, &core.told().await?, &times),
        "ignored" => {
            core.learn_acknowledgements(now).await;
            messages::ignored(&core.engine.snapshot(now)?, &times)
        }
        "help" => messages::help(&COMMANDS.help(
            "updates-bot: reading is for everyone here, check, snooze, ignore and resume for admins",
        )),
        "snooze" => snooze(core, rest, sender, now, &times)?,
        "ignore" => ignore(core, rest, sender, now)?,
        "resume" => resume(core, rest, sender, now)?,
        // `check` runs a round: [`check`], from the handler, answers when it is done
        _ => return Ok(None),
    };
    Ok(Some(message))
}

async fn one(core: &Core, name: &str, now: Timestamp) -> Result<Message> {
    let snapshot = core.engine.snapshot(now)?;
    let told = core.told().await?;
    let found = view::find(&snapshot.components, name);
    Ok(match found.as_slice() {
        [] => messages::unknown_name(name),
        [c] => messages::component(&snapshot, c, &told, &Times(core.zone), now),
        _ => messages::several(name, &found, None),
    })
}

/// The components a changing command means: one release (a name may cover a pin in several
/// stacks, or a group), else the answer why not.
fn targets<'a>(
    components: &'a [ComponentReport],
    name: &str,
) -> std::result::Result<Vec<&'a ComponentReport>, Box<Message>> {
    let found = view::find(components, name);
    match found.as_slice() {
        [] => Err(Box::new(messages::unknown_name(name))),
        _ if view::one_release(&found) => Ok(found),
        _ => Err(Box::new(messages::several(
            name,
            &found,
            Some("say which (a key covers one)"),
        ))),
    }
}

/// `rest` as a name and its last word (`snooze UniFi U6 Lite 4w`: a device's name has blanks).
fn name_and_last(rest: &str) -> Option<(&str, &str)> {
    let rest = rest.trim();
    let (name, last) = rest.rsplit_once(char::is_whitespace)?;
    Some((name.trim_end(), last))
}

fn snooze(core: &Core, rest: &str, sender: &str, now: Timestamp, times: &Times) -> Result<Message> {
    let Some((name, duration)) = name_and_last(rest) else {
        return Ok(usage("snooze <name> <duration>, e.g. 7d or 4w"));
    };
    let Some(seconds) = parse_duration(duration)
        .map(|d| d.as_secs() as i64)
        .filter(|s| (3600..=MAX_SNOOZE).contains(s))
    else {
        return Ok(messages::note(format!(
            "Not a duration from 1h to 52w: {duration:?}. Say 7d or 4w."
        )));
    };
    let snapshot = core.engine.snapshot(now)?;
    let found = match targets(&snapshot.components, name) {
        Ok(found) => found,
        Err(answer) => return Ok(*answer),
    };
    let until = now + seconds;
    for c in &found {
        core.engine.store().decide(&NewDecision {
            component_id: c.id.clone(),
            what: Decided::Snooze { until },
            made_by: sender.to_owned(),
            made_at: now,
        })?;
    }
    Ok(messages::snoozed(&found, until, times))
}

fn ignore(core: &Core, rest: &str, sender: &str, now: Timestamp) -> Result<Message> {
    let snapshot = core.engine.snapshot(now)?;
    let rest = rest.trim();
    if rest.is_empty() {
        return Ok(usage("ignore <name> [version|GHSA-…|all]"));
    }
    // the whole rest when it is a name (it may have blanks), else name and version
    let (name, version) = match name_and_last(rest) {
        Some((name, version)) if view::find(&snapshot.components, rest).is_empty() => {
            (name, Some(version))
        }
        _ => (rest, None),
    };
    let found = match targets(&snapshot.components, name) {
        Ok(found) => found,
        Err(answer) => return Ok(*answer),
    };
    let versions: Vec<Option<String>> = match version {
        Some(v) if is_advisory_id(v) => return ignore_advisory(core, &found, v, sender, now),
        Some(v) if v.eq_ignore_ascii_case("all") => vec![None],
        Some(v) if v.len() > 128 || v.chars().any(char::is_control) => {
            return Ok(messages::note("That is no version."));
        }
        Some(v) => vec![Some(v.to_owned())],
        None => {
            // what is open now, security aside (that is ignored with `all` only)
            let mut targets: Vec<Option<String>> = found
                .iter()
                .flat_map(|c| &c.findings)
                .filter(|f| f.slot != Slot::Security)
                .map(|f| Some(f.target.clone()))
                .collect();
            targets.sort();
            targets.dedup();
            if targets.is_empty() {
                return Ok(messages::note(format!(
                    "Nothing is open for {name:?}: say a version, or all."
                )));
            }
            targets
        }
    };
    for c in &found {
        for version in &versions {
            core.engine.store().decide(&NewDecision {
                component_id: c.id.clone(),
                what: Decided::Ignore {
                    version: version.clone(),
                },
                made_by: sender.to_owned(),
                made_at: now,
            })?;
        }
    }
    Ok(messages::ignoring(&found, &versions))
}

/// `GHSA-xxxx-xxxx-xxxx`: an advisory, not a version.
fn is_advisory_id(word: &str) -> bool {
    word.get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("GHSA-"))
        && word.len() <= 64
        && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// `ignore <name> <GHSA-…>`: a possible advisory off the list (U4c). A confirmed one is
/// refused: it is a finding, seen with 🔕 or ignored with the component (`all`).
fn ignore_advisory(
    core: &Core,
    found: &[&ComponentReport],
    id: &str,
    sender: &str,
    now: Timestamp,
) -> Result<Message> {
    let confirmed: Vec<&ComponentReport> = found
        .iter()
        .copied()
        .filter(|c| {
            c.findings
                .iter()
                .any(|f| f.slot == Slot::Security && f.target.eq_ignore_ascii_case(id))
        })
        .collect();
    if !confirmed.is_empty() {
        return Ok(messages::advisory_confirmed(id, &confirmed));
    }
    let mut ignored = Vec::new();
    let mut named = id.to_owned();
    for c in found {
        let Some(p) = c
            .advisories
            .iter()
            .flat_map(|a| &a.possible)
            .find(|p| p.ghsa_id.eq_ignore_ascii_case(id))
        else {
            continue;
        };
        core.engine.store().decide(&NewDecision {
            component_id: c.id.clone(),
            what: Decided::IgnoreAdvisory {
                advisory: p.ghsa_id.clone(),
            },
            made_by: sender.to_owned(),
            made_at: now,
        })?;
        ignored.push(*c);
        named.clone_from(&p.ghsa_id);
    }
    Ok(messages::advisory_ignored(&named, found, &ignored))
}

fn resume(core: &Core, rest: &str, sender: &str, now: Timestamp) -> Result<Message> {
    let name = rest.trim();
    if name.is_empty() {
        return Ok(usage("resume <name>"));
    }
    let snapshot = core.engine.snapshot(now)?;
    let found = match targets(&snapshot.components, name) {
        Ok(found) => found,
        Err(answer) => return Ok(*answer),
    };
    let mut lifted = 0;
    for c in &found {
        lifted += core.engine.store().resume(&c.id, sender, now)?;
    }
    Ok(messages::resumed(&found, lifted))
}

fn usage(how: &str) -> Message {
    messages::note(format!("Usage: !updates {how}"))
}

/// `!updates check [name]`: a round now, the answer when it is done. A round that ended
/// within [`MIN_GAP`] before (or ran while this one waited) is the answer instead.
pub async fn check(core: &Arc<Core>, rest: &str, cancel: &CancellationToken) -> Result<Message> {
    let asked = core.now();
    let only = if rest.trim().is_empty() {
        None
    } else {
        let snapshot = core.engine.snapshot(asked)?;
        let found = view::find(&snapshot.components, rest);
        if found.is_empty() {
            return Ok(messages::unknown_name(rest.trim()));
        }
        Some(found.iter().map(|c| c.id.clone()).collect::<Vec<_>>())
    };
    if only.is_none() {
        // a round running now is the answer, once it is done
        core.round_ended().await;
        if let Some(last) = core
            .last_summary()
            .filter(|s| s.finished_at + MIN_GAP > asked)
        {
            let (_, board, _) = core.board(asked).await?;
            return Ok(messages::checked(
                last.finished_at - last.started_at,
                last.checked,
                last.unchecked,
                board.new_lines(),
                Some((asked - last.finished_at).max(0) / 60),
            ));
        }
    }
    let (summary, _) = core.round(only.clone(), cancel).await?;
    if let Some(ids) = only {
        let name = if ids.len() == 1 {
            ids[0].clone()
        } else {
            rest.trim().to_owned()
        };
        return one(core, &name, core.now()).await;
    }
    let (_, board, _) = core.board(core.now()).await?;
    Ok(messages::checked(
        summary.finished_at - summary.started_at,
        summary.checked,
        summary.unchecked,
        board.new_lines(),
        None,
    ))
}
