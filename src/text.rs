//! The round as text for people: one line per component, grouped by what it needs.

use std::fmt::Write as _;

use updates_engine::{
    advisories::Found,
    check::{ComponentReport, Snapshot, Status},
    clock::rfc3339,
    store::{Decided, Offer, Slot},
    versions::Change,
    RoundReport,
};

use crate::messages::Times;

type Belongs = fn(&Status) -> bool;

pub fn render(report: &RoundReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Round {} to {} ({} s), {} components{}",
        rfc3339(report.started_at),
        rfc3339(report.finished_at),
        report.finished_at - report.started_at,
        report.components.len(),
        if report.interrupted {
            ", INTERRUPTED"
        } else {
            ""
        }
    );
    if let Some(error) = &report.inventory_error {
        let _ = writeln!(out, "Software directory: {error} (every stack is stale)");
    }
    for stack in &report.stale_stacks {
        if let Some((since, reason)) = &stack.stale {
            let _ = writeln!(
                out,
                "Inventory stale: {} since {}: {reason}",
                stack.stack,
                rfc3339(*since)
            );
        }
    }
    if !report.absent_stacks.is_empty() {
        let names: Vec<&str> = report
            .absent_stacks
            .iter()
            .map(|s| s.stack.as_str())
            .collect();
        let _ = writeln!(
            out,
            "Not deployed (kept, not checked): {}",
            names.join(", ")
        );
    }
    let groups: [(&str, Belongs); 5] = [
        ("Behind", |s| matches!(s, Status::Behind)),
        ("Unknown", |s| matches!(s, Status::Unknown { .. })),
        ("Source unavailable", |s| {
            matches!(s, Status::Unavailable { .. })
        }),
        ("Not checked", |s| {
            matches!(s, Status::NotChecked { .. } | Status::NoSource { .. })
        }),
        ("Up to date", |s| matches!(s, Status::Current)),
    ];
    let width = report
        .components
        .iter()
        .map(|c| c.id.len())
        .max()
        .unwrap_or(0);
    for (title, belongs) in groups {
        let members: Vec<&ComponentReport> = report
            .components
            .iter()
            .filter(|c| belongs(&c.status))
            .collect();
        if members.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n{title} ({})", members.len());
        for c in members {
            let _ = write!(
                out,
                "  {:<width$}  {} {}",
                c.id,
                c.name,
                short(&c.installed)
            );
            match &c.status {
                Status::Behind => {
                    let offers: Vec<String> = c.offers.iter().map(offer).collect();
                    let _ = write!(out, "  → {}", offers.join(" · "));
                }
                Status::Unknown { reason }
                | Status::NotChecked { reason }
                | Status::NoSource { reason } => {
                    let _ = write!(out, "  — {reason}");
                }
                Status::Unavailable { host, reason } => {
                    let _ = write!(out, "  — {host}: {reason}");
                }
                Status::Current => {}
            }
            let mut marks = Vec::new();
            if c.stateful {
                marks.push("stateful".to_owned());
            }
            if let Some(group) = &c.group {
                marks.push(format!("group {group}"));
            }
            if let Some(stale) = &c.stale {
                marks.push(format!("inventory stale: {stale}"));
            }
            for pending in &c.pending {
                marks.push(format!("{} waits: {}", pending.target, pending.reason));
            }
            if !marks.is_empty() {
                let _ = write!(out, "  [{}]", marks.join(", "));
            }
            out.push('\n');
            for o in &c.offers {
                if let Some(notes) = &o.detail.notes {
                    let _ = writeln!(out, "  {:<width$}    {}: {notes}", "", o.target);
                }
            }
        }
    }
    advisories(&mut out, report, width);
    if !report.outages.is_empty() {
        let _ = writeln!(out, "\nOutages");
        for o in &report.outages {
            let _ = writeln!(
                out,
                "  {}: {} ({} component(s))",
                o.host, o.reason, o.components
            );
        }
    }
    let _ = writeln!(out, "\nRequests");
    for host in &report.requests {
        let kinds: Vec<String> = host
            .by_kind
            .iter()
            .map(|(k, n)| format!("{k} {n}"))
            .collect();
        let _ = write!(
            out,
            "  {}: {} ({})",
            host.host,
            host.total,
            kinds.join(", ")
        );
        if let Some(counted) = host.counted {
            let _ = write!(out, "; counted against the pull limit: {counted}");
        }
        out.push('\n');
    }
    out
}

fn offer(o: &Offer) -> String {
    let what = match o.slot.as_str() {
        "next-series" => "next series",
        other => other,
    };
    let mut text = format!("{what} {} ({})", short(&o.target), o.change.as_str());
    if o.change == Change::Flag {
        text = format!("{what} without a version (flag)");
    }
    if o.detail.security_fixes {
        text.push_str(", security fixes");
    }
    if let Some(commits) = o.detail.commits {
        text = format!("{what}: {commits} commit(s) on {}", o.target);
        if o.detail.diverged {
            text.push_str(", diverged");
        }
    }
    text
}

/// Every advisory compared, confirmed or possible, and the components whose advisories were
/// not read or not compared.
fn advisories(out: &mut String, report: &RoundReport, width: usize) {
    let mut lines = Vec::new();
    for c in &report.components {
        for o in c.offers.iter().filter(|o| o.slot == Slot::Security) {
            let Some(a) = &o.detail.advisory else {
                continue;
            };
            lines.push(format!(
                "  {:<width$}  confirmed {} {}, fixed in {}, {}{}{}",
                c.id,
                o.target,
                a.severity.as_str(),
                a.fixed.as_deref().unwrap_or("-"),
                match &a.installable {
                    Some(tag) => format!("installable {tag}"),
                    None => "no image yet".to_owned(),
                },
                if a.urgent { ", urgent" } else { "" },
                a.url
                    .as_deref()
                    .map(|u| format!(" {u}"))
                    .unwrap_or_default()
            ));
        }
        let Some(state) = &c.advisories else {
            continue;
        };
        for p in &state.possible {
            let reason = match &p.found {
                Found::Possible { reason } => reason.as_str(),
                Found::Confirmed { .. } | Found::Inexact => "",
            };
            lines.push(format!(
                "  {:<width$}  possible {} {}: {reason} [{}]{}",
                c.id,
                p.ghsa_id,
                p.severity.as_str(),
                p.ranges,
                p.url
                    .as_deref()
                    .map(|u| format!(" {u}"))
                    .unwrap_or_default()
            ));
        }
        if let Some(why) = &state.uncompared {
            lines.push(format!("  {:<width$}  not compared: {why}", c.id));
        }
        if let Some(failure) = &state.failure {
            lines.push(format!("  {:<width$}  not read: {failure}", c.id));
        }
    }
    if lines.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nAdvisories");
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
}

/// A commit or digest shortened for a line.
fn short(text: &str) -> &str {
    if text.len() == 40 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        &text[..12]
    } else {
        text
    }
}

/// The admins' decisions in force, as the store keeps them for the bot.
pub fn decisions(snapshot: &Snapshot, times: &Times) -> String {
    if snapshot.decisions.is_empty() {
        return String::new();
    }
    let mut out = String::from("\nDecisions\n");
    for d in &snapshot.decisions {
        let what = match &d.what {
            Decided::Snooze { until } => format!("snoozed until {}", times.at(*until)),
            Decided::Ignore { version: Some(v) } => format!("{v} ignored"),
            Decided::Ignore { version: None } => "ignored completely".to_owned(),
            Decided::Acknowledge { finding } => format!("finding {finding} seen"),
            Decided::IgnoreAdvisory { advisory } => format!("possible advisory {advisory} ignored"),
        };
        let _ = writeln!(
            out,
            "  {}: {what} (by {}, {})",
            d.component_id,
            d.made_by,
            times.day(d.made_at)
        );
    }
    out
}
