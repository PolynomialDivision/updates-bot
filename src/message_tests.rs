//! The texts at their edges, from a state made by hand: nothing open, very much open, names
//! and values from outside that are long or try to be markup, every kind of line.

use mxbot_common::clock::Zone;
use updates_engine::{
    advisories::{Assessed, Found},
    check::{ComponentReport, Pending, Snapshot, Status},
    store::{
        Advisory, AdvisoryState, Decided, Decision, Detail, Finding, RoundRow, Severity, Slot,
        SourceState, StackState,
    },
    versions::Change,
};

use crate::{
    messages::{self, Heading, StatusInput, Times},
    sent::{Key, Told},
    testing::{render, DAY, T0},
    view::Board,
};

fn component(id: &str, name: &str, installed: &str) -> ComponentReport {
    ComponentReport {
        id: id.to_owned(),
        stack: id.split('/').next().unwrap().to_owned(),
        kind: "image",
        name: name.to_owned(),
        installed: installed.to_owned(),
        digest: Some(format!("sha256:{}", "0123456789abcdef".repeat(4))),
        stale: None,
        status: Status::Current,
        offers: Vec::new(),
        pending: Vec::new(),
        findings: Vec::new(),
        source: Some("https://github.com/example/app".into()),
        stateful: false,
        group: None,
        notes: None,
        checked_at: Some(T0),
        advisories: None,
    }
}

fn finding(id: i64, component: &str, slot: Slot, change: Change, target: &str) -> Finding {
    Finding {
        id,
        component_id: component.to_owned(),
        slot,
        change,
        target: target.to_owned(),
        digest: None,
        detail: Detail {
            notes: (slot != Slot::Rebuild)
                .then(|| format!("https://github.com/example/app/releases/tag/{target}")),
            ..Detail::default()
        },
        first_seen: T0 - 3 * DAY,
        last_seen: T0,
        resolved_at: None,
        resolution: None,
    }
}

fn with(mut c: ComponentReport, findings: Vec<Finding>) -> ComponentReport {
    c.status = if findings.is_empty() {
        Status::Current
    } else {
        Status::Behind
    };
    c.findings = findings;
    c
}

fn snapshot(components: Vec<ComponentReport>) -> Snapshot {
    Snapshot {
        components,
        stacks: Vec::new(),
        sources: Vec::new(),
        last_round: Some(RoundRow {
            started_at: T0,
            finished_at: Some(T0 + 95),
            interrupted: false,
            partial: false,
        }),
        last_complete: None,
        decisions: Vec::new(),
        away: Vec::new(),
    }
}

/// A house's worth: every kind of line, a pin in many stacks, a group, a stepwise upgrade,
/// own builds, one security fix, one component that could not be checked.
fn house() -> Snapshot {
    let mut components = vec![
        with(
            component("auth/authentik", "ghcr.io/goauthentik/server", "2026.8.7"),
            vec![
                finding(1, "auth/authentik", Slot::Update, Change::Patch, "2026.8.9"),
                finding(2, "auth/authentik", Slot::NextSeries, Change::Minor, "2026.10.3"),
                finding(3, "auth/authentik", Slot::Upgrade, Change::Minor, "2026.11.2"),
                Finding {
                    detail: Detail {
                        advisory: Some(Advisory {
                            severity: Severity::High,
                            url: Some(
                                "https://github.com/goauthentik/authentik/security/advisories/GHSA-xxxx-xxxx-xxxx"
                                    .into(),
                            ),
                            fixed: Some("2026.8.9".into()),
                            installable: Some("2026.8.9".into()),
                            urgent: true,
                            summary: None,
                        }),
                        ..Detail::default()
                    },
                    ..finding(4, "auth/authentik", Slot::Security, Change::Patch, "GHSA-xxxx-xxxx-xxxx")
                },
            ],
        ),
        with(
            component("monitoring/grafana", "grafana/grafana", "13.3.2"),
            vec![finding(5, "monitoring/grafana", Slot::Update, Change::Patch, "13.3.4")],
        ),
        with(
            component("cloud/nextcloud_base", "docker.io/library/nextcloud", "35.0.3-fpm"),
            vec![finding(6, "cloud/nextcloud_base", Slot::Upgrade, Change::Major, "36.0.1-fpm")],
        ),
    ];
    for (n, stack) in ["auth", "cloud", "etherpad", "netaccess"]
        .iter()
        .enumerate()
    {
        let id = format!("{stack}/postgresql");
        components.push(with(
            component(&id, "docker.io/library/postgres", "19.0-alpine"),
            vec![finding(
                10 + n as i64,
                &id,
                Slot::Rebuild,
                Change::Rebuild,
                "19.0-alpine",
            )],
        ));
    }
    for (n, name) in ["jicofo", "jvb", "prosody", "web"].iter().enumerate() {
        let id = format!("jitsi/{name}");
        let mut c = component(&id, &format!("ghcr.io/jitsi/{name}"), "stable-11509-1");
        c.group = Some("jitsi".into());
        components.push(with(
            c,
            vec![finding(
                20 + n as i64,
                &id,
                Slot::Update,
                Change::Minor,
                "stable-11510",
            )],
        ));
    }
    let mut own = component(
        "bots/calendar-bot",
        "example/calendar-bot",
        "sha-008228e445a9",
    );
    own.findings = vec![Finding {
        detail: Detail {
            notes: Some(
                "https://github.com/example/calendar-bot/compare/008228e445a9...0123456789abcdef"
                    .into(),
            ),
            head: Some("0123456789abcdef0123456789abcdef01234567".into()),
            commits: Some(3),
            ..Detail::default()
        },
        ..finding(
            30,
            "bots/calendar-bot",
            Slot::Commits,
            Change::Commits,
            "main",
        )
    }];
    own.status = Status::Behind;
    components.push(own);
    let mut broken = component("misc/thing", "ghcr.io/example/thing", "latest");
    broken.status = Status::Unknown {
        reason: "the tag \"latest\" is no version".into(),
    };
    components.push(broken);
    snapshot(components)
}

/// The findings with these ids as shown in a report before.
fn told(snapshot: &Snapshot, ids: &[i64]) -> Told {
    Told::shown(
        snapshot
            .components
            .iter()
            .flat_map(|c| &c.findings)
            .filter(|f| ids.contains(&f.id))
            .map(Key::of),
        T0 - DAY,
    )
}

fn times() -> Times {
    Times(Zone::UTC)
}

fn shown(message: &mxbot_common::format::Message) -> String {
    render(&message.to_json(None))
}

#[test]
fn reports_of_a_house() {
    let snapshot = house();
    // grafana and jitsi are new since the last report
    let board = Board::of(
        &snapshot,
        &told(&snapshot, &[1, 2, 3, 4, 6, 10, 11, 12, 13, 30]),
        T0,
    );
    insta::assert_snapshot!(
        "report_weekly",
        shown(&messages::report(&board, Heading::Weekly))
    );
    let first = Board::of(&snapshot, &Told::default(), T0);
    insta::assert_snapshot!(
        "report_first",
        shown(&messages::report(&first, Heading::First))
    );
    let all = Board::of(
        &snapshot,
        &told(&snapshot, &(0..40).collect::<Vec<_>>()),
        T0,
    );
    insta::assert_snapshot!(
        "report_reminder",
        shown(&messages::report(&all, Heading::Reminder))
    );
    let urgent: Vec<_> = first.lines.iter().filter(|l| l.urgent).collect();
    insta::assert_snapshot!("urgent_one", shown(&messages::urgent(&urgent)));
}

#[test]
fn nothing_open() {
    let board = Board::of(
        &snapshot(vec![component("db/postgres", "postgres", "16")]),
        &Told::default(),
        T0,
    );
    insta::assert_snapshot!(
        "report_nothing_open",
        shown(&messages::report(&board, Heading::Weekly))
    );
    insta::assert_snapshot!(
        "now_nothing_open",
        shown(&messages::report(&board, Heading::Now))
    );
}

#[test]
fn very_much_open_is_cut_in_reports_not_in_answers() {
    let components: Vec<_> = (0..60)
        .map(|n| {
            let id = format!("stack{n:02}/app{n:02}");
            let slot = if n % 3 == 0 {
                Slot::Upgrade
            } else {
                Slot::Update
            };
            let change = if n % 3 == 0 {
                Change::Major
            } else {
                Change::Minor
            };
            with(
                component(&id, &format!("ghcr.io/example/app{n:02}"), "1.0"),
                vec![finding(n, &id, slot, change, "2.0")],
            )
        })
        .collect();
    let board = Board::of(&snapshot(components), &Told::default(), T0);
    let report = shown(&messages::report(&board, Heading::Weekly));
    let items = report
        .split("--- html")
        .next()
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("- ") || l.starts_with("**"))
        .count();
    assert!(items <= messages::MAX_LINES + 1, "{items}");
    insta::assert_snapshot!("report_very_much_open", report);
    let full = shown(&messages::report(&board, Heading::Now));
    assert!(!full.contains("more:"));
    assert_eq!(full.matches("\n- ").count(), 60);
    assert_eq!(full.matches("<li>").count(), 60);
}

#[test]
fn names_and_values_from_outside_stay_text() {
    let hostile = [
        "**bold** [link](https://evil.example) <b>html</b>",
        "@room @admin:example.org",
        "`code` ~~strike~~ _x_ # heading",
        &"x".repeat(300),
    ];
    let components: Vec<_> = hostile
        .iter()
        .enumerate()
        .map(|(n, name)| {
            let id = format!("evil/{n}");
            let mut f = finding(40 + n as i64, &id, Slot::Update, Change::Patch, name);
            // a URL that is not https or would break out of the link is no link
            f.detail.notes = Some(
                [
                    "javascript:alert(1)",
                    "https://example.org/a) [x](https://evil.example",
                    "https://example.org/notes\"onmouseover=x",
                    "https://example.org/fine",
                ][n]
                    .to_owned(),
            );
            let mut c = component(&id, &format!("ghcr.io/evil/{name}"), name);
            c.status = Status::Behind;
            c.findings = vec![f];
            c.pending = vec![Pending {
                target: name.to_string(),
                reason: format!("no image for {name}"),
            }];
            c
        })
        .collect();
    let snapshot = snapshot(components);
    let board = Board::of(&snapshot, &Told::default(), T0);
    let report = shown(&messages::report(&board, Heading::Weekly));
    // the plain body shows them as they are; the HTML has them as text, no link but one
    let html = report.split("--- html").nth(1).unwrap();
    assert!(!html.contains("<b>html</b>"), "{html}");
    assert!(!html.contains("href=\"https://evil.example"), "{html}");
    assert!(!html.contains("javascript:"), "{html}");
    assert_eq!(html.matches("href=").count(), 1, "{html}");
    insta::assert_snapshot!("report_hostile", report);
    let detail = messages::component(
        &snapshot,
        &snapshot.components[0],
        &Told::default(),
        &times(),
        T0,
    );
    insta::assert_snapshot!("component_hostile", shown(&detail));
    let several = messages::several(
        "evil",
        &snapshot.components.iter().collect::<Vec<_>>(),
        None,
    );
    insta::assert_snapshot!("several_hostile", shown(&several));
    insta::assert_snapshot!(
        "unknown_hostile",
        shown(&messages::unknown_name("<script>**x**</script>"))
    );
}

#[test]
fn a_component_in_full() {
    let mut snapshot = house();
    let authentik = &mut snapshot.components[0];
    authentik.stateful = true;
    authentik.notes = Some("Upgrade one series at a time.".into());
    authentik.pending = vec![Pending {
        target: "2026.11.3".into(),
        reason: "no linux/amd64 image yet".into(),
    }];
    snapshot.decisions = vec![Decision {
        id: 1,
        component_id: "auth/authentik".into(),
        what: Decided::Ignore {
            version: Some("2026.11.2".into()),
        },
        made_by: "@admin:example.org".into(),
        made_at: T0,
    }];
    let c = &snapshot.components[0];
    insta::assert_snapshot!(
        "component_full",
        shown(&messages::component(
            &snapshot,
            c,
            &told(&snapshot, &[1, 2]),
            &times(),
            T0
        ))
    );
    let own = snapshot
        .components
        .iter()
        .find(|c| c.id == "bots/calendar-bot")
        .unwrap();
    insta::assert_snapshot!(
        "component_own",
        shown(&messages::component(
            &snapshot,
            own,
            &told(&snapshot, &[30]),
            &times(),
            T0
        ))
    );
    let broken = snapshot
        .components
        .iter()
        .find(|c| c.id == "misc/thing")
        .unwrap();
    insta::assert_snapshot!(
        "component_unknown",
        shown(&messages::component(
            &snapshot,
            broken,
            &Told::default(),
            &times(),
            T0
        ))
    );
}

#[test]
fn status_with_everything() {
    let mut snapshot = house();
    snapshot.last_round = Some(RoundRow {
        started_at: T0 + 3600,
        finished_at: Some(T0 + 3620),
        interrupted: false,
        partial: true,
    });
    snapshot.last_complete = Some(RoundRow {
        started_at: T0,
        finished_at: Some(T0 + 95),
        interrupted: false,
        partial: false,
    });
    snapshot.sources = vec![
        SourceState {
            host: "api.github.com".into(),
            last_ok: Some(T0 - DAY),
            failing_since: Some(T0 - 3600),
            reason: Some("HTTP 503".into()),
            remaining: Some(0),
            reset_at: Some(T0 + 1800),
        },
        SourceState {
            host: "ghcr.io".into(),
            last_ok: Some(T0),
            failing_since: None,
            reason: None,
            remaining: None,
            reset_at: None,
        },
    ];
    snapshot.stacks = vec![
        StackState {
            stack: "cloud".into(),
            release: Some("abc".into()),
            stale: Some((T0 - 7200, "invalid JSON at line 3".into())),
            absent_since: None,
        },
        StackState {
            stack: "office".into(),
            release: Some("abc".into()),
            stale: None,
            absent_since: Some(T0 - 2 * DAY),
        },
    ];
    snapshot.decisions = vec![
        Decision {
            id: 1,
            component_id: "monitoring/grafana".into(),
            what: Decided::Snooze {
                until: T0 + 7 * DAY,
            },
            made_by: "@admin:example.org".into(),
            made_at: T0,
        },
        Decision {
            id: 2,
            component_id: "auth/authentik".into(),
            what: Decided::Acknowledge { finding: 4 },
            made_by: "@admin:example.org".into(),
            made_at: T0,
        },
    ];
    let message = messages::status(&StatusInput {
        snapshot: &snapshot,
        next_round: T0 + 6 * 3600,
        times: &times(),
    });
    insta::assert_snapshot!("status_full", shown(&message));
    insta::assert_snapshot!(
        "ignored_full",
        shown(&messages::ignored(&snapshot, &times()))
    );
    let board = Board::of(&snapshot, &Told::default(), T0);
    insta::assert_snapshot!(
        "report_with_hidden",
        shown(&messages::report(&board, Heading::Weekly))
    );
}

#[test]
fn short_answers() {
    let snapshot = house();
    let found: Vec<_> = snapshot.components.iter().take(1).collect();
    let all = [
        shown(&messages::snoozed(&found, T0 + 7 * DAY, &times())),
        shown(&messages::ignoring(
            &found,
            &[Some("2026.11.2".into()), None],
        )),
        shown(&messages::resumed(&found, 0)),
        shown(&messages::checked(42, 140, 2, 3, None)),
        shown(&messages::checked(42, 140, 0, 0, Some(3))),
    ];
    insta::assert_snapshot!("short_answers", all.join("\n\n=====\n\n"));
}

/// The house with advisories: one confirmed fix without an image yet, possible ones (one with
/// a summary and reason that try to be markup), a list that could not be read, a version
/// that could not be compared, an update whose notes name security fixes, a component
/// ignored completely whose possible advisory is left out, and a possible advisory ticked off
/// (U4c).
fn advised_house() -> Snapshot {
    let mut snapshot = house();
    let state = |repository: &str| AdvisoryState {
        repository: Some(repository.into()),
        read_at: Some(T0 - 2 * 3600),
        possible: Vec::new(),
        uncompared: None,
        failure: None,
        failing_since: None,
    };
    let possible = |id: &str, severity, ranges: &str, reason: &str| Assessed {
        ghsa_id: id.into(),
        url: Some(format!(
            "https://github.com/example/app/security/advisories/{id}"
        )),
        summary: None,
        severity,
        ranges: ranges.into(),
        found: Found::Possible {
            reason: reason.into(),
        },
    };
    for c in &mut snapshot.components {
        match c.id.as_str() {
            "auth/authentik" => {
                let mut a = state("goauthentik/authentik");
                a.possible = vec![
                    possible(
                        "GHSA-qvxx-mfm6-626f",
                        Severity::Moderate,
                        "<= 2026.8.7 → None",
                        "affected, and no fixed version is named",
                    ),
                    possible(
                        "GHSA-tttt-tttt-tttt",
                        Severity::Low,
                        "> main@4ffa26c9 → > main@4eb1003",
                        "the range \"> main@4ffa26c9\" is not read",
                    ),
                ];
                c.advisories = Some(a);
                c.findings.push(Finding {
                    detail: Detail {
                        advisory: Some(Advisory {
                            severity: Severity::Moderate,
                            url: Some(
                                "https://github.com/goauthentik/authentik/security/advisories/GHSA-yyyy-yyyy-yyyy"
                                    .into(),
                            ),
                            fixed: Some("2026.8.10".into()),
                            installable: None,
                            urgent: false,
                            summary: Some("Open redirect in the flow executor".into()),
                        }),
                        ..Detail::default()
                    },
                    ..finding(40, "auth/authentik", Slot::Security, Change::Patch, "GHSA-yyyy-yyyy-yyyy")
                });
            }
            "monitoring/grafana" => {
                c.findings[0].detail.security_fixes = true;
            }
            "cloud/nextcloud_base" => {
                let mut a = state("nextcloud/security-advisories");
                a.failure = Some(
                    "api.github.com: 4 requests left this hour, kept for release notes".into(),
                );
                a.failing_since = Some(T0 - DAY);
                a.possible = vec![possible(
                    "GHSA-f99w-3pm7-v4cv",
                    Severity::Unknown,
                    "< 30.0.0 → 30.0.0",
                    "names the package \"**Deck** <b>x</b>\", not this component's: [y](https://evil.example)",
                )];
                c.advisories = Some(a);
            }
            "misc/thing" => {
                let mut a = state("example/thing");
                a.uncompared =
                    Some("3 advisories not compared: \"latest\" is no plain version".into());
                c.advisories = Some(a);
            }
            "etherpad/postgresql" => {
                let mut a = state("postgres/postgres");
                a.possible = vec![possible(
                    "GHSA-zzzz-zzzz-zzzz",
                    Severity::High,
                    ">= 19 → 19.1",
                    "the range \">= 19\" is not read: no upper bound",
                )];
                c.advisories = Some(a);
            }
            _ => {}
        }
    }
    snapshot.decisions = vec![
        Decision {
            id: 1,
            component_id: "etherpad/postgresql".into(),
            what: Decided::Ignore { version: None },
            made_by: "@admin:example.org".into(),
            made_at: T0,
        },
        Decision {
            id: 2,
            component_id: "auth/authentik".into(),
            what: Decided::IgnoreAdvisory {
                advisory: "GHSA-tttt-tttt-tttt".into(),
            },
            made_by: "@admin:example.org".into(),
            made_at: T0,
        },
    ];
    snapshot
}

/// The findings `ids` and authentik's possible advisory counted a day ago; Nextcloud's is new.
fn told_advised(snapshot: &Snapshot) -> Told {
    let mut keys: Vec<Key> = snapshot
        .components
        .iter()
        .flat_map(|c| &c.findings)
        .filter(|f| [1, 2, 3, 4, 6].contains(&f.id))
        .map(Key::of)
        .collect();
    keys.push(Key::possible("auth/authentik", "GHSA-qvxx-mfm6-626f"));
    Told::shown(keys, T0 - DAY)
}

#[test]
fn advisories_in_every_text() {
    let advised = advised_house();
    let told = told_advised(&advised);
    insta::assert_snapshot!(
        "security_full",
        shown(&messages::security(&advised, &told, &times()))
    );
    let board = Board::of(&advised, &told, T0);
    insta::assert_snapshot!(
        "report_with_advisories",
        shown(&messages::report(&board, Heading::Weekly))
    );
    // the weekly report counts the new possible advisories, the first inventory and
    // `!updates` all of them (U4c); none new, the weekly report says nothing of them
    let first = shown(&messages::report(&board, Heading::First));
    assert!(
        first.contains("2 possible advisories · `!updates security`"),
        "{first}"
    );
    let now = shown(&messages::report(&board, Heading::Now));
    assert!(
        now.contains("2 possible advisories, 1 new · `!updates security`"),
        "{now}"
    );
    let quiet = Board::of(&advised, &Told::shown(board.told(), T0), T0);
    assert_eq!((quiet.possible, quiet.possible_new), (2, 0));
    let weekly = shown(&messages::report(&quiet, Heading::Weekly));
    assert!(!weekly.contains("possible"), "{weekly}");
    insta::assert_snapshot!(
        "status_with_advisories",
        shown(&messages::status(&StatusInput {
            snapshot: &advised,
            next_round: T0 + 6 * 3600,
            times: &times(),
        }))
    );
    let grafana = advised
        .components
        .iter()
        .find(|c| c.id == "monitoring/grafana")
        .unwrap();
    insta::assert_snapshot!(
        "component_security_fixes",
        shown(&messages::component(
            &advised,
            grafana,
            &Told::default(),
            &times(),
            T0
        ))
    );
    // nothing at all
    let none = snapshot(vec![component("db/postgres", "postgres", "16")]);
    insta::assert_snapshot!(
        "security_none",
        shown(&messages::security(&none, &Told::default(), &times()))
    );
}

#[test]
fn a_flag_ignored_at_a_version() {
    let mut ap = component("host/unifi/ap-1", "UniFi U6 Lite", "6.7.57.15670");
    ap.kind = "observed";
    let mut snapshot = snapshot(vec![with(
        ap,
        vec![finding(
            1,
            "host/unifi/ap-1",
            Slot::Update,
            Change::Flag,
            "6.7.57.15670",
        )],
    )]);
    snapshot.decisions = vec![Decision {
        id: 1,
        component_id: "host/unifi/ap-1".into(),
        what: Decided::Ignore {
            version: Some("6.7.57.15670".into()),
        },
        made_by: "@admin:example.org".into(),
        made_at: T0,
    }];
    insta::assert_snapshot!(
        "ignored_flag",
        shown(&messages::ignored(&snapshot, &times()))
    );
}
