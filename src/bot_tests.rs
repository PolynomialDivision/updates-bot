//! What the bot says when, against the mock homeserver, its sources recorded and its clock
//! moved: every row of "what is sent when", restarts, outages, decisions and the commands.

use mxbot_common::schedule::Outcome;
use serde_json::json;
use updates_engine::{
    http::{Method, Route},
    store::Severity,
    testing::Answers,
};

use crate::testing::*;

/// `web/app` at 1.0 with 1.1 (an update) and 2.0 (an upgrade) out, `db/postgres` current.
async fn bench_with_app() -> (Bench, std::collections::HashMap<String, String>) {
    let bench = Bench::new().await;
    let (answers, digests) = registry(&[
        ("org/app", &["1.0", "1.1", "2.0"]),
        ("library/postgres", &["16.4"]),
    ]);
    bench.answer(&answers);
    bench.stack(
        "web",
        json!([
            pin("web/app", "org/app", "1.0", &digests),
            pin("web/postgres", "library/postgres", "16.4", &digests),
        ]),
    );
    (bench, digests)
}

fn down() -> Answers {
    Answers::new().route(Route::new(Method::Get, &format!("https://{HOST}/"), 503).prefix())
}

#[tokio::test]
async fn the_first_complete_round_sends_the_first_inventory_once() {
    let (bench, _) = bench_with_app().await;
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    let rendered = bench.rendered().await;
    assert_eq!(rendered.len(), 1);
    insta::assert_snapshot!("first_inventory", rendered[0]);

    // the next round, a restart and a round again: nothing
    bench.at(T0 + 16 * HOUR);
    bench.round().await;
    bench.restart().await;
    bench.round().await;
    assert_eq!(bench.messages().await.len(), 1);
}

#[tokio::test]
async fn no_inventory_while_every_source_is_down() {
    let (bench, digests) = bench_with_app().await;
    let (answers, _) = registry(&[
        ("org/app", &["1.0", "1.1"]),
        ("library/postgres", &["16.4"]),
    ]);
    bench.answer(&down());
    let summary = bench.round().await;
    assert!(summary.unavailable && !summary.complete);
    assert!(bench.messages().await.is_empty());
    // a weekly slot before the first inventory: nothing
    bench.at(T0 + 3 * DAY + 10 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Skipped);
    assert!(bench.messages().await.is_empty());

    bench.answer(&answers);
    let _ = digests;
    bench.round().await;
    let messages = bench.messages().await;
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("first inventory"), "{}", messages[0]);
}

#[tokio::test]
async fn a_weekly_slot_reports_what_is_new_and_then_nothing() {
    let (bench, digests) = bench_with_app().await;
    bench.round().await;
    // a newer update comes up on Saturday: no message for it until Monday
    bench.at(T0 + DAY);
    let (answers, _) = registry(&[
        ("org/app", &["1.0", "1.1", "1.2", "2.0"]),
        ("library/postgres", &["16.4"]),
    ]);
    bench.answer(&answers);
    bench.round().await;
    assert_eq!(bench.messages().await.len(), 1);

    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Done);
    let rendered = bench.rendered().await;
    assert_eq!(rendered.len(), 2);
    insta::assert_snapshot!("weekly_with_new", rendered[1]);

    // the next week, nothing new: nothing
    bench.at(T0 + 10 * DAY + 9 * HOUR);
    bench.round().await;
    assert_eq!(bench.weekly().await, Outcome::Skipped);
    assert_eq!(bench.messages().await.len(), 2);
    let _ = digests;
}

#[tokio::test]
async fn nothing_new_but_open_is_a_reminder_after_four_weeks() {
    let (bench, _) = bench_with_app().await;
    bench.round().await;
    let mut outcomes = Vec::new();
    for week in 0..5 {
        bench.at(T0 + 3 * DAY + 9 * HOUR + week * 7 * DAY);
        outcomes.push(bench.weekly().await);
    }
    // the inventory on a Friday; the Mondays 3 to 24 days after it are within four weeks,
    // the one 31 days after is not
    assert_eq!(
        outcomes,
        vec![
            Outcome::Skipped,
            Outcome::Skipped,
            Outcome::Skipped,
            Outcome::Skipped,
            Outcome::Done
        ]
    );
    bench.at(T0 + 3 * DAY + 9 * HOUR + 5 * 7 * DAY);
    assert_eq!(bench.weekly().await, Outcome::Skipped);
    let rendered = bench.rendered().await;
    assert_eq!(rendered.len(), 2);
    insta::assert_snapshot!("reminder", rendered[1]);
}

#[tokio::test]
async fn nothing_open_sends_no_reminder() {
    let bench = Bench::new().await;
    let (answers, digests) = registry(&[("library/postgres", &["16.4"])]);
    bench.answer(&answers);
    bench.stack(
        "db",
        json!([pin("db/postgres", "library/postgres", "16.4", &digests)]),
    );
    bench.round().await;
    insta::assert_snapshot!("first_inventory_nothing_open", bench.rendered().await[0]);
    for week in 0..6 {
        bench.at(T0 + 3 * DAY + 9 * HOUR + week * 7 * DAY);
        assert_eq!(bench.weekly().await, Outcome::Skipped);
    }
    assert_eq!(bench.messages().await.len(), 1);
}

#[tokio::test]
async fn an_urgent_finding_is_told_once_within_the_hours() {
    let (bench, _) = bench_with_app().await;
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    // at three in the night an advisory is fixed in 1.1, which is out: held
    bench.advisories.add("org/app", "1.1", Severity::High);
    bench.at(T0 + DAY + 3 * HOUR);
    bench.round().await;
    assert_eq!(bench.messages().await.len(), 1);
    bench.urgent_turn().await;
    assert_eq!(bench.messages().await.len(), 1);

    // the hours begin: one message, with its 🔕 button
    bench.at(T0 + DAY + 8 * HOUR);
    bench.urgent_turn().await;
    let rendered = bench.rendered().await;
    assert_eq!(rendered.len(), 2);
    insta::assert_snapshot!("urgent", rendered[1]);
    let event = bench.event_of("urgent:").await;
    assert_eq!(
        bench.buttons().await,
        vec![(event.to_string(), "🔕".to_owned())]
    );

    // never again: the next round, the next turn, a restart
    bench.at(T0 + DAY + 14 * HOUR);
    bench.round().await;
    bench.urgent_turn().await;
    bench.restart().await;
    bench.round().await;
    assert_eq!(bench.messages().await.len(), 2);

    // the weekly report lists it under Security, but it is not what makes the report new
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Skipped);
}

#[tokio::test]
async fn an_urgent_finding_in_the_first_round_is_in_the_inventory_only() {
    let (bench, _) = bench_with_app().await;
    bench.advisories.add("org/app", "1.1", Severity::Critical);
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    bench.urgent_turn().await;
    let messages = bench.messages().await;
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("**Security** (1)"), "{}", messages[0]);
}

#[tokio::test]
async fn below_high_or_without_an_image_a_security_finding_waits_for_the_report() {
    let (bench, _) = bench_with_app().await;
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    bench.advisories.add("org/app", "1.1", Severity::Moderate);
    bench
        .advisories
        .add("library/postgres", "16.5", Severity::Critical);
    bench.round().await;
    bench.urgent_turn().await;
    assert_eq!(bench.messages().await.len(), 1);
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Done);
    insta::assert_snapshot!("weekly_security_not_urgent", bench.rendered().await[1]);
}

#[tokio::test]
async fn a_stop_between_sending_and_recording_sends_nothing_twice() {
    let (bench, _) = bench_with_app().await;
    bench.at(T0 + 10 * HOUR);
    // queued, not delivered yet: the database as a stop right after the send leaves it
    let core = bench.core();
    let (summary, _) = core
        .round(None, &tokio_util::sync::CancellationToken::new())
        .await
        .unwrap();
    assert!(summary.complete);
    let before_send = bench.copy_bot_db();
    bench.deliver_outbox().await;
    assert_eq!(bench.puts().await, 1);

    // started again from that state: the message goes again under its key, the server
    // answers with the event it made, the room has it once
    bench.restart_from(before_send).await;
    bench.deliver_outbox().await;
    assert_eq!(bench.puts().await, 2);
    assert_eq!(bench.messages().await.len(), 1);
    // and the decision is not taken again
    bench.round().await;
    assert_eq!(bench.messages().await.len(), 1);
}

/// U3c: the engine's database lost, the bot's kept. The new database numbers its findings
/// from 1 again, a new component's first (one check at a time, in the order of the ids):
/// numbered, the bot took that new finding as told and the old upgrade as new.
#[tokio::test]
async fn a_new_engine_database_keeps_what_was_told_and_what_is_new_apart() {
    let bench = Bench::with_rules("[check]\nparallel = 1\n").await;
    let (answers, digests) = registry(&[
        ("org/app", &["1.0", "1.1", "2.0"]),
        ("library/postgres", &["16.4"]),
        ("org/tool", &["1.0", "1.1"]),
    ]);
    bench.answer(&answers);
    bench.stack(
        "web",
        json!([
            pin("web/app", "org/app", "1.0", &digests),
            pin("web/postgres", "library/postgres", "16.4", &digests),
        ]),
    );
    bench.round().await;
    assert_eq!(bench.messages().await.len(), 1);

    bench.lose_engine_db().await;
    bench.stack("api", json!([pin("api/tool", "org/tool", "1.0", &digests)]));
    bench.at(T0 + DAY);
    bench.round().await;
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Done);
    let rendered = bench.rendered().await;
    assert_eq!(rendered.len(), 2);
    let report = &rendered[1];
    assert!(report.contains("tool 1.0 → 1.1 · [notes]"), "{report}");
    assert!(report.contains("1.1) · new\n"), "{report}");
    assert_eq!(
        report
            .split("--- html")
            .next()
            .unwrap()
            .matches("· new")
            .count(),
        1,
        "{report}"
    );
    insta::assert_snapshot!("weekly_after_a_new_engine_database", report);
}

/// U3c: the bot's database lost, the engine's kept: the next round says so with a first
/// inventory, and then nothing is new.
#[tokio::test]
async fn a_new_bot_database_sends_a_first_inventory_again() {
    let (bench, _) = bench_with_app().await;
    bench.round().await;
    bench.lose_bot_db().await;
    bench.at(T0 + DAY);
    bench.round().await;
    let messages = bench.messages().await;
    assert_eq!(messages.len(), 2);
    assert!(
        messages[1].starts_with("**Software updates** · first inventory · 2 open"),
        "{}",
        messages[1]
    );
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Skipped);
}

/// A finding told, ended (installed), then back (a rollback): new again.
#[tokio::test]
async fn a_finding_that_ended_and_came_back_is_new() {
    let (bench, digests) = bench_with_app().await;
    bench.round().await;
    let pins = |app: &str| {
        json!([
            pin("web/app", "org/app", app, &digests),
            pin("web/postgres", "library/postgres", "16.4", &digests),
        ])
    };
    bench.stack("web", pins("1.1"));
    bench.at(T0 + DAY);
    bench.round().await;
    bench.stack("web", pins("1.0"));
    bench.at(T0 + 2 * DAY);
    bench.round().await;
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Done);
    let report = &bench.messages().await[1];
    assert!(report.contains("app 1.0 → 1.1 · [notes]"), "{report}");
    assert!(report.contains("1.1) · new"), "{report}");
    // the upgrade never ended: told
    assert!(!report.contains("2.0) · new"), "{report}");
}

#[tokio::test]
async fn a_weekly_slot_run_again_after_a_stop_sends_nothing_twice() {
    let (bench, _) = bench_with_app().await;
    bench.round().await;
    let (answers, _) = registry(&[
        ("org/app", &["1.0", "1.1", "1.2", "2.0"]),
        ("library/postgres", &["16.4"]),
    ]);
    bench.answer(&answers);
    bench.round().await;
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Done);
    // the ledger did not keep it (a stop before): the slot runs again
    assert_eq!(bench.weekly().await, Outcome::Done);
    assert_eq!(bench.messages().await.len(), 2);
}

#[tokio::test]
async fn a_source_down_across_a_weekly_slot_says_nothing() {
    let (bench, _) = bench_with_app().await;
    bench.round().await;
    bench.answer(&down());
    bench.at(T0 + 2 * DAY);
    let summary = bench.round().await;
    assert!(summary.unavailable);
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Skipped);
    assert_eq!(bench.messages().await.len(), 1);
    // what was open stays open, and the footer counts what could not be checked
    let now = bench.command(ALICE, "!updates").await;
    insta::assert_snapshot!("now_with_a_source_down", now);
}

#[tokio::test]
async fn a_stack_missing_for_a_round_says_nothing() {
    let (bench, digests) = bench_with_app().await;
    bench.round().await;
    bench.remove("web");
    bench.at(T0 + DAY);
    bench.round().await;
    bench.stack(
        "web",
        json!([
            pin("web/app", "org/app", "1.0", &digests),
            pin("web/postgres", "library/postgres", "16.4", &digests),
        ]),
    );
    bench.at(T0 + DAY + 6 * HOUR);
    bench.round().await;
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Skipped);
    assert_eq!(bench.messages().await.len(), 1);
}

#[tokio::test]
async fn reaching_the_target_ends_the_finding_and_the_next_report_lacks_it() {
    let (bench, digests) = bench_with_app().await;
    bench.round().await;
    // 1.1 installed; then 1.2 comes out: the report has 1.2, not 1.1
    bench.stack(
        "web",
        json!([
            pin("web/app", "org/app", "1.1", &digests),
            pin("web/postgres", "library/postgres", "16.4", &digests),
        ]),
    );
    let (answers, _) = registry(&[
        ("org/app", &["1.0", "1.1", "1.2", "2.0"]),
        ("library/postgres", &["16.4"]),
    ]);
    bench.answer(&answers);
    bench.at(T0 + DAY);
    bench.round().await;
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Done);
    let report = &bench.messages().await[1];
    assert!(report.contains("app 1.1 → 1.2"), "{report}");
    assert!(!report.contains("→ 1.1"), "{report}");
}

#[tokio::test]
async fn a_snooze_hides_until_it_runs_out() {
    let (bench, _) = bench_with_app().await;
    bench.round().await;
    let answer = bench.command(ADMIN, "!updates snooze app 7d").await;
    insta::assert_snapshot!("snoozed", answer);
    insta::assert_snapshot!("now_snoozed", bench.command(ALICE, "!updates").await);
    insta::assert_snapshot!(
        "ignored_list",
        bench.command(ALICE, "!updates ignored").await
    );

    // a week on the snooze is gone: shown again
    bench.at(T0 + 7 * DAY + HOUR);
    let now = bench.command(ALICE, "!updates").await;
    assert!(now.contains("app 1.0 → 1.1"), "{now}");
    assert!(!now.contains("snoozed"), "{now}");
}

#[tokio::test]
async fn an_urgent_finding_breaks_through_a_snooze() {
    let (bench, _) = bench_with_app().await;
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    bench.command(ADMIN, "!updates snooze app 4w").await;
    bench.advisories.add("org/app", "1.1", Severity::High);
    bench.round().await;
    let messages = bench.messages().await;
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert!(messages[1].starts_with("**Security fix ready to install**"));
}

#[tokio::test]
async fn ignoring_a_version_then_a_newer_target_comes_up_as_new() {
    let (bench, _) = bench_with_app().await;
    bench.round().await;
    insta::assert_snapshot!(
        "ignoring",
        bench.command(ADMIN, "!updates ignore app 1.1").await
    );
    let now = bench.command(ALICE, "!updates").await;
    assert!(!now.contains("→ 1.1"), "{now}");
    assert!(now.contains("→ 2.0"), "{now}");

    let (answers, _) = registry(&[
        ("org/app", &["1.0", "1.1", "1.2", "2.0"]),
        ("library/postgres", &["16.4"]),
    ]);
    bench.answer(&answers);
    bench.at(T0 + DAY);
    bench.round().await;
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Done);
    let report = &bench.messages().await[1];
    assert!(report.contains("app 1.0 → 1.2 · [notes]"), "{report}");
    assert!(report.contains("· new"), "{report}");

    // ignoring the component altogether, then resuming
    bench.command(ADMIN, "!updates ignore app all").await;
    let now = bench.command(ALICE, "!updates").await;
    assert!(!now.contains("app 1.0"), "{now}");
    insta::assert_snapshot!("resumed", bench.command(ADMIN, "!updates resume app").await);
    let now = bench.command(ALICE, "!updates").await;
    assert!(now.contains("app 1.0 → 1.2"), "{now}");
}

#[tokio::test]
async fn an_admins_mute_is_learnt_also_after_downtime() {
    let (bench, _) = bench_with_app().await;
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    bench.advisories.add("org/app", "1.1", Severity::High);
    bench.round().await;
    let event = bench.event_of("urgent:").await;
    // someone else's 🔕 does not count; an admin's, given while the bot was away, does
    bench.taps.give(event.as_str(), ALICE, "🔕");
    let now = bench.command(ALICE, "!updates").await;
    assert!(now.contains("**Security**"), "{now}");
    bench.restart().await;
    bench.taps.give(event.as_str(), ADMIN, "🔕");
    insta::assert_snapshot!(
        "ignored_with_seen",
        bench.command(ALICE, "!updates ignored").await
    );
    let now = bench.command(ALICE, "!updates").await;
    assert!(!now.contains("**Security**"), "{now}");
}

/// U3c: a 🔕 given by mistake is taken back with `resume`; the reaction that stays on the
/// message is not learnt again, a 🔕 given after the resume is.
#[tokio::test]
async fn resume_lifts_a_mute_and_a_later_mute_counts_again() {
    let (bench, _) = bench_with_app().await;
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    bench.advisories.add("org/app", "1.1", Severity::High);
    bench.round().await;
    let event = bench.event_of("urgent:").await;
    bench
        .taps
        .give_at(event.as_str(), ADMIN, "🔕", T0 + 11 * HOUR);
    bench.at(T0 + 12 * HOUR);
    let now = bench.command(ALICE, "!updates").await;
    assert!(!now.contains("**Security**"), "{now}");

    insta::assert_snapshot!(
        "resumed_mute",
        bench.command(ADMIN, "!updates resume app").await
    );
    // the old 🔕 is still on the message: read again (every report, `!updates`), not counted
    let now = bench.command(ALICE, "!updates").await;
    assert!(now.contains("**Security** (1)"), "{now}");
    bench.restart().await;
    let ignored = bench.command(ALICE, "!updates ignored").await;
    assert!(
        ignored.contains("Nothing is snoozed or ignored."),
        "{ignored}"
    );
    // no second urgent message: it was told
    bench.urgent_turn().await;
    assert_eq!(bench.messages().await.len(), 2);

    // a 🔕 after the resume counts
    bench
        .taps
        .give_at(event.as_str(), ADMIN, "🔕", T0 + 13 * HOUR);
    bench.at(T0 + 14 * HOUR);
    let now = bench.command(ALICE, "!updates").await;
    assert!(!now.contains("**Security**"), "{now}");
}

#[tokio::test]
async fn reading_is_for_members_changing_for_admins() {
    let (bench, _) = bench_with_app().await;
    bench.round().await;
    insta::assert_snapshot!(
        "refused",
        bench.command(ALICE, "!updates snooze app 7d").await
    );
    bench.command(ALICE, "!updates ignore app").await;
    bench.command(ALICE, "!updates check").await;
    let now = bench.command(ALICE, "!updates").await;
    assert!(now.contains("app 1.0 → 1.1"), "{now}");
    insta::assert_snapshot!("now", now);
    insta::assert_snapshot!("component", bench.command(ALICE, "!updates app").await);
    insta::assert_snapshot!("status", bench.command(ALICE, "!updates status").await);
    insta::assert_snapshot!("help", bench.command(ALICE, "!updates help").await);
    insta::assert_snapshot!(
        "nothing_ignored",
        bench.command(ALICE, "!updates ignored").await
    );
    // another bot's command is not ours
    bench.no_answer(ALICE, "!garbage").await;
}

#[tokio::test]
async fn status_names_the_next_round() {
    let (bench, _) = bench_with_app().await;
    // no round yet: the loop starts one two minutes after the start
    let status = bench.command(ALICE, "!updates status").await;
    assert!(
        status.contains("No round yet · next about 2026-12-04 00:02"),
        "{status}"
    );
    // a round: the interval after its start (the bench has no round loop to plan one)
    bench.round().await;
    let status = bench.command(ALICE, "!updates status").await;
    assert!(status.contains("next about 2026-12-04 06:00"), "{status}");
    // the loop's plan, jitter and all, once it made one
    bench.core().set_next_round(Some(T0 + 5 * HOUR + 50 * 60));
    let status = bench.command(ALICE, "!updates status").await;
    assert!(status.contains("next about 2026-12-04 05:50"), "{status}");
    // past the plan (its round runs, or is overdue): soon
    bench.at(T0 + 6 * HOUR + 5 * 60);
    let status = bench.command(ALICE, "!updates status").await;
    assert!(status.contains("next about 2026-12-04 06:07"), "{status}");
}

#[tokio::test]
async fn names_that_mean_several_none_or_nonsense() {
    let (bench, _) = bench_with_app().await;
    bench.round().await;
    // the stack covers two releases: reading lists them, changing refuses
    insta::assert_snapshot!("several", bench.command(ALICE, "!updates web").await);
    insta::assert_snapshot!(
        "several_refused",
        bench.command(ADMIN, "!updates snooze web 7d").await
    );
    insta::assert_snapshot!(
        "unknown_name",
        bench.command(ALICE, "!updates nothing-here").await
    );
    for (body, name) in [
        ("!updates snooze app soon", "duration_words"),
        ("!updates snooze app 0d", "duration_zero"),
        ("!updates snooze app 99999w", "duration_huge"),
        ("!updates snooze app", "snooze_usage"),
        ("!updates resume", "resume_usage"),
        ("!updates ignore web/postgres", "ignore_nothing_open"),
    ] {
        insta::assert_snapshot!(name, bench.command(ADMIN, body).await);
    }
    // a key always covers one
    let answer = bench.command(ADMIN, "!updates snooze web/app 7d").await;
    assert!(answer.contains("Snoozed until"), "{answer}");
}

#[tokio::test]
async fn check_runs_a_round_and_answers_when_it_is_done() {
    let (bench, _) = bench_with_app().await;
    bench.at(T0 + 10 * HOUR);
    let first = bench.command(ADMIN, "!updates check").await;
    insta::assert_snapshot!("check", first);
    bench.deliver_outbox().await;
    assert_eq!(bench.messages().await.len(), 1);
    // at once again: the round that just ended is the answer
    insta::assert_snapshot!("check_again", bench.command(ADMIN, "!updates check").await);
    // one component
    let one = bench.command(ADMIN, "!updates check web/app").await;
    assert!(one.contains("**app** · web/app"), "{one}");
}

#[tokio::test]
async fn the_status_file_after_a_round() {
    let (bench, _) = bench_with_app().await;
    bench.round().await;
    let metrics = crate::metrics::Metrics::new();
    let core = bench.core();
    metrics.publish(&core.snapshot().unwrap(), core.now());
    let doc = mxbot_common::status::document("updates-bot", std::time::SystemTime::now());
    let json = serde_json::to_value(&doc).unwrap();
    let mut values = json!({
        "labelled_gauges": json["labelled_gauges"],
        "gauges": json["gauges"],
    });
    // the ages depend on the clock of the test
    for gauge in values["gauges"].as_array_mut().unwrap() {
        if gauge["name"] == "oldest_open_finding_age_seconds" {
            gauge["value"] = json!("<age>");
        }
    }
    insta::assert_json_snapshot!("status_file", values);
}

// ── devices and operating systems (contract 3) ──────────────────────────────────────────

const PROMETHEUS: &str = "http://prometheus.test:9090";

const DEVICES: &str = r#"
[prometheus]
url = "http://prometheus.test:9090"

[[observed]]
id = "unraid"
name = "Unraid"
query = "unraid_version"
latest = "unraid-releases"

[[observed]]
id = "opnsense"
name = "OPNsense"
query = "opnsense_version"
latest = "github-tags:opnsense/core"
versioning = 'regex:^(?<major>\d+)\.(?<minor>\d+)(?:\.(?<patch>\d+))?(?:_(?<build>\d+))?$'
series = "minor"

[[observed]]
id = "unifi"
name = "UniFi {model}"
query = "unifi_devices"
each = "name"
latest = "flag:unifi_upgradable"

[[observed]]
id = "switches"
name = "{model}"
query = "web_switches"
each = "switch"
version_label = "firmware"
latest = "none"
notes = "The vendor publishes no machine-readable firmware list."
"#;

/// Unraid 7.3.0 (7.4.1 is out), OPNsense 26.7.10 (27.1 is out), six U6 Lite flagged and two
/// U6 Mesh not, two switches; `without` a device missing from the answer.
fn devices(without: &str) -> Answers {
    const LITE: [&str; 6] = ["ap-1", "ap-2", "ap-3", "ap-4", "ap-5", "ap-6"];
    let mut aps: Vec<(Vec<(&str, &str)>, &str)> = Vec::new();
    let mut flags: Vec<(Vec<(&str, &str)>, &str)> = Vec::new();
    for name in LITE.iter().chain(&["ap-7", "ap-8"]) {
        if *name == without {
            continue;
        }
        let (model, version, flag) = if LITE.contains(name) {
            ("U6 Lite", "6.7.57.15670", "1")
        } else {
            ("U6 Mesh", "6.7.41.15623", "0")
        };
        aps.push((
            vec![("name", name), ("model", model), ("version", version)],
            "1",
        ));
        flags.push((vec![("name", name)], flag));
    }
    let aps: Vec<(&[(&str, &str)], &str)> = aps.iter().map(|(l, v)| (l.as_slice(), *v)).collect();
    let flags: Vec<(&[(&str, &str)], &str)> =
        flags.iter().map(|(l, v)| (l.as_slice(), *v)).collect();
    Answers::new()
        .named_query(
            PROMETHEUS,
            "unraid_version",
            &[(&[("version", "7.3.0")], "1")],
        )
        .named_query(
            PROMETHEUS,
            "opnsense_version",
            &[(&[("product", "OPNsense"), ("version", "26.7.10")], "1")],
        )
        .named_query(PROMETHEUS, "unifi_devices", &aps)
        .named_query(PROMETHEUS, "unifi_upgradable", &flags)
        .named_query(
            PROMETHEUS,
            "web_switches",
            &[
                (
                    &[
                        ("switch", "sw-1"),
                        ("model", "TL-SG108E"),
                        ("firmware", "1.0.0 Build 20171214 Rel.70092"),
                    ],
                    "1",
                ),
                (
                    &[
                        ("switch", "sw-2"),
                        ("model", "TL-SG108E"),
                        ("firmware", "1.0.0 Build 20171214 Rel.70092"),
                    ],
                    "1",
                ),
            ],
        )
        .route(
            Route::new(
                Method::Get,
                "https://releases.unraid.net/os?branch=stable&current_version=7.3.0",
                200,
            )
            .header("content-type", "application/json")
            .body(include_str!("../engine/tests/fixtures/unraid/newer.json")),
        )
        .github_tags("opnsense/core", &["27.1.b", "27.1", "26.7.10", "26.7.9"])
}

#[tokio::test]
async fn devices_and_systems_go_under_by_hand() {
    let bench = Bench::with_rules(DEVICES).await;
    bench.answer(&devices(""));
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    let rendered = bench.rendered().await;
    assert_eq!(rendered.len(), 1);
    insta::assert_snapshot!("first_inventory_by_hand", rendered[0]);
    insta::assert_snapshot!(
        "a_flagged_device",
        bench.command(ALICE, "!updates host/unifi/ap-1").await
    );

    // ap-8 is missing from the next answer: away
    bench.answer(&devices("ap-8"));
    bench.at(T0 + 16 * HOUR);
    bench.round().await;
    insta::assert_snapshot!(
        "status_with_devices",
        bench.command(ALICE, "!updates status").await
    );
}

#[tokio::test]
async fn a_device_name_with_blanks_works_in_every_command() {
    let bench = Bench::with_rules(DEVICES).await;
    bench.answer(&devices(""));
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    let one = bench.command(ALICE, "!updates UniFi U6 Lite").await;
    assert!(
        one.contains("\"UniFi U6 Lite\" means 6 components"),
        "{one}"
    );

    let snoozed = bench
        .command(ADMIN, "!updates snooze UniFi U6 Lite 4w")
        .await;
    assert!(snoozed.contains("host/unifi/ap-1"), "{snoozed}");
    let now = bench.command(ALICE, "!updates").await;
    assert!(!now.contains("UniFi U6 Lite"), "{now}");
    let resumed = bench.command(ADMIN, "!updates resume UniFi U6 Lite").await;
    assert!(resumed.contains("(6 lifted)"), "{resumed}");
    let now = bench.command(ALICE, "!updates").await;
    assert!(now.contains("UniFi U6 Lite 6.7.57.15670 ×6"), "{now}");

    // the flag has no version: ignoring it covers the flag at the version the device reports
    bench.command(ADMIN, "!updates ignore UniFi U6 Lite").await;
    let ignored = bench.command(ALICE, "!updates ignored").await;
    assert!(
        ignored.contains("host/unifi/ap-1 · ignored: the firmware update offered at 6.7.57.15670"),
        "{ignored}"
    );
    // a name with blanks and a version after it
    let answer = bench.command(ADMIN, "!updates ignore OPNsense 27.1").await;
    assert!(answer.contains("27.1"), "{answer}");
    let now = bench.command(ALICE, "!updates").await;
    assert!(!now.contains("OPNsense"), "{now}");
}

#[tokio::test]
async fn a_possible_advisory_is_counted_never_sent_and_a_list_not_read_is_said() {
    let (bench, _) = bench_with_app().await;
    bench.at(T0 + 10 * HOUR);
    bench.round().await;
    // a range that is not read: possible, no finding, no message
    bench.advisories.0.add_advisory(
        "org/app",
        updates_engine::testing::advisory("GHSA-pppp-pppp-pppp", Severity::Critical, "1.0", "1.1"),
    );
    bench.round().await;
    bench.urgent_turn().await;
    assert_eq!(bench.messages().await.len(), 1);
    let now = bench.command(ALICE, "!updates").await;
    assert!(
        now.contains("1 possible advisory, 1 new · `!updates security`"),
        "{now}"
    );
    let security = bench.command(ALICE, "!updates security").await;
    assert!(
        security.contains(
            "web/app 1.0 · GHSA-pppp-pppp-pppp, critical · the range \"1.0\" is not read"
        ),
        "{security}"
    );
    assert!(
        security.contains("/GHSA-pppp-pppp-pppp) · new"),
        "{security}"
    );
    // new since the first inventory: the weekly report counts it (U4c), once
    bench.at(T0 + 3 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Done);
    let messages = bench.messages().await;
    assert_eq!(messages.len(), 2);
    assert!(
        messages[1].contains("1 new possible advisory · `!updates security`"),
        "{}",
        messages[1]
    );
    bench.at(T0 + 10 * DAY + 9 * HOUR);
    assert_eq!(bench.weekly().await, Outcome::Skipped);
    let security = bench.command(ALICE, "!updates security").await;
    assert!(!security.contains(" · new"), "{security}");

    // ticked off: out of the list and the count, back with resume (U4c)
    let answer = bench
        .command(ADMIN, "!updates ignore web/app ghsa-pppp-pppp-pppp")
        .await;
    assert!(
        answer.contains("Ignored for web/app: the possible advisory GHSA-pppp-pppp-pppp."),
        "{answer}"
    );
    let security = bench.command(ALICE, "!updates security").await;
    assert!(security.contains("· none open"), "{security}");
    assert!(
        security.contains("1 possible advisory ignored · `!updates ignored`"),
        "{security}"
    );
    let ignored = bench.command(ALICE, "!updates ignored").await;
    assert!(
        ignored.contains("web/app · ignored: possible advisory GHSA-pppp-pppp-pppp"),
        "{ignored}"
    );
    let now = bench.command(ALICE, "!updates").await;
    assert!(!now.contains("possible"), "{now}");
    let answer = bench
        .command(ADMIN, "!updates ignore web/app GHSA-none-none-none")
        .await;
    assert!(
        answer.contains("GHSA-none-none-none is not among the possible advisories of web/app"),
        "{answer}"
    );
    // a confirmed advisory is not ticked off so
    bench.advisories.add("org/app", "1.1", Severity::Moderate);
    bench.round().await;
    let answer = bench
        .command(ADMIN, "!updates ignore web/app GHSA-abcd-1234-wxyz")
        .await;
    assert!(
        answer.contains("GHSA-abcd-1234-wxyz is confirmed for web/app, not only possible"),
        "{answer}"
    );
    let resumed = bench.command(ADMIN, "!updates resume web/app").await;
    assert!(resumed.contains("(1 lifted)"), "{resumed}");
    let security = bench.command(ALICE, "!updates security").await;
    assert!(security.contains("1 confirmed, 1 possible"), "{security}");
    // the list cannot be read: said, and what was found stays
    bench
        .advisories
        .0
        .fail(Some(updates_engine::LookupError::outage(
            "api.github.com",
            "HTTP 403",
        )));
    bench.round().await;
    let status = bench.command(ALICE, "!updates status").await;
    assert!(
        status.contains(
            "not read since 2026-12-14 09:00: web/app, web/postgres: api.github.com: HTTP 403"
        ),
        "{status}"
    );
    let security = bench.command(ALICE, "!updates security").await;
    assert!(security.contains("GHSA-pppp-pppp-pppp"), "{security}");
    assert!(security.contains("web/app: not read since"), "{security}");
}
