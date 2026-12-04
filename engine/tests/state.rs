//! Findings over rounds: through the engine with a temporary store and recorded answers.
//!
//! The invariants: a failed check creates and ends nothing; a finding ends when the installed
//! version reaches it or a successful check no longer shows it; its age counts from the
//! engine's first sighting, also across restarts.

mod common;

use std::{collections::HashMap, sync::Arc};

use common::*;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use updates_engine::{
    check::Status,
    clock::Clock,
    http::{Method, Route},
};

const HOST: &str = "registry.example";
const REPO: &str = "org/app";
const NAME: &str = "registry.example/org/app";

/// A registry with `tags`, each an image with linux/amd64 built from `<tag>` (so a different
/// build string is a rebuild).
fn registry(tags: &[&str]) -> (Answers, HashMap<String, Pushed>) {
    with_builds(&tags.iter().map(|t| (*t, *t)).collect::<Vec<_>>())
}

fn with_builds(tags: &[(&str, &str)]) -> (Answers, HashMap<String, Pushed>) {
    let names: Vec<&str> = tags.iter().map(|(t, _)| *t).collect();
    let mut answers = Answers::new().tags(HOST, REPO, &names);
    let mut pushed = HashMap::new();
    for (tag, build) in tags {
        let (a, p) = answers.push(HOST, REPO, tag, build, true);
        answers = a;
        pushed.insert((*tag).to_owned(), p);
    }
    (answers, pushed)
}

fn down() -> Answers {
    Answers::new().route(Route::new(Method::Get, &format!("https://{HOST}/"), 503).prefix())
}

fn app(tag: &str, digest: &str) -> serde_json::Value {
    json!([image("web/app", NAME, tag, digest)])
}

#[tokio::test(start_paused = true)]
async fn the_first_round_on_an_empty_state_finds_update_and_upgrade() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1", "2.0", "latest"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    assert_eq!(c.status, Status::Behind);
    assert_eq!(offers(c), vec!["update 1.1", "upgrade 2.0"]);
    assert_eq!(findings(c), vec!["update 1.1", "upgrade 2.0"]);
    assert!(c
        .findings
        .iter()
        .all(|f| f.first_seen == T0 && f.last_seen == T0));
    assert_eq!(c.offers[0].digest, Some(pushed["1.1"].index.clone()));
    assert_eq!(c.offers[0].change.as_str(), "minor");
    assert_eq!(c.offers[1].change.as_str(), "major");
    // the installed image's label gave the source
    assert_eq!(c.source.as_deref(), Some("https://github.com/example/app"));
    assert!(!report.interrupted);
}

#[tokio::test(start_paused = true)]
async fn age_counts_from_the_first_sighting_across_restarts() {
    let mut h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let first = h.round(&answers).await;
    let id = component(&first, "web/app").findings[0].id;

    h.clock.advance(3 * DAY);
    h.restart();
    let later = h.round(&answers).await;
    let f = &component(&later, "web/app").findings[0];
    assert_eq!((f.id, f.first_seen, f.last_seen), (id, T0, T0 + 3 * DAY));
}

#[tokio::test(start_paused = true)]
async fn an_outage_creates_nothing_and_ends_nothing() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));

    // on an empty state: no findings, and the source is named
    let report = h.round(&down()).await;
    let c = component(&report, "web/app");
    assert!(is_unavailable(c), "{:?}", c.status);
    assert!(c.findings.is_empty());
    assert_eq!(report.outages.len(), 1);
    assert_eq!(report.outages[0].host, HOST);

    h.clock.advance(DAY);
    let report = h.round(&answers).await;
    assert_eq!(findings(component(&report, "web/app")), vec!["update 1.1"]);

    // the registry fails again: the finding stays as it was, last_seen too
    h.clock.advance(DAY);
    let report = h.round(&down()).await;
    let c = component(&report, "web/app");
    assert!(is_unavailable(c));
    assert_eq!(findings(c), vec!["update 1.1"]);
    assert_eq!(c.findings[0].last_seen, T0 + DAY);
    let state = h.store.check_state("web/app").unwrap();
    assert_eq!(state.last_success, Some(T0 + DAY));
    assert_eq!(state.failing_since, Some(T0 + 2 * DAY));
}

#[tokio::test(start_paused = true)]
async fn a_permanent_failure_ends_nothing_either() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;
    let gone = Answers::new().route(Route::new(
        Method::Get,
        &format!("https://{HOST}/v2/{REPO}/tags/list?n=1000"),
        404,
    ));
    let report = h.round(&gone).await;
    let c = component(&report, "web/app");
    assert!(is_unknown(c), "{:?}", c.status);
    assert_eq!(findings(c), vec!["update 1.1"]);
    assert!(report.outages.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_newer_candidate_supersedes_and_a_vanished_one_is_gone() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1", "2.0"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;

    h.clock.advance(DAY);
    // 1.2 is out, and 2.0 was withdrawn
    let (answers, _) = registry(&["1.0", "1.1", "1.2"]);
    let report = h.round(&answers).await;
    assert_eq!(findings(component(&report, "web/app")), vec!["update 1.2"]);
    let history = h.store.history("web/app").unwrap();
    let ended: Vec<(String, Option<String>)> = history
        .iter()
        .map(|f| (f.target.clone(), f.resolution.clone()))
        .collect();
    assert_eq!(
        ended,
        vec![
            ("1.1".to_owned(), Some("superseded".to_owned())),
            ("2.0".to_owned(), Some("gone".to_owned())),
            ("1.2".to_owned(), None),
        ]
    );
    let new = history.iter().find(|f| f.target == "1.2").unwrap();
    assert_eq!(new.first_seen, T0 + DAY);
}

#[tokio::test(start_paused = true)]
async fn installing_the_target_ends_the_finding_even_when_the_check_then_fails() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1", "2.0"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;

    h.clock.advance(DAY);
    h.stack("web", app("1.1", &pushed["1.1"].index));
    let report = h.round(&down()).await;
    let c = component(&report, "web/app");
    assert!(is_unavailable(c));
    assert_eq!(c.installed, "1.1");
    // update 1.1 is installed; the upgrade waits for a successful check
    assert_eq!(findings(c), vec!["upgrade 2.0"]);
    let update = &h.store.history("web/app").unwrap()[0];
    assert_eq!(update.resolution.as_deref(), Some("installed"));
    assert_eq!(update.resolved_at, Some(T0 + DAY));
}

#[tokio::test(start_paused = true)]
async fn moving_past_a_target_counts_as_installing_it() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1", "1.2"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;
    h.stack("web", app("1.2", &pushed["1.2"].index));
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    assert_eq!(c.status, Status::Current);
    assert_eq!(
        h.store.history("web/app").unwrap()[0].resolution.as_deref(),
        Some("installed")
    );
}

#[tokio::test(start_paused = true)]
async fn going_back_finds_the_update_again_as_new() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;
    h.clock.advance(DAY);
    h.stack("web", app("1.1", &pushed["1.1"].index));
    h.round(&answers).await;
    h.clock.advance(DAY);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    assert_eq!(findings(c), vec!["update 1.1"]);
    assert_eq!(c.findings[0].first_seen, T0 + 2 * DAY);
    assert_eq!(h.store.history("web/app").unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn another_scheme_ends_the_old_findings_by_a_successful_check() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1", "1.0-alpine", "1.1-alpine", "1.2-alpine"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;
    h.clock.advance(DAY);
    // to the alpine variant: 1.1 is not "reached" (another suffix), the check replaces it
    h.stack("web", app("1.0-alpine", &pushed["1.0-alpine"].index));
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    assert_eq!(findings(c), vec!["update 1.2-alpine"]);
    let old = &h.store.history("web/app").unwrap()[0];
    assert_eq!(
        (old.target.as_str(), old.resolution.as_deref()),
        ("1.1", Some("superseded"))
    );
}

#[tokio::test(start_paused = true)]
async fn a_tag_outside_the_scheme_is_unknown_and_keeps_the_findings() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1", "latest"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;
    h.stack("web", app("latest", &pushed["latest"].index));
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    match &c.status {
        Status::Unknown { reason } => assert_eq!(
            reason,
            r#"tag "latest" is not a version under docker versioning"#
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(findings(c), vec!["update 1.1"]);
}

#[tokio::test(start_paused = true)]
async fn a_component_that_leaves_and_returns() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    let pin = &pushed["1.0"].index;
    h.stack(
        "web",
        json!([
            image("web/app", NAME, "1.0", pin),
            image("web/db", NAME, "1.1", &pushed["1.1"].index)
        ]),
    );
    h.round(&answers).await;

    h.clock.advance(DAY);
    h.stack(
        "web",
        json!([image("web/db", NAME, "1.1", &pushed["1.1"].index)]),
    );
    let report = h.round(&answers).await;
    assert_eq!(ids(&report), vec!["web/db"]);
    let ended = &h.store.history("web/app").unwrap()[0];
    assert_eq!(ended.resolution.as_deref(), Some("removed"));

    h.clock.advance(DAY);
    h.stack(
        "web",
        json!([
            image("web/app", NAME, "1.0", pin),
            image("web/db", NAME, "1.1", &pushed["1.1"].index)
        ]),
    );
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    assert_eq!(findings(c), vec!["update 1.1"]);
    assert_eq!(c.findings[0].first_seen, T0 + 2 * DAY);
}

#[tokio::test(start_paused = true)]
async fn a_broken_file_keeps_the_stack_as_it_was_and_checked() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;

    for broken in [
        "{\"schema\": 1, \"stack\": \"web\", \"compo",
        "",
        "[]",
        r#"{"schema": 2, "stack": "web", "release": "x", "components": []}"#,
    ] {
        h.clock.advance(DAY);
        h.write_raw("web.json", broken);
        let report = h.round(&answers).await;
        let c = component(&report, "web/app");
        assert!(c.stale.is_some(), "{broken:?}");
        assert_eq!(report.stale_stacks.len(), 1);
        // still checked with its last known pin, the finding still open
        assert_eq!(findings(c), vec!["update 1.1"]);
        assert_eq!(c.findings[0].last_seen, h.clock.now());
    }

    // a file in good order again ends the staleness
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let report = h.round(&answers).await;
    assert!(component(&report, "web/app").stale.is_none());
    assert!(report.stale_stacks.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_stack_without_its_file_is_away_and_comes_back_as_it_was() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.stack(
        "api",
        json!([image("api/app", NAME, "1.0", &pushed["1.0"].index)]),
    );
    h.round(&answers).await;

    // a deploy takes the file away for a while: the stack is not deployed
    h.clock.advance(DAY);
    h.remove("web.json");
    let recorded = Arc::new(answers.recorded());
    let report = h
        .engine(recorded.clone())
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(ids(&report), vec!["api/app"], "not checked, not reported");
    assert_eq!(report.absent_stacks.len(), 1);
    assert_eq!(report.absent_stacks[0].absent_since, Some(T0 + DAY));
    assert!(report.stale_stacks.is_empty());
    // not counted either
    let open = h.store.open_findings(None).unwrap();
    assert_eq!(
        open.iter()
            .map(|f| f.component_id.as_str())
            .collect::<Vec<_>>(),
        vec!["api/app"]
    );

    // back: the same finding, first seen when it was first seen
    h.clock.advance(DAY);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    assert_eq!(findings(c), vec!["update 1.1"]);
    assert_eq!(c.findings[0].first_seen, T0);
    assert_eq!(h.store.history("web/app").unwrap().len(), 1);
    assert!(report.absent_stacks.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_stack_away_for_30_days_is_forgotten() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;
    h.remove("web.json");
    h.round(&answers).await;
    h.clock.advance(29 * DAY);
    h.round(&answers).await;
    assert!(h.store.history("web/app").unwrap()[0].resolved_at.is_none());
    h.clock.advance(DAY);
    let report = h.round(&answers).await;
    assert!(report.absent_stacks.is_empty());
    assert!(h.store.stacks().unwrap().is_empty());
    assert_eq!(
        h.store.history("web/app").unwrap()[0].resolution.as_deref(),
        Some("removed")
    );
    // and coming back much later is a new start
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let report = h.round(&answers).await;
    assert_eq!(
        component(&report, "web/app").findings[0].first_seen,
        T0 + 30 * DAY
    );
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_directory_keeps_everything() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;
    std::fs::remove_dir_all(h.software()).unwrap();
    let report = h.round(&answers).await;
    assert!(report.inventory_error.is_some());
    let c = component(&report, "web/app");
    assert!(c.stale.as_deref().unwrap().contains("directory unreadable"));
    assert_eq!(findings(c), vec!["update 1.1"]);
}

#[tokio::test(start_paused = true)]
async fn a_newer_contract_is_not_guessed_at() {
    let h = Harness::new("");
    h.write_raw(
        "web.json",
        r#"{"schema": 2, "stack": "web", "release": "x", "components": []}"#,
    );
    let report = h.round(&Answers::new()).await;
    assert!(report.components.is_empty());
    // nothing known about the stack yet, so nothing to mark: but nothing is invented either
    assert!(h.store.components().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_rebuild_is_a_new_image_for_the_platform_under_the_same_tag() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    let old = pushed["1.1"].index.clone();
    h.stack("web", app("1.1", &old));
    let report = h.round(&answers).await;
    assert_eq!(component(&report, "web/app").status, Status::Current);

    // 1.1 rebuilt: a new amd64 image (the old index is still known by digest)
    let (rebuilt, now) = with_builds(&[("1.0", "1.0"), ("1.1", "1.1 rebuilt")]);
    let (rebuilt, _) = rebuilt.push(HOST, REPO, "old-1.1", "1.1", true);
    let report = h.round(&rebuilt).await;
    let c = component(&report, "web/app");
    assert_eq!(offers(c), vec!["rebuild 1.1"]);
    assert_eq!(c.offers[0].digest, Some(now["1.1"].index.clone()));

    // deploying the new digest ends it
    h.stack("web", app("1.1", &now["1.1"].index));
    let report = h.round(&rebuilt).await;
    assert_eq!(component(&report, "web/app").status, Status::Current);
    assert_eq!(
        h.store.history("web/app").unwrap()[0].resolution.as_deref(),
        Some("installed")
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_index_with_the_same_platform_image_is_no_rebuild() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.1", &pushed["1.1"].index));
    h.round(&answers).await;
    // the tag now points at an index that adds riscv64 and keeps the amd64 image
    let mut answers = Answers::new().tags(HOST, REPO, &["1.0", "1.1"]);
    let (a, _) = answers.push(HOST, REPO, "old-1.1", "1.1", true);
    let (a, repushed) = a.repush_index(HOST, REPO, "1.1", "1.1", "riscv");
    answers = a;
    assert_ne!(repushed.index, pushed["1.1"].index);
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    assert_eq!(c.status, Status::Current, "{:?}", c.offers);
}

#[tokio::test(start_paused = true)]
async fn a_candidate_without_the_platform_waits_and_is_no_finding() {
    let h = Harness::new("");
    let mut answers = Answers::new().tags(HOST, REPO, &["1.0", "1.1"]);
    let (a, installed) = answers.push(HOST, REPO, "1.0", "1.0", true);
    let (a, _) = a.push(HOST, REPO, "1.1", "1.1", false);
    answers = a;
    h.stack("web", app("1.0", &installed.index));
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    assert_eq!(c.status, Status::Current);
    assert!(c.findings.is_empty());
    assert_eq!(c.pending.len(), 1);
    assert_eq!(c.pending[0].target, "1.1");
    assert_eq!(c.pending[0].reason, "no linux/amd64 image yet");
}

#[tokio::test(start_paused = true)]
async fn identical_pins_are_asked_once() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    let pin = &pushed["1.0"].index;
    for stack in ["one", "two", "three"] {
        h.stack(
            stack,
            json!([image(&format!("{stack}/app"), NAME, "1.0", pin)]),
        );
    }
    let recorded = Arc::new(answers.recorded());
    let report = h
        .engine(recorded.clone())
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    assert!(report
        .components
        .iter()
        .all(|c| findings(c) == vec!["update 1.1"]));
    let calls = recorded.calls();
    let tag_lists = calls
        .iter()
        .filter(|c| c.url.contains("/tags/list"))
        .count();
    let heads = calls.iter().filter(|c| c.method == Method::Head).count();
    assert_eq!((tag_lists, heads), (1, 1), "{calls:#?}");
}

#[tokio::test(start_paused = true)]
async fn a_disabled_component_is_not_checked_and_gets_no_findings() {
    let h = Harness::new(
        "[[rules]]\nmatch = [\"registry.example/**\"]\nenabled = false\nnotes = \"set by hand\"\n",
    );
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let report = h.round(&answers).await;
    let c = component(&report, "web/app");
    assert!(matches!(c.status, Status::NotChecked { .. }));
    assert!(c.findings.is_empty());
    assert_eq!(c.notes.as_deref(), Some("set by hand"));
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_round_changes_no_finding() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let cancel = CancellationToken::new();
    cancel.cancel();
    let report = h
        .engine(Arc::new(answers.recorded()))
        .round(&h.software(), &cancel)
        .await
        .unwrap();
    assert!(report.interrupted);
    let c = component(&report, "web/app");
    assert!(
        matches!(&c.status, Status::NotChecked { reason } if reason == "the round ended first")
    );
    assert!(h.store.open_findings(None).unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_same_state_and_answers_give_the_same_report() {
    let run = || async {
        let h = Harness::new("");
        let (answers, pushed) = registry(&["1.0", "1.1", "2.0", "2.1"]);
        h.stack("web", app("1.0", &pushed["1.0"].index));
        h.stack(
            "api",
            json!([image("api/app", NAME, "2.0", &pushed["2.0"].index)]),
        );
        serde_json::to_string(&h.round(&answers).await).unwrap()
    };
    assert_eq!(run().await, run().await);
}
