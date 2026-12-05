//! What the bot needs from the store between rounds: admins' decisions, security findings
//! through the advisory seam, rounds over some components, the state as a snapshot, and the
//! sources a round asked.

mod common;

use std::{collections::HashMap, sync::Arc};

use common::*;
use futures_util::future::BoxFuture;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use updates_engine::{
    check::{Advisories, Status},
    http::{Method, Route},
    inventory::Component,
    store::{Advisory, Decided, Detail, NewDecision, Offer, Severity, Slot},
    versions::Change,
    LookupError,
};

const HOST: &str = "registry.example";
const REPO: &str = "org/app";
const NAME: &str = "registry.example/org/app";

fn registry(tags: &[&str]) -> (Answers, HashMap<String, Pushed>) {
    let mut answers = Answers::new().tags(HOST, REPO, tags);
    let mut pushed = HashMap::new();
    for tag in tags {
        let (a, p) = answers.push(HOST, REPO, tag, tag, true);
        answers = a;
        pushed.insert((*tag).to_owned(), p);
    }
    (answers, pushed)
}

fn app(tag: &str, digest: &str) -> serde_json::Value {
    json!([image("web/app", NAME, tag, digest)])
}

/// An advisory for every version below `fixed`, fixed in `fixed`, installable when the
/// check offered that tag.
struct Fixed {
    fixed: &'static str,
    severity: Severity,
}

impl Advisories for Fixed {
    fn check<'a>(
        &'a self,
        component: &'a Component,
        offers: &'a [Offer],
    ) -> BoxFuture<'a, Result<Vec<Offer>, LookupError>> {
        Box::pin(async move {
            if component.version() >= self.fixed {
                return Ok(Vec::new());
            }
            Ok(vec![Offer {
                slot: Slot::Security,
                change: Change::Patch,
                target: "GHSA-test-0001".into(),
                digest: None,
                detail: Detail {
                    advisory: Some(Advisory {
                        severity: self.severity,
                        url: Some(
                            "https://github.com/example/app/security/advisories/GHSA-test-0001"
                                .into(),
                        ),
                        fixed: Some(self.fixed.into()),
                        installable: offers
                            .iter()
                            .find(|o| o.target == self.fixed)
                            .map(|o| o.target.clone()),
                    }),
                    ..Detail::default()
                },
            }])
        })
    }
}

fn decide(h: &Harness, what: Decided) {
    h.store
        .decide(&NewDecision {
            component_id: "web/app".into(),
            what,
            made_by: "@admin:example.org".into(),
            made_at: T0,
        })
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_advisory_is_a_security_finding_that_ends_when_the_fix_is_installed() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let engine = h
        .engine(Arc::new(answers.recorded()))
        .with_advisories(Arc::new(Fixed {
            fixed: "1.1",
            severity: Severity::High,
        }));
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    let c = component(&report, "web/app");
    assert_eq!(findings(c), vec!["update 1.1", "security GHSA-test-0001"]);
    assert!(c.findings[1].is_urgent());
    assert!(!c.findings[0].is_urgent());

    // installed: both end as installed, before any check
    h.clock.advance(DAY);
    h.stack("web", app("1.1", &pushed["1.1"].index));
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    assert!(component(&report, "web/app").findings.is_empty());
    let history = h.store.history("web/app").unwrap();
    assert!(history
        .iter()
        .all(|f| f.resolution.as_deref() == Some("installed")));
}

#[tokio::test(start_paused = true)]
async fn below_the_threshold_or_without_an_image_a_security_finding_is_not_urgent() {
    for (severity, tags) in [
        (Severity::Moderate, &["1.0", "1.1"][..]),
        (Severity::Critical, &["1.0"][..]),
    ] {
        let h = Harness::new("");
        let (answers, pushed) = registry(tags);
        h.stack("web", app("1.0", &pushed["1.0"].index));
        let engine = h
            .engine(Arc::new(answers.recorded()))
            .with_advisories(Arc::new(Fixed {
                fixed: "1.1",
                severity,
            }));
        let report = engine
            .round(&h.software(), &CancellationToken::new())
            .await
            .unwrap();
        let security = component(&report, "web/app")
            .findings
            .iter()
            .find(|f| f.slot == Slot::Security)
            .unwrap()
            .clone();
        assert!(!security.is_urgent(), "{severity:?} {tags:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn decisions_hide_findings_and_an_urgent_one_breaks_through_a_snooze() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1", "2.0"]);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    let engine = h
        .engine(Arc::new(answers.recorded()))
        .with_advisories(Arc::new(Fixed {
            fixed: "1.1",
            severity: Severity::Critical,
        }));
    engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    let open = h.store.open_findings(None).unwrap();
    let hidden = |now| {
        let decisions = h.store.decisions(now).unwrap();
        open.iter()
            .filter(|f| decisions.iter().any(|d| d.hides(f, now)))
            .map(|f| format!("{} {}", f.slot.as_str(), f.target))
            .collect::<Vec<_>>()
    };
    assert!(hidden(T0).is_empty());

    decide(
        &h,
        Decided::Snooze {
            until: T0 + 7 * DAY,
        },
    );
    assert_eq!(hidden(T0), vec!["update 1.1", "upgrade 2.0"]);
    // the snooze runs out and is gone
    assert!(hidden(T0 + 7 * DAY).is_empty());
    assert!(h.store.decisions(T0 + 7 * DAY).unwrap().is_empty());

    decide(
        &h,
        Decided::Ignore {
            version: Some("2.0".into()),
        },
    );
    assert_eq!(hidden(T0), vec!["upgrade 2.0"]);
    let security = open.iter().find(|f| f.slot == Slot::Security).unwrap();
    decide(
        &h,
        Decided::Acknowledge {
            finding: security.id,
        },
    );
    assert_eq!(hidden(T0), vec!["upgrade 2.0", "security GHSA-test-0001"]);

    // resume lifts everything, the 🔕 too (U3c), and keeps when
    assert_eq!(
        h.store.resume("web/app", "@admin:example.org", T0).unwrap(),
        2
    );
    assert!(hidden(T0).is_empty());
    assert!(h.store.decisions(T0).unwrap().is_empty());
    assert_eq!(h.store.resumed().unwrap()["web/app"], T0);

    decide(&h, Decided::Ignore { version: None });
    assert_eq!(hidden(T0).len(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_partial_round_checks_only_what_it_names() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1"]);
    h.stack(
        "web",
        json!([
            image("web/app", NAME, "1.0", &pushed["1.0"].index),
            image("web/other", NAME, "1.0", &pushed["1.0"].index),
        ]),
    );
    let report = h
        .engine(Arc::new(answers.recorded()))
        .round_of(
            &h.software(),
            Some(&["web/other".to_owned()]),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(ids(&report), vec!["web/other"]);
    let (last, complete) = h.store.last_rounds().unwrap();
    assert!(last.unwrap().partial);
    assert!(complete.is_none());
    assert!(h
        .store
        .check_state("web/app")
        .unwrap()
        .last_success
        .is_none());
}

#[tokio::test(start_paused = true)]
async fn the_snapshot_after_a_restart_shows_what_the_last_round_did() {
    let mut h = Harness::new("");
    let (answers, pushed) = registry(&["1.0", "1.1", "2.0"]);
    // 2.0 has no image for the platform: pending, first match wins
    let (no_amd64, _) = Answers::new().push(HOST, REPO, "2.0", "2.0", false);
    let answers = no_amd64.route_all(answers);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;
    h.restart();

    let engine = h.engine(Arc::new(answers.recorded()));
    let snapshot = engine.snapshot(T0).unwrap();
    let c = &snapshot.components[0];
    assert_eq!(c.status, Status::Behind);
    assert_eq!(findings(c), vec!["update 1.1"]);
    assert_eq!(c.pending.len(), 1, "{:?}", c.pending);
    assert_eq!(c.pending[0].target, "2.0");
    assert_eq!(c.source.as_deref(), Some("https://github.com/example/app"));
    assert_eq!(c.checked_at, Some(T0));
    assert!(snapshot.last_complete.is_some());
    let registry = |snapshot: &updates_engine::check::Snapshot| {
        snapshot
            .sources
            .iter()
            .find(|s| s.host == HOST)
            .unwrap()
            .clone()
    };
    assert_eq!(registry(&snapshot).last_ok, Some(T0));
    // the release notes were asked for and not answered (nothing recorded): not ok
    let github = snapshot
        .sources
        .iter()
        .find(|s| s.host == "api.github.com")
        .unwrap();
    assert_eq!(github.failing_since, Some(T0));

    // the registry goes down: the source and the component say so, the finding stays
    h.clock.advance(DAY);
    let down =
        Answers::new().route(Route::new(Method::Get, &format!("https://{HOST}/"), 503).prefix());
    h.round(&down).await;
    let snapshot = h
        .engine(Arc::new(down.recorded()))
        .snapshot(T0 + DAY)
        .unwrap();
    let c = &snapshot.components[0];
    assert!(
        matches!(c.status, Status::Unavailable { .. }),
        "{:?}",
        c.status
    );
    assert_eq!(findings(c), vec!["update 1.1"]);
    let source = registry(&snapshot);
    assert_eq!(source.last_ok, Some(T0));
    assert_eq!(source.failing_since, Some(T0 + DAY));
}

#[tokio::test(start_paused = true)]
async fn a_rate_limit_header_is_kept_per_host() {
    let h = Harness::new("");
    let (answers, pushed) = registry(&["1.0"]);
    let answers = Answers::new()
        .route(
            Route::new(
                Method::Get,
                &format!("https://{HOST}/v2/{REPO}/tags/list?n=1000"),
                200,
            )
            .header("content-type", "application/json")
            .header("ratelimit-remaining", "42;w=21600")
            .header("ratelimit-reset", "600")
            .body(json!({"name": REPO, "tags": ["1.0"]}).to_string()),
        )
        .route_all(answers);
    h.stack("web", app("1.0", &pushed["1.0"].index));
    h.round(&answers).await;
    let sources = h.store.sources().unwrap();
    let registry = sources.iter().find(|s| s.host == HOST).unwrap();
    assert_eq!(registry.remaining, Some(42));
    assert_eq!(registry.reset_at, Some(T0 + 600));
}
