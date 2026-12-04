//! GitHub, Forgejo and npm behind one interface, and commits followed on a branch.

mod common;

use std::sync::Arc;

use common::*;
use serde_json::json;
use updates_engine::{
    check::Status,
    clock::{Jitter, ManualClock},
    config::{GitHubRepo, Secret},
    http::{Http, Method, Recorded, Route},
    sources::{Datasource, Sources},
    store::Store,
    LookupError,
};

const HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";
const OLD: &str = "0123456789abcdef0123456789abcdef01234567";

fn sources(routes: Vec<Route>, token: Option<&str>) -> (Arc<Recorded>, Sources) {
    let recorded = Arc::new(Recorded::new(routes));
    let http = Http::recorded(
        recorded.clone(),
        options(),
        ManualClock::at(T0),
        Arc::new(Jitter::seeded(1)),
    );
    let store = Arc::new(Store::open_in_memory().unwrap());
    (recorded, Sources::new(http, store, token.map(Secret::new)))
}

fn repo() -> GitHubRepo {
    GitHubRepo::parse("https://github.com/example/app").unwrap()
}

#[tokio::test(start_paused = true)]
async fn github_releases_are_asked_with_the_last_etag() {
    let url = "https://api.github.com/repos/example/app/releases?per_page=100";
    let body = json!([
        {"tag_name": "v1.2.0", "html_url": "https://github.com/example/app/releases/tag/v1.2.0", "published_at": "2026-11-30T10:00:00Z"},
        {"tag_name": "v1.3.0-rc1", "draft": true}
    ])
    .to_string();
    let recorded = Arc::new(Recorded::new(vec![
        Route::new(Method::Get, url, 200)
            .header("etag", "W/\"one\"")
            .body(body)
            .times(1),
        Route::new(Method::Get, url, 304),
    ]));
    let store = Arc::new(Store::open_in_memory().unwrap());
    let round = || {
        Sources::new(
            Http::recorded(
                recorded.clone(),
                options(),
                ManualClock::at(T0),
                Arc::new(Jitter::seeded(1)),
            ),
            store.clone(),
            Some(Secret::new("ghp_test")),
        )
    };
    let source = Datasource::GitHubReleases(repo());
    let first = round().releases(&source).await.unwrap();
    // the second round's 304 gives the same list
    let second = round().releases(&source).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(first.releases.len(), 1, "drafts are left out");
    let release = first.find("1.2.0").unwrap();
    assert_eq!(release.published.as_deref(), Some("2026-11-30T10:00:00Z"));
    let calls = recorded.calls();
    assert_eq!(calls.len(), 2);
    assert!(
        calls.iter().all(|c| c.authorized),
        "the token goes to GitHub"
    );
}

#[tokio::test(start_paused = true)]
async fn the_github_token_never_goes_elsewhere() {
    let (recorded, s) = sources(
        vec![
            Route::new(Method::Get, "https://registry.npmjs.org/ep_example", 200)
                .body(r#"{"dist-tags":{"latest":"1.0.1"},"versions":{"1.0.0":{},"1.0.1":{},"2.0.0-beta.1":{}}}"#),
            Route::new(Method::Get, "https://codeberg.org/api/v1/repos/forgejo/forgejo/releases?limit=50", 200)
                .body(r#"[{"tag_name":"v15.0.1","html_url":"https://codeberg.org/forgejo/forgejo/releases/tag/v15.0.1"}]"#),
        ],
        Some("ghp_test"),
    );
    let npm = s
        .releases(&Datasource::Npm("ep_example".into()))
        .await
        .unwrap();
    assert_eq!(npm.latest.as_deref(), Some("1.0.1"));
    assert_eq!(npm.releases.len(), 3);
    let forgejo = Datasource::for_repository("https://codeberg.org/forgejo/forgejo").unwrap();
    let list = s.releases(&forgejo).await.unwrap();
    assert!(list.find("15.0.1").is_some());
    assert!(recorded.calls().iter().all(|c| !c.authorized));
}

#[tokio::test(start_paused = true)]
async fn a_spent_github_budget_is_an_outage_and_a_missing_repository_permanent() {
    let (_, s) = sources(
        vec![
            Route::new(
                Method::Get,
                "https://api.github.com/repos/example/app/releases?per_page=100",
                403,
            )
            .header("x-ratelimit-remaining", "0")
            .header("x-ratelimit-reset", &(T0 + 3600).to_string()),
            Route::new(
                Method::Get,
                "https://api.github.com/repos/example/gone/tags?per_page=100",
                404,
            ),
        ],
        None,
    );
    match s.releases(&Datasource::GitHubReleases(repo())).await {
        Err(LookupError::Outage { host, .. }) => assert_eq!(host, "api.github.com"),
        other => panic!("{other:?}"),
    }
    let gone = GitHubRepo::parse("https://github.com/example/gone").unwrap();
    match s.releases(&Datasource::GitHubTags(gone)).await {
        // the budget is spent: GitHub is not asked again in this round
        Err(LookupError::Outage { reason, .. }) => {
            assert!(reason.contains("rate limit"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn github_tags_are_paged() {
    let first = "https://api.github.com/repos/example/app/tags?per_page=100";
    let second = "https://api.github.com/repos/example/app/tags?per_page=100&page=2";
    let (_, s) = sources(
        vec![
            Route::new(Method::Get, first, 200)
                .header(
                    "link",
                    &format!(r#"<{second}>; rel="next", <{second}>; rel="last""#),
                )
                .body(r#"[{"name":"v0.4.1"},{"name":"v0.4.0"}]"#),
            Route::new(Method::Get, second, 200).body(r#"[{"name":"v0.3.0"}]"#),
        ],
        None,
    );
    let tags = s.releases(&Datasource::GitHubTags(repo())).await.unwrap();
    let names: Vec<&str> = tags.releases.iter().map(|r| r.version.as_str()).collect();
    assert_eq!(names, vec!["v0.4.1", "v0.4.0", "v0.3.0"]);
}

#[test]
fn unsupported_datasources_say_so() {
    assert_eq!(
        Datasource::for_package("pypi", "requests").unwrap_err(),
        r#"the datasource "pypi" is not supported"#
    );
    assert!(Datasource::for_package("github-tags", "just-a-name").is_err());
    assert!(Datasource::for_package("forgejo-releases", "codeberg.org/forgejo").is_err());
}

fn commit_routes(base: &str, status: &str, ahead: u64) -> Answers {
    Answers::new()
        .route(
            Route::new(
                Method::Get,
                "https://api.github.com/repos/example/app/commits/main",
                200,
            )
            .body(format!("{HEAD}\n")),
        )
        .route(
            Route::new(
                Method::Get,
                &format!(
                    "https://api.github.com/repos/example/app/compare/{base}...{HEAD}?per_page=1"
                ),
                200,
            )
            .body(json!({"status": status, "ahead_by": ahead, "behind_by": 0}).to_string()),
        )
}

#[tokio::test(start_paused = true)]
async fn a_source_behind_its_branch_has_the_commits_as_a_finding() {
    let h = Harness::new("");
    let source = |commit: &str| json!([{"id": "web/portal", "kind": "source", "repository": "https://github.com/example/app.git", "commit": commit}]);
    h.stack("web", source(OLD));
    let report = h.round(&commit_routes(OLD, "ahead", 3)).await;
    let c = component(&report, "web/portal");
    assert_eq!(offers(c), vec!["commits main"]);
    let detail = &c.offers[0].detail;
    assert_eq!(
        (detail.commits, detail.head.as_deref()),
        (Some(3), Some(HEAD))
    );
    assert_eq!(
        detail.notes.as_deref(),
        Some(format!("https://github.com/example/app/compare/{OLD}...{HEAD}").as_str())
    );

    // deploying the head ends it, and the branch has nothing newer
    h.stack("web", source(HEAD));
    let report = h.round(&commit_routes(OLD, "ahead", 3)).await;
    let c = component(&report, "web/portal");
    assert_eq!(c.status, Status::Current);
    assert_eq!(
        h.store.history("web/portal").unwrap()[0]
            .resolution
            .as_deref(),
        Some("installed")
    );
}

#[tokio::test(start_paused = true)]
async fn an_image_built_from_a_commit_follows_its_branch() {
    let h = Harness::new(
        "[[rules]]\nmatch = [\"docker.io/example/**\"]\nfollow = \"commit\"\nrepository = \"https://github.com/example/{path}\"\n",
    );
    let tag = format!("sha-{}", &OLD[..12]);
    h.stack(
        "bots",
        json!([image(
            "bots/app",
            "docker.io/example/app",
            &tag,
            &format!("sha256:{}", "a".repeat(64))
        )]),
    );
    let report = h.round(&commit_routes(&OLD[..12], "diverged", 2)).await;
    let c = component(&report, "bots/app");
    assert_eq!(offers(c), vec!["commits main"]);
    assert!(c.offers[0].detail.diverged);

    // a tag that names no commit is unknown, not current
    h.stack(
        "bots",
        json!([image(
            "bots/app",
            "docker.io/example/app",
            "latest",
            &format!("sha256:{}", "a".repeat(64))
        )]),
    );
    let report = h.round(&commit_routes(&OLD[..12], "ahead", 2)).await;
    assert!(is_unknown(component(&report, "bots/app")));
}

#[tokio::test(start_paused = true)]
async fn a_package_is_checked_against_its_datasource() {
    let h = Harness::new("");
    h.stack(
        "pad",
        json!([{"id": "pad/plugin", "kind": "package", "datasource": "npm", "name": "ep_example", "version": "1.0.0"}]),
    );
    let answers = Answers::new().route(
        Route::new(Method::Get, "https://registry.npmjs.org/ep_example", 200).body(
            r#"{"dist-tags":{"latest":"1.0.1"},"versions":{"1.0.0":{},"1.0.1":{},"1.0.2":{}}}"#,
        ),
    );
    let report = h.round(&answers).await;
    let c = component(&report, "pad/plugin");
    // 1.0.2 is published but not latest: npm's dist-tag caps it, as Renovate does
    assert_eq!(offers(c), vec!["update 1.0.1"]);
    assert_eq!(
        c.offers[0].detail.notes.as_deref(),
        Some("https://www.npmjs.com/package/ep_example/v/1.0.1")
    );
}
