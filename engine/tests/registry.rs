//! The registry client against recorded answers: tokens, pages, limits, digests, platforms and
//! answers that are cut short or make no sense.

mod common;

use std::{sync::Arc, time::Duration};

use common::*;
use updates_engine::{
    clock::{Jitter, ManualClock},
    http::{Http, HttpOptions, Method, Recorded, Route},
    registry::{sha256, ImageName, Platform, Registry, MAX_PAGES},
    store::Store,
    LookupError,
};

const HOST: &str = "registry.example";
const REPO: &str = "org/app";

struct Setup {
    recorded: Arc<Recorded>,
    registry: Registry,
    store: Arc<Store>,
}

fn setup(answers: Answers) -> Setup {
    setup_with(answers, options())
}

fn setup_with(answers: Answers, options: HttpOptions) -> Setup {
    let recorded = Arc::new(answers.recorded());
    let store = Arc::new(Store::open_in_memory().unwrap());
    let http = Http::recorded(
        recorded.clone(),
        options,
        ManualClock::at(T0),
        Arc::new(Jitter::seeded(7)),
    );
    Setup {
        recorded,
        registry: Registry::new(http, store.clone(), &[]),
        store,
    }
}

fn image() -> ImageName {
    ImageName::parse(&format!("{HOST}/{REPO}")).unwrap()
}

fn amd64() -> Platform {
    Platform::parse("linux/amd64").unwrap()
}

fn tags_url(query: &str) -> String {
    format!("https://{HOST}/v2/{REPO}/tags/list?{query}")
}

fn calls(setup: &Setup) -> Vec<String> {
    setup
        .recorded
        .calls()
        .iter()
        .map(|c| format!("{c}{}", if c.authorized { " (token)" } else { "" }))
        .collect()
}

fn outage(result: Result<impl std::fmt::Debug, LookupError>) -> String {
    match result {
        Err(LookupError::Outage { host, reason }) => format!("{host}: {reason}"),
        other => panic!("expected an outage, got {other:?}"),
    }
}

fn permanent(result: Result<impl std::fmt::Debug, LookupError>) -> String {
    match result {
        Err(LookupError::Permanent(reason)) => reason,
        other => panic!("expected a permanent failure, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn a_token_is_fetched_from_the_challenge_and_reused() {
    let challenge = r#"Bearer realm="https://auth.example/token",service="registry.example",scope="repository:org/app:pull""#;
    let answers = Answers::new()
        .route(
            Route::new(Method::Get, &tags_url("n=1000"), 401)
                .authorized(false)
                .header("WWW-Authenticate", challenge),
        )
        .route(
            Route::new(
                Method::Get,
                "https://auth.example/token?service=registry.example&scope=repository%3Aorg%2Fapp%3Apull",
                200,
            )
            .authorized(false)
            .body(r#"{"token":"t0k3n","expires_in":300}"#),
        )
        .route(
            Route::new(Method::Get, &tags_url("n=1000"), 200)
                .authorized(true)
                .body(r#"{"name":"org/app","tags":["1.0","1.1"]}"#),
        )
        .route(
            Route::new(Method::Head, &format!("https://{HOST}/v2/{REPO}/manifests/1.1"), 200)
                .authorized(true)
                .header("docker-content-digest", &sha256(b"m")),
        );
    let s = setup(answers);
    let tags = s.registry.tags(&image()).await.unwrap();
    assert_eq!(*tags, vec!["1.0", "1.1"]);
    s.registry.head(&image(), "1.1").await.unwrap();
    assert_eq!(
        calls(&s),
        vec![
            format!("GET {}", tags_url("n=1000")),
            "GET https://auth.example/token?service=registry.example&scope=repository%3Aorg%2Fapp%3Apull".to_owned(),
            format!("GET {} (token)", tags_url("n=1000")),
            format!("HEAD https://{HOST}/v2/{REPO}/manifests/1.1 (token)"),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_token_realm_that_is_not_https_is_refused() {
    let answers = Answers::new().route(Route::new(Method::Get, &tags_url("n=1000"), 401).header(
        "www-authenticate",
        r#"Bearer realm="http://auth.example/token""#,
    ));
    let s = setup(answers);
    let why = permanent(s.registry.tags(&image()).await);
    assert!(why.contains("is not https"), "{why}");
    assert_eq!(s.recorded.calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_basic_challenge_without_a_login_is_permanent() {
    let answers = Answers::new().route(
        Route::new(Method::Get, &tags_url("n=1000"), 401)
            .header("www-authenticate", r#"Basic realm="registry""#),
    );
    let why = permanent(setup(answers).registry.tags(&image()).await);
    assert!(why.contains("asks for a login"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn pages_are_followed_and_ghcr_n_0_is_set_back() {
    let answers = Answers::new()
        .route(
            Route::new(Method::Get, &tags_url("n=1000"), 200)
                .header(
                    "link",
                    &format!(r#"</v2/{REPO}/tags/list?last=b&n=0>; rel="next""#),
                )
                .body(r#"{"tags":["a","b"]}"#),
        )
        .route(
            Route::new(Method::Get, &tags_url("last=b&n=1000"), 200)
                .header(
                    "link",
                    &format!(r#"<https://{HOST}/v2/{REPO}/tags/list?last=c&n=1000>; rel="next""#),
                )
                .body(r#"{"tags":["c"]}"#),
        )
        .route(Route::new(Method::Get, &tags_url("last=c&n=1000"), 200).body(r#"{"tags":null}"#));
    let s = setup(answers);
    assert_eq!(
        *s.registry.tags(&image()).await.unwrap(),
        vec!["a", "b", "c"]
    );
    assert_eq!(s.recorded.calls().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_list_longer_than_the_limit_is_unknown_not_cut() {
    // every page points at the next: the limit ends it, with a reason that says so
    let answers = Answers::new().route(
        Route::new(Method::Get, &tags_url(""), 200)
            .prefix()
            .header(
                "link",
                &format!(r#"</v2/{REPO}/tags/list?last=x&n=1000>; rel="next""#),
            )
            .body(r#"{"tags":["x"]}"#),
    );
    let s = setup(answers);
    let why = permanent(s.registry.tags(&image()).await);
    assert!(
        why.contains(&format!("longer than {MAX_PAGES} pages")),
        "{why}"
    );
    assert_eq!(s.recorded.calls().len(), MAX_PAGES);
}

#[tokio::test(start_paused = true)]
async fn a_next_page_on_another_host_is_not_a_short_list() {
    let answers = Answers::new().route(
        Route::new(Method::Get, &tags_url("n=1000"), 200)
            .header(
                "link",
                r#"<https://elsewhere.example/v2/org/app/tags/list?last=b>; rel="next""#,
            )
            .body(r#"{"tags":["a","b"]}"#),
    );
    let s = setup(answers);
    let why = permanent(s.registry.tags(&image()).await);
    assert!(why.contains("another host"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn a_failed_page_fails_the_whole_list() {
    let answers = Answers::new()
        .route(
            Route::new(Method::Get, &tags_url("n=1000"), 200)
                .header(
                    "link",
                    &format!(r#"</v2/{REPO}/tags/list?last=b&n=1000>; rel="next""#),
                )
                .body(r#"{"tags":["a","b"]}"#),
        )
        .route(Route::new(Method::Get, &tags_url("last=b&n=1000"), 503));
    let s = setup(answers);
    assert_eq!(
        outage(s.registry.tags(&image()).await),
        "registry.example: HTTP 503"
    );
}

#[tokio::test(start_paused = true)]
async fn a_429_waits_as_long_as_retry_after_says() {
    let answers = Answers::new()
        .route(
            Route::new(Method::Get, &tags_url("n=1000"), 429)
                .header("retry-after", "7")
                .times(1),
        )
        .route(Route::new(Method::Get, &tags_url("n=1000"), 200).body(r#"{"tags":["1"]}"#));
    let s = setup(answers);
    let started = tokio::time::Instant::now();
    assert_eq!(*s.registry.tags(&image()).await.unwrap(), vec!["1"]);
    assert_eq!(started.elapsed(), Duration::from_secs(7));
    assert_eq!(s.recorded.calls().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_long_retry_after_is_an_outage_and_spares_the_host() {
    let answers = Answers::new().route(
        Route::new(Method::Get, "https://registry.example/v2/", 429)
            .prefix()
            .header("retry-after", "3600"),
    );
    let s = setup(answers);
    let first = outage(s.registry.tags(&image()).await);
    assert!(first.contains("429"), "{first}");
    // the next repository on the host is not asked at all until then
    let other = ImageName::parse("registry.example/org/other").unwrap();
    let second = outage(s.registry.tags(&other).await);
    assert!(second.contains("rate limit spent until"), "{second}");
    assert_eq!(s.recorded.calls().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_spent_budget_header_spares_the_host() {
    let answers = Answers::new().route(
        Route::new(Method::Get, &tags_url("n=1000"), 200)
            .header("ratelimit-remaining", "0;w=21600")
            .header("ratelimit-reset", "600")
            .body(r#"{"tags":["1"]}"#),
    );
    let s = setup(answers);
    // this answer still counts
    assert_eq!(*s.registry.tags(&image()).await.unwrap(), vec!["1"]);
    let other = ImageName::parse("registry.example/org/other").unwrap();
    let why = outage(s.registry.tags(&other).await);
    assert!(why.contains("rate limit spent"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn server_errors_are_retried_with_backoff_then_an_outage() {
    let answers = Answers::new().route(Route::new(Method::Get, &tags_url("n=1000"), 502));
    let s = setup(answers);
    let started = tokio::time::Instant::now();
    assert_eq!(
        outage(s.registry.tags(&image()).await),
        "registry.example: HTTP 502"
    );
    assert_eq!(s.recorded.calls().len(), 3);
    // 1 s then 2 s, each between half and all of it
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(1500) && waited <= Duration::from_secs(3),
        "{waited:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_hanging_registry_times_out_as_an_outage() {
    let answers = Answers::new().route(
        Route::new(Method::Get, &tags_url("n=1000"), 200)
            .delay(Duration::from_secs(600))
            .body(r#"{"tags":[]}"#),
    );
    let s = setup(answers);
    assert_eq!(
        outage(s.registry.tags(&image()).await),
        "registry.example: timed out"
    );
    assert_eq!(s.recorded.calls().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn an_unreachable_registry_is_an_outage() {
    let answers =
        Answers::new().route(Route::new(Method::Get, &tags_url("n=1000"), 200).unreachable());
    let s = setup(answers);
    let why = outage(s.registry.tags(&image()).await);
    assert!(why.starts_with("registry.example: "), "{why}");
}

#[tokio::test(start_paused = true)]
async fn not_found_and_denied_are_permanent() {
    let answers = Answers::new()
        .route(Route::new(Method::Get, &tags_url("n=1000"), 404))
        .route(Route::new(
            Method::Get,
            "https://registry.example/v2/org/private/tags/list?n=1000",
            403,
        ));
    let s = setup(answers);
    assert!(permanent(s.registry.tags(&image()).await).contains("not found"));
    let private = ImageName::parse("registry.example/org/private").unwrap();
    assert!(permanent(s.registry.tags(&private).await).contains("access denied"));
}

#[tokio::test(start_paused = true)]
async fn cut_or_nonsense_answers_are_outages_not_empty_lists() {
    for body in [
        r#"{"name":"org/app","tags":["1.0","#.as_bytes(),
        b"<html><body>Service Unavailable</body></html>",
        b"",
    ] {
        let answers = Answers::new()
            .route(Route::new(Method::Get, &tags_url("n=1000"), 200).body(body.to_vec()));
        let why = outage(setup(answers).registry.tags(&image()).await);
        assert!(why.contains("an invalid tag list"), "{why}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_oversized_answer_is_refused() {
    let huge = format!(r#"{{"tags":["{}"]}}"#, "x".repeat(9 << 20));
    let answers =
        Answers::new().route(Route::new(Method::Get, &tags_url("n=1000"), 200).body(huge));
    let why = permanent(setup(answers).registry.tags(&image()).await);
    assert!(why.contains("larger than"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn without_a_digest_header_the_manifest_is_hashed_as_it_came() {
    let config = config_blob("linux", "amd64", &[], "one");
    let body = image_manifest(&config);
    let url = format!("https://{HOST}/v2/{REPO}/manifests/1.0");
    let answers = Answers::new()
        .route(Route::new(Method::Head, &url, 200).header("content-type", OCI_MANIFEST))
        .route(
            Route::new(Method::Get, &url, 200)
                .header("content-type", OCI_MANIFEST)
                .body(body.clone()),
        )
        .blob(HOST, REPO, &config);
    let s = setup(answers);
    let head = s.registry.head(&image(), "1.0").await.unwrap();
    assert_eq!(head.digest, sha256(&body));
    // the manifest came with it: asking for it by digest needs no request
    let child = s
        .registry
        .platform_image(&image(), &head.digest, &amd64())
        .await
        .unwrap();
    assert_eq!(child.as_deref(), Some(head.digest.as_str()));
    assert_eq!(
        calls(&s),
        vec![
            format!("HEAD {url}"),
            format!("GET {url}"),
            format!("GET https://{HOST}/v2/{REPO}/blobs/{}", sha256(&config)),
        ]
    );
    assert!(s.store.manifest(&head.digest).unwrap().is_some());
}

#[tokio::test(start_paused = true)]
async fn a_digest_header_that_is_no_digest_is_an_outage() {
    let answers = Answers::new().route(
        Route::new(
            Method::Head,
            &format!("https://{HOST}/v2/{REPO}/manifests/1.0"),
            200,
        )
        .header("docker-content-digest", "sha256:nope"),
    );
    let why = outage(setup(answers).registry.head(&image(), "1.0").await);
    assert!(why.contains("an invalid digest"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn an_index_gives_its_platform_image_and_a_single_image_its_own() {
    let (answers, multi) = Answers::new().push(HOST, REPO, "multi", "b1", true);
    let arm_config = config_blob("linux", "arm64", &[], "arm-only");
    let arm = image_manifest(&arm_config);
    let amd_config = config_blob("linux", "amd64", &[], "amd-only");
    let amd = image_manifest(&amd_config);
    let answers = answers
        .manifest(HOST, REPO, "arm", OCI_MANIFEST, &arm)
        .blob(HOST, REPO, &arm_config)
        .manifest(
            HOST,
            REPO,
            "amd",
            "application/vnd.docker.distribution.manifest.v2+json",
            &amd,
        )
        .blob(HOST, REPO, &amd_config);
    let s = setup(answers);
    let r = &s.registry;
    let child = r
        .platform_image(&image(), &multi.index, &amd64())
        .await
        .unwrap();
    assert_eq!(child, multi.amd64);
    let head = r.head(&image(), "amd").await.unwrap();
    assert_eq!(
        r.platform_image(&image(), &head.digest, &amd64())
            .await
            .unwrap(),
        Some(sha256(&amd))
    );
    let head = r.head(&image(), "arm").await.unwrap();
    assert_eq!(
        r.platform_image(&image(), &head.digest, &amd64())
            .await
            .unwrap(),
        None
    );
}

#[tokio::test(start_paused = true)]
async fn an_index_without_the_platform_has_no_image_for_it() {
    let (answers, pushed) = Answers::new().push(HOST, REPO, "arm-only", "b1", false);
    let s = setup(answers);
    // the attestation's unknown/unknown entry is not taken for an image
    assert_eq!(
        s.registry
            .platform_image(&image(), &pushed.index, &amd64())
            .await
            .unwrap(),
        None
    );
}

#[tokio::test(start_paused = true)]
async fn a_manifest_that_does_not_match_its_digest_is_refused_and_not_kept() {
    let digest = sha256(b"what was asked for");
    let answers = Answers::new().route(
        Route::new(
            Method::Get,
            &format!("https://{HOST}/v2/{REPO}/manifests/{digest}"),
            200,
        )
        .body(image_manifest(b"something else")),
    );
    let s = setup(answers);
    let why = outage(s.registry.manifest(&image(), &digest).await);
    assert!(why.contains("does not match its digest"), "{why}");
    assert!(s.store.manifest(&digest).unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_schema_1_manifest_is_permanent_and_nonsense_an_outage() {
    let v1 = br#"{"schemaVersion":1,"name":"org/app","tag":"old","fsLayers":[]}"#;
    let junk = br#"{"schemaVersion":2}"#;
    let answers = Answers::new()
        .by_digest(
            HOST,
            REPO,
            "application/vnd.docker.distribution.manifest.v1+json",
            v1,
        )
        .by_digest(HOST, REPO, OCI_MANIFEST, junk);
    let s = setup(answers);
    assert!(permanent(s.registry.manifest(&image(), &sha256(v1)).await).contains("schema 1"));
    assert!(outage(s.registry.manifest(&image(), &sha256(junk)).await)
        .contains("neither an index nor an image"));
}

#[tokio::test(start_paused = true)]
async fn known_manifests_are_never_fetched_again() {
    let (answers, pushed) = Answers::new().push(HOST, REPO, "1.0", "b1", true);
    let s = setup(answers);
    let child = s
        .registry
        .platform_image(&image(), &pushed.index, &amd64())
        .await
        .unwrap();
    s.registry
        .image_info(&image(), child.as_deref().unwrap())
        .await
        .unwrap();
    assert_eq!(s.recorded.calls().len(), 3);
    // a new round (a new client), the same store: nothing with a digest is asked again
    let http = Http::recorded(
        s.recorded.clone(),
        options(),
        ManualClock::at(T0),
        Arc::new(Jitter::seeded(7)),
    );
    let again = Registry::new(http, s.store.clone(), &[]);
    let child = again
        .platform_image(&image(), &pushed.index, &amd64())
        .await
        .unwrap();
    assert_eq!(child, pushed.amd64);
    let info = again
        .image_info(&image(), child.as_deref().unwrap())
        .await
        .unwrap();
    assert_eq!(
        info.source.as_deref(),
        Some("https://github.com/example/app")
    );
    assert_eq!(info.architecture.as_deref(), Some("amd64"));
    assert_eq!(s.recorded.calls().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn docker_hub_names_are_read_as_docker_reads_them() {
    let answers = Answers::new().route(
        Route::new(
            Method::Get,
            "https://registry-1.docker.io/v2/library/redis/tags/list?n=1000",
            200,
        )
        .body(r#"{"tags":["8.4"]}"#),
    );
    let s = setup(answers);
    let redis = ImageName::parse("redis").unwrap();
    assert_eq!(*s.registry.tags(&redis).await.unwrap(), vec!["8.4"]);
}
