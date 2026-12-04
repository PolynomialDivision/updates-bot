//! The HTTP layer against a local server: credentials, redirects, caps, timeouts, recording.

use std::{sync::Arc, time::Duration};

use updates_engine::{
    clock::{Jitter, ManualClock},
    config::Secret,
    http::{FetchError, Http, HttpOptions, Recorded, Request},
};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

fn client(timeout: Duration) -> Http {
    let options = HttpOptions {
        agent: "updates-bot/test".into(),
        timeout,
        attempts: 1,
        ..HttpOptions::default()
    };
    Http::live(options, ManualClock::at(0), Arc::new(Jitter::seeded(3))).unwrap()
}

fn authorization(request: &wiremock::Request) -> Option<String> {
    request
        .headers
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_owned())
}

#[tokio::test]
async fn credentials_go_to_their_origin_and_never_follow_a_redirect_elsewhere() {
    let registry = MockServer::start().await;
    let cdn = MockServer::start().await;
    // the CDN answers on another origin: localhost instead of 127.0.0.1
    let cdn_url = cdn.uri().replace("127.0.0.1", "localhost");
    Mock::given(method("GET"))
        .and(path("/v2/blob"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{cdn_url}/data").as_str()),
        )
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/data"))
        .respond_with(ResponseTemplate::new(200).set_body_string("blob"))
        .mount(&cdn)
        .await;
    let http = client(Duration::from_secs(5));
    let request = Request::get(format!("{}/v2/blob", registry.uri()))
        .authorization(Secret::new("Bearer t0k3n"))
        .label("blob");

    // without follow_redirects the redirect is the answer
    let answer = http.send(request.clone()).await.unwrap();
    assert_eq!(answer.status, 307);
    assert!(cdn.received_requests().await.unwrap().is_empty());

    let answer = http.send(request.follow_redirects()).await.unwrap();
    assert_eq!(
        (answer.status, answer.body.as_slice()),
        (200, b"blob".as_slice())
    );
    let at_registry = registry.received_requests().await.unwrap();
    assert!(at_registry
        .iter()
        .all(|r| authorization(r).as_deref() == Some("Bearer t0k3n")));
    let at_cdn = cdn.received_requests().await.unwrap();
    assert_eq!(at_cdn.len(), 1);
    assert_eq!(authorization(&at_cdn[0]), None);
    assert_eq!(
        at_cdn[0]
            .headers
            .get("user-agent")
            .unwrap()
            .to_str()
            .unwrap(),
        "updates-bot/test"
    );
}

#[tokio::test]
async fn an_answer_over_the_cap_is_refused() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 4096]))
        .mount(&server)
        .await;
    let http = client(Duration::from_secs(5));
    let small = Request::get(server.uri()).max_bytes(1024);
    assert!(matches!(
        http.send(small).await,
        Err(FetchError::TooLarge(1024))
    ));
    let enough = Request::get(server.uri()).max_bytes(4096);
    assert_eq!(http.send(enough).await.unwrap().body.len(), 4096);
}

#[tokio::test]
async fn a_slow_server_times_out() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(3)))
        .mount(&server)
        .await;
    let http = client(Duration::from_millis(300));
    assert!(matches!(
        http.send(Request::get(server.uri())).await,
        Err(FetchError::Timeout)
    ));
}

#[tokio::test]
async fn a_closed_port_is_a_connection_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let uri = format!("http://{}/", listener.local_addr().unwrap());
    drop(listener);
    let http = client(Duration::from_secs(5));
    assert!(matches!(
        http.send(Request::get(uri)).await,
        Err(FetchError::Connect(_))
    ));
}

#[tokio::test]
async fn non_web_addresses_are_refused() {
    let http = client(Duration::from_secs(5));
    for url in ["file:///etc/passwd", "ftp://example.org/x", "not a url"] {
        assert!(
            matches!(
                http.send(Request::get(url)).await,
                Err(FetchError::Refused(_))
            ),
            "{url}"
        );
    }
}

#[tokio::test]
async fn a_recording_replays_and_keeps_no_credentials() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"token":"very-secret-token"}"#),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v2/tags"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(r#"{"tags":["1"]}"#, "application/json")
                .insert_header("set-cookie", "session=abc"),
        )
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let http = client(Duration::from_secs(5))
        .record_into(dir.path())
        .unwrap();
    http.send(Request::get(format!("{}/token", server.uri())).label("token"))
        .await
        .unwrap();
    http.send(
        Request::get(format!("{}/v2/tags", server.uri()))
            .authorization(Secret::new("Bearer very-secret-token"))
            .label("tags"),
    )
    .await
    .unwrap();
    http.finish_recording().unwrap();

    let mut everything = String::new();
    for entry in walk(dir.path()) {
        everything.push_str(&String::from_utf8_lossy(&std::fs::read(entry).unwrap()));
    }
    assert!(!everything.contains("very-secret-token"), "{everything}");
    assert!(!everything.contains("session=abc"), "{everything}");

    let replay = Http::recorded(
        Arc::new(Recorded::from_dir(dir.path()).unwrap()),
        HttpOptions::default(),
        ManualClock::at(0),
        Arc::new(Jitter::seeded(3)),
    );
    let answer = replay
        .send(
            Request::get(format!("{}/v2/tags", server.uri()))
                .authorization(Secret::new("Bearer whatever")),
        )
        .await
        .unwrap();
    assert_eq!(answer.body, br#"{"tags":["1"]}"#);
    assert_eq!(answer.header("content-type"), Some("application/json"));
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}
