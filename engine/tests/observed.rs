//! Observed components (contract 3): devices and operating systems from named Prometheus
//! queries or the configuration, against Unraid's release endpoint, GitHub tags, a flag, or
//! nothing.

mod common;

use common::*;
use serde_json::{json, Value};
use updates_engine::{
    check::Status,
    config::EngineConfig,
    http::{Method, Route},
    versions::Change,
};

const PROMETHEUS: &str = "http://prometheus.test:9090";

/// Answers of `fixtures/unraid/`: asked with 7.4.1 (`current`) and with 7.3.0 (`newer`), on
/// 2026-12-04, anonymously.
const UNRAID_CURRENT: &str = include_str!("fixtures/unraid/current.json");
const UNRAID_NEWER: &str = include_str!("fixtures/unraid/newer.json");
/// The first page of github.com/opnsense/core's tags, 2026-12-04.
const CORE_TAGS: &str = include_str!("fixtures/tags/github.com__opnsense__core.txt");

const OPNSENSE: &str = r#"
[[observed]]
id = "opnsense"
name = "OPNsense"
installed = "INSTALLED"
latest = "github-tags:opnsense/core"
versioning = 'regex:^(?<major>\d+)\.(?<minor>\d+)(?:\.(?<patch>\d+))?(?:_(?<build>\d+))?$'
series = "minor"
"#;

const UNRAID: &str = r#"
[[observed]]
id = "unraid"
name = "Unraid"
installed = "INSTALLED"
latest = "unraid-releases"
"#;

const DEVICES: &str = r#"
[prometheus]
url = "http://prometheus.test:9090"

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

fn installed(config: &str, version: &str) -> String {
    config.replace("INSTALLED", version)
}

/// GitHub's tag list of `repo`: one page.
fn tags(answers: Answers, repo: &str, names: &[&str]) -> Answers {
    let list: Vec<Value> = names.iter().map(|n| json!({ "name": n })).collect();
    answers.route(
        Route::new(
            Method::Get,
            &format!("https://api.github.com/repos/{repo}/tags?per_page=100"),
            200,
        )
        .header("content-type", "application/json")
        .body(Value::Array(list).to_string()),
    )
}

fn core_tags(extra: &[&str]) -> Answers {
    let mut names: Vec<&str> = extra.to_vec();
    names.extend(CORE_TAGS.lines());
    tags(Answers::new(), "opnsense/core", &names)
}

fn unraid(installed: &str, status: u16, body: &str) -> Answers {
    Answers::new().route(
        Route::new(
            Method::Get,
            &format!("https://releases.unraid.net/os?branch=stable&current_version={installed}"),
            status,
        )
        .header("content-type", "application/json")
        .body(body.to_owned()),
    )
}

/// A named query's answer: one series per label set, each with its value.
fn query(answers: Answers, name: &str, series: &[(&[(&str, &str)], &str)]) -> Answers {
    let result: Vec<Value> = series
        .iter()
        .map(|(labels, value)| {
            let metric: serde_json::Map<String, Value> = labels
                .iter()
                .map(|(k, v)| (k.to_string(), json!(v)))
                .collect();
            json!({"metric": metric, "value": [1_796_342_400.0, value]})
        })
        .collect();
    let body = json!({"status": "success", "data": {"resultType": "vector", "result": result}});
    answers.route(
        Route::new(Method::Get, &format!("{PROMETHEUS}/named/{name}"), 200)
            .header("content-type", "application/json")
            .body(body.to_string()),
    )
}

fn failing_query(answers: Answers, name: &str, status: u16, body: &str) -> Answers {
    answers.route(
        Route::new(Method::Get, &format!("{PROMETHEUS}/named/{name}"), status)
            .body(body.to_owned()),
    )
}

/// Twelve access points of two models (six U6 Lite on one version), seven switches.
fn house(upgradable: &str) -> Answers {
    let mut devices: Vec<(Vec<(&str, &str)>, &str)> = Vec::new();
    let lite = ["ap-1", "ap-2", "ap-3", "ap-4", "ap-5", "ap-6"];
    for name in lite {
        devices.push((
            vec![
                ("name", name),
                ("model", "U6 Lite"),
                ("version", "6.7.57.15670"),
            ],
            "1",
        ));
    }
    for name in ["ap-7", "ap-8", "ap-9", "ap-10", "ap-11", "ap-12"] {
        devices.push((
            vec![
                ("name", name),
                ("model", "U6 Mesh"),
                ("version", "6.7.41.15623"),
            ],
            "1",
        ));
    }
    let devices: Vec<(&[(&str, &str)], &str)> =
        devices.iter().map(|(l, v)| (l.as_slice(), *v)).collect();
    let flags: Vec<Vec<(&str, &str)>> = (1..=12)
        .map(|n| {
            vec![(
                "name",
                [
                    "ap-1", "ap-2", "ap-3", "ap-4", "ap-5", "ap-6", "ap-7", "ap-8", "ap-9",
                    "ap-10", "ap-11", "ap-12",
                ][n - 1],
            )]
        })
        .collect();
    let flags: Vec<(&[(&str, &str)], &str)> = flags
        .iter()
        .enumerate()
        // the six U6 Lite have an update, the U6 Mesh not
        .map(|(n, l)| (l.as_slice(), if n < 6 { upgradable } else { "0" }))
        .collect();
    let switches: Vec<(&[(&str, &str)], &str)> = vec![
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
        (
            &[
                ("switch", "sw-3"),
                ("model", "TL-SG105E"),
                ("firmware", "1.0.0 Build 20160715 Rel.38605"),
            ],
            "1",
        ),
        (
            &[
                ("switch", "sw-4"),
                ("model", "TL-SG105E"),
                ("firmware", "1.0.0 Build 20160715 Rel.38605"),
            ],
            "1",
        ),
        (
            &[
                ("switch", "sw-5"),
                ("model", "GS108Ev3"),
                ("firmware", "V2.06.24GR"),
            ],
            "1",
        ),
        (
            &[
                ("switch", "sw-6"),
                ("model", "GS108Ev3"),
                ("firmware", "V2.06.24GR"),
            ],
            "1",
        ),
        (
            &[
                ("switch", "sw 7/upstairs"),
                ("model", "GS108Ev3"),
                ("firmware", "V2.06.24GR"),
            ],
            "1",
        ),
    ];
    let answers = query(Answers::new(), "unifi_devices", &devices);
    let answers = query(answers, "unifi_upgradable", &flags);
    query(answers, "web_switches", &switches)
}

#[test]
fn the_contract_example_is_accepted_and_every_mistake_named() {
    let example = r#"
[prometheus]
url = "http://prometheus-alerts:9090"

[[observed]]
id = "unraid"
name = "Unraid"
query = "unraid_version"
version_label = "version"
latest = "unraid-releases"

[[observed]]
id = "opnsense"
name = "OPNsense"
query = "opnsense_version"
latest = "github-tags:opnsense/core"
versioning = 'regex:^(?<major>\d+)\.(?<minor>\d+)(?:\.(?<patch>\d+))?(?:_(?<build>\d+))?$'
series = "minor"

[[observed]]
id = "example"
name = "Example appliance"
installed = "1.2.3"
latest = "github-tags:example/appliance"
"#;
    let devices = DEVICES.replace("[prometheus]\nurl = \"http://prometheus.test:9090\"\n", "");
    EngineConfig::from_toml(&format!("{example}{devices}")).unwrap();

    let errors = |text: &str| -> Vec<String> {
        match EngineConfig::from_toml(text) {
            Ok(_) => panic!("accepted: {text}"),
            Err(errors) => errors.into_iter().map(|e| e.to_string()).collect(),
        }
    };
    let all = errors(
        r#"
[[observed]]
id = "Bad Id"
name = "{model}"
installed = "1.0"
latest = "somewhere"

[[observed]]
id = "a"
name = "A"
query = "a_query"
installed = "1.0"
latest = "flag:Not-A-Name"

[[observed]]
id = "b"
name = "B"
installed = "1.0"
each = "name"
latest = "none"

[[observed]]
id = "b"
name = "B again"
query = "b"
latest = "github-tags:only-an-owner"
versioning = "regex:("
"#,
    );
    assert_eq!(
        all,
        [
            "observed 1 (id \"Bad Id\"): id: expected 1 to 32 of a-z, 0-9, - and _, starting with a letter or digit",
            "observed 1 (id \"Bad Id\"): name: {label} needs a query to fill it",
            "observed 1 (id \"Bad Id\"): latest \"somewhere\": expected unraid-releases, github-tags:<owner>/<repo>, flag:<query> or none",
            "observed 2 (id \"a\"): needs exactly one of query and installed",
            "observed 2 (id \"a\"): latest \"flag:Not-A-Name\": expected flag:<query>, the query 1 to 64 of a-z, 0-9 and _",
            "observed 3 (id \"b\"): each needs a query",
            "observed 4 (id \"b\"): the id is used twice",
            "observed 4 (id \"b\"): latest \"github-tags:only-an-owner\": expected github-tags:<owner>/<repo>",
            "observed 4 (id \"b\"): a query needs [prometheus]",
        ],
        "{all:#?}"
    );
    // the entry's versioning is checked like a rule's, and named by the entry
    let bad = errors(&installed(OPNSENSE, "26.7.10").replace("(?<major>", "(?<major"));
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert!(
        bad[0].starts_with("observed 1 (id \"opnsense\"): "),
        "{bad:?}"
    );
    let later = errors(&format!(
        "{}[[rules]]\nmatch = [\"x\"]\nversioning = \"nonsense\"\n",
        installed(OPNSENSE, "26.7.10")
    ));
    assert!(later[0].starts_with("rule 1 (match \"x\"): "), "{later:?}");
}

#[tokio::test(start_paused = true)]
async fn opnsense_follows_its_series_and_compares_hotfixes_only_on_both_sides() {
    let check = |version: &'static str, extra: &'static [&'static str]| async move {
        let h = Harness::new(&installed(OPNSENSE, version));
        let report = h.round(&core_tags(extra)).await;
        let c = component(&report, "host/opnsense").clone();
        (c.status.clone(), offers(&c), c)
    };
    // the newest of the series; 27.1.a and .b are no versions under the scheme
    let (status, offered, c) = check("26.7.10", &[]).await;
    assert_eq!((status, offered), (Status::Current, vec![]));
    assert_eq!(c.kind, "observed");
    assert_eq!(c.stack, "host");
    assert_eq!(c.name, "OPNsense");
    // a hotfix of the installed version is no update without a hotfix counter installed
    let (_, offered, _) = check("26.7.10", &["26.7.10_1"]).await;
    assert!(offered.is_empty(), "{offered:?}");
    // with one on both sides it counts
    let (_, offered, _) = check("26.7.10_1", &["26.7.10_2"]).await;
    assert_eq!(offered, ["update 26.7.10_2"]);
    // a hotfix of a newer patch is an update
    let (_, offered, _) = check("26.7.9", &["26.7.10_1"]).await;
    assert_eq!(offered, ["update 26.7.10_1"]);
    // the next series is an upgrade, with its tag page as the notes
    let (_, offered, c) = check("26.7.10", &["27.1"]).await;
    assert_eq!(offered, ["upgrade 27.1"]);
    assert_eq!(
        c.offers[0].detail.notes.as_deref(),
        Some("https://github.com/opnsense/core/releases/tag/27.1")
    );
    assert_eq!(
        c.source.as_deref(),
        Some("https://github.com/opnsense/core")
    );
    let (_, offered, _) = check("26.7.8", &["27.1"]).await;
    assert_eq!(offered, ["update 26.7.10", "upgrade 27.1"]);
}

#[tokio::test(start_paused = true)]
async fn a_rule_after_the_entry_overrides_its_settings() {
    let h = Harness::new(&format!(
        "{}[[rules]]\nmatch = [\"host/opnsense\"]\nseries = \"major\"\n",
        installed(OPNSENSE, "26.7.10")
    ));
    let report = h.round(&core_tags(&["27.1"])).await;
    // one series per major: 27.1 is a new major, still an upgrade; 26.7 → 26.7.10 nothing
    assert_eq!(
        offers(component(&report, "host/opnsense")),
        ["upgrade 27.1"]
    );
    let h = Harness::new(&format!(
        "{}[[rules]]\nmatch = [\"host/**\"]\nenabled = false\n",
        installed(OPNSENSE, "26.7.10")
    ));
    let report = h.round(&Answers::new()).await;
    assert_eq!(
        component(&report, "host/opnsense").status,
        Status::NotChecked {
            reason: "disabled by a rule".into()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn unraid_is_current_or_behind_only_when_its_endpoint_says_so_clearly() {
    // the recorded answers
    let h = Harness::new(&installed(UNRAID, "7.4.1"));
    let report = h.round(&unraid("7.4.1", 200, UNRAID_CURRENT)).await;
    assert_eq!(component(&report, "host/unraid").status, Status::Current);

    let h = Harness::new(&installed(UNRAID, "7.3.0"));
    let report = h.round(&unraid("7.3.0", 200, UNRAID_NEWER)).await;
    let c = component(&report, "host/unraid");
    assert_eq!(offers(c), ["update 7.4.1"]);
    assert_eq!(
        c.offers[0].detail.notes.as_deref(),
        Some("https://docs.unraid.net/unraid-os/release-notes/7.4.1/")
    );

    // everything else is unknown, never current; the open finding stays
    let cases: &[(u16, &str, &str)] = &[
        (200, "{}", "an unexpected answer (no version)"),
        (
            200,
            r#"{"version":"7.4.1"}"#,
            "an unexpected answer (no isNewer)",
        ),
        (
            200,
            r#"{"version":"7.4.1","isNewer":"yes"}"#,
            "an unexpected answer (no isNewer)",
        ),
        (
            200,
            r#"{"version":7.4,"isNewer":true}"#,
            "an unexpected answer (no version)",
        ),
        (
            200,
            "<html>maintenance</html>",
            "an unexpected answer (not JSON)",
        ),
        (
            200,
            r#"{"version":"7.3.0","isNewer":true}"#,
            "calls 7.3.0 newer than 7.3.0, but it is not",
        ),
        (
            200,
            r#"{"version":"7.5.0","isNewer":false}"#,
            "names 7.5.0 but calls it not newer than 7.3.0",
        ),
        (
            200,
            r#"{"version":"seven","isNewer":true}"#,
            "not comparable under docker versioning",
        ),
        (404, "", "HTTP 404 (the endpoint is not documented)"),
    ];
    for (status, body, why) in cases {
        h.clock.advance(3600);
        let report = h.round(&unraid("7.3.0", *status, body)).await;
        let c = component(&report, "host/unraid");
        match &c.status {
            Status::Unknown { reason } => assert!(reason.contains(why), "{body}: {reason}"),
            other => panic!("{body}: {other:?}"),
        }
        assert_eq!(findings(c), ["update 7.4.1"], "{body}");
    }
    h.clock.advance(3600);
    let report = h.round(&unraid("7.3.0", 503, "")).await;
    let c = component(&report, "host/unraid");
    assert!(is_unavailable(c), "{:?}", c.status);
    assert_eq!(findings(c), ["update 7.4.1"]);
}

#[tokio::test(start_paused = true)]
async fn devices_of_one_kind_and_version_flagged_without_a_target() {
    let h = Harness::new(DEVICES);
    let report = h.round(&house("1")).await;
    let aps: Vec<_> = report
        .components
        .iter()
        .filter(|c| c.id.starts_with("host/unifi/"))
        .collect();
    assert_eq!(aps.len(), 12);
    let ap1 = component(&report, "host/unifi/ap-1");
    assert_eq!(
        (ap1.name.as_str(), ap1.installed.as_str()),
        ("UniFi U6 Lite", "6.7.57.15670")
    );
    assert_eq!(ap1.offers.len(), 1);
    assert_eq!(ap1.offers[0].change, Change::Flag);
    assert_eq!(ap1.offers[0].target, "");
    assert_eq!(
        component(&report, "host/unifi/ap-7").status,
        Status::Current
    );

    // switches: their firmware, not checked, the reason from notes; no outside request
    let sw = component(&report, "host/switches/sw-1");
    assert_eq!(sw.installed, "1.0.0 Build 20171214 Rel.70092");
    assert_eq!(sw.name, "TL-SG108E");
    assert_eq!(
        sw.status,
        Status::NoSource {
            reason: "The vendor publishes no machine-readable firmware list.".into()
        }
    );
    // an `each` value becomes part of the id without blanks or slashes
    component(&report, "host/switches/sw-7-upstairs");
    let hosts: Vec<&str> = report.requests.iter().map(|r| r.host.as_str()).collect();
    assert_eq!(hosts, ["prometheus.test"]);

    // the flag goes down: the finding ends
    h.clock.advance(DAY);
    let report = h.round(&house("0")).await;
    assert_eq!(
        component(&report, "host/unifi/ap-1").status,
        Status::Current
    );
    assert!(h.store.open_findings(None).unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_flag_ends_when_the_device_reports_another_version() {
    let h = Harness::new(DEVICES);
    let one = |version: &'static str, flag: &'static str| {
        let answers = query(
            Answers::new(),
            "unifi_devices",
            &[(
                &[("name", "ap-1"), ("model", "U6 Lite"), ("version", version)],
                "1",
            )],
        );
        let answers = query(answers, "unifi_upgradable", &[(&[("name", "ap-1")], flag)]);
        query(
            answers,
            "web_switches",
            &[(
                &[("switch", "sw-1"), ("model", "X"), ("firmware", "1")],
                "1",
            )],
        )
    };
    h.round(&one("6.7.57.15670", "1")).await;
    let first = h.store.open_findings(None).unwrap();
    assert_eq!(first.len(), 1);
    // updated, and the next firmware is there already: a new finding, not the old one
    h.clock.advance(DAY);
    h.round(&one("6.8.1.16000", "1")).await;
    let history = h.store.history("host/unifi/ap-1").unwrap();
    assert_eq!(history.len(), 2, "{history:?}");
    assert_eq!(history[0].resolution.as_deref(), Some("installed"));
    assert!(history[1].resolved_at.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_failed_query_changes_nothing_a_device_missing_from_an_answer_is_away() {
    let h = Harness::new(DEVICES);
    h.round(&house("1")).await;
    let open = h.store.open_findings(None).unwrap().len();
    assert_eq!(open, 6);

    // the proxy cannot answer: every device keeps its findings, their check failed
    for (status, body, why) in [
        (
            502,
            "upstream: connection refused",
            "unifi_devices: HTTP 502, upstream: connection refused",
        ),
        (404, "", "the proxy does not know the query unifi_devices"),
    ] {
        h.clock.advance(3600);
        let answers = failing_query(Answers::new(), "unifi_devices", status, body);
        let answers = query(answers, "web_switches", &[]);
        let report = h.round(&answers).await;
        let ap1 = component(&report, "host/unifi/ap-1");
        let reason = match &ap1.status {
            Status::Unavailable { reason, .. } | Status::Unknown { reason } => reason,
            other => panic!("{other:?}"),
        };
        assert!(reason.contains(why), "{reason}");
        assert_eq!(
            report
                .components
                .iter()
                .filter(|c| c.id.starts_with("host/unifi/"))
                .count(),
            12
        );
        assert_eq!(h.store.open_findings(None).unwrap().len(), 6);
        // an empty answer is no answer either
        let sw = component(&report, "host/switches/sw-1");
        assert!(is_unavailable(sw), "{:?}", sw.status);
    }

    // two versions at once for one device (an update in progress): no answer
    h.clock.advance(3600);
    let answers = query(
        Answers::new(),
        "unifi_devices",
        &[
            (
                &[
                    ("name", "ap-1"),
                    ("model", "U6 Lite"),
                    ("version", "6.7.57.15670"),
                ],
                "1",
            ),
            (
                &[
                    ("name", "ap-1"),
                    ("model", "U6 Lite"),
                    ("version", "6.8.1.16000"),
                ],
                "1",
            ),
        ],
    );
    let report = h.round(&answers).await;
    assert!(is_unavailable(component(&report, "host/unifi/ap-1")));
    assert_eq!(h.store.open_findings(None).unwrap().len(), 6);

    // a successful answer without ap-1: away, not checked, not counted, its finding kept
    h.clock.advance(3600);
    let mut without: Vec<Route> = house("1").routes();
    without.retain(|r| !format!("{r:?}").contains("unifi_devices"));
    let devices: Vec<(Vec<(&str, &str)>, &str)> = (2..=6)
        .map(|n| {
            (
                vec![
                    ("name", ["", "", "ap-2", "ap-3", "ap-4", "ap-5", "ap-6"][n]),
                    ("model", "U6 Lite"),
                    ("version", "6.7.57.15670"),
                ],
                "1",
            )
        })
        .collect();
    let devices: Vec<(&[(&str, &str)], &str)> =
        devices.iter().map(|(l, v)| (l.as_slice(), *v)).collect();
    let mut answers = query(Answers::new(), "unifi_devices", &devices);
    for route in without {
        answers = answers.route(route);
    }
    let report = h.round(&answers).await;
    assert!(!ids(&report).contains(&"host/unifi/ap-1"));
    assert_eq!(h.store.open_findings(None).unwrap().len(), 5);
    let snapshot = h
        .engine(std::sync::Arc::new(Answers::new().recorded()))
        .snapshot(T0 + DAY)
        .unwrap();
    assert_eq!(snapshot.away.len(), 7, "{:?}", snapshot.away);
    // back: the same finding, not a new one
    h.clock.advance(3600);
    h.round(&house("1")).await;
    assert_eq!(h.store.open_findings(None).unwrap().len(), 6);
    assert_eq!(h.store.history("host/unifi/ap-1").unwrap().len(), 1);

    // away for 30 days: forgotten
    h.clock.advance(3600);
    h.round(&answers).await;
    h.clock.advance(31 * DAY);
    h.round(&answers).await;
    assert_eq!(
        h.store.history("host/unifi/ap-1").unwrap()[0]
            .resolution
            .as_deref(),
        Some("removed")
    );
}

#[tokio::test(start_paused = true)]
async fn an_entry_taken_out_of_the_configuration_is_away() {
    let h = Harness::new(&installed(UNRAID, "7.3.0"));
    h.round(&unraid("7.3.0", 200, UNRAID_NEWER)).await;
    assert_eq!(h.store.open_findings(None).unwrap().len(), 1);
    // the same store under a configuration without the entry
    let mut h = h;
    h.set_rules("");
    h.clock.advance(3600);
    let report = h.round(&Answers::new()).await;
    assert!(report.components.is_empty());
    assert!(h.store.open_findings(None).unwrap().is_empty());
    let snapshot = h
        .engine(std::sync::Arc::new(Answers::new().recorded()))
        .snapshot(T0 + DAY)
        .unwrap();
    assert_eq!(snapshot.away.len(), 1);
    // and back: the finding it had, not a new one
    h.set_rules(&installed(UNRAID, "7.3.0"));
    h.clock.advance(3600);
    h.round(&unraid("7.3.0", 200, UNRAID_NEWER)).await;
    assert_eq!(h.store.history("host/unraid").unwrap().len(), 1);
}
