//! The software directory (contract 1): what is read, what is refused, and why.

use updates_engine::inventory::{read_dir, Deployed, StackRead};

const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn dir_with(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    dir
}

/// The reason the single file in a directory is refused.
fn refused(text: &str) -> String {
    let dir = dir_with(&[("web.json", text)]);
    match &read_dir(dir.path()).unwrap().stacks[..] {
        [StackRead::Unreadable { stack, reason }] => {
            assert_eq!(stack, "web");
            reason.clone()
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn doc(components: &str) -> String {
    format!(r#"{{"schema": 1, "stack": "web", "release": "r1", "components": [{components}]}}"#)
}

#[test]
fn every_kind_is_read() {
    let text = doc(&format!(
        r#"{{"id": "web/app", "kind": "image", "name": "docker.io/library/caddy", "version": "2.11", "digest": "{DIGEST}"}},
           {{"id": "web/plugin", "kind": "package", "datasource": "npm", "name": "ep_x", "version": "1.0.0"}},
           {{"id": "web/src", "kind": "source", "repository": "https://github.com/example/app", "commit": "0123456789abcdef0123456789abcdef01234567"}},
           {{"id": "web/sync/Dockerfile:docker.io/library/rust", "kind": "image", "name": "docker.io/library/rust", "version": "1.90", "runs": false, "added_later": 1}}"#
    ));
    let dir = dir_with(&[
        ("web.json", &text),
        (".web.json.tmp", "{"),
        ("notes.txt", "x"),
    ]);
    let inventory = read_dir(dir.path()).unwrap();
    let [StackRead::Read(stack)] = &inventory.stacks[..] else {
        panic!("{:?}", inventory.stacks)
    };
    assert_eq!(
        (stack.stack.as_str(), stack.release.as_str()),
        ("web", "r1")
    );
    let kinds: Vec<(&str, &str, &str)> = stack
        .components
        .iter()
        .map(|c| (c.kind(), c.name(), c.version()))
        .collect();
    assert_eq!(
        kinds,
        vec![
            ("image", "docker.io/library/caddy", "2.11"),
            ("package", "ep_x", "1.0.0"),
            (
                "source",
                "https://github.com/example/app",
                "0123456789abcdef0123456789abcdef01234567"
            ),
            ("image", "docker.io/library/rust", "1.90"),
        ]
    );
    assert!(matches!(
        stack.components[0].what,
        Deployed::Image { runs: true, .. }
    ));
    assert_eq!(
        stack.components[3].id,
        "web/sync/Dockerfile:docker.io/library/rust"
    );
    assert!(matches!(
        stack.components[3].what,
        Deployed::Image {
            runs: false,
            digest: None,
            ..
        }
    ));
}

#[test]
fn half_written_and_foreign_files_are_refused_with_a_reason() {
    assert!(refused(r#"{"schema": 1, "stack": "we"#).starts_with("not valid JSON"));
    assert!(refused("").starts_with("not valid JSON"));
    assert_eq!(refused(r#"{"stack": "web"}"#), "no schema");
    assert_eq!(
        refused(r#"{"schema": 2, "stack": "web"}"#),
        "schema 2 is newer than this engine reads (1): update updates-bot"
    );
    assert_eq!(
        refused(r#"{"schema": 0}"#),
        "schema 0 is not one this engine reads (1)"
    );
    assert!(refused(r#"{"schema": 1, "stack": "web"}"#).starts_with("not contract 1"));
    assert_eq!(
        refused(r#"{"schema": 1, "stack": "api", "release": "r", "components": []}"#),
        r#"names the stack "api", its file name says "web""#
    );
}

#[test]
fn bad_components_refuse_the_whole_file() {
    let image = |id: &str, extra: &str| {
        doc(&format!(
            r#"{{"id": "{id}", "kind": "image", "name": "x/y", "version": "1"{extra}}}"#
        ))
    };
    assert_eq!(
        refused(&image("api/app", "")),
        r#"component id "api/app" is not web/<key>"#
    );
    assert_eq!(
        refused(&image("web/", "")),
        r#"component id "web/" is not web/<key>"#
    );
    assert_eq!(
        refused(&image("web/app", r#", "digest": "sha256:abc""#)),
        r#"web/app: "sha256:abc" is not a sha256 digest"#
    );
    let twice = doc(
        r#"{"id": "web/a", "kind": "image", "name": "x/y", "version": "1"},
           {"id": "web/a", "kind": "image", "name": "x/z", "version": "1"}"#,
    );
    assert_eq!(refused(&twice), r#"component id "web/a" twice"#);
    assert_eq!(
        refused(&doc(
            r#"{"id": "web/a", "kind": "image", "name": "", "version": "1"}"#
        )),
        r#"component "web/a" has an empty field"#
    );
    assert_eq!(
        refused(&doc(
            r#"{"id": "web/s", "kind": "source", "repository": "https://github.com/o/r", "commit": "main"}"#
        )),
        r#"web/s: "main" is not a 40-hex commit"#
    );
    // a kind from a newer engine is no guess either
    assert!(refused(&doc(
        r#"{"id": "web/h", "kind": "helm", "name": "x", "version": "1"}"#
    ))
    .starts_with("not contract 1"));
}

#[test]
fn one_bad_file_leaves_the_others_readable() {
    let good = r#"{"schema": 1, "stack": "api", "release": "r", "components": []}"#;
    let dir = dir_with(&[("api.json", good), ("web.json", "{")]);
    let stacks = read_dir(dir.path()).unwrap().stacks;
    assert!(matches!(&stacks[0], StackRead::Read(s) if s.stack == "api"));
    assert!(matches!(&stacks[1], StackRead::Unreadable { stack, .. } if stack == "web"));
}

#[test]
fn a_missing_directory_is_an_error_not_an_empty_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let error = read_dir(&dir.path().join("nope")).unwrap_err();
    assert!(error.to_string().starts_with("cannot list"), "{error}");
}

#[test]
fn an_oversized_file_is_not_read() {
    let big = format!(r#"{{"schema": 1, "pad": "{}"}}"#, "x".repeat(2 << 20));
    assert!(refused(&big).starts_with("larger than"));
}

/// `host/…` are the observed components' ids (contract 3): a stack of that name is skipped.
#[test]
fn a_stack_named_host_is_skipped() {
    let host = r#"{"schema": 1, "stack": "host", "release": "r", "components": []}"#;
    let good = r#"{"schema": 1, "stack": "api", "release": "r", "components": []}"#;
    let dir = dir_with(&[("host.json", host), ("api.json", good)]);
    let stacks = read_dir(dir.path()).unwrap().stacks;
    assert_eq!(stacks.len(), 1);
    assert!(matches!(&stacks[0], StackRead::Read(s) if s.stack == "api"));
}
