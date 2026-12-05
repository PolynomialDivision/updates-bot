//! The configuration: what the rules mean, and every rejected form with its message.

use updates_engine::{
    config::{EngineConfig, Secret},
    versions::{propose, Series},
};

fn errors(text: &str) -> Vec<String> {
    match EngineConfig::from_toml(text) {
        Ok(_) => panic!("accepted: {text}"),
        Err(errors) => errors.into_iter().map(|e| e.to_string()).collect(),
    }
}

fn one_error(text: &str) -> String {
    let mut all = errors(text);
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

fn rule(body: &str) -> String {
    format!("[[rules]]\nmatch = [\"ghcr.io/org/**\"]\n{body}\n")
}

#[test]
fn an_empty_configuration_has_the_defaults() {
    let (config, rules) = EngineConfig::from_toml("").unwrap();
    assert_eq!(config.check.platform, "linux/amd64");
    assert!(config.check.parallel >= 1);
    let effective = rules.resolve("docker.io/library/redis");
    assert!(effective.enabled && !effective.stateful);
    assert_eq!(effective.policy.series, Series::Major);
}

#[test]
fn rules_merge_in_order_and_fill_templates() {
    let text = r#"
[[rules]]
match = ["lscr.io/linuxserver/**"]
versioning = 'regex:^(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)-ls(?<build>\d+)$'
lookup_name = "ghcr.io/linuxserver/{path}"
stateful = true

[[rules]]
match = ["lscr.io/linuxserver/unifi-*"]
stateful = false
group = "unifi"

[[rules]]
match = ["docker.io/example/**"]
follow = "commit"
repository = "https://github.com/example/{path}"
branch = "trunk"
notes = "built here"
"#;
    let (_, rules) = EngineConfig::from_toml(text).unwrap();
    let unifi = rules.resolve("lscr.io/linuxserver/unifi-network-application");
    assert_eq!(
        unifi.lookup_name.as_deref(),
        Some("ghcr.io/linuxserver/unifi-network-application")
    );
    assert!(!unifi.stateful);
    assert_eq!(unifi.group.as_deref(), Some("unifi"));
    let p = propose(
        &unifi.policy,
        "10.0.1-ls10",
        ["10.0.1-ls11", "10.0.2-ls1"],
        None,
    )
    .unwrap();
    assert_eq!(p.update.unwrap().tag, "10.0.2-ls1");
    let bot = rules.resolve("docker.io/example/bot-a");
    let follow = bot.follow.unwrap();
    assert_eq!(follow.repository.url(), "https://github.com/example/bot-a");
    assert_eq!(follow.branch, "trunk");
    assert_eq!(bot.notes.as_deref(), Some("built here"));
    assert!(rules.resolve("docker.io/other/bot-a").follow.is_none());
}

/// The order decides, not how specific a pattern is: the example config once said "the first
/// match per setting wins" (U3b's review), which is the opposite.
#[test]
fn a_later_rule_overrides_an_earlier_more_specific_one() {
    let text = r#"
[[rules]]
match = ["lscr.io/linuxserver/nextcloud"]
stateful = true
notes = "the exact name"

[[rules]]
match = ["lscr.io/linuxserver/**"]
stateful = false
"#;
    let (_, rules) = EngineConfig::from_toml(text).unwrap();
    let nextcloud = rules.resolve("lscr.io/linuxserver/nextcloud");
    assert!(!nextcloud.stateful, "the later rule wins");
    // a setting the later rule does not name stays as the earlier one set it
    assert_eq!(nextcloud.notes.as_deref(), Some("the exact name"));
}

#[test]
fn every_rejected_rule_says_what_and_where() {
    let cases: &[(&str, &str)] = &[
        ("match = []", r#"rule 1 (match ): match is empty"#),
        (
            r#"match = ["!ghcr.io/x"]"#,
            r#"rule 1 (match "!ghcr.io/x"): "!ghcr.io/x": negated patterns are not supported"#,
        ),
        (
            r#"match = ["/ghcr"]"#,
            r#"rule 1 (match "/ghcr"): "/ghcr": a /regex/ without its closing slash"#,
        ),
        (
            r#"match = ["/ghcr/g"]"#,
            r#"rule 1 (match "/ghcr/g"): "/ghcr/g": only the flag i is supported"#,
        ),
    ];
    for (body, message) in cases {
        let text = format!("[[rules]]\n{body}\n");
        assert_eq!(one_error(&text), *message, "{body}");
    }
    assert!(one_error("[[rules]]\nmatch = [\"/(/\"]\n").contains("not a usable regex"));

    let label = r#"rule 1 (match "ghcr.io/org/**"): "#;
    let cases: &[(&str, &str)] = &[
        (
            r#"versioning = "semver""#,
            r#"versioning "semver" is not supported (only "docker" and "regex:…")"#,
        ),
        (
            r#"versioning = 'regex:^(?<year>\d+)$'"#,
            r#"versioning "regex:^(?<year>\\d+)$": unknown group "year" (known: major, minor, patch, build, revision, prerelease, compatibility)"#,
        ),
        (
            r#"lookup_name = "ghcr.io/{owner}""#,
            r#"lookup_name "ghcr.io/{owner}": unknown placeholder {owner} (known: name, path)"#,
        ),
        (
            r#"lookup_name = "ghcr.io/{path""#,
            r#"lookup_name "ghcr.io/{path": an unclosed {"#,
        ),
        (
            r#"follow = "commit""#,
            r#"follow = "commit" needs a repository"#,
        ),
        (
            r#"repository = "https://gitlab.com/o/r""#,
            r#"repository "https://gitlab.com/o/r": only https://github.com/<owner>/<name> is supported"#,
        ),
        (
            r#"branch = "main""#,
            r#"branch only goes with follow = "commit""#,
        ),
        (
            r#"source_repository = "github.com/o/r""#,
            r#"source_repository "github.com/o/r": expected https://<host>/<owner>/<name>"#,
        ),
    ];
    for (body, message) in cases {
        assert_eq!(
            one_error(&rule(body)),
            format!("{label}{message}"),
            "{body}"
        );
    }
    let allowed = one_error(&rule(r#"allowed_versions = "<2.0""#));
    assert!(
        allowed.starts_with(label) && allowed.contains("only the /regex/ form"),
        "{allowed}"
    );
}

#[test]
fn path_needs_a_literal_double_star_in_every_pattern() {
    let text =
        "[[rules]]\nmatch = [\"ghcr.io/org/**\", \"ghcr.io/*/app\"]\nlookup_name = \"x/{path}\"\n";
    assert!(
        one_error(text).ends_with("{path} needs every pattern of the rule to end in a literal /**")
    );
}

#[test]
fn all_problems_are_reported_at_once() {
    let text = r#"
[check]
platform = "amd64"
parallel = 0

[[rules]]
match = []

[[rules]]
match = ["x"]
versioning = "loose"
"#;
    let all = errors(text);
    assert_eq!(all.len(), 4, "{all:?}");
    assert_eq!(
        all[0],
        r#"check.platform "amd64": expected os/architecture (linux/amd64)"#
    );
    assert_eq!(all[1], "check.parallel 0: expected 1 to 32");
}

#[test]
fn unknown_keys_and_wrong_types_are_refused() {
    assert!(one_error("[check]\nplatfrom = \"linux/amd64\"\n").contains("unknown field `platfrom`"));
    assert!(
        one_error("[[rules]]\nmatch = [\"x\"]\nseries = \"patch\"\n")
            .contains("unknown variant `patch`")
    );
    assert!(one_error("[[rules]]\nmatch = [\"x\"]\nfollow = \"tag\"\n")
        .contains("unknown variant `tag`"));
    assert!(one_error("[[rules]]\nmatch = \"x\"\n").contains("invalid type"));
}

#[test]
fn secrets_stay_out_of_debug_output_and_errors() {
    let text = "[check]\ngithub_token = \"ghp_very_secret\"\n\n[[registries]]\nhost = \"docker.io\"\nusername = \"me\"\npassword = \"hunter2\"\n";
    let (config, _) = EngineConfig::from_toml(text).unwrap();
    let shown = format!("{config:?}");
    assert!(
        !shown.contains("ghp_very_secret") && !shown.contains("hunter2"),
        "{shown}"
    );
    assert_eq!(config.registries[0].password.expose(), "hunter2");
    assert_eq!(format!("{:?}", Secret::new("x")), "<redacted>");
    // a broken line does not quote the token back (toml would show the line)
    for broken in [
        "[check]\ngithub_token = ghp_very_secret\n",
        "[check]\ngithub_token = \"ghp_very_secret\"\nparallel = \"many\"\n",
        "[[registries]]\nhost = \"docker.io\"\nusername = \"me\"\npassword = 12hunter2\n",
    ] {
        let error = one_error(broken);
        assert!(
            !error.contains("ghp_very_secret") && !error.contains("hunter2"),
            "{error}"
        );
        assert!(error.starts_with("line "), "{error}");
    }
}

#[test]
fn advisory_settings_and_rule_fields() {
    use updates_engine::{config::AdvisorySource, store::Severity};
    let text = r#"
[advisories]
every = "12h"
urgent_from = "critical"
reserve = 10

[[rules]]
match = ["docker.io/library/nextcloud"]
advisories = "nextcloud/security-advisories"
advisory_package = ["nextcloud:Server", "Nextcloud Server"]

[[rules]]
match = ["codeberg.org/forgejo/forgejo"]
security_notes = '^- Security bug fixes'

[[rules]]
match = ["ghcr.io/example/quiet"]
advisories = "none"
"#;
    let (config, rules) = EngineConfig::from_toml(text).unwrap();
    assert_eq!(config.advisories.every, 12 * 3600);
    assert_eq!(config.advisories.urgent_from, Severity::Critical);
    assert_eq!(config.advisories.reserve, 10);
    assert!(config.advisories.enabled);
    let nextcloud = rules.resolve("docker.io/library/nextcloud");
    assert!(matches!(
        &nextcloud.advisories,
        Some(AdvisorySource::Repository(r)) if r.owner == "nextcloud" && r.name == "security-advisories"
    ));
    assert_eq!(
        nextcloud.advisory_packages,
        ["nextcloud:Server", "Nextcloud Server"]
    );
    let forgejo = rules.resolve("codeberg.org/forgejo/forgejo");
    assert!(forgejo
        .security_notes
        .unwrap()
        .is_match("## Notes\n- Security bug fixes\n"));
    assert!(matches!(
        rules.resolve("ghcr.io/example/quiet").advisories,
        Some(AdvisorySource::Off)
    ));
    // the defaults
    let (config, _) = EngineConfig::from_toml("").unwrap();
    assert_eq!(config.advisories.every, 86_400);
    assert_eq!(config.advisories.urgent_from, Severity::High);
    assert_eq!(config.advisories.reserve, 20);

    let all = errors(
        r#"
[advisories]
urgent_from = "unknown"
reserve = -1

[[rules]]
match = ["x"]
advisories = "https://github.com/a/b"
advisory_package = []
security_notes = "("
"#,
    );
    assert_eq!(all.len(), 5, "{all:?}");
    for says in [
        "urgent_from",
        "reserve",
        "expected <owner>/<name> on GitHub, or none",
        "advisory_package is empty",
        "security_notes",
    ] {
        assert!(all.iter().any(|e| e.contains(says)), "{says}: {all:?}");
    }
    for every in ["30m", "31d", "1w", "day"] {
        let error = one_error(&format!("[advisories]\nevery = \"{every}\"\n"));
        assert!(error.contains("every"), "{every}: {error}");
    }
}
