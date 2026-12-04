//! Versions against the real tag lists of the deployed images (recorded 2026-12-04, filtered to
//! version-like tags plus a sample of the rest), under the rules taken over from Renovate's
//! configuration; and properties of the ordering.
//!
//! `UPDATE_SNAPSHOTS=1 cargo test --test versions` rewrites `fixtures/versions/expected.txt`;
//! review its diff like code.

use std::{cmp::Ordering, fs, path::PathBuf};

use proptest::prelude::*;
use updates_engine::{
    config::EngineConfig,
    versions::{propose, Candidate, Policy, Scheme},
};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn tags_of(image: &str) -> Vec<String> {
    let file = fixtures()
        .join("tags")
        .join(format!("{}.txt", image.replace('/', "__")));
    fs::read_to_string(&file)
        .unwrap_or_else(|e| panic!("{}: {e}", file.display()))
        .lines()
        .map(str::to_owned)
        .collect()
}

fn candidate(what: &str, c: &Option<Candidate>) -> Option<String> {
    c.as_ref()
        .map(|c| format!("{what} {} ({})", c.tag, c.change.as_str()))
}

#[test]
fn the_deployed_images_against_their_tag_lists() {
    let rules = fs::read_to_string(fixtures().join("versions/rules.toml")).unwrap();
    let (_, rules) = EngineConfig::from_toml(&rules).unwrap();
    let cases = fs::read_to_string(fixtures().join("versions/cases.txt")).unwrap();
    let mut out = String::new();
    for line in cases
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let (image, current) = line.split_once(' ').unwrap();
        let effective = rules.resolve(image);
        let tags = tags_of(image);
        let result = match propose(
            &effective.policy,
            current,
            tags.iter().map(String::as_str),
            None,
        ) {
            Ok(p) => {
                let parts: Vec<String> = [
                    candidate("update", &p.update),
                    candidate("next series", &p.next_series),
                    candidate("upgrade", &p.upgrade),
                ]
                .into_iter()
                .flatten()
                .collect();
                if parts.is_empty() {
                    "current".to_owned()
                } else {
                    parts.join(" · ")
                }
            }
            Err(e) => format!("unknown: {e}"),
        };
        out.push_str(&format!("{image} {current}: {result}\n"));
    }
    let expected_file = fixtures().join("versions/expected.txt");
    if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
        fs::write(&expected_file, &out).unwrap();
    }
    let expected = fs::read_to_string(&expected_file).unwrap_or_default();
    assert!(
        out == expected,
        "the proposals changed (UPDATE_SNAPSHOTS=1 to accept):\n{}",
        diff(&expected, &out)
    );
}

fn diff(expected: &str, actual: &str) -> String {
    let mut text = String::new();
    for (e, a) in expected.lines().zip(actual.lines()) {
        if e != a {
            text.push_str(&format!("- {e}\n+ {a}\n"));
        }
    }
    let (e, a) = (expected.lines().count(), actual.lines().count());
    if e != a {
        text.push_str(&format!("({e} lines expected, {a} now)\n"));
    }
    text
}

/// Each scheme of the rules on a few tags: is it a version, and the order of those that are.
#[test]
fn each_scheme_reads_and_orders_its_tags() {
    let scheme = |versioning: &str| Scheme::from_config(Some(versioning)).unwrap();
    let cases: &[(Scheme, &[&str], &[&str])] = &[
        (
            scheme("docker"),
            // Renovate's quirk: the shorter release is the greater (2 > 2.0, 1.0 > 1.0.1)
            &[
                "1.0", "1.0.1", "v2", "2.0-rc1", "2.0", "latest", "a1b2c3d", "20261202",
            ],
            &["1.0.1", "1.0", "2.0-rc1", "2.0", "v2", "20261202"],
        ),
        (
            scheme(
                r"regex:^v?(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)(?:-r\d+)?-ls(?<build>\d+)$",
            ),
            &[
                "11.8.10-r0-ls243",
                "11.8.10-r0-ls250",
                "11.8.11-r0-ls251",
                "latest",
                "11.8.10",
                "version-11.8.10-r0",
            ],
            &["11.8.10-r0-ls243", "11.8.10-r0-ls250", "11.8.11-r0-ls251"],
        ),
        (
            scheme(r"regex:^(?<minor>\d{8})_(?<patch>\d{6})$"),
            &[
                "20261202_125732",
                "20261130_080000",
                "20261202_130000",
                "latest",
                "2026120_1",
            ],
            &["20261130_080000", "20261202_125732", "20261202_130000"],
        ),
        (
            scheme(r"regex:^v(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)(?:-(?<build>\d+))?$"),
            &["v9.3.8", "v9.3.8-1", "v9.4.0", "9.4.0", "v9.4"],
            &["v9.3.8", "v9.3.8-1", "v9.4.0"],
        ),
        (
            scheme(r"regex:^(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)\.(?<build>\d+)-[0-9a-f]+$"),
            &[
                "1.43.6.11212-fa660d0cd",
                "1.43.7.11300-0123abcd",
                "1.43.6.9999-ffff",
                "beta",
                "1.43.6.11212",
            ],
            &[
                "1.43.6.9999-ffff",
                "1.43.6.11212-fa660d0cd",
                "1.43.7.11300-0123abcd",
            ],
        ),
        (
            scheme(r"regex:^stable-(?<major>\d+)(?:-(?<minor>\d+))?$"),
            &[
                "stable-11509-1",
                "stable-11509",
                "stable-11510",
                "stable-11509-2",
                "unstable-11600",
                "stable",
            ],
            &[
                "stable-11509",
                "stable-11509-1",
                "stable-11509-2",
                "stable-11510",
            ],
        ),
    ];
    for (scheme, tags, ordered) in cases {
        let mut versions: Vec<(&str, _)> = tags
            .iter()
            .filter_map(|t| scheme.parse(t).map(|v| (*t, v)))
            .collect();
        versions.sort_by(|a, b| scheme.compare(&a.1, &b.1));
        let got: Vec<&str> = versions.iter().map(|(t, _)| *t).collect();
        assert_eq!(&got, ordered, "{}", scheme.describe());
    }
}

/// Docker-scheme tags: 1–4 numeric parts, maybe a prerelease and a suffix.
fn docker_tag() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(0u64..30, 1..=4),
        prop::option::of(prop::sample::select(vec!["rc1", "rc2", "beta", "alpha3"])),
        prop::option::of(prop::sample::select(vec![
            "alpine",
            "bookworm",
            "alpine3.20",
            "fpm",
        ])),
        any::<bool>(),
    )
        .prop_map(|(parts, pre, suffix, v)| {
            let mut tag = if v { "v".to_owned() } else { String::new() };
            tag.push_str(
                &parts
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join("."),
            );
            if let Some(pre) = pre {
                tag.push_str(pre);
            }
            if let Some(suffix) = suffix {
                tag.push('-');
                tag.push_str(suffix);
            }
            tag
        })
}

proptest! {
    #[test]
    fn docker_order_is_a_total_order(a in docker_tag(), b in docker_tag(), c in docker_tag()) {
        let s = Scheme::Docker;
        let (a, b, c) = (s.parse(&a).unwrap(), s.parse(&b).unwrap(), s.parse(&c).unwrap());
        prop_assert_eq!(s.compare(&a, &a), Ordering::Equal);
        prop_assert_eq!(s.compare(&a, &b), s.compare(&b, &a).reverse());
        if s.compare(&a, &b).is_le() && s.compare(&b, &c).is_le() {
            prop_assert!(s.compare(&a, &c).is_le());
        }
    }

    #[test]
    fn proposals_are_newer_compatible_and_in_their_slots(
        current in docker_tag(),
        tags in prop::collection::vec(docker_tag(), 0..40),
    ) {
        let policy = Policy::default();
        let p = propose(&policy, &current, tags.iter().map(String::as_str), None).unwrap();
        let s = &policy.scheme;
        let now = s.parse(&current).unwrap();
        for c in p.candidates() {
            let v = s.parse(&c.tag).unwrap();
            prop_assert!(s.compare(&v, &now).is_gt(), "{} not newer than {}", c.tag, current);
            prop_assert!(s.is_compatible(&v, &now), "{} not compatible with {}", c.tag, current);
            prop_assert!(tags.contains(&c.tag));
        }
        if let Some(update) = &p.update {
            let u = s.parse(&update.tag).unwrap();
            prop_assert_eq!(u.release.first(), now.release.first());
        }
        if let Some(upgrade) = &p.upgrade {
            let u = s.parse(&upgrade.tag).unwrap();
            prop_assert_ne!(u.release.first(), now.release.first());
            // nothing compatible is newer than the upgrade
            for t in &tags {
                let v = s.parse(t).unwrap();
                if s.is_compatible(&v, &now) && v.is_stable() == u.is_stable() {
                    prop_assert!(s.compare(&v, &u).is_le(), "{} beats {}", t, upgrade.tag);
                }
            }
        }
    }

    #[test]
    fn the_order_of_the_tag_list_does_not_matter(
        current in docker_tag(),
        mut tags in prop::collection::vec(docker_tag(), 0..30),
    ) {
        let policy = Policy::default();
        let a = propose(&policy, &current, tags.iter().map(String::as_str), None).unwrap();
        tags.reverse();
        let b = propose(&policy, &current, tags.iter().map(String::as_str), None).unwrap();
        prop_assert_eq!(a, b);
    }
}
