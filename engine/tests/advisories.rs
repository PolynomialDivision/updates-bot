//! Security advisories against the published advisories of six sources (recorded anonymously
//! on 2026-12-05, trimmed to the fields the engine reads): every range text as the parser reads
//! it, the verdicts per source, and the parser against a simple reference.
//!
//! `UPDATE_SNAPSHOTS=1 cargo test --test advisories` rewrites `fixtures/advisories/ranges.txt`;
//! review its diff like code: no line may read a range wrongly, "ambiguous" is allowed.

mod common;

use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

use common::*;
use proptest::prelude::*;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use updates_engine::{
    advisories::{assess, Found, GitHubAdvisories, Packages, RepoAdvisory},
    check::ComponentReport,
    config::{AdvisorySettings, GitHubRepo},
    http::{Method, Recorded, Route},
    ranges::{read, AppVersion, Ceiling, Ranges, Reading, Verdict},
    store::{Severity, Slot},
};

/// The six sources: file, repository, `advisory_package`.
const SOURCES: &[(&str, &str, &[&str])] = &[
    ("goauthentik__authentik", "goauthentik/authentik", &[]),
    ("immich-app__immich", "immich-app/immich", &[]),
    ("outline__outline", "outline/outline", &[]),
    ("dani-garcia__vaultwarden", "dani-garcia/vaultwarden", &[]),
    ("jellyfin__jellyfin", "jellyfin/jellyfin", &[]),
    (
        "nextcloud__security-advisories",
        "nextcloud/security-advisories",
        &["nextcloud:Server", "Nextcloud Server"],
    ),
];

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/advisories")
}

fn list(file: &str) -> Vec<RepoAdvisory> {
    let path = fixtures().join(format!("{file}.json"));
    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap()
}

fn repo(full: &str) -> GitHubRepo {
    GitHubRepo::parse(&format!("https://github.com/{full}")).unwrap()
}

fn source(name: &str) -> (Vec<RepoAdvisory>, Packages) {
    let (file, full, packages) = SOURCES
        .iter()
        .find(|(file, _, _)| file.contains(name))
        .unwrap();
    let packages: Vec<String> = packages.iter().map(|p| (*p).to_owned()).collect();
    (list(file), Packages::of(&repo(full), &packages))
}

fn v(text: &str) -> AppVersion {
    AppVersion::parse(text).unwrap()
}

fn compare(expected: &str, actual: &str) {
    let path = fixtures().join(expected);
    if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
        fs::write(&path, actual).unwrap();
        return;
    }
    let want = fs::read_to_string(&path).unwrap_or_default();
    if want != actual {
        let new = path.with_extension("txt.new");
        fs::write(&new, actual).unwrap();
        panic!(
            "{} differs: see {} (UPDATE_SNAPSHOTS=1 to accept)",
            path.display(),
            new.display()
        );
    }
}

fn reading(range: &str, patched: Option<&str>) -> String {
    let why = match read(range, patched) {
        Reading::Read(branches) => match Ranges::of(&[branches]) {
            Ok(ranges) => return ranges.describe(),
            Err(why) => why,
        },
        Reading::Ambiguous(why) => why,
    };
    match (Ceiling::of(range, patched), Ceiling::loose(range, patched)) {
        (Some(ceiling), _) => format!("AMBIGUOUS: {why}; not affected {ceiling}"),
        // U4c: for the possible list only, never for a confirmed verdict
        (None, Some(loose)) => format!("AMBIGUOUS: {why}; off the possible list {loose}"),
        (None, None) => format!("AMBIGUOUS: {why}"),
    }
}

/// Every distinct (range, patched) pair of the six sources, and every advisory whose entries
/// for the component are read together.
#[test]
fn every_range_text_as_the_parser_reads_it() {
    let mut pairs: BTreeMap<(String, String), BTreeMap<&str, usize>> = BTreeMap::new();
    let mut together = String::new();
    let mut counts = String::new();
    for (file, full, packages) in SOURCES {
        let advisories = list(file);
        let short = full.split('/').next_back().unwrap();
        let named: Vec<String> = packages.iter().map(|p| (*p).to_owned()).collect();
        let packages = Packages::of(&repo(full), &named);
        let entries: usize = advisories.iter().map(|a| a.vulnerabilities.len()).sum();
        counts.push_str(&format!(
            "{full}: {} advisories, {entries} entries\n",
            advisories.len()
        ));
        for advisory in &advisories {
            for entry in &advisory.vulnerabilities {
                let key = (
                    entry.vulnerable_version_range.clone().unwrap_or_default(),
                    entry.patched_versions.clone().unwrap_or_default(),
                );
                *pairs.entry(key).or_default().entry(short).or_default() += 1;
            }
            // the entries that mean the component, when there are several
            let mine: Vec<_> = advisory
                .vulnerabilities
                .iter()
                .filter(|e| packages.matches(e.package.as_ref()))
                .collect();
            if mine.len() < 2 {
                continue;
            }
            let mut readings = Vec::new();
            let mut refused = None;
            for e in &mine {
                match read(
                    e.vulnerable_version_range.as_deref().unwrap_or(""),
                    e.patched_versions.as_deref(),
                ) {
                    Reading::Read(b) => readings.push(b),
                    Reading::Ambiguous(why) => {
                        refused = Some(format!("AMBIGUOUS: {why}"));
                        break;
                    }
                }
            }
            let result = refused.unwrap_or_else(|| match Ranges::of(&readings) {
                Ok(r) => r.describe(),
                Err(why) => format!("AMBIGUOUS: {why}"),
            });
            together.push_str(&format!("{} ({short})\n", advisory.ghsa_id));
            for e in &mine {
                together.push_str(&format!(
                    "    {:?} | {:?}\n",
                    e.vulnerable_version_range.as_deref().unwrap_or(""),
                    e.patched_versions.as_deref().unwrap_or("")
                ));
            }
            together.push_str(&format!("    => {result}\n"));
        }
    }
    let mut out = String::from(
        "# Every distinct (vulnerable_version_range, patched_versions) of the recorded advisories\n\
         # (2026-12-05), how often and where it is written, and what the parser reads. A branch\n\
         # \"19.0.x < 19.0.13\" holds the series of its fixed version only (see ranges.rs); one\n\
         # fixed in X.Y.0 holds no released version. \"not affected above A and from F\": what\n\
         # still rules a version out where an entry is not read (Ceiling).\n\
         # \"off the possible list above A and from F\" (U4c, Ceiling::loose): no ceiling, but\n\
         # past every version the texts write, words and all; for the possible list only.\n\n",
    );
    out.push_str(&counts);
    let read_count = pairs
        .keys()
        .filter(|(r, p)| !reading(r, Some(p)).starts_with("AMBIGUOUS"))
        .count();
    out.push_str(&format!(
        "distinct pairs: {}, read: {read_count}, ambiguous: {}\n\n",
        pairs.len(),
        pairs.len() - read_count
    ));
    for ((range, patched), wherein) in &pairs {
        let wherein: Vec<String> = wherein.iter().map(|(s, n)| format!("{s} x{n}")).collect();
        out.push_str(&format!(
            "{range:?} | {patched:?}   ({})\n    => {}\n",
            wherein.join(", "),
            reading(range, Some(patched))
        ));
    }
    out.push_str("\n# Advisories with several entries for the component, read together\n\n");
    out.push_str(&together);
    compare("ranges.txt", &out);
}

// ── what each source says about chosen versions ─────────────────────────────────────────

/// What `ghsa` of the source says about `version`: `confirmed <fixed>`, `possible: <why>` or
/// `nothing`.
fn says(advisories: &[RepoAdvisory], packages: &Packages, version: &str, ghsa: &str) -> String {
    let one: Vec<RepoAdvisory> = advisories
        .iter()
        .filter(|a| a.ghsa_id == ghsa)
        .cloned()
        .collect();
    assert_eq!(one.len(), 1, "{ghsa} is in the recording");
    match assess(&one, packages, &v(version))
        .first()
        .map(|a| &a.found)
    {
        Some(Found::Confirmed { fixed }) => format!("confirmed {fixed}"),
        Some(Found::Possible { reason }) => format!("possible: {reason}"),
        Some(Found::Inexact) => "not compared".into(),
        None => "nothing".into(),
    }
}

/// The advisory `ghsa` of a source, changed: for cases the recording has no example of.
fn changed(
    advisories: &[RepoAdvisory],
    ghsa: &str,
    change: impl Fn(&mut RepoAdvisory),
) -> Vec<RepoAdvisory> {
    advisories
        .iter()
        .map(|a| {
            let mut a = a.clone();
            if a.ghsa_id == ghsa {
                change(&mut a);
            }
            a
        })
        .collect()
}

fn no_fix(a: &mut RepoAdvisory) {
    for entry in &mut a.vulnerabilities {
        entry.patched_versions = None;
    }
}

fn withdrawn(a: &mut RepoAdvisory) {
    a.withdrawn_at = Some("2026-12-05T00:00:00Z".into());
}

/// Per source: a version inside, one just beside, one of another branch (or outside), an
/// advisory without a fixed version, one withdrawn. (Installable or not is the round's: see
/// `a_confirmed_advisory_is_urgent_once_its_fix_can_be_installed`.)
#[test]
fn the_six_sources_on_chosen_versions() {
    let mut out = Vec::new();
    let mut case = |source: &str,
                    list: &[RepoAdvisory],
                    packages: &Packages,
                    version: &str,
                    ghsa: &str,
                    want: &str| {
        let got = says(list, packages, version, ghsa);
        assert!(got.starts_with(want), "{source} {version} {ghsa}: {got}");
        out.push(format!("{source} {version} {ghsa}: {got}"));
    };

    // authentik: one entry per release series
    let (list, p) = source("authentik");
    let a = "GHSA-jw8g-8f5p-9pwm"; // <= 2026.5.8 → 2026.5.9; <= 2026.8.6 → 2026.8.7
    case("authentik", &list, &p, "2026.8.6", a, "confirmed 2026.8.7");
    case("authentik", &list, &p, "2026.8.7", a, "nothing");
    case("authentik", &list, &p, "2026.5.8", a, "confirmed 2026.5.9");
    case("authentik", &list, &p, "2026.5.9", a, "nothing");
    case(
        "authentik",
        &list,
        &p,
        "2026.2.7",
        a,
        "possible: in none of the branches",
    );
    let b = "GHSA-4v4x-x5pr-8gp2"; // <= 2025.2.4, no fixed version
    case(
        "authentik",
        &list,
        &p,
        "2025.2.4",
        b,
        "possible: affected, and no fixed version",
    );
    case("authentik", &list, &p, "2025.2.5", b, "nothing");
    case(
        "authentik",
        &changed(&list, a, withdrawn),
        &p,
        "2026.8.6",
        a,
        "nothing",
    );

    // immich: many package names; the repository's own and none count
    let (list, p) = source("immich");
    let a = "GHSA-7j23-rprg-3g5q"; // immich-app/immich <= v3.3.6 → v3.4.0
    case("immich", &list, &p, "3.3.6", a, "confirmed 3.4.0");
    case("immich", &list, &p, "3.4.0", a, "nothing");
    case("immich", &list, &p, "2.7.5", a, "confirmed 3.4.0");
    case(
        "immich",
        &list,
        &p,
        "3.3.6",
        "GHSA-8xfw-gq8x-8mrr",
        "possible: names the package \"@immich/server\"",
    );
    // @immich/server <= 1.129.0 → v3.0.0: 2.0.0 lies after the range, before the fix (U4c:
    // the advisory does not say, so possible), 3.0.0 has the fix
    case(
        "immich",
        &list,
        &p,
        "2.0.0",
        "GHSA-hq46-gw2v-q86p",
        "possible: names the package \"@immich/server\", not this component's: between the \
         range's end 1.129.0 and its fix 3.0.0",
    );
    case(
        "immich",
        &list,
        &p,
        "3.0.0",
        "GHSA-hq46-gw2v-q86p",
        "nothing",
    );
    // "<= v2.7.5 (current release)" → v3.0.0: words, but past everything written and at the
    // fix it is off the possible list (U4c); before the fix it stays
    let c = "GHSA-hv27-723h-qfjq";
    case("immich", &list, &p, "3.4.2", c, "nothing");
    case(
        "immich",
        &list,
        &p,
        "2.9.0",
        c,
        "possible: names the package \"immich-server\", not this component's: the range \
         \"<= v2.7.5 (current release)\" is not read",
    );
    // commits instead of versions stay possible
    case(
        "immich",
        &list,
        &p,
        "3.4.2",
        "GHSA-8244-8vpr-vp9c",
        "possible",
    );
    let b = "GHSA-g82p-27g4-864h"; // immich >= 3.0.0, <= 3.0.3, no fixed version
    case(
        "immich",
        &list,
        &p,
        "3.0.2",
        b,
        "possible: affected, and no fixed version",
    );
    case("immich", &list, &p, "2.7.5", b, "nothing");
    case(
        "immich",
        &list,
        &p,
        "2.6.3",
        "GHSA-9qx4-67jm-cc66",
        "possible",
    );
    case(
        "immich",
        &list,
        &p,
        "3.4.2",
        "GHSA-9qx4-67jm-cc66",
        "nothing",
    );
    case(
        "immich",
        &changed(&list, a, withdrawn),
        &p,
        "3.3.6",
        a,
        "nothing",
    );

    // outline: "Outline" is the repository's name
    let (list, p) = source("outline");
    let a = "GHSA-2396-xfgx-jrq7"; // < 1.10.0 → 1.10.0
    case("outline", &list, &p, "1.9.9", a, "confirmed 1.10.0");
    case("outline", &list, &p, "1.10.0", a, "nothing");
    let b = "GHSA-7732-6qrg-wjf4"; // 0.84.0-1.6.1 → 1.7.0
    case(
        "outline",
        &list,
        &p,
        "1.6.0",
        b,
        "possible: the range \"0.84.0-1.6.1\" is not read",
    );
    case("outline", &list, &p, "1.7.0", b, "nothing");
    case(
        "outline",
        &changed(&list, a, no_fix),
        &p,
        "1.9.9",
        a,
        "possible: affected, and no fixed version",
    );
    case(
        "outline",
        &changed(&list, a, withdrawn),
        &p,
        "1.9.9",
        a,
        "nothing",
    );

    // vaultwarden
    let (list, p) = source("vaultwarden");
    let a = "GHSA-v576-3wvq-xh3c"; // >= 1.33.0, <= 1.37.3 → 1.37.4
    case("vaultwarden", &list, &p, "1.33.0", a, "confirmed 1.37.4");
    case("vaultwarden", &list, &p, "1.32.9", a, "nothing");
    case("vaultwarden", &list, &p, "1.37.4", a, "nothing");
    let b = "GHSA-h4hq-rgvh-wh27"; // "1.35.3" → 1.35.4: that version only, or up to it?
    case(
        "vaultwarden",
        &list,
        &p,
        "1.35.3",
        b,
        "possible: the range \"1.35.3\" is not read",
    );
    case("vaultwarden", &list, &p, "1.35.4", b, "nothing");
    case(
        "vaultwarden",
        &changed(&list, a, no_fix),
        &p,
        "1.33.0",
        a,
        "possible: affected, and no fixed version",
    );
    case(
        "vaultwarden",
        &changed(&list, a, withdrawn),
        &p,
        "1.33.0",
        a,
        "nothing",
    );

    // jellyfin: the image's tag names a series (12.4)
    let (list, p) = source("jellyfin");
    let a = "GHSA-jg92-mrxq-vv75"; // < 10.11.10, > 10.9.0 → 10.11.10
    case("jellyfin", &list, &p, "10.9.1", a, "confirmed 10.11.10");
    case("jellyfin", &list, &p, "10.9.0", a, "nothing");
    case("jellyfin", &list, &p, "10.11.10", a, "nothing");
    let b = "GHSA-6828-c7cx-hvqm"; // < 12.0 → 12.0
    case("jellyfin", &list, &p, "12.4", b, "nothing");
    case("jellyfin", &list, &p, "11", b, "confirmed 12.0");
    // <= 12.0-RC5 → 12.0: not read, but 12.4 is past it
    case(
        "jellyfin",
        &list,
        &p,
        "12.4",
        "GHSA-4vx8-xhc9-qg6x",
        "nothing",
    );
    case(
        "jellyfin",
        &list,
        &p,
        "12.0",
        "GHSA-4vx8-xhc9-qg6x",
        "possible",
    );
    case(
        "jellyfin",
        &changed(&list, a, no_fix),
        &p,
        "10.9.1",
        a,
        "possible: affected, and no fixed version",
    );
    case(
        "jellyfin",
        &changed(&list, a, withdrawn),
        &p,
        "10.9.1",
        a,
        "nothing",
    );

    // Nextcloud: one repository for every product; the community server only
    let (list, p) = source("nextcloud");
    let a = "GHSA-f99w-3pm7-v4cv"; // >= 32.0.0, >= 33.0.0, >= 34.0.0 → 32.0.12, 33.0.6, 34.0.1
    case("nextcloud", &list, &p, "33.0.5", a, "confirmed 33.0.6");
    case("nextcloud", &list, &p, "33.0.6", a, "nothing");
    case("nextcloud", &list, &p, "32.0.11", a, "confirmed 32.0.12");
    case("nextcloud", &list, &p, "31.0.9", a, "nothing");
    case("nextcloud", &list, &p, "35.0.3", a, "nothing");
    // a Deck advisory is not the server's
    let deck = list
        .iter()
        .find(|a| {
            a.vulnerabilities
                .iter()
                .all(|v| v.package.as_ref().and_then(|p| p.name.as_deref()) == Some("Deck"))
        })
        .unwrap()
        .ghsa_id
        .clone();
    case("nextcloud", &list, &p, "1.0.0", &deck, "nothing");
    case(
        "nextcloud",
        &changed(&list, a, no_fix),
        &p,
        "33.0.5",
        a,
        "possible: the range",
    );
    case(
        "nextcloud",
        &changed(&list, a, withdrawn),
        &p,
        "33.0.5",
        a,
        "nothing",
    );
    drop(case);
    assert!(out.len() > 40);
}

// ── every advisory on versions around what it writes ───────────────────────────────────

/// Versions to try an advisory on: every version its entries write, the numbers around each
/// (one up, one down, the next series, the next major) and its shorter forms (`9`, `9.1`).
fn around(advisory: &RepoAdvisory) -> Vec<AppVersion> {
    let written = regex::Regex::new(r"\d+(?:\.\d+){0,3}").unwrap();
    let mut out: Vec<Vec<u64>> = vec![vec![0, 1, 0], vec![100_000, 0, 0]];
    for entry in &advisory.vulnerabilities {
        let texts = [&entry.vulnerable_version_range, &entry.patched_versions];
        for text in texts.into_iter().flatten() {
            for m in written.find_iter(text) {
                let Ok(parts) = m
                    .as_str()
                    .split('.')
                    .map(str::parse::<u64>)
                    .collect::<Result<Vec<u64>, _>>()
                else {
                    continue;
                };
                if parts.len() < 2 || parts[0] > 100_000 {
                    continue;
                }
                let last = parts.len() - 1;
                out.push(parts.clone());
                let mut up = parts.clone();
                up[last] += 1;
                out.push(up);
                if parts[last] > 0 {
                    let mut down = parts.clone();
                    down[last] -= 1;
                    out.push(down);
                }
                out.push(vec![parts[0], parts[1] + 1, 0]);
                out.push(vec![parts[0] + 1, 0, 0]);
                out.push(parts[..1].to_vec());
                out.push(parts[..2].to_vec());
            }
        }
    }
    let mut versions: Vec<AppVersion> = out.into_iter().filter_map(AppVersion::new).collect();
    versions.sort_by(|a, b| a.parts().cmp(b.parts()));
    versions.dedup();
    versions
}

/// What an advisory alone says about a version: `C<fixed>`, `P` or `-` (nothing).
fn outcome(advisory: &RepoAdvisory, packages: &Packages, version: &AppVersion) -> String {
    match assess(std::slice::from_ref(advisory), packages, version)
        .first()
        .map(|a| &a.found)
    {
        Some(Found::Confirmed { fixed }) => format!("C{fixed}"),
        Some(Found::Possible { .. }) => "P".into(),
        Some(Found::Inexact) => "U".into(),
        None => "-".into(),
    }
}

/// Every advisory of the six sources on the versions [`around`] it: what it says. The
/// confirmed ones are also kept in `confirmed.txt`, written before U4c and never rewritten:
/// what only changes "possible" and "nothing" (U4c) must not add or lose a confirmed verdict.
#[test]
fn every_advisory_on_the_versions_around_it() {
    let mut all = String::from(
        "# Every advisory of the six sources on the versions around what it writes: C<fixed>\n\
         # confirmed, P possible, - nothing. Advisories that never mean the component are left out.\n\
         # U: not compared, the version lacks a number the answer depends on (U4c).\n\n",
    );
    let mut confirmed = String::from(
        "# The confirmed verdicts of verdicts.txt as before U4c: written once, never rewritten.\n\n",
    );
    for (file, full, _) in SOURCES {
        let (advisories, packages) = source(file.split("__").nth(1).unwrap());
        for advisory in &advisories {
            let said: Vec<(AppVersion, String)> = around(advisory)
                .into_iter()
                .map(|v| {
                    let o = outcome(advisory, &packages, &v);
                    (v, o)
                })
                .collect();
            if said.iter().all(|(_, o)| o == "-") {
                continue;
            }
            let line = |only_confirmed: bool| {
                said.iter()
                    .filter(|(_, o)| !only_confirmed || o.starts_with('C'))
                    .map(|(v, o)| format!("{v} {o}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            all.push_str(&format!("{} ({full}): {}\n", advisory.ghsa_id, line(false)));
            if said.iter().any(|(_, o)| o.starts_with('C')) {
                confirmed.push_str(&format!("{} ({full}): {}\n", advisory.ghsa_id, line(true)));
            }
        }
    }
    let frozen = fixtures().join("confirmed.txt");
    if !frozen.exists() && std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
        fs::write(&frozen, &confirmed).unwrap();
    }
    assert_eq!(
        fs::read_to_string(&frozen).unwrap_or_default(),
        confirmed,
        "a confirmed verdict appeared or went away"
    );
    compare("verdicts.txt", &all);
}

// ── the parser against a reference ──────────────────────────────────────────────────────

fn op_text(op: u8) -> &'static str {
    ["<", "<=", ">", ">="][op as usize]
}

/// Whether `x` is in the interval, comparing numbers with missing ones as 0.
fn reference(x: &[u64], clauses: &[(u8, Vec<u64>)]) -> bool {
    let pad = |v: &[u64]| {
        let mut v = v.to_vec();
        v.resize(4, 0);
        v
    };
    clauses.iter().all(|(op, bound)| {
        let (a, b) = (pad(x), pad(bound));
        match op {
            0 => a < b,
            1 => a <= b,
            2 => a > b,
            _ => a >= b,
        }
    })
}

fn version_text(v: &[u64]) -> String {
    v.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

fn arb_version() -> impl Strategy<Value = Vec<u64>> {
    prop::collection::vec(0u64..4, 1..=3)
}

proptest! {
    /// One or two bounds as an advisory writes them, no fixed version: affected exactly
    /// when the version lies inside.
    #[test]
    fn inside_agrees_with_the_reference(
        installed in prop::collection::vec(0u64..4, 3),
        upper_op in 0u8..2,
        lower_op in 2u8..4,
        upper in arb_version(),
        lower in arb_version(),
        which in 0u8..3,
        reversed: bool,
        spaces: bool,
    ) {
        let mut clauses = match which {
            0 => vec![(upper_op, upper)],
            1 => vec![(lower_op, lower)],
            _ => vec![(lower_op, lower), (upper_op, upper)],
        };
        if reversed {
            clauses.reverse();
        }
        let sep = if spaces { " " } else { "" };
        let text = clauses
            .iter()
            .map(|(op, v)| format!("{}{sep}{}", op_text(*op), version_text(v)))
            .collect::<Vec<_>>()
            .join(", ");
        match read(&text, None) {
            Reading::Read(branches) => {
                let verdict = Ranges::of(&[branches]).unwrap().verdict(&AppVersion::new(installed.clone()).unwrap());
                let inside = reference(&installed, &clauses);
                prop_assert_eq!(
                    verdict.clone(),
                    if inside { Verdict::Affected { fixed: None } } else { Verdict::NotAffected },
                    "{} at {:?}", text, installed
                );
            }
            // only an empty interval is refused
            Reading::Ambiguous(why) => prop_assert!(why.contains("not below"), "{}: {}", text, why),
        }
    }

    /// Branches of upper bounds paired with their fixed versions (Nextcloud's form): inside a
    /// branch exactly when in its fixed version's series and below it.
    #[test]
    fn branches_agree_with_the_reference(
        series in prop::collection::btree_set((0u64..6, 0u64..3), 2..4),
        patches in prop::collection::vec(1u64..5, 4),
        installed in (0u64..7, 0u64..4, 0u64..6),
    ) {
        let fixed: Vec<Vec<u64>> = series
            .iter()
            .zip(&patches)
            .map(|((major, minor), patch)| vec![*major, *minor, *patch])
            .collect();
        let range = fixed.iter().map(|f| format!("< {}", version_text(f))).collect::<Vec<_>>().join(", ");
        let patched = fixed.iter().map(|f| version_text(f)).collect::<Vec<_>>().join(", ");
        let Reading::Read(branches) = read(&range, Some(&patched)) else {
            return Err(TestCaseError::fail(format!("{range} not read")));
        };
        let x = vec![installed.0, installed.1, installed.2];
        let verdict = Ranges::of(&[branches]).unwrap().verdict(&AppVersion::new(x.clone()).unwrap());
        let inside = fixed.iter().find(|f| f[..2] == x[..2] && x < **f);
        match inside {
            Some(f) => prop_assert_eq!(verdict, Verdict::Affected { fixed: Some(AppVersion::new(f.clone()).unwrap()) }),
            None => prop_assert!(!matches!(verdict, Verdict::Affected { .. }), "{} at {:?}: {:?}", range, x, verdict),
        }
    }
}

// ── a round with the real source ───────────────────────────────────────────────────────

const HOST: &str = "registry.example";
const REPO: &str = "org/app";
const NAME: &str = "registry.example/org/app";

fn registry(tags: &[&str]) -> (Answers, std::collections::HashMap<String, Pushed>) {
    let mut answers = Answers::new().tags(HOST, REPO, tags);
    let mut pushed = std::collections::HashMap::new();
    for tag in tags {
        let (a, p) = answers.push(HOST, REPO, tag, tag, true);
        answers = a;
        pushed.insert((*tag).to_owned(), p);
    }
    (answers, pushed)
}

fn advisories_url(repo: &str) -> String {
    format!("https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100")
}

/// GitHub's answer with `advisories`, and this much of the hour's budget left.
fn listed(repo: &str, advisories: &[RepoAdvisory], remaining: i64) -> Route {
    Route::new(Method::Get, &advisories_url(repo), 200)
        .header("content-type", "application/json")
        .header("etag", "\"v1\"")
        .header("x-ratelimit-remaining", &remaining.to_string())
        .header("x-ratelimit-reset", &(T0 + 30 * DAY).to_string())
        .body(serde_json::to_vec(advisories).unwrap())
}

/// The engine with the real advisory source.
fn with_source(h: &Harness, answers: Answers) -> (updates_engine::Engine, Arc<Recorded>) {
    let recorded = Arc::new(answers.recorded());
    let engine = h.engine(recorded.clone());
    let source = GitHubAdvisories::new(
        engine.http().clone(),
        h.store.clone(),
        None,
        AdvisorySettings::default(),
    );
    (engine.with_advisories(Arc::new(source)), recorded)
}

fn advisory_reads(recorded: &Recorded) -> usize {
    recorded
        .calls()
        .iter()
        .filter(|c| c.url.contains("/security-advisories"))
        .count()
}

const AUTHENTIK_RULE: &str = r#"
[[rules]]
match = ["registry.example/org/app"]
advisories = "goauthentik/authentik"
"#;

fn security<'a>(c: &'a ComponentReport, ghsa: &str) -> Option<&'a updates_engine::store::Finding> {
    c.findings
        .iter()
        .find(|f| f.slot == Slot::Security && f.target == ghsa)
}

#[tokio::test(start_paused = true)]
async fn a_confirmed_advisory_is_urgent_once_its_fix_can_be_installed() {
    let h = Harness::new(AUTHENTIK_RULE);
    let authentik = list("goauthentik__authentik");
    // only the installed version is out: the fix is not installable yet
    let (answers, pushed) = registry(&["2026.8.6"]);
    h.stack(
        "web",
        json!([image(
            "web/app",
            NAME,
            "2026.8.6",
            &pushed["2026.8.6"].index
        )]),
    );
    let (engine, _) = with_source(
        &h,
        answers.route(listed("goauthentik/authentik", &authentik, 50)),
    );
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    let c = component(&report, "web/app");
    let critical = security(c, "GHSA-jw8g-8f5p-9pwm").expect("confirmed");
    let advisory = critical.detail.advisory.as_ref().unwrap();
    assert_eq!(advisory.severity, Severity::Critical);
    assert_eq!(advisory.fixed.as_deref(), Some("2026.8.7"));
    assert_eq!(advisory.installable, None);
    assert!(!critical.is_urgent());
    let state = c.advisories.as_ref().unwrap();
    assert_eq!(state.repository.as_deref(), Some("goauthentik/authentik"));
    assert_eq!(state.failure, None);

    // a day later 2026.8.7 is out: the same finding, now urgent
    h.clock.advance(DAY);
    let (answers, _) = registry(&["2026.8.6", "2026.8.7"]);
    let (engine, _) = with_source(
        &h,
        answers.route(listed("goauthentik/authentik", &authentik, 50)),
    );
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    let c = component(&report, "web/app");
    let now = security(c, "GHSA-jw8g-8f5p-9pwm").unwrap();
    assert_eq!(now.id, critical.id);
    assert_eq!(
        now.detail.advisory.as_ref().unwrap().installable.as_deref(),
        Some("2026.8.7")
    );
    assert!(now.is_urgent());
    // below the threshold: confirmed and installable, not urgent
    let moderate = c
        .findings
        .iter()
        .find(|f| {
            f.detail
                .advisory
                .as_ref()
                .is_some_and(|a| a.severity == Severity::Moderate)
        })
        .expect("a moderate one is open for 2026.8.6");
    assert!(!moderate.is_urgent());
}

#[tokio::test(start_paused = true)]
async fn not_read_keeps_the_findings_withdrawn_ends_one() {
    let h = Harness::new(AUTHENTIK_RULE);
    let authentik = list("goauthentik__authentik");
    let (answers, pushed) = registry(&["2026.8.6", "2026.8.7"]);
    h.stack(
        "web",
        json!([image(
            "web/app",
            NAME,
            "2026.8.6",
            &pushed["2026.8.6"].index
        )]),
    );
    let (engine, _) = with_source(
        &h,
        answers
            .clone()
            .route(listed("goauthentik/authentik", &authentik, 50)),
    );
    let first = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    let open = findings(component(&first, "web/app"));
    assert!(open.contains(&"security GHSA-jw8g-8f5p-9pwm".to_owned()));

    // the budget is spent: the version check stands, every finding stays, and it says why
    h.clock.advance(DAY);
    let spent = Route::new(Method::Get, &advisories_url("goauthentik/authentik"), 403)
        .header("x-ratelimit-remaining", "0")
        .header("x-ratelimit-reset", &(T0 + DAY + 3600).to_string());
    let (engine, _) = with_source(&h, answers.clone().route(spent));
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    let c = component(&report, "web/app");
    assert_eq!(findings(c), open);
    assert_eq!(c.status, updates_engine::check::Status::Behind);
    let state = c.advisories.as_ref().unwrap();
    assert!(
        state
            .failure
            .as_deref()
            .unwrap()
            .contains("rate limit spent"),
        "{state:?}"
    );
    assert_eq!(state.failing_since, Some(T0 + DAY));
    assert_eq!(state.read_at, Some(T0), "what was compared last");

    // withdrawn: that finding ends, the others stay
    h.clock.advance(DAY);
    let list = changed(&authentik, "GHSA-jw8g-8f5p-9pwm", withdrawn);
    let (engine, _) = with_source(
        &h,
        answers.route(listed("goauthentik/authentik", &list, 50)),
    );
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    let c = component(&report, "web/app");
    assert!(security(c, "GHSA-jw8g-8f5p-9pwm").is_none());
    assert_eq!(findings(c).len(), open.len() - 1);
    assert!(c.advisories.as_ref().unwrap().failure.is_none());
    let history = h.store.history("web/app").unwrap();
    let ended = history
        .iter()
        .find(|f| f.target == "GHSA-jw8g-8f5p-9pwm")
        .unwrap();
    assert_eq!(ended.resolution.as_deref(), Some("gone"));
}

#[tokio::test(start_paused = true)]
async fn a_list_is_read_once_a_day_across_restarts_and_a_low_budget_is_left_alone() {
    let mut h = Harness::new(AUTHENTIK_RULE);
    let authentik = list("goauthentik__authentik");
    let (answers, pushed) = registry(&["2026.8.6"]);
    h.stack(
        "web",
        json!([image(
            "web/app",
            NAME,
            "2026.8.6",
            &pushed["2026.8.6"].index
        )]),
    );
    // GitHub says 5 requests are left this hour
    let answers = answers.route(listed("goauthentik/authentik", &authentik, 5));
    let (engine, recorded) = with_source(&h, answers.clone());
    let first = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(advisory_reads(&recorded), 1);

    h.restart();
    h.clock.advance(DAY - 60);
    let (engine, recorded) = with_source(&h, answers.clone());
    let again = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(advisory_reads(&recorded), 0, "kept in the store");
    assert_eq!(
        findings(component(&again, "web/app")),
        findings(component(&first, "web/app"))
    );

    // due again, but this process saw 5 left: the reserve (20) is not touched
    h.clock.advance(120);
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(advisory_reads(&recorded), 0);
    let state = component(&report, "web/app").advisories.clone().unwrap();
    assert!(
        state
            .failure
            .as_deref()
            .unwrap()
            .contains("kept for release notes"),
        "{state:?}"
    );
    assert_eq!(
        findings(component(&report, "web/app")),
        findings(component(&first, "web/app"))
    );
}

#[tokio::test(start_paused = true)]
async fn every_page_of_a_repository_of_many_products() {
    let h = Harness::new(
        r#"
[[rules]]
match = ["registry.example/org/app"]
advisories = "nextcloud/security-advisories"
advisory_package = ["nextcloud:Server", "Nextcloud Server"]
"#,
    );
    let nextcloud = list("nextcloud__security-advisories");
    let pages: Vec<&[RepoAdvisory]> = nextcloud.chunks(100).collect();
    assert_eq!(pages.len(), 3);
    let mut answers = registry(&["33.0.5"]).0;
    let base = "https://api.github.com/repositories/63675426/security-advisories?state=published&per_page=100";
    for (n, page) in pages.iter().enumerate() {
        let url = if n == 0 {
            advisories_url("nextcloud/security-advisories")
        } else {
            format!("{base}&after=page{n}")
        };
        let mut route = Route::new(Method::Get, &url, 200)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(page).unwrap());
        if n + 1 < pages.len() {
            route = route.header(
                "link",
                &format!("<{base}&after=page{}>; rel=\"next\"", n + 1),
            );
        }
        answers = answers.route(route);
    }
    let pushed = registry(&["33.0.5"]).1;
    h.stack(
        "web",
        json!([image("web/app", NAME, "33.0.5", &pushed["33.0.5"].index)]),
    );
    let (engine, recorded) = with_source(&h, answers);
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(advisory_reads(&recorded), 3);
    let c = component(&report, "web/app");
    let found = security(c, "GHSA-f99w-3pm7-v4cv").expect("on the third page or before");
    assert_eq!(
        found.detail.advisory.as_ref().unwrap().fixed.as_deref(),
        Some("33.0.6")
    );
    // no Deck, Talk or desktop client advisory
    let state = c.advisories.as_ref().unwrap();
    assert!(state
        .possible
        .iter()
        .chain(std::iter::empty())
        .all(|p| !p.ranges.is_empty()));
}

#[tokio::test(start_paused = true)]
async fn the_label_names_the_repository_a_rule_can_turn_it_off() {
    // the image's label is https://github.com/example/app
    let example = vec![updates_engine::testing::advisory(
        "GHSA-test-0001",
        Severity::High,
        "< 1.1",
        "1.1",
    )];
    let (answers, pushed) = registry(&["1.0"]);
    let answers = answers.route(listed("example/app", &example, 50));
    let h = Harness::new("");
    h.stack(
        "web",
        json!([image("web/app", NAME, "1.0", &pushed["1.0"].index)]),
    );
    let (engine, _) = with_source(&h, answers.clone());
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        findings(component(&report, "web/app")),
        vec!["security GHSA-test-0001"]
    );

    let mut h = h;
    h.set_rules("[[rules]]\nmatch = [\"registry.example/org/app\"]\nadvisories = \"none\"\n");
    h.clock.advance(DAY);
    let (engine, recorded) = with_source(&h, answers);
    let report = engine
        .round(&h.software(), &CancellationToken::new())
        .await
        .unwrap();
    let c = component(&report, "web/app");
    assert!(c.findings.is_empty());
    assert!(c.advisories.is_none());
    assert_eq!(advisory_reads(&recorded), 0);
}

#[tokio::test]
async fn release_notes_that_name_security_fixes_mark_the_update() {
    let round = |rules: &str, answers: Answers| {
        let h = Harness::new(rules);
        let (answers, pushed) = {
            let (registry_answers, pushed) = registry(&["1.0", "1.1"]);
            (registry_answers.route_all(answers), pushed)
        };
        h.stack(
            "web",
            json!([image("web/app", NAME, "1.0", &pushed["1.0"].index)]),
        );
        async move {
            let engine = h.engine(Arc::new(answers.recorded()));
            let report = engine
                .round(&h.software(), &CancellationToken::new())
                .await
                .unwrap();
            let c = component(&report, "web/app");
            c.offers
                .iter()
                .filter(|o| o.target == "1.1")
                .map(|o| o.detail.security_fixes)
                .collect::<Vec<_>>()
        }
    };
    let github = |body: &str| {
        Answers::new().route(
            Route::new(
                Method::Get,
                "https://api.github.com/repos/example/app/releases?per_page=100",
                200,
            )
            .header("content-type", "application/json")
            .body(
                json!([{"tag_name": "1.1", "html_url": "https://github.com/example/app/releases/tag/1.1", "body": body}])
                    .to_string(),
            ),
        )
    };
    let rule =
        "[[rules]]\nmatch = [\"registry.example/org/app\"]\nsecurity_notes = '^## Security'\n";
    // in the release's own text
    assert_eq!(
        round(rule, github("Fixes\n\n## Security\n- a fix\n")).await,
        [true]
    );
    assert_eq!(
        round(rule, github("Fixes\n- not ## Security\n")).await,
        [false]
    );
    // no rule: nothing marked
    assert_eq!(round("", github("## Security\n")).await, [false]);

    // Forgejo: the release links to its notes on the same host (as 17.0.2 does)
    let forgejo = "[[rules]]\nmatch = [\"registry.example/org/app\"]\nsource_repository = \"https://codeberg.org/forgejo/forgejo\"\nsecurity_notes = '^- Security bug fixes'\n";
    let notes =
        "https://codeberg.org/forgejo/forgejo/src/branch/forgejo/release-notes-published/1.1.md";
    let codeberg = |text: &str| {
        Answers::new()
            .route(
                Route::new(
                    Method::Get,
                    "https://codeberg.org/api/v1/repos/forgejo/forgejo/releases?limit=50",
                    200,
                )
                .header("content-type", "application/json")
                .body(
                    json!([{"tag_name": "1.1", "html_url": "https://codeberg.org/forgejo/forgejo/releases/tag/1.1", "body": format!("See {notes}")}])
                        .to_string(),
                ),
            )
            .route(
                Route::new(Method::Get, &notes.replacen("/src/", "/raw/", 1), 200)
                    .header("content-type", "text/plain")
                    .body(text.to_owned()),
            )
    };
    assert_eq!(
        round(forgejo, codeberg("## 1.1\n- Security bug fixes\n  - one\n")).await,
        [true]
    );
    assert_eq!(
        round(forgejo, codeberg("## 1.1\n- Bug fixes\n")).await,
        [false]
    );
}
