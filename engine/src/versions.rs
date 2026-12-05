//! Which tags are versions, how they order, and which of them a component would move to.
//!
//! The rules are Renovate's (lib/modules/versioning/docker, …/regex, …/generic.ts and the
//! lookup's filter.ts and bucket.ts, read 2026-12-04), so that this engine and the household's
//! update run agree on what an update is:
//!
//! - **docker** (the default): an optional leading `v`, then `<numbers.joined.by.dots><word
//!   characters>` before the first `-`; the word characters are a prerelease (`1.2.3rc1`), the
//!   text after the first `-` is the compatibility (`-alpine`, `-fpm`, `-rootless`). A candidate
//!   must have the same compatibility **and the same number of parts** as the installed tag:
//!   `12.4` only moves to `12.5`, never to `12.4.1`, and `9` (a series pointer such as
//!   `valkey:9`) only to `10`. Of two versions that agree on their common parts the shorter is
//!   the greater (`2.1` > `2.1.1`). A tag that looks like a commit hash (7–40 hex digits, not
//!   all digits) is no version.
//! - **regex:…**: the named groups major, minor, patch (missing ones count as 0), build and
//!   revision (further parts), prerelease and compatibility. Every group must be digits.
//! - **prereleases** are offered only to a component that is on one, and then only of its own
//!   major.minor.patch (Renovate's `ignoreUnstable`).
//! - **allowed_versions** in the `/regex/` form filters candidates (`!/regex/` excludes).
//!
//! The pitfalls other tools fall into, and why they cannot happen here: an old tag with a high
//! number in another scheme (`20.04.1` beside `4.6.2`) has another number of parts or another
//! compatibility, so it is no candidate; `-ls99` beside `-ls123` orders by the build number of
//! the linuxserver rule, not as text; a hash-like tag is never a version.

use std::cmp::Ordering;
use std::fmt;

use regex::bytes::{Regex, RegexBuilder};

/// How a component's tags are read.
#[derive(Debug, Clone)]
pub enum Scheme {
    Docker,
    Regex(RegexScheme),
}

/// A `regex:` versioning: the pattern as configured and compiled.
#[derive(Debug, Clone)]
pub struct RegexScheme {
    source: String,
    pattern: Regex,
}

/// The capture groups a `regex:` versioning may use (Renovate's, plus nothing else: a
/// misspelt group would silently count as absent).
const REGEX_GROUPS: [&str; 7] = [
    "major",
    "minor",
    "patch",
    "build",
    "revision",
    "prerelease",
    "compatibility",
];

/// A configured scheme or filter that this engine cannot use, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemeError(pub String);

impl fmt::Display for SchemeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SchemeError {}

/// A pattern as Renovate's RE2 reads it: `\d` and `\w` are ASCII, tags are bytes.
fn compile(pattern: &str, case_insensitive: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(case_insensitive)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| e.to_string().lines().last().unwrap_or_default().to_owned())
}

impl Scheme {
    /// The scheme of a rule's `versioning`: none is docker.
    pub fn from_config(versioning: Option<&str>) -> Result<Scheme, SchemeError> {
        let Some(spec) = versioning else {
            return Ok(Scheme::Docker);
        };
        if spec == "docker" {
            return Ok(Scheme::Docker);
        }
        let Some(source) = spec.strip_prefix("regex:") else {
            return Err(SchemeError(format!(
                "versioning {spec:?} is not supported (only \"docker\" and \"regex:…\")"
            )));
        };
        let pattern = compile(source, false)
            .map_err(|e| SchemeError(format!("versioning {spec:?}: not a usable regex: {e}")))?;
        let names: Vec<&str> = pattern.capture_names().flatten().collect();
        if let Some(unknown) = names.iter().find(|n| !REGEX_GROUPS.contains(n)) {
            return Err(SchemeError(format!(
                "versioning {spec:?}: unknown group {unknown:?} (known: {})",
                REGEX_GROUPS.join(", ")
            )));
        }
        if !names
            .iter()
            .any(|n| ["major", "minor", "patch"].contains(n))
        {
            return Err(SchemeError(format!(
                "versioning {spec:?}: needs at least one of the groups major, minor, patch"
            )));
        }
        if names.contains(&"revision") && !names.contains(&"build") {
            return Err(SchemeError(format!(
                "versioning {spec:?}: revision counts only after build, which is missing"
            )));
        }
        Ok(Scheme::Regex(RegexScheme {
            source: source.to_owned(),
            pattern,
        }))
    }

    /// The tag as a version, or None when it is not one under this scheme.
    pub fn parse(&self, tag: &str) -> Option<Version> {
        match self {
            Scheme::Docker => parse_docker(tag),
            Scheme::Regex(regex) => regex.parse(tag),
        }
    }

    /// The application's version in a tag, for security advisories: the numbers the tag
    /// writes, without a packaging build (`35.0.3-ls5` → 35.0.3 under the linuxserver regex,
    /// `v3.4.2` → 3.4.2, `19.0-alpine` → 19.0). None for an unstable tag, and for a regex
    /// whose major, minor and patch are not all there in order (a missing group is not 0
    /// here: it would claim a version nobody wrote).
    pub fn app_version(&self, tag: &str) -> Option<Vec<u64>> {
        match self {
            Scheme::Docker => parse_docker(tag)
                .filter(Version::is_stable)
                .map(|v| v.release),
            Scheme::Regex(regex) => regex.app_version(tag),
        }
    }

    /// The order of two versions of this scheme.
    pub fn compare(&self, a: &Version, b: &Version) -> Ordering {
        match self {
            Scheme::Docker => compare_docker(a, b),
            Scheme::Regex(_) => compare_generic(a, b),
        }
    }

    /// Whether `candidate` may replace `current` at all: the same compatibility, and for docker
    /// the same number of parts.
    pub fn is_compatible(&self, candidate: &Version, current: &Version) -> bool {
        match self {
            Scheme::Docker => {
                candidate.compatibility == current.compatibility
                    && candidate.release.len() == current.release.len()
            }
            Scheme::Regex(_) => candidate.compatibility == current.compatibility,
        }
    }

    /// For messages: `docker` or the regex.
    pub fn describe(&self) -> String {
        match self {
            Scheme::Docker => "docker versioning".to_owned(),
            Scheme::Regex(regex) => format!("versioning regex:{}", regex.source),
        }
    }
}

impl RegexScheme {
    fn app_version(&self, tag: &str) -> Option<Vec<u64>> {
        let captures = self.pattern.captures(tag.as_bytes())?;
        if captures
            .name("prerelease")
            .is_some_and(|m| !m.as_bytes().is_empty())
        {
            return None;
        }
        let mut numbers = Vec::new();
        for name in ["major", "minor", "patch"] {
            let Some(m) = captures.name(name).filter(|m| !m.as_bytes().is_empty()) else {
                break;
            };
            numbers.push(std::str::from_utf8(m.as_bytes()).ok()?.parse().ok()?);
        }
        // a later group after a missing one (minor without major): not a version
        let present = ["major", "minor", "patch"]
            .iter()
            .filter(|n| captures.name(n).is_some_and(|m| !m.as_bytes().is_empty()))
            .count();
        (!numbers.is_empty() && present == numbers.len()).then_some(numbers)
    }

    fn parse(&self, tag: &str) -> Option<Version> {
        let captures = self.pattern.captures(tag.as_bytes())?;
        let text = |name: &str| {
            captures
                .name(name)
                .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
        };
        let number = |name: &str| -> Option<Option<u64>> {
            match text(name) {
                None => Some(None),
                Some(digits) => digits.parse::<u64>().ok().map(Some),
            }
        };
        let mut release = vec![
            number("major")?.unwrap_or(0),
            number("minor")?.unwrap_or(0),
            number("patch")?.unwrap_or(0),
        ];
        // Renovate: a build only when it is not empty, a revision only after a build
        if text("build").is_some_and(|b| !b.is_empty()) {
            release.push(number("build")?.unwrap_or(0));
            if text("revision").is_some_and(|r| !r.is_empty()) {
                release.push(number("revision")?.unwrap_or(0));
            }
        }
        Some(Version {
            release,
            prerelease: text("prerelease").filter(|p| !p.is_empty()),
            compatibility: text("compatibility"),
        })
    }
}

/// A tag read as a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The numbers, most significant first.
    pub release: Vec<u64>,
    /// Marks an unstable version (`rc1` in `1.2.3rc1`); never empty.
    pub prerelease: Option<String>,
    /// Must match the installed tag's (`alpine` in `1.2.3-alpine`; docker: always set, "" when
    /// the tag has no suffix).
    pub compatibility: Option<String>,
}

impl Version {
    pub fn is_stable(&self) -> bool {
        self.prerelease.is_none()
    }

    fn part(&self, index: usize) -> Option<u64> {
        self.release.get(index).copied()
    }
}

fn parse_docker(tag: &str) -> Option<Version> {
    if tag.is_empty() {
        return None;
    }
    let hex = (7..=40).contains(&tag.len())
        && tag
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if hex && !tag.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let stripped = tag
        .strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(tag);
    let (prefix, suffix) = stripped.split_once('-').unwrap_or((stripped, ""));
    // ^(\d+(?:\.\d+)*)(\w*)$
    let bytes = prefix.as_bytes();
    let mut release = Vec::new();
    let mut i = 0;
    loop {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
        release.push(prefix[start..i].parse::<u64>().ok()?);
        if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
            i += 1;
            continue;
        }
        break;
    }
    let rest = &prefix[i..];
    if !rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    Some(Version {
        release,
        prerelease: (!rest.is_empty()).then(|| rest.to_owned()),
        compatibility: Some(suffix.to_owned()),
    })
}

fn compare_docker(a: &Version, b: &Version) -> Ordering {
    for i in 0..a.release.len().max(b.release.len()) {
        match (a.part(i), b.part(i)) {
            // the shorter is the greater: 2.1 > 2.1.1
            (None, _) => return Ordering::Greater,
            (_, None) => return Ordering::Less,
            (Some(x), Some(y)) if x != y => return x.cmp(&y),
            _ => {}
        }
    }
    match (&a.prerelease, &b.prerelease) {
        (None, Some(_)) => return Ordering::Greater,
        (Some(_), None) => return Ordering::Less,
        (Some(x), Some(y)) if x != y => return locale_cmp(x, y, false),
        _ => {}
    }
    // Renovate compares the suffixes the other way round
    let empty = String::new();
    locale_cmp(
        b.compatibility.as_ref().unwrap_or(&empty),
        a.compatibility.as_ref().unwrap_or(&empty),
        false,
    )
}

fn compare_generic(a: &Version, b: &Version) -> Ordering {
    for i in 0..a.release.len().max(b.release.len()) {
        // 2.1 and 2.1.0 are the same
        let (x, y) = (a.part(i).unwrap_or(0), b.part(i).unwrap_or(0));
        if x != y {
            return x.cmp(&y);
        }
    }
    match (&a.prerelease, &b.prerelease) {
        (Some(x), Some(y)) => locale_cmp(x, y, true),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// JavaScript's `localeCompare` for the tag characters, as ICU's root collation orders them:
/// punctuation before digits before letters, letters without regard to case first (lower case
/// before upper case only as the last resort); with `numeric`, runs of digits compare as
/// numbers.
fn locale_cmp(a: &str, b: &str, numeric: bool) -> Ordering {
    fn class(c: char) -> u8 {
        if c.is_ascii_digit() {
            1
        } else if c.is_ascii_alphabetic() {
            2
        } else {
            0
        }
    }
    let primary = |s: &str| -> Vec<(u8, String)> {
        let mut out = Vec::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if numeric && c.is_ascii_digit() {
                let mut run = String::from(c);
                while let Some(d) = chars.peek().copied().filter(char::is_ascii_digit) {
                    run.push(d);
                    chars.next();
                }
                let trimmed = run.trim_start_matches('0');
                // a longer number is the greater one; equal length compares as text
                out.push((1, format!("{:0>20}", trimmed)));
            } else {
                out.push((class(c), c.to_ascii_lowercase().to_string()));
            }
        }
        out
    };
    primary(a)
        .cmp(&primary(b))
        // tertiary: lower case before upper case
        .then_with(|| b.cmp(a))
}

/// A configured `allowed_versions`: `/regex/flags`, or `!/regex/flags` to exclude.
#[derive(Debug, Clone)]
pub struct AllowedVersions {
    pattern: Regex,
    exclude: bool,
}

impl AllowedVersions {
    pub fn from_config(spec: &str) -> Result<AllowedVersions, SchemeError> {
        let (exclude, body) = match spec.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, spec),
        };
        let parsed = body
            .strip_prefix('/')
            .and_then(|rest| rest.rsplit_once('/'))
            .filter(|(_, flags)| flags.chars().all(|f| f == 'i' || f == 'u'));
        let Some((pattern, flags)) = parsed else {
            return Err(SchemeError(format!(
                "allowed_versions {spec:?} is not supported: only the /regex/ form (flags i, u), \
                 not version ranges"
            )));
        };
        if pattern.contains("{{") {
            return Err(SchemeError(format!(
                "allowed_versions {spec:?}: templates are not supported"
            )));
        }
        let pattern = compile(pattern, flags.contains('i')).map_err(|e| {
            SchemeError(format!(
                "allowed_versions {spec:?}: not a usable regex: {e}"
            ))
        })?;
        Ok(AllowedVersions { pattern, exclude })
    }

    pub fn allows(&self, tag: &str) -> bool {
        self.pattern.is_match(tag.as_bytes()) != self.exclude
    }
}

/// What counts as one release series: a new series is an upgrade, the rest updates in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Series {
    /// Renovate's major: 1.x.y
    #[default]
    Major,
    /// major.minor (MongoDB 8.2, Authentik 2026.8, headscale 0.29)
    Minor,
}

/// How far a candidate is from the installed version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Change {
    /// The same tag, a new image for the platform.
    Rebuild,
    Patch,
    Minor,
    Major,
    /// Newer commits on a followed branch.
    Commits,
    /// An update the device reports without its version (a Prometheus flag, contract 3): the
    /// offer's target is empty.
    Flag,
}

impl Change {
    pub fn as_str(self) -> &'static str {
        match self {
            Change::Rebuild => "rebuild",
            Change::Patch => "patch",
            Change::Minor => "minor",
            Change::Major => "major",
            Change::Commits => "commits",
            Change::Flag => "flag",
        }
    }
}

/// The version rules of one component.
#[derive(Debug, Clone)]
pub struct Policy {
    pub scheme: Scheme,
    pub allowed: Option<AllowedVersions>,
    pub series: Series,
    /// Upgrades go one series at a time: the next series is offered besides the newest.
    pub stepwise: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            scheme: Scheme::Docker,
            allowed: None,
            series: Series::Major,
            stepwise: false,
        }
    }
}

/// A tag a component could move to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub tag: String,
    pub change: Change,
}

/// The candidates of one component: the newest in its series, the newest of the next series
/// (stepwise only, when it is not also the newest) and the newest overall.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proposal {
    pub update: Option<Candidate>,
    pub next_series: Option<Candidate>,
    pub upgrade: Option<Candidate>,
}

impl Proposal {
    /// The candidates in the order update, next series, upgrade.
    pub fn candidates(&self) -> impl Iterator<Item = &Candidate> {
        [&self.update, &self.next_series, &self.upgrade]
            .into_iter()
            .flatten()
    }
}

/// The installed tag is not a version under the component's scheme: nothing can be said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotAVersion {
    pub tag: String,
    pub scheme: String,
}

impl fmt::Display for NotAVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "tag {:?} is not a version under {}",
            self.tag, self.scheme
        )
    }
}

/// The candidates among `tags` for a component installed at `current`, as Renovate's lookup
/// filters them: versions only, greater than the installed one, allowed, stable unless the
/// installed one is not, and compatible. `latest` (npm's dist-tag) caps the candidates as
/// Renovate's `respectLatest` does.
pub fn propose<'a>(
    policy: &Policy,
    current: &str,
    tags: impl IntoIterator<Item = &'a str>,
    latest: Option<&str>,
) -> Result<Proposal, NotAVersion> {
    let scheme = &policy.scheme;
    let installed = scheme.parse(current).ok_or_else(|| NotAVersion {
        tag: current.to_owned(),
        scheme: scheme.describe(),
    })?;
    let versions: Vec<(&str, Version)> = tags
        .into_iter()
        .filter_map(|tag| scheme.parse(tag).map(|v| (tag, v)))
        .collect();
    let latest = latest
        .and_then(|tag| scheme.parse(tag))
        .filter(|latest| scheme.compare(&installed, latest) != Ordering::Greater);
    let listed_current = versions
        .iter()
        .find(|(_, v)| scheme.compare(v, &installed) == Ordering::Equal)
        .map(|(_, v)| v);
    let stable_only = listed_current.is_some_and(Version::is_stable);
    let candidates: Vec<(&str, Version)> = versions
        .into_iter()
        .filter(|(_, v)| scheme.compare(v, &installed) == Ordering::Greater)
        .filter(|(tag, _)| policy.allowed.as_ref().is_none_or(|a| a.allows(tag)))
        .filter(|(_, v)| {
            latest
                .as_ref()
                .is_none_or(|latest| scheme.compare(v, latest) != Ordering::Greater)
        })
        .filter(|(_, v)| {
            if v.is_stable() {
                return true;
            }
            !stable_only
                && v.part(0) == installed.part(0)
                && v.part(1) == installed.part(1)
                && v.part(2) == installed.part(2)
        })
        .filter(|(_, v)| scheme.is_compatible(v, &installed))
        .collect();

    let series_of = |v: &Version| -> Vec<Option<u64>> {
        match policy.series {
            Series::Major => vec![v.part(0)],
            Series::Minor => vec![v.part(0), v.part(1)],
        }
    };
    let own_series = series_of(&installed);
    // Equal versions under different tags (`16` and `v16`): the one written like the
    // installed tag, then the greater string, so that the registry's order does not decide.
    let v_style = current.starts_with('v');
    let newest = |items: &mut dyn Iterator<Item = &(&str, Version)>| -> Option<Candidate> {
        items
            .max_by(|(ta, a), (tb, b)| {
                scheme.compare(a, b).then_with(|| {
                    (ta.starts_with('v') == v_style, *ta)
                        .cmp(&(tb.starts_with('v') == v_style, *tb))
                })
            })
            .map(|(tag, v)| Candidate {
                tag: (*tag).to_owned(),
                change: change(&installed, v),
            })
    };
    let update = newest(
        &mut candidates
            .iter()
            .filter(|(_, v)| series_of(v) == own_series),
    );
    let upgrade = newest(
        &mut candidates
            .iter()
            .filter(|(_, v)| series_of(v) != own_series),
    );
    let next_series = if policy.stepwise {
        // the lowest series above the installed one, and its newest version
        candidates
            .iter()
            .filter(|(_, v)| series_of(v) != own_series)
            .min_by(|(_, a), (_, b)| scheme.compare(a, b))
            .map(|(_, lowest)| series_of(lowest))
            .and_then(|next| newest(&mut candidates.iter().filter(|(_, v)| series_of(v) == next)))
            .filter(|next| Some(next) != upgrade.as_ref())
    } else {
        None
    };
    Ok(Proposal {
        update,
        next_series,
        upgrade,
    })
}

/// Renovate's update type: the first of major, minor, patch that differs (a build or revision
/// counts as a patch).
fn change(from: &Version, to: &Version) -> Change {
    if from.part(0) != to.part(0) {
        Change::Major
    } else if from.part(1) != to.part(1) {
        Change::Minor
    } else {
        Change::Patch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn docker() -> Policy {
        Policy::default()
    }

    fn with(versioning: &str) -> Policy {
        Policy {
            scheme: Scheme::from_config(Some(versioning)).unwrap(),
            ..Policy::default()
        }
    }

    fn tags(s: &str) -> Vec<&str> {
        s.split_whitespace().collect()
    }

    fn picked(p: &Proposal) -> (Option<&str>, Option<&str>, Option<&str>) {
        (
            p.update.as_ref().map(|c| c.tag.as_str()),
            p.next_series.as_ref().map(|c| c.tag.as_str()),
            p.upgrade.as_ref().map(|c| c.tag.as_str()),
        )
    }

    #[test]
    fn docker_tags_parse_as_renovate_reads_them() {
        let v = |t: &str| parse_docker(t);
        assert_eq!(v("v1.2.3").unwrap().release, vec![1, 2, 3]);
        assert_eq!(
            v("19.0-alpine").unwrap().compatibility.as_deref(),
            Some("alpine")
        );
        assert_eq!(
            v("17.0.2-rootless").unwrap().compatibility.as_deref(),
            Some("rootless")
        );
        assert_eq!(v("1.2.3rc1").unwrap().prerelease.as_deref(), Some("rc1"));
        // a hash-like tag is no version, a long number is
        assert!(v("a387053").is_none());
        assert!(v("deadbeefcafe").is_none());
        assert!(v("20261202").is_some());
        assert!(v("latest").is_none());
        assert!(v("1.2.").is_none());
        assert!(v("").is_none());
        assert!(v("1.2.3+build").is_none());
        // the imaginary build time: a version with a "prerelease", hence its own rule
        assert_eq!(
            v("20261202_125732").unwrap().prerelease.as_deref(),
            Some("_125732")
        );
    }

    #[test]
    fn the_shorter_docker_version_is_the_greater() {
        let s = Scheme::Docker;
        let cmp = |a: &str, b: &str| s.compare(&s.parse(a).unwrap(), &s.parse(b).unwrap());
        assert_eq!(cmp("2.1", "2.1.1"), Ordering::Greater);
        assert_eq!(cmp("2.10", "2.9"), Ordering::Greater);
        assert_eq!(cmp("1.2.3", "1.2.3rc1"), Ordering::Greater);
        assert_eq!(cmp("1.2.3rc2", "1.2.3rc1"), Ordering::Greater);
        assert_eq!(cmp("v1.2.3", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn precision_and_suffix_are_kept() {
        let all = tags("12.4 12.5 12.4.1 13 13.0 12.5-beta 2026.1 12.6.0");
        assert_eq!(
            picked(&propose(&docker(), "12.4", all.clone(), None).unwrap()),
            (Some("12.5"), None, Some("2026.1"))
        );
        let pg = tags(
            "18.1-alpine 19.0-alpine 19.1-alpine 19.1 19.1-bookworm 20.0-alpine 19.1.2-alpine",
        );
        assert_eq!(
            picked(&propose(&docker(), "19.0-alpine", pg, None).unwrap()),
            (Some("19.1-alpine"), None, Some("20.0-alpine"))
        );
    }

    #[test]
    fn a_series_pointer_only_moves_to_the_next_pointer() {
        let valkey = tags("8 9 9.0 9.0.1 9.1 10 10.0-alpine latest");
        assert_eq!(
            picked(&propose(&docker(), "9", valkey, None).unwrap()),
            (None, None, Some("10"))
        );
    }

    #[test]
    fn prereleases_only_for_one_already_on_a_prerelease() {
        let all = tags("1.2.3 1.2.4rc1 1.2.4 1.3.0rc1");
        assert_eq!(
            picked(&propose(&docker(), "1.2.3", all.clone(), None).unwrap()),
            (Some("1.2.4"), None, None)
        );
        let pre = tags("1.3.0rc1 1.3.0rc2 1.3.1rc1 1.4.0");
        assert_eq!(
            picked(&propose(&docker(), "1.3.0rc1", pre, None).unwrap()),
            (Some("1.4.0"), None, None)
        );
        let only_pre = tags("1.3.0rc1 1.3.0rc2 1.3.1rc1");
        assert_eq!(
            picked(&propose(&docker(), "1.3.0rc1", only_pre, None).unwrap()),
            (Some("1.3.0rc2"), None, None)
        );
    }

    #[test]
    fn the_linuxserver_build_number_orders_as_a_number() {
        let p = with(
            r"regex:^v?(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)(?:-r\d+)?-ls(?<build>\d+)$",
        );
        let all = tags("11.8.10-r0-ls99 11.8.10-r0-ls243 11.8.10-r0-ls244 11.8.11-r0-ls245 12.0.1-r0-ls250 11.8.10");
        let proposal = propose(&p, "11.8.10-r0-ls243", all, None).unwrap();
        assert_eq!(
            picked(&proposal),
            (Some("11.8.11-r0-ls245"), None, Some("12.0.1-r0-ls250"))
        );
        let builds = tags("35.0.3-ls4 35.0.3-ls5 35.0.3-ls6");
        let proposal = propose(&p, "35.0.3-ls5", builds, None).unwrap();
        assert_eq!(
            proposal.update,
            Some(Candidate {
                tag: "35.0.3-ls6".into(),
                change: Change::Patch
            })
        );
    }

    #[test]
    fn a_new_minor_series_is_an_upgrade_when_series_is_minor() {
        let mut p = docker();
        p.series = Series::Minor;
        p.stepwise = true;
        let all = tags("2026.8.7 2026.8.9 2026.10.1 2026.10.2 2026.12.0 2027.2.0");
        assert_eq!(
            picked(&propose(&p, "2026.8.7", all, None).unwrap()),
            (Some("2026.8.9"), Some("2026.10.2"), Some("2027.2.0"))
        );
        // without stepwise only the newest
        p.stepwise = false;
        let all = tags("2026.8.7 2026.10.2 2026.12.0");
        assert_eq!(
            picked(&propose(&p, "2026.8.7", all, None).unwrap()),
            (None, None, Some("2026.12.0"))
        );
        // the next series is the newest: offered once
        p.stepwise = true;
        let all = tags("0.29.8 0.30.1");
        assert_eq!(
            picked(&propose(&p, "0.29.8", all, None).unwrap()),
            (None, None, Some("0.30.1"))
        );
    }

    #[test]
    fn allowed_versions_filters_by_regex() {
        let mut p = docker();
        p.allowed = Some(AllowedVersions::from_config(r"/^v0\.\d{4}\.\d+$/").unwrap());
        let all = tags("v0.2611.0 v0.2612.0 v26.12 v26.02.2 v0.2612.1");
        assert_eq!(
            picked(&propose(&p, "v0.2611.0", all, None).unwrap()),
            (Some("v0.2612.1"), None, None)
        );
        let exclude = AllowedVersions::from_config("!/-rc/i").unwrap();
        assert!(exclude.allows("1.0.0"));
        assert!(!exclude.allows("1.0.0-RC1"));
    }

    #[test]
    fn a_tag_outside_the_scheme_is_not_guessed() {
        let p = with(r"regex:^stable-(?<major>\d+)(?:-(?<minor>\d+))?$");
        let err = propose(&p, "unstable-11509", tags("stable-11510"), None).unwrap_err();
        assert_eq!(
            err.to_string(),
            r#"tag "unstable-11509" is not a version under versioning regex:^stable-(?<major>\d+)(?:-(?<minor>\d+))?$"#
        );
        assert!(propose(&docker(), "latest", tags("1.0"), None).is_err());
    }

    #[test]
    fn npm_latest_caps_the_candidates() {
        let all = tags("3.0.63 3.0.64 3.0.65 4.0.0");
        assert_eq!(
            picked(&propose(&docker(), "3.0.63", all.clone(), Some("3.0.64")).unwrap()),
            (Some("3.0.64"), None, None)
        );
        // installed beyond latest: no cap
        assert_eq!(
            picked(&propose(&docker(), "3.0.65", all, Some("3.0.64")).unwrap()),
            (None, None, Some("4.0.0"))
        );
    }

    #[test]
    fn rejected_versionings_say_why() {
        let msg = |s: &str| Scheme::from_config(Some(s)).unwrap_err().to_string();
        assert_eq!(
            msg("semver"),
            r#"versioning "semver" is not supported (only "docker" and "regex:…")"#
        );
        assert_eq!(
            msg(r"regex:^(?<year>\d+)$"),
            r#"versioning "regex:^(?<year>\\d+)$": unknown group "year" (known: major, minor, patch, build, revision, prerelease, compatibility)"#
        );
        assert_eq!(
            msg(r"regex:^(?<build>\d+)$"),
            r#"versioning "regex:^(?<build>\\d+)$": needs at least one of the groups major, minor, patch"#
        );
        assert!(msg(r"regex:^(?<major>\d+)(?=x)$").contains("not a usable regex"));
        let allowed = |s: &str| AllowedVersions::from_config(s).unwrap_err().to_string();
        assert!(allowed("<2.0").contains("only the /regex/ form"));
        assert!(allowed("/x/g").contains("only the /regex/ form"));
    }
}
