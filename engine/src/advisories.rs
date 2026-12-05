//! Security advisories (U4b): the published repository advisories of a component's source on
//! GitHub, read with the strict ranges of [`crate::ranges`].
//!
//! - **Which repository**: `advisories = "<owner>/<name>"` of a rule, else the source
//!   repository (a rule's `source_repository` or the image's OCI label) when it is on GitHub.
//!   A device or operating system is asked only when a rule names its repository.
//!   `advisories = "none"` turns it off.
//! - **Which package**: in the component's own repository, an entry naming no package or a
//!   package named like the repository counts; any other package of it can at most be
//!   possible. `advisory_package` names the packages instead (a repository of many
//!   products, such as Nextcloud's), optionally with the ecosystem (`nextcloud:Server`).
//! - **What it says**: confirmed only when every one of the advisory's entries for the
//!   package is read, the installed version lies in a branch, and that branch names its
//!   fixed version. Everything else that might concern the installed version is possible:
//!   listed on request, never said. Nothing only where the advisory rules the version out
//!   (see [`Ranges::verdict`]): a version after a branch's end but before its fix, or between
//!   the series it names, is possible.
//! - **When**: each repository's list is read once a day ([`AdvisorySettings::every`]),
//!   kept in the store between reads and restarts, and shared by every component of that
//!   repository. A read that cannot happen (the budget kept for release notes, an outage)
//!   leaves the security findings as they are and says why.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::{
    check::{Advised, Advisories, AdvisoryQuery},
    clock::Timestamp,
    config::{AdvisorySettings, AdvisorySource, GitHubRepo, Secret},
    http::Http,
    inventory::Deployed,
    lookup::LookupError,
    ranges::{self, AppVersion, Ceiling, Ranges, Reading, Verdict},
    sources::Sources,
    store::{Advisory, Detail, Offer, Severity, Slot, Store},
    versions::Change,
};

/// A published repository advisory, as kept: what this module reads of GitHub's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoAdvisory {
    pub ghsa_id: String,
    #[serde(default)]
    pub cve_id: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub withdrawn_at: Option<String>,
    #[serde(default, deserialize_with = "null_is_empty")]
    pub vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vulnerability {
    #[serde(default)]
    pub package: Option<Package>,
    #[serde(default)]
    pub vulnerable_version_range: Option<String>,
    #[serde(default)]
    pub patched_versions: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    #[serde(default)]
    pub ecosystem: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

fn null_is_empty<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

impl RepoAdvisory {
    /// Published and not withdrawn: only those say anything.
    pub fn in_force(&self) -> bool {
        self.withdrawn_at.is_none() && self.state.as_deref().is_none_or(|s| s == "published")
    }

    pub fn severity(&self) -> Severity {
        Severity::from_advisory(self.severity.as_deref())
    }
}

/// Which entries of an advisory mean the component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packages {
    /// The component's own repository: no package name, or the repository's name
    /// (`immich`, `immich-app/immich`).
    Own { owner: String, name: String },
    /// `advisory_package`: these, and only these.
    Named(Vec<Selector>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    pub ecosystem: Option<String>,
    pub name: String,
}

impl Packages {
    /// `advisory_package` as written, else the repository's own.
    pub fn of(repo: &GitHubRepo, named: &[String]) -> Packages {
        if named.is_empty() {
            return Packages::Own {
                owner: repo.owner.clone(),
                name: repo.name.clone(),
            };
        }
        Packages::Named(
            named
                .iter()
                .map(|item| match item.split_once(':') {
                    Some((ecosystem, name)) => Selector {
                        ecosystem: Some(ecosystem.trim().to_owned()),
                        name: name.trim().to_owned(),
                    },
                    None => Selector {
                        ecosystem: None,
                        name: item.trim().to_owned(),
                    },
                })
                .collect(),
        )
    }

    /// Whether an entry's package is the component.
    pub fn matches(&self, package: Option<&Package>) -> bool {
        let name = package.and_then(|p| p.name.as_deref()).unwrap_or("").trim();
        let ecosystem = package
            .and_then(|p| p.ecosystem.as_deref())
            .unwrap_or("")
            .trim();
        match self {
            Packages::Own { owner, name: repo } => {
                name.is_empty()
                    || name.eq_ignore_ascii_case(repo)
                    || name.eq_ignore_ascii_case(&format!("{owner}/{repo}"))
            }
            Packages::Named(selectors) => selectors.iter().any(|s| {
                s.name.eq_ignore_ascii_case(name)
                    && s.ecosystem
                        .as_deref()
                        .is_none_or(|e| e.eq_ignore_ascii_case(ecosystem))
            }),
        }
    }
}

/// What one advisory says about the installed version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessed {
    pub ghsa_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub severity: Severity,
    /// The ranges and fixed versions as the advisory writes them (`< 1.2.3 → 1.2.3`).
    pub ranges: String,
    #[serde(flatten)]
    pub found: Found,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Found {
    /// The installed version is in a branch the advisory fixed in `fixed`.
    Confirmed { fixed: String },
    /// It might be: why it is not confirmed.
    Possible { reason: String },
    /// Not compared: the answer depends on a number the installed version lacks (a tag
    /// `9`). Counted into one note per component (U4c), never listed one by one.
    Inexact,
}

/// Every advisory in force against the installed version. Confirmed first, then possible,
/// then those not compared; each in the list's order (GitHub's: newest first).
pub fn assess(
    advisories: &[RepoAdvisory],
    packages: &Packages,
    installed: &AppVersion,
) -> Vec<Assessed> {
    let mut confirmed = Vec::new();
    let mut possible = Vec::new();
    let mut inexact = Vec::new();
    for advisory in advisories.iter().filter(|a| a.in_force()) {
        let Some(found) = assess_one(advisory, packages, installed) else {
            continue;
        };
        let assessed = Assessed {
            ghsa_id: advisory.ghsa_id.clone(),
            url: advisory.html_url.clone(),
            summary: advisory.summary.clone(),
            severity: advisory.severity(),
            ranges: written(advisory, packages),
            found,
        };
        match assessed.found {
            Found::Confirmed { .. } => confirmed.push(assessed),
            Found::Possible { .. } => possible.push(assessed),
            Found::Inexact => inexact.push(assessed),
        }
    }
    confirmed.extend(possible);
    confirmed.extend(inexact);
    confirmed
}

/// The entries that mean the component, as written: for people checking a verdict.
fn written(advisory: &RepoAdvisory, packages: &Packages) -> String {
    let entries: Vec<String> = advisory
        .vulnerabilities
        .iter()
        .filter(|v| packages.matches(v.package.as_ref()))
        .map(|v| {
            format!(
                "{} → {}",
                v.vulnerable_version_range.as_deref().unwrap_or("").trim(),
                v.patched_versions
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .unwrap_or("no fix")
            )
        })
        .collect();
    if entries.is_empty() {
        let others: Vec<String> = advisory
            .vulnerabilities
            .iter()
            .map(|v| {
                format!(
                    "{}: {}",
                    v.package
                        .as_ref()
                        .and_then(|p| p.name.as_deref())
                        .unwrap_or(""),
                    v.vulnerable_version_range.as_deref().unwrap_or("").trim()
                )
            })
            .collect();
        return others.join("; ");
    }
    entries.join("; ")
}

fn assess_one(
    advisory: &RepoAdvisory,
    packages: &Packages,
    installed: &AppVersion,
) -> Option<Found> {
    let (mine, others): (Vec<&Vulnerability>, Vec<&Vulnerability>) = advisory
        .vulnerabilities
        .iter()
        .partition(|v| packages.matches(v.package.as_ref()));
    if !mine.is_empty() {
        return match judge(&mine, installed) {
            Judged::Affected(Some(fixed)) => Some(Found::Confirmed {
                fixed: fixed.to_string(),
            }),
            Judged::Affected(None) => Some(Found::Possible {
                reason: "affected, and no fixed version is named".into(),
            }),
            Judged::NotAffected => None,
            Judged::Unsure(reason) => Some(Found::Possible { reason }),
            Judged::Inexact => Some(Found::Inexact),
        };
    }
    // another product of a repository of many: not this component
    let Packages::Own { .. } = packages else {
        return None;
    };
    if advisory.vulnerabilities.is_empty() {
        return Some(Found::Possible {
            reason: "the advisory names no versions".into(),
        });
    }
    // the own repository's other packages (a client, a library): possible where their
    // ranges do not rule the version out
    let mut by_name: Vec<(String, Vec<&Vulnerability>)> = Vec::new();
    for v in others {
        let name = v
            .package
            .as_ref()
            .and_then(|p| p.name.clone())
            .unwrap_or_default();
        match by_name.iter_mut().find(|(n, _)| *n == name) {
            Some((_, list)) => list.push(v),
            None => by_name.push((name, vec![v])),
        }
    }
    by_name.into_iter().find_map(|(name, entries)| {
        let why = match judge(&entries, installed) {
            Judged::NotAffected => return None,
            Judged::Inexact => return Some(Found::Inexact),
            Judged::Affected(_) => "in its range".to_owned(),
            Judged::Unsure(reason) => reason,
        };
        Some(Found::Possible {
            reason: format!("names the package {name:?}, not this component's: {why}"),
        })
    })
}

enum Judged {
    Affected(Option<AppVersion>),
    NotAffected,
    Unsure(String),
    /// It depends on a number the installed version lacks.
    Inexact,
}

fn judge(entries: &[&Vulnerability], installed: &AppVersion) -> Judged {
    let mut readings = Vec::new();
    // entries not read, but which the version is past: they can only add "not affected"
    let mut cleared = Vec::new();
    // an entry not read whose answer depends on a number the version lacks (a tag `9`)
    let mut inexact = false;
    for v in entries {
        let range = v.vulnerable_version_range.as_deref().unwrap_or("");
        match ranges::read(range, v.patched_versions.as_deref()) {
            Reading::Read(branches) => readings.push(branches),
            Reading::Ambiguous(why) => {
                match past(range, v.patched_versions.as_deref(), installed) {
                    Some(true) => cleared.push(range.trim()),
                    None => inexact = true,
                    Some(false) => {
                        return Judged::Unsure(format!(
                            "the range {:?} is not read: {why}",
                            range.trim()
                        ))
                    }
                }
            }
        }
    }
    if inexact {
        return Judged::Inexact;
    }
    if readings.is_empty() {
        return Judged::NotAffected;
    }
    let ranges = match Ranges::of(&readings) {
        Ok(ranges) => ranges,
        Err(why) => {
            let each: Vec<Option<bool>> = entries
                .iter()
                .map(|v| {
                    past(
                        v.vulnerable_version_range.as_deref().unwrap_or(""),
                        v.patched_versions.as_deref(),
                        installed,
                    )
                })
                .collect();
            return if each.iter().all(|p| *p == Some(true)) {
                Judged::NotAffected
            } else if each.iter().all(|p| *p != Some(false)) {
                Judged::Inexact
            } else {
                Judged::Unsure(format!("the ranges do not fit together: {why}"))
            };
        }
    };
    let verdict = ranges.verdict(installed);
    if verdict == Verdict::Inexact {
        return Judged::Inexact;
    }
    if !cleared.is_empty() && verdict != Verdict::NotAffected {
        // the entries left out may have named this version's branch: no verdict without them
        return Judged::Unsure(format!(
            "the range {:?} is not read, and the others do not rule the version out",
            cleared[0]
        ));
    }
    match verdict {
        Verdict::Affected { fixed } => Judged::Affected(fixed),
        Verdict::NotAffected => Judged::NotAffected,
        Verdict::Unclear(why) => Judged::Unsure(why),
        Verdict::Inexact => Judged::Inexact,
    }
}

/// An entry that is not read still rules a version out when the version is past every
/// version it writes ([`Ceiling`]), or when its range read without the fixed versions does
/// (`<= v3.1.0` with patched "None"), or (U4c) when it is past every version the texts write,
/// words and all ([`Ceiling::loose`]). Ruled out here, an entry can only make the advisory
/// nothing or keep it possible: never confirmed (see [`judge`]). `None`: that depends on a
/// number the installed version lacks.
fn past(range: &str, patched: Option<&str>, installed: &AppVersion) -> Option<bool> {
    if Ceiling::of(range, patched).is_some_and(|c| c.clears(installed)) {
        return Some(true);
    }
    let read = match ranges::read(range, None) {
        Reading::Read(branches) => Ranges::of(&[branches]).ok().map(|r| r.verdict(installed)),
        Reading::Ambiguous(_) => None,
    };
    let loose = Ceiling::loose(range, patched).map(|c| c.decides(installed));
    match (read, loose) {
        (Some(Verdict::NotAffected), _) | (_, Some(Some(true))) => Some(true),
        (_, Some(None)) | (Some(Verdict::Inexact), None) => None,
        _ => Some(false),
    }
}

/// The first offered target whose version is at or past `fixed`: what can be installed to
/// be rid of the advisory. The lowest such, so a stateful component is not sent further
/// than it must.
pub fn installable(
    offers: &[Offer],
    fixed: &AppVersion,
    app_version: impl Fn(&str) -> Option<AppVersion>,
) -> Option<String> {
    offers
        .iter()
        .filter(|o| matches!(o.slot, Slot::Update | Slot::NextSeries | Slot::Upgrade))
        .filter_map(|o| Some((app_version(&o.target)?, o)))
        .filter(|(v, _)| v.cmp_installed(fixed).is_some_and(|o| o.is_ge()))
        .min_by(|(a, _), (b, _)| a.cmp_installed(b).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(_, o)| o.target.clone())
}

// ── the source ──────────────────────────────────────────────────────────────────────────

/// A repository's list as kept between reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryList {
    pub repository: String,
    pub fetched_at: Timestamp,
    pub advisories: Vec<RepoAdvisory>,
}

const GITHUB: &str = "api.github.com";

/// After a failed read, the same answer for this long instead of asking again (the other
/// components of that repository in the same round).
const FAILURE_KEPT: Timestamp = 30 * 60;

/// The advisories of GitHub repositories, read once per [`AdvisorySettings::every`].
pub struct GitHubAdvisories {
    http: Http,
    store: Arc<Store>,
    github_token: Option<Secret>,
    settings: AdvisorySettings,
    /// One read per repository at a time; the others wait and take its answer.
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    failures: Mutex<HashMap<String, (Timestamp, LookupError)>>,
}

impl GitHubAdvisories {
    pub fn new(
        http: Http,
        store: Arc<Store>,
        github_token: Option<Secret>,
        settings: AdvisorySettings,
    ) -> GitHubAdvisories {
        GitHubAdvisories {
            http,
            store,
            github_token,
            settings,
            locks: Mutex::default(),
            failures: Mutex::default(),
        }
    }

    /// The repository's list: as kept when it is fresh, else read again.
    pub async fn list(&self, repo: &GitHubRepo) -> Result<AdvisoryList, LookupError> {
        let key = format!("{}/{}", repo.owner, repo.name);
        let lock = self
            .locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key.clone())
            .or_default()
            .clone();
        let _held = lock.lock().await;
        let now = self.http.clock().now();
        let store_error =
            |e: crate::store::StoreError| LookupError::permanent(format!("store: {e}"));
        let kept = self.store.advisory_list(&key).map_err(store_error)?;
        if let Some(kept) = &kept {
            if now - kept.fetched_at < self.settings.every {
                return Ok(kept.clone());
            }
        }
        if let Some((at, error)) = self
            .failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            if now - at < FAILURE_KEPT {
                return Err(error.clone());
            }
        }
        let result = self.read(repo).await;
        match result {
            Ok(advisories) => {
                let list = AdvisoryList {
                    repository: key.clone(),
                    fetched_at: now,
                    advisories,
                };
                self.store.put_advisory_list(&list).map_err(store_error)?;
                self.failures
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
                Ok(list)
            }
            Err(error) => {
                self.failures
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, (now, error.clone()));
                Err(error)
            }
        }
    }

    async fn read(&self, repo: &GitHubRepo) -> Result<Vec<RepoAdvisory>, LookupError> {
        // release notes and followed branches come first: the anonymous hour has 60
        // requests, and a list costs one per hundred advisories (Nextcloud's: three)
        // what this process saw last, else what the last round kept (after a restart)
        let now = self.http.clock().now();
        let budget = match self.http.budgets().get(GITHUB) {
            Some(b) => Some((b.remaining, b.reset_at)),
            None => self
                .store
                .sources()
                .ok()
                .and_then(|all| all.into_iter().find(|s| s.host == GITHUB))
                .and_then(|s| Some((s.remaining?, s.reset_at))),
        };
        if let Some((remaining, reset_at)) = budget {
            if remaining < self.settings.reserve.max(1) && reset_at.is_none_or(|r| r > now) {
                return Err(LookupError::outage(
                    GITHUB,
                    format!("{remaining} requests left this hour, kept for release notes"),
                ));
            }
        }
        let sources = Sources::new(
            self.http.clone(),
            self.store.clone(),
            self.github_token.clone(),
        );
        let pages = sources.advisories(repo).await?;
        let mut all = Vec::new();
        for page in pages {
            let list: Vec<RepoAdvisory> = serde_json::from_slice(&page).map_err(|e| {
                LookupError::outage("api.github.com", format!("an invalid advisory list: {e}"))
            })?;
            all.extend(list);
        }
        Ok(all)
    }

    /// The repository a component's advisories come from, if any.
    fn repository(query: &AdvisoryQuery<'_>) -> Option<GitHubRepo> {
        match &query.rule.advisories {
            Some(AdvisorySource::Off) => None,
            Some(AdvisorySource::Repository(repo)) => Some(repo.clone()),
            // a device's firmware is not its exporter's repository: only when a rule says so
            None if matches!(query.component.what, Deployed::Observed { .. }) => None,
            // an own build that follows a branch runs a commit, no release to compare (the
            // first real run, 2026-12-05: nine of 26 lists read were the house's own bots)
            None if query.rule.follow.is_some() => None,
            None => query
                .rule
                .source_repository
                .as_deref()
                .or(query.source)
                .and_then(GitHubRepo::parse),
        }
    }
}

impl Advisories for GitHubAdvisories {
    fn check<'a>(
        &'a self,
        query: AdvisoryQuery<'a>,
    ) -> BoxFuture<'a, Result<Advised, LookupError>> {
        Box::pin(async move {
            let Some(repo) = Self::repository(&query) else {
                return Ok(Advised::NotAsked);
            };
            let list = self.list(&repo).await?;
            Ok(advised(&query, &list, &repo, self.settings.urgent_from))
        })
    }
}

/// What a repository's list says about one component.
pub fn advised(
    query: &AdvisoryQuery<'_>,
    list: &AdvisoryList,
    repo: &GitHubRepo,
    urgent_from: Severity,
) -> Advised {
    let scheme = &query.rule.policy.scheme;
    let app_version = |tag: &str| scheme.app_version(tag).and_then(AppVersion::new);
    let installed_tag = query.component.version();
    let Some(installed) = app_version(installed_tag) else {
        let count = list.advisories.iter().filter(|a| a.in_force()).count();
        return Advised::Checked {
            repository: list.repository.clone(),
            fetched_at: list.fetched_at,
            security: Vec::new(),
            possible: Vec::new(),
            uncompared: (count > 0).then(|| {
                format!(
                    "{} not compared: {installed_tag:?} is no plain version",
                    advisories(count)
                )
            }),
        };
    };
    let packages = Packages::of(repo, &query.rule.advisory_packages);
    let mut security = Vec::new();
    let mut possible = Vec::new();
    let mut inexact = 0;
    for assessed in assess(&list.advisories, &packages, &installed) {
        match &assessed.found {
            Found::Confirmed { fixed } => {
                let fixed_version = AppVersion::parse(fixed).expect("read by the parser");
                let installable = installable(query.offers, &fixed_version, app_version);
                security.push(Offer {
                    slot: Slot::Security,
                    change: Change::Patch,
                    target: assessed.ghsa_id.clone(),
                    digest: None,
                    detail: Detail {
                        advisory: Some(Advisory {
                            severity: assessed.severity,
                            url: assessed.url.clone(),
                            fixed: Some(fixed.clone()),
                            urgent: installable.is_some() && assessed.severity >= urgent_from,
                            installable,
                            summary: assessed.summary.clone(),
                        }),
                        ..Detail::default()
                    },
                });
            }
            Found::Possible { .. } => possible.push(assessed),
            Found::Inexact => inexact += 1,
        }
    }
    // a tag such as `9` (valkey, 2026-12-05): one note instead of a line per advisory
    let uncompared = (inexact > 0).then(|| {
        format!(
            "{} not compared: {installed_tag:?} is no exact version",
            advisories(inexact)
        )
    });
    Advised::Checked {
        repository: list.repository.clone(),
        fetched_at: list.fetched_at,
        security,
        possible,
        uncompared,
    }
}

/// `1 advisory`, `2 advisories`.
fn advisories(n: usize) -> String {
    if n == 1 {
        "1 advisory".into()
    } else {
        format!("{n} advisories")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Component;

    #[test]
    fn where_a_component_s_advisories_are_read() {
        let (_, rules) = crate::config::EngineConfig::from_toml(
            r#"
[[rules]]
match = ["example/bot"]
follow = "commit"
repository = "https://github.com/example/bot"

[[rules]]
match = ["host/ap"]
advisories = "vendor/firmware"
"#,
        )
        .unwrap();
        let image = |name: &str| Component {
            id: "s/c".into(),
            stack: "s".into(),
            what: Deployed::Image {
                name: name.into(),
                tag: "1.0".into(),
                digest: None,
                runs: true,
            },
        };
        let device = |id: &str| Component {
            id: id.into(),
            stack: "host".into(),
            what: Deployed::Observed {
                entry: "e".into(),
                name: "Device".into(),
                version: "1.0".into(),
            },
        };
        let at = |c: &Component, source: Option<&str>| {
            let rule = rules.resolve(c.rule_name());
            GitHubAdvisories::repository(&AdvisoryQuery {
                component: c,
                rule: &rule,
                offers: &[],
                source,
            })
            .map(|r| format!("{}/{}", r.owner, r.name))
        };
        let label = Some("https://github.com/example/app");
        assert_eq!(
            at(&image("example/app"), label).as_deref(),
            Some("example/app")
        );
        assert_eq!(at(&image("example/app"), None), None);
        // an own build following its branch runs a commit: not asked
        assert_eq!(at(&image("example/bot"), label), None);
        // a device only when a rule names the repository
        assert_eq!(at(&device("host/other"), label), None);
        assert_eq!(
            at(&device("host/ap"), None).as_deref(),
            Some("vendor/firmware")
        );
    }

    fn advisory(entries: &[(&str, &str, &str)]) -> RepoAdvisory {
        RepoAdvisory {
            ghsa_id: "GHSA-test".into(),
            cve_id: None,
            html_url: Some("https://github.com/o/app/security/advisories/GHSA-test".into()),
            summary: Some("A test".into()),
            severity: Some("high".into()),
            state: Some("published".into()),
            published_at: None,
            withdrawn_at: None,
            vulnerabilities: entries
                .iter()
                .map(|(name, range, patched)| Vulnerability {
                    package: Some(Package {
                        ecosystem: Some(String::new()),
                        name: Some((*name).into()),
                    }),
                    vulnerable_version_range: Some((*range).into()),
                    patched_versions: Some((*patched).into()),
                })
                .collect(),
        }
    }

    fn own() -> Packages {
        Packages::Own {
            owner: "o".into(),
            name: "app".into(),
        }
    }

    fn found(a: &RepoAdvisory, packages: &Packages, version: &str) -> Option<Found> {
        assess_one(a, packages, &AppVersion::parse(version).unwrap())
    }

    #[test]
    fn the_own_package_is_confirmed_another_at_most_possible() {
        let a = advisory(&[("app", "< 1.2.0", "1.2.0")]);
        assert_eq!(
            found(&a, &own(), "1.1.0"),
            Some(Found::Confirmed {
                fixed: "1.2.0".into()
            })
        );
        assert_eq!(found(&a, &own(), "1.2.0"), None);
        let cli = advisory(&[("@app/cli", "< 1.2.0", "1.2.0")]);
        assert!(matches!(
            found(&cli, &own(), "1.1.0"),
            Some(Found::Possible { reason }) if reason.contains("@app/cli")
        ));
        assert_eq!(found(&cli, &own(), "1.2.0"), None);
        for name in ["", "APP", "o/app"] {
            let a = advisory(&[(name, "< 1.2.0", "1.2.0")]);
            assert!(matches!(
                found(&a, &own(), "1.0"),
                Some(Found::Confirmed { .. })
            ));
        }
    }

    #[test]
    fn named_packages_with_their_ecosystem() {
        let mut a = advisory(&[("Server", ">= 30.0.0", "30.0.5")]);
        a.vulnerabilities[0].package.as_mut().unwrap().ecosystem = Some("nextcloud".into());
        let mut enterprise = a.vulnerabilities[0].clone();
        enterprise.package.as_mut().unwrap().ecosystem = Some("nextcloud enterprise".into());
        enterprise.vulnerable_version_range = Some(">= 28.0.0".into());
        enterprise.patched_versions = Some("28.0.14.20".into());
        a.vulnerabilities.push(enterprise);
        let community = Packages::of(
            &GitHubRepo {
                owner: "nextcloud".into(),
                name: "security-advisories".into(),
            },
            &["nextcloud:Server".into()],
        );
        assert!(matches!(
            found(&a, &community, "30.0.1"),
            Some(Found::Confirmed { .. })
        ));
        // the enterprise branch is not this installation's
        assert_eq!(found(&a, &community, "28.0.14"), None);
        let other = Packages::of(
            &GitHubRepo {
                owner: "nextcloud".into(),
                name: "security-advisories".into(),
            },
            &["Deck".into()],
        );
        assert_eq!(found(&a, &other, "30.0.1"), None);
    }

    #[test]
    fn unsure_is_possible_never_confirmed() {
        let a = advisory(&[("app", "<= 2.0.0", "")]);
        assert!(
            matches!(found(&a, &own(), "1.0"), Some(Found::Possible { reason }) if reason.contains("no fixed version"))
        );
        let a = advisory(&[("app", "1.7.0", "1.7.1")]);
        assert!(
            matches!(found(&a, &own(), "1.7.0"), Some(Found::Possible { reason }) if reason.contains("not read"))
        );
        let mut withdrawn = advisory(&[("app", "< 1.2.0", "1.2.0")]);
        withdrawn.withdrawn_at = Some("2026-12-01T00:00:00Z".into());
        assert!(assess(&[withdrawn], &own(), &AppVersion::parse("1.0").unwrap()).is_empty());
    }

    /// A tag such as `9` (valkey): advisories whose answer depends on the missing numbers are
    /// one note for the component, not a possible line each (U4c).
    #[test]
    fn a_tag_less_exact_than_the_ranges_is_one_note() {
        let short = advisory(&[("app", "<= 9.1.1, <= 8.1.9", "9.1.2, 8.1.10")]);
        assert_eq!(found(&short, &own(), "9"), Some(Found::Inexact));
        assert_eq!(found(&short, &own(), "10"), None);
        // another package of the repository, a text with words: the same
        let server = advisory(&[("app-server", "<= 9.2.0-rc2, <= 9.1.3", "9.2.0, 9.1.4")]);
        assert_eq!(found(&server, &own(), "9"), Some(Found::Inexact));
        // where the missing numbers do not matter, as before
        let old = advisory(&[("app", "7.2.10 and below", "7.2.11 and above")]);
        assert_eq!(found(&old, &own(), "9"), None);
        let below = advisory(&[("app", "< 10.0.0", "10.0.0")]);
        assert_eq!(
            found(&below, &own(), "9"),
            Some(Found::Confirmed {
                fixed: "10.0.0".into()
            })
        );
        // affected whatever 9.x it is, without a fix: a possible line as before
        let open = advisory(&[("app", ">= 8.0.0", "")]);
        assert!(matches!(
            found(&open, &own(), "9"),
            Some(Found::Possible { .. })
        ));

        let (_, rules) = crate::config::EngineConfig::from_toml("").unwrap();
        let component = Component {
            id: "s/valkey".into(),
            stack: "s".into(),
            what: Deployed::Image {
                name: "example/app".into(),
                tag: "9".into(),
                digest: None,
                runs: true,
            },
        };
        let rule = rules.resolve(component.rule_name());
        let query = AdvisoryQuery {
            component: &component,
            rule: &rule,
            offers: &[],
            source: None,
        };
        let list = AdvisoryList {
            repository: "o/app".into(),
            fetched_at: 0,
            advisories: vec![short, server, old, open],
        };
        let repo = GitHubRepo {
            owner: "o".into(),
            name: "app".into(),
        };
        let Advised::Checked {
            possible,
            uncompared,
            ..
        } = advised(&query, &list, &repo, Severity::High)
        else {
            panic!("not checked");
        };
        assert_eq!(possible.len(), 1);
        assert_eq!(
            uncompared.as_deref(),
            Some("2 advisories not compared: \"9\" is no exact version")
        );
    }

    #[test]
    fn the_lowest_target_with_the_fix_is_installable() {
        let offer = |slot, target: &str| Offer {
            slot,
            change: Change::Patch,
            target: target.into(),
            digest: None,
            detail: Detail::default(),
        };
        let offers = [
            offer(Slot::Update, "v1.2.3"),
            offer(Slot::Upgrade, "v2.0.0"),
            offer(Slot::Rebuild, "v1.1.0"),
        ];
        let v = |t: &str| AppVersion::parse(t);
        assert_eq!(
            installable(&offers, &v("1.2.0").unwrap(), v),
            Some("v1.2.3".into())
        );
        assert_eq!(
            installable(&offers, &v("1.5").unwrap(), v),
            Some("v2.0.0".into())
        );
        assert_eq!(installable(&offers, &v("2.0.1").unwrap(), v), None);
    }
}
