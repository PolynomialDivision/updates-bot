//! A round: read what is deployed, check every component against its sources, keep what was
//! found.
//!
//! Components are checked a few at a time, each in its own task: a panic or a hung source
//! costs that component, not the round. A component's result is written in one transaction as
//! soon as it is in; a round that is cancelled (SIGTERM) stops starting checks, drops the
//! running ones and leaves every component as it was before or after its own check.

use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::Arc,
};

use serde::Serialize;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::clock::Timestamp;
use crate::config::{Effective, EngineConfig, GitHubRepo, Rules, Secret};
use crate::http::{Counts, Http, Method};
use crate::inventory::{self, Component, Deployed};
use crate::lookup::LookupError;
use crate::observed::{self, Entry, Latest, Prometheus};
use crate::registry::{ImageName, Manifest, Platform, Registry};
use crate::sources::{Datasource, Releases, Sources};
pub use crate::store::Pending;
use crate::store::{
    AdvisoryOutcome, AdvisoryState, CheckRecord, CheckState, Decision, Detail, Finding, Offer,
    RoundRow, Slot, SourceSeen, SourceState, StackState, Store, StoreError,
};
use crate::versions::{propose, Change};

/// The detection engine: configuration, client and store.
pub struct Engine {
    rules: Arc<Rules>,
    platform: Platform,
    parallel: usize,
    github_token: Option<Secret>,
    logins: Vec<crate::config::RegistryLogin>,
    http: Http,
    store: Arc<Store>,
    advisories: Option<Arc<dyn Advisories>>,
    /// Devices and operating systems (contract 3), by entry id.
    observed: HashMap<String, Arc<Entry>>,
    /// The entries in the configuration's order.
    entries: Vec<Arc<Entry>>,
    prometheus: Option<String>,
}

/// Where security findings come from: given a component and what its check offered, the
/// advisories that cover its installed version, as [`Slot::Security`] offers (target: the
/// advisory's id, [`Detail::advisory`] filled), and those that only might. Asked after every
/// successful check. Its failure does not fail the check: the version check stands, the
/// security findings stay as they were, and the component says its advisories were not
/// read ([`AdvisoryState::failure`]).
///
/// The real source is [`crate::advisories::GitHubAdvisories`]; tests plug their own.
pub trait Advisories: Send + Sync {
    fn check<'a>(
        &'a self,
        query: AdvisoryQuery<'a>,
    ) -> futures_util::future::BoxFuture<'a, Result<Advised, LookupError>>;
}

/// What an advisory source is asked with.
#[derive(Clone, Copy)]
pub struct AdvisoryQuery<'a> {
    pub component: &'a Component,
    pub rule: &'a Effective,
    /// What the check offered: an offer at or past a fixed version makes the fix installable.
    pub offers: &'a [Offer],
    /// The source repository the check found (an image's OCI label).
    pub source: Option<&'a str>,
}

/// An advisory source's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advised {
    /// This component has no advisories to read.
    NotAsked,
    Checked {
        /// `<owner>/<name>`
        repository: String,
        fetched_at: Timestamp,
        /// Confirmed: [`Slot::Security`] offers.
        security: Vec<Offer>,
        possible: Vec<crate::advisories::Assessed>,
        uncompared: Option<String>,
    },
}

/// The registry host whose manifest GETs Docker Hub counts against its pull limit.
pub const DOCKER_HUB: &str = "registry-1.docker.io";

impl Engine {
    /// `config` as read and `rules` as compiled by [`EngineConfig::from_toml`].
    pub fn new(config: &EngineConfig, rules: Rules, http: Http, store: Arc<Store>) -> Engine {
        // checked by EngineConfig::compile; an entry it refused is left out here
        let entries = observed::compile(config.prometheus.as_ref(), &config.observed)
            .map(|(entries, _)| entries)
            .unwrap_or_default();
        Engine {
            observed: observed::by_id(&entries),
            entries: entries.into_iter().map(Arc::new).collect(),
            prometheus: config.prometheus.as_ref().map(|p| p.url.clone()),
            rules: Arc::new(rules),
            platform: Platform::parse(&config.check.platform).unwrap_or(Platform {
                os: "linux".into(),
                architecture: "amd64".into(),
            }),
            parallel: config.check.parallel.max(1),
            github_token: config.check.github_token.clone(),
            logins: config.registries.clone(),
            http,
            store,
            advisories: None,
        }
    }

    /// Ask `advisories` after every successful check.
    pub fn with_advisories(mut self, advisories: Arc<dyn Advisories>) -> Engine {
        self.advisories = Some(advisories);
        self
    }

    pub fn http(&self) -> &Http {
        &self.http
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    /// One round over the software directory `software`.
    pub async fn round(
        &self,
        software: &Path,
        cancel: &CancellationToken,
    ) -> Result<RoundReport, StoreError> {
        self.round_of(software, None, cancel).await
    }

    /// A round over the components `only` names (all: `None`). The directory is read as in
    /// every round; the report lists only the components checked.
    pub async fn round_of(
        &self,
        software: &Path,
        only: Option<&[String]>,
        cancel: &CancellationToken,
    ) -> Result<RoundReport, StoreError> {
        let clock = self.http.clock().clone();
        let started_at = clock.now();
        let counts_before = self.http.counts();
        let round = self.store.begin_round(started_at, only.is_some())?;

        let read = inventory::read_dir(software);
        let inventory_error = read.as_ref().err().map(ToString::to_string);
        let synced = self.store.sync_inventory(read.as_ref(), started_at)?;
        self.resolve_installed(&synced.changed, started_at)?;

        let prometheus = self
            .prometheus
            .as_deref()
            .map(|url| Arc::new(Prometheus::new(self.http.clone(), url)));
        // observed components: what each entry's query sees now
        let mut seen = Vec::new();
        let mut failed: HashMap<String, LookupError> = HashMap::new();
        for entry in &self.entries {
            match observed::observe(prometheus.as_deref(), entry).await {
                Ok(components) => seen.push((entry.id.clone(), Some(components))),
                Err(error) => {
                    tracing::warn!(entry = %entry.id, "observed components not read: {error}");
                    seen.push((entry.id.clone(), None));
                    failed.insert(entry.id.clone(), error);
                }
            }
        }
        let synced = self.store.sync_observed(&seen, started_at)?;
        self.resolve_installed(&synced.changed, started_at)?;

        let known: Vec<_> = self
            .store
            .components()?
            .into_iter()
            .filter(|k| only.is_none_or(|only| only.contains(&k.component.id)))
            .collect();

        let ctx = Arc::new(Ctx {
            http: self.http.clone(),
            observed: self.observed.clone(),
            prometheus,
            registry: Registry::new(self.http.clone(), self.store.clone(), &self.logins),
            sources: Sources::new(
                self.http.clone(),
                self.store.clone(),
                self.github_token.clone(),
            ),
            platform: self.platform.clone(),
            advisories: self.advisories.clone(),
        });

        let mut outcomes: HashMap<String, Outcome> = HashMap::new();
        // a query that failed: its components keep what they had, their check failed
        for known in &known {
            if let Deployed::Observed { entry, .. } = &known.component.what {
                if let Some(error) = failed.get(entry) {
                    let outcome = Outcome::Failed(error.clone());
                    if let Some(record) = outcome.record() {
                        self.store
                            .record_check(&known.component.id, &record, clock.now())?;
                    }
                    outcomes.insert(known.component.id.clone(), outcome);
                }
            }
        }
        let mut queue = known
            .iter()
            .map(|k| k.component.clone())
            .filter(|c| !outcomes.contains_key(&c.id))
            .collect::<Vec<_>>()
            .into_iter();
        let mut running = JoinSet::new();
        let mut tasks: HashMap<tokio::task::Id, String> = HashMap::new();
        let mut interrupted = false;
        loop {
            while running.len() < self.parallel && !cancel.is_cancelled() {
                let Some(component) = queue.next() else { break };
                let rule = self.rules.resolve(component.rule_name());
                let ctx = ctx.clone();
                let id = component.id.clone();
                let handle = running.spawn(async move {
                    let outcome = check(&ctx, &component, &rule).await;
                    (component.id, outcome)
                });
                tasks.insert(handle.id(), id);
            }
            if running.is_empty() {
                break;
            }
            let joined = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    interrupted = true;
                    break;
                }
                joined = running.join_next_with_id() => joined,
            };
            let Some(joined) = joined else { break };
            let (id, outcome) = match joined {
                Ok((task, (id, outcome))) => {
                    tasks.remove(&task);
                    (id, outcome)
                }
                Err(error) => {
                    let id = tasks.remove(&error.id()).unwrap_or_default();
                    tracing::error!(component = %id, "the check failed: {error}");
                    (
                        id,
                        Outcome::Failed(LookupError::permanent("internal error: the check failed")),
                    )
                }
            };
            if let Some(record) = outcome.record() {
                self.store.record_check(&id, &record, clock.now())?;
            }
            if let Outcome::Checked {
                pending,
                source,
                advisories,
                ..
            } = &outcome
            {
                self.store.note_check(&id, source.as_deref(), pending)?;
                self.store.note_advisories(&id, advisories, clock.now())?;
            }
            outcomes.insert(id, outcome);
        }
        // dropping the set aborts what still runs: none of it has written anything
        running.abort_all();
        drop(running);
        interrupted |= cancel.is_cancelled() && outcomes.len() < known.len();

        let finished_at = clock.now();
        self.store.finish_round(round, finished_at, interrupted)?;
        let requests = requests_between(&counts_before, &self.http.counts());
        let mut states = self.store.check_states()?;
        let mut components = Vec::new();
        for known in &known {
            let component = &known.component;
            let rule = self.rules.resolve(component.rule_name());
            let outcome = outcomes.get(&component.id);
            let mut report = ComponentReport::new(
                known,
                &rule,
                outcome,
                self.store.open_findings(Some(&component.id))?,
            );
            report.advisories = states.remove(&component.id).and_then(|s| s.advisories);
            components.push(report);
        }
        let mut outages: BTreeMap<String, OutageReport> = BTreeMap::new();
        for outcome in outcomes.values() {
            if let Outcome::Failed(LookupError::Outage { host, reason }) = outcome {
                let entry = outages.entry(host.clone()).or_insert_with(|| OutageReport {
                    host: host.clone(),
                    reason: reason.clone(),
                    components: 0,
                });
                entry.components += 1;
            }
        }
        self.store
            .record_sources(&self.seen(&requests, &outages), finished_at)?;
        let (stale_stacks, absent_stacks) = self
            .store
            .stacks()?
            .into_iter()
            .filter(|s| s.stale.is_some() || s.absent_since.is_some())
            .partition(|s| s.stale.is_some());
        Ok(RoundReport {
            started_at,
            finished_at,
            interrupted,
            inventory_error,
            stale_stacks,
            absent_stacks,
            components,
            outages: outages.into_values().collect(),
            requests,
        })
    }

    /// Every host the round asked: answered, or the outage it was.
    fn seen(
        &self,
        requests: &[HostRequests],
        outages: &BTreeMap<String, OutageReport>,
    ) -> Vec<SourceSeen> {
        let budgets = self.http.budgets();
        let last = self.http.last_results();
        let mut hosts: Vec<&str> = requests.iter().map(|r| r.host.as_str()).collect();
        hosts.extend(outages.keys().map(String::as_str));
        hosts.sort_unstable();
        hosts.dedup();
        hosts
            .into_iter()
            .map(|host| {
                let budget = budgets.get(host);
                SourceSeen {
                    host: host.to_owned(),
                    outage: outages
                        .get(host)
                        .map(|o| o.reason.clone())
                        .or_else(|| last.get(host).cloned().flatten()),
                    remaining: budget.map(|b| b.remaining),
                    reset_at: budget.and_then(|b| b.reset_at),
                }
            })
            .collect()
    }

    /// What the store holds now, as a round would report it: every component of a deployed
    /// stack with its open findings and the state of its last check, the stacks, the
    /// sources, the rounds and the decisions in force. For the bot's answers between rounds
    /// and after a restart.
    pub fn snapshot(&self, now: Timestamp) -> Result<Snapshot, StoreError> {
        let mut checks = self.store.check_states()?;
        let mut open: HashMap<String, Vec<Finding>> = HashMap::new();
        for finding in self.store.open_findings(None)? {
            open.entry(finding.component_id.clone())
                .or_default()
                .push(finding);
        }
        let components = self
            .store
            .components()?
            .iter()
            .map(|known| {
                let id = &known.component.id;
                let rule = self.rules.resolve(known.component.rule_name());
                let check = checks.remove(id).unwrap_or_default();
                let findings = open.remove(id).unwrap_or_default();
                let no_source = self.no_source(&known.component);
                ComponentReport::stored(known, &rule, check, findings, no_source)
            })
            .collect();
        let (last_round, last_complete) = self.store.last_rounds()?;
        Ok(Snapshot {
            components,
            stacks: self.store.stacks()?,
            sources: self.store.sources()?,
            last_round,
            last_complete,
            decisions: self.store.decisions(now)?,
            away: self.store.absent_components()?,
        })
    }

    /// Why an observed component is not checked on purpose (`latest = "none"`).
    fn no_source(&self, component: &Component) -> Option<String> {
        match &component.what {
            Deployed::Observed { entry, .. } => self.observed.get(entry)?.no_source(),
            _ => None,
        }
    }

    /// Findings the new pins have reached end as `installed`.
    fn resolve_installed(
        &self,
        changed: &[(String, String, Option<String>)],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        if changed.is_empty() {
            return Ok(());
        }
        let known = self.store.components()?;
        for (id, _, _) in changed {
            let Some(component) = known.iter().find(|k| &k.component.id == id) else {
                continue;
            };
            let component = &component.component;
            let rule = self.rules.resolve(component.rule_name());
            for finding in self.store.open_findings(Some(id))? {
                if reached(component, &rule, &finding) {
                    self.store.resolve(finding.id, "installed", now)?;
                }
            }
        }
        Ok(())
    }
}

/// Whether the installed pin of `component` is at or past `finding`.
fn reached(component: &Component, rule: &Effective, finding: &Finding) -> bool {
    // a flag has no version to reach: any other installed version ends it (only components
    // whose version changed are asked)
    if finding.change == Change::Flag {
        return true;
    }
    match (&component.what, finding.slot) {
        (Deployed::Image { digest, .. }, Slot::Rebuild) => {
            digest.is_some() && digest.as_deref() == finding.digest.as_deref()
        }
        (_, Slot::Security) => {
            let Some(fixed) = finding
                .detail
                .advisory
                .as_ref()
                .and_then(|a| a.fixed.as_ref())
            else {
                return false;
            };
            // the advisory's numbers against the tag's application version
            let scheme = &rule.policy.scheme;
            let now = scheme
                .app_version(component.version())
                .and_then(crate::ranges::AppVersion::new);
            match (now, crate::ranges::AppVersion::parse(fixed)) {
                (Some(now), Some(fixed)) => now.cmp_installed(&fixed).is_some_and(|o| o.is_ge()),
                _ => false,
            }
        }
        (_, Slot::Commits) => {
            let installed = installed_commit(component);
            match (installed, finding.detail.head.as_deref()) {
                (Some(installed), Some(head)) => head.starts_with(&installed),
                _ => false,
            }
        }
        (_, _) => {
            let installed = component.version();
            if installed == finding.target {
                return true;
            }
            let scheme = &rule.policy.scheme;
            match (scheme.parse(installed), scheme.parse(&finding.target)) {
                (Some(now), Some(target)) => {
                    scheme.is_compatible(&now, &target) && scheme.compare(&now, &target).is_ge()
                }
                _ => false,
            }
        }
    }
}

/// What one component's check came to.
#[derive(Debug, Clone)]
enum Outcome {
    Checked {
        offers: Vec<Offer>,
        pending: Vec<Pending>,
        source: Option<String>,
        advisories: AdvisoryOutcome,
    },
    Failed(LookupError),
    NotChecked(String),
    /// Not checked on purpose: no source for the newest version (contract 3, `none`).
    NoSource(String),
}

impl Outcome {
    fn record(&self) -> Option<CheckRecord> {
        match self {
            Outcome::Checked {
                offers,
                advisories: AdvisoryOutcome::Failed(_),
                ..
            } => Some(CheckRecord::WithoutAdvisories(offers.clone())),
            Outcome::Checked { offers, .. } => Some(CheckRecord::Success(offers.clone())),
            Outcome::Failed(LookupError::Outage { host, reason }) => Some(CheckRecord::Failure {
                outage: true,
                host: Some(host.clone()),
                reason: reason.clone(),
            }),
            Outcome::Failed(LookupError::Permanent(reason)) => Some(CheckRecord::Failure {
                outage: false,
                host: None,
                reason: reason.clone(),
            }),
            Outcome::NotChecked(_) => None,
            // a success without offers: what failed before (its query) is over
            Outcome::NoSource(_) => Some(CheckRecord::Success(Vec::new())),
        }
    }
}

/// What a round's lookups share.
struct Ctx {
    http: Http,
    observed: HashMap<String, Arc<Entry>>,
    prometheus: Option<Arc<Prometheus>>,
    registry: Registry,
    sources: Sources,
    platform: Platform,
    advisories: Option<Arc<dyn Advisories>>,
}

async fn check(ctx: &Ctx, component: &Component, rule: &Effective) -> Outcome {
    if !rule.enabled {
        return Outcome::NotChecked("disabled by a rule".into());
    }
    let result = match (&component.what, &rule.follow) {
        (Deployed::Observed { entry, version, .. }, _) => {
            let Some(entry) = ctx.observed.get(entry) else {
                return Outcome::NotChecked("its [[observed]] entry is gone".into());
            };
            if let Some(reason) = entry.no_source() {
                return Outcome::NoSource(reason);
            }
            check_observed(ctx, entry, component, version, rule).await
        }
        (Deployed::Image { .. }, Some(follow)) | (Deployed::Package { .. }, Some(follow)) => {
            match installed_commit(component) {
                Some(commit) => {
                    check_commit(ctx, &follow.repository, &follow.branch, &commit).await
                }
                None => Err(LookupError::permanent(format!(
                    "the tag {:?} names no commit to follow",
                    component.version()
                ))),
            }
        }
        (Deployed::Source { repository, commit }, follow) => {
            let (repo, branch) = match follow {
                Some(f) => (Some(f.repository.clone()), f.branch.clone()),
                None => (GitHubRepo::parse(repository), "main".to_owned()),
            };
            match repo {
                Some(repo) => check_commit(ctx, &repo, &branch, commit).await,
                None => Err(LookupError::permanent(format!(
                    "{repository} is not a GitHub repository"
                ))),
            }
        }
        (
            Deployed::Image {
                name, tag, digest, ..
            },
            None,
        ) => check_image(ctx, name, tag, digest.as_deref(), rule).await,
        (
            Deployed::Package {
                datasource,
                name,
                version,
            },
            None,
        ) => check_package(ctx, datasource, name, version, rule).await,
    };
    let (mut offers, pending, source) = match result {
        Ok(checked) => checked,
        Err(error) => return Outcome::Failed(error),
    };
    let advisories = match &ctx.advisories {
        None => AdvisoryOutcome::NotAsked,
        Some(advisories) => {
            let query = AdvisoryQuery {
                component,
                rule,
                offers: &offers,
                source: source.as_deref(),
            };
            match advisories.check(query).await {
                Ok(Advised::NotAsked) => AdvisoryOutcome::NotAsked,
                Ok(Advised::Checked {
                    repository,
                    fetched_at,
                    security,
                    possible,
                    uncompared,
                }) => {
                    offers.extend(security.into_iter().filter(|o| o.slot == Slot::Security));
                    AdvisoryOutcome::Checked(AdvisoryState {
                        repository: Some(repository),
                        read_at: Some(fetched_at),
                        possible,
                        uncompared,
                        failure: None,
                        failing_since: None,
                    })
                }
                Err(error) => {
                    tracing::info!(component = %component.id, "advisories not read: {error}");
                    AdvisoryOutcome::Failed(error.to_string())
                }
            }
        }
    };
    Outcome::Checked {
        offers,
        pending,
        source,
        advisories,
    }
}

type Checked = Result<(Vec<Offer>, Vec<Pending>, Option<String>), LookupError>;

async fn check_image(
    ctx: &Ctx,
    name: &str,
    tag: &str,
    pinned: Option<&str>,
    rule: &Effective,
) -> Checked {
    let lookup = rule.lookup_name.as_deref().unwrap_or(name);
    let image = ImageName::parse(lookup).map_err(LookupError::permanent)?;
    let tags = ctx.registry.tags(&image).await?;
    let proposal = propose(&rule.policy, tag, tags.iter().map(String::as_str), None)
        .map_err(|e| LookupError::permanent(e.to_string()))?;
    let mut offers = Vec::new();
    let mut pending = Vec::new();
    let slots = [
        (Slot::Update, &proposal.update),
        (Slot::NextSeries, &proposal.next_series),
        (Slot::Upgrade, &proposal.upgrade),
    ];
    for (slot, candidate) in slots {
        let Some(candidate) = candidate else { continue };
        let head = ctx.registry.head(&image, &candidate.tag).await?;
        match ctx
            .registry
            .platform_image(&image, &head.digest, &ctx.platform)
            .await?
        {
            Some(_) => offers.push(Offer {
                slot,
                change: candidate.change,
                target: candidate.tag.clone(),
                digest: Some(head.digest),
                detail: Detail::default(),
            }),
            None => pending.push(Pending {
                target: candidate.tag.clone(),
                reason: format!("no {} image yet", ctx.platform),
            }),
        }
    }
    if proposal.update.is_none() {
        if let Some(pinned) = pinned {
            match rebuild(ctx, &image, tag, pinned).await? {
                Rebuild::None => {}
                Rebuild::Offer(offer) => offers.insert(0, *offer),
                Rebuild::Pending(p) => pending.push(p),
            }
        }
    }
    // advisories need the source unless a rule names theirs
    let for_advisories = ctx.advisories.is_some() && rule.advisories.is_none();
    let source = match &rule.source_repository {
        Some(source) => Some(source.clone()),
        // the installed image's label: two manifest GETs once per pin (kept by digest), so
        // only when needed
        None if !offers.is_empty() || for_advisories => {
            installed_source(ctx, &image, tag, pinned).await
        }
        None => None,
    };
    // release notes only for something offered (the label may be read for advisories)
    if let Some(source) = source.as_ref().filter(|_| !offers.is_empty()) {
        if let Some(datasource) = Datasource::for_repository(source) {
            match ctx.sources.releases(&datasource).await {
                Ok(releases) => {
                    decorate(&mut offers, &releases);
                    security_notes(ctx, &mut offers, &releases, rule).await;
                }
                Err(e) => tracing::debug!(%source, "no release notes: {e}"),
            }
        }
    }
    Ok((offers, pending, source))
}

enum Rebuild {
    None,
    Offer(Box<Offer>),
    Pending(Pending),
}

/// Whether the installed tag now points at another image for the platform. A changed index
/// whose image for the platform is the same (new attestations, another architecture) is no
/// rebuild.
async fn rebuild(
    ctx: &Ctx,
    image: &ImageName,
    tag: &str,
    pinned: &str,
) -> Result<Rebuild, LookupError> {
    let head = ctx.registry.head(image, tag).await?;
    if head.digest == pinned {
        return Ok(Rebuild::None);
    }
    let installed = match &*ctx.registry.manifest(image, pinned).await? {
        index @ Manifest::Index(_) => index.child_for(&ctx.platform),
        Manifest::Image(_) => Some(pinned.to_owned()),
    };
    let now = ctx
        .registry
        .platform_image(image, &head.digest, &ctx.platform)
        .await?;
    Ok(match (installed, now) {
        (_, None) => Rebuild::Pending(Pending {
            target: tag.to_owned(),
            reason: format!(
                "the new image under this tag has no {} build yet",
                ctx.platform
            ),
        }),
        (Some(installed), Some(now)) if installed == now => Rebuild::None,
        (_, Some(_)) => Rebuild::Offer(Box::new(Offer {
            slot: Slot::Rebuild,
            change: Change::Rebuild,
            target: tag.to_owned(),
            digest: Some(head.digest),
            detail: Detail::default(),
        })),
    })
}

/// `org.opencontainers.image.source` of the installed image (of what the tag points at now,
/// without a pinned digest). None when it cannot be read: release notes are a nicety.
async fn installed_source(
    ctx: &Ctx,
    image: &ImageName,
    tag: &str,
    pinned: Option<&str>,
) -> Option<String> {
    let digest = match pinned {
        Some(d) => d.to_owned(),
        None => ctx.registry.head(image, tag).await.ok()?.digest,
    };
    let result = async {
        let child = ctx
            .registry
            .platform_image(image, &digest, &ctx.platform)
            .await?;
        match child {
            Some(child) => Ok(ctx.registry.image_info(image, &child).await?.source),
            None => Ok(None),
        }
    }
    .await;
    match result {
        Ok(source) => source.map(|s| s.trim_end_matches(".git").to_owned()),
        Err::<_, LookupError>(e) => {
            tracing::debug!(%image, "no source label: {e}");
            None
        }
    }
}

fn decorate(offers: &mut [Offer], releases: &Releases) {
    for offer in offers.iter_mut().filter(|o| o.slot != Slot::Rebuild) {
        if let Some(release) = releases.find(&offer.target) {
            offer.detail.notes = release.url.clone();
            offer.detail.published = release.published.clone();
        }
    }
}

/// Mark the updates whose release notes match the rule's `security_notes`: the notes in
/// the release, or the file it links to on its own host (Forgejo's). Notes that cannot be
/// read mark nothing.
async fn security_notes(ctx: &Ctx, offers: &mut [Offer], releases: &Releases, rule: &Effective) {
    let Some(pattern) = &rule.security_notes else {
        return;
    };
    for offer in offers.iter_mut().filter(|o| o.slot != Slot::Rebuild) {
        let Some(release) = releases.find(&offer.target) else {
            continue;
        };
        let Some(body) = &release.body else { continue };
        if pattern.is_match(body) {
            offer.detail.security_fixes = true;
            continue;
        }
        let Some(url) = &release.url else { continue };
        if let Some(notes) = ctx.sources.linked_notes(url, body).await {
            offer.detail.security_fixes = pattern.is_match(&notes);
        }
    }
}

async fn check_package(
    ctx: &Ctx,
    datasource: &str,
    name: &str,
    version: &str,
    rule: &Effective,
) -> Checked {
    let source = Datasource::for_package(datasource, name).map_err(LookupError::permanent)?;
    let releases = ctx.sources.releases(&source).await?;
    let proposal = propose(
        &rule.policy,
        version,
        releases.releases.iter().map(|r| r.version.as_str()),
        releases.latest.as_deref(),
    )
    .map_err(|e| LookupError::permanent(e.to_string()))?;
    let slots = [
        (Slot::Update, &proposal.update),
        (Slot::NextSeries, &proposal.next_series),
        (Slot::Upgrade, &proposal.upgrade),
    ];
    let mut offers: Vec<Offer> = slots
        .into_iter()
        .filter_map(|(slot, c)| {
            c.as_ref().map(|c| Offer {
                slot,
                change: c.change,
                target: c.tag.clone(),
                digest: None,
                detail: Detail::default(),
            })
        })
        .collect();
    decorate(&mut offers, &releases);
    let repository = match &source {
        Datasource::GitHubTags(repo) | Datasource::GitHubReleases(repo) => Some(repo.url()),
        _ => rule.source_repository.clone(),
    };
    Ok((offers, Vec::new(), repository))
}

/// An observed component against its entry's source of the newest version.
async fn check_observed(
    ctx: &Ctx,
    entry: &Entry,
    component: &Component,
    installed: &str,
    rule: &Effective,
) -> Checked {
    match &entry.latest {
        Latest::None => Ok((Vec::new(), Vec::new(), None)),
        Latest::Flag(query) => {
            let flagged =
                observed::flag(ctx.prometheus.as_deref(), query, entry, component).await?;
            // the target is the version the device was flagged at: an ignored flag
            // (`!updates ignore`, which ignores the open targets) then holds only until the
            // device reports another version (U4a review, 2026-12-05: it held for every later
            // firmware before)
            let offers = flagged
                .then(|| Offer {
                    slot: Slot::Update,
                    change: Change::Flag,
                    target: installed.to_owned(),
                    digest: None,
                    detail: Detail::default(),
                })
                .into_iter()
                .collect();
            Ok((offers, Vec::new(), None))
        }
        Latest::GitHubTags(repo) => {
            let releases = ctx
                .sources
                .releases(&Datasource::GitHubTags(repo.clone()))
                .await?;
            let scheme = &rule.policy.scheme;
            let own = scheme.parse(installed);
            // a hotfix counter (`_2`) is compared only when both sides have one: 26.7.10_1 is
            // no update for 26.7.10 (contract 3)
            let tags = releases
                .releases
                .iter()
                .map(|r| r.version.as_str())
                .filter(|tag| match (&own, scheme.parse(tag)) {
                    (Some(own), Some(tag)) => {
                        !(own.release.len() <= 3
                            && tag.release.len() > 3
                            && tag.release.get(..3) == own.release.get(..3))
                    }
                    _ => true,
                });
            let proposal = propose(&rule.policy, installed, tags, None)
                .map_err(|e| LookupError::permanent(e.to_string()))?;
            let mut offers = offers_of(&proposal);
            decorate(&mut offers, &releases);
            Ok((offers, Vec::new(), Some(repo.url())))
        }
        Latest::UnraidReleases => {
            let release = observed::unraid_release(&ctx.http, installed).await?;
            let scheme = &rule.policy.scheme;
            let (Some(own), Some(newest)) =
                (scheme.parse(installed), scheme.parse(&release.version))
            else {
                return Err(LookupError::permanent(format!(
                    "the release endpoint names {:?} for {installed:?}: not comparable under {}",
                    release.version,
                    scheme.describe()
                )));
            };
            let order = scheme.compare(&newest, &own);
            if !release.newer {
                // nothing newer on the stable branch: only when the versions agree
                return if order.is_le() {
                    Ok((Vec::new(), Vec::new(), None))
                } else {
                    Err(LookupError::permanent(format!(
                        "the release endpoint names {} but calls it not newer than {installed}",
                        release.version
                    )))
                };
            }
            if order.is_le() {
                return Err(LookupError::permanent(format!(
                    "the release endpoint calls {} newer than {installed}, but it is not",
                    release.version
                )));
            }
            let proposal = propose(&rule.policy, installed, [release.version.as_str()], None)
                .map_err(|e| LookupError::permanent(e.to_string()))?;
            let mut offers = offers_of(&proposal);
            if offers.is_empty() {
                return Err(LookupError::permanent(format!(
                    "the release endpoint offers {}, which the rules (versioning, allowed \
                     versions) do not",
                    release.version
                )));
            }
            for offer in &mut offers {
                offer.detail.notes = release.notes.clone();
            }
            Ok((offers, Vec::new(), None))
        }
    }
}

/// A proposal's candidates as offers without a digest.
fn offers_of(proposal: &crate::versions::Proposal) -> Vec<Offer> {
    [
        (Slot::Update, &proposal.update),
        (Slot::NextSeries, &proposal.next_series),
        (Slot::Upgrade, &proposal.upgrade),
    ]
    .into_iter()
    .filter_map(|(slot, c)| {
        c.as_ref().map(|c| Offer {
            slot,
            change: c.change,
            target: c.tag.clone(),
            digest: None,
            detail: Detail::default(),
        })
    })
    .collect()
}

async fn check_commit(ctx: &Ctx, repo: &GitHubRepo, branch: &str, installed: &str) -> Checked {
    let installed = installed.to_ascii_lowercase();
    let head = ctx.sources.branch_head(repo, branch).await?;
    if head.starts_with(&installed) {
        return Ok((Vec::new(), Vec::new(), Some(repo.url())));
    }
    let comparison = ctx.sources.compare(repo, &installed, &head).await?;
    let offers = match comparison.status.as_str() {
        "identical" | "behind" => Vec::new(),
        "ahead" | "diverged" => vec![Offer {
            slot: Slot::Commits,
            change: Change::Commits,
            target: branch.to_owned(),
            digest: None,
            detail: Detail {
                notes: Some(format!("{}/compare/{installed}...{head}", repo.url())),
                head: Some(head),
                commits: Some(comparison.ahead_by),
                diverged: comparison.status == "diverged",
                ..Detail::default()
            },
        }],
        other => {
            return Err(LookupError::outage(
                "api.github.com",
                format!("an unknown comparison status {other:?}"),
            ))
        }
    };
    Ok((offers, Vec::new(), Some(repo.url())))
}

/// The commit a component is built from: a source's commit, or the hex at the end of an
/// image tag (`sha-0123456789ab`, `gpu-0123456789ab`).
fn installed_commit(component: &Component) -> Option<String> {
    let text = match &component.what {
        Deployed::Source { commit, .. } => return Some(commit.to_ascii_lowercase()),
        Deployed::Image { tag, .. } => tag.as_str(),
        Deployed::Package { version, .. } => version.as_str(),
        Deployed::Observed { .. } => return None,
    };
    let hex = text.rsplit(['-', '_']).next()?;
    ((7..=40).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

// ── the report ───────────────────────────────────────────────────────────────────────────

/// What a round found, for people (the command line, later the bot) and for comparing with
/// Renovate (`--json`).
#[derive(Debug, Clone, Serialize)]
pub struct RoundReport {
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    /// Stopped before every component was checked.
    pub interrupted: bool,
    /// The software directory could not be listed: every stack is stale.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory_error: Option<String>,
    /// Stacks whose file is there but cannot be used: their last known state is checked.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stale_stacks: Vec<StackState>,
    /// Stacks without a file (not deployed): not checked, kept for
    /// [`ABSENT_KEPT`](crate::store::ABSENT_KEPT).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub absent_stacks: Vec<StackState>,
    /// The components of deployed stacks, stale ones included.
    pub components: Vec<ComponentReport>,
    /// Sources that could not be asked, with the components that waited for them.
    pub outages: Vec<OutageReport>,
    pub requests: Vec<HostRequests>,
}

/// What the store holds between rounds ([`Engine::snapshot`]).
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    /// The components of deployed stacks, stale ones included, as their last check left them.
    pub components: Vec<ComponentReport>,
    pub stacks: Vec<StackState>,
    pub sources: Vec<SourceState>,
    pub last_round: Option<RoundRow>,
    /// The last round over everything that was not cut short.
    pub last_complete: Option<RoundRow>,
    pub decisions: Vec<Decision>,
    /// Observed components missing from their query's last answer, and since when: kept,
    /// not checked, not counted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub away: Vec<(String, Timestamp)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutageReport {
    pub host: String,
    pub reason: String,
    pub components: usize,
}

/// One component after the round.
#[derive(Debug, Clone, Serialize)]
pub struct ComponentReport {
    pub id: String,
    pub stack: String,
    pub kind: &'static str,
    pub name: String,
    pub installed: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// The stack's file could not be read this time: what is shown is its last known state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale: Option<String>,
    pub status: Status,
    /// What this round's check offered.
    pub offers: Vec<Offer>,
    /// Candidates that are not installable yet.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<Pending>,
    /// The open findings after the round, with their first sighting.
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stateful: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// The last successful check (in a [`Snapshot`]; a round's report leaves it out).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<Timestamp>,
    /// Where its advisories come from, what only might concern it, and whether the last
    /// read failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisories: Option<AdvisoryState>,
}

/// A component's state after the round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Status {
    /// Checked: nothing newer.
    Current,
    /// Checked: see the offers.
    Behind,
    /// This component cannot be checked, and why.
    Unknown { reason: String },
    /// A source could not be asked; the findings stay as they were.
    Unavailable { host: String, reason: String },
    /// Not checked: a rule turns it off, or the round ended first.
    NotChecked { reason: String },
    /// Not checked on purpose: there is no source for the newest version, and why.
    NoSource { reason: String },
}

impl ComponentReport {
    /// As the store has it: the state of the last check, the open findings (no offers).
    fn stored(
        known: &crate::store::Known,
        rule: &Effective,
        check: CheckState,
        findings: Vec<Finding>,
        no_source: Option<String>,
    ) -> Self {
        let outcome = if !rule.enabled {
            Some(Outcome::NotChecked("disabled by a rule".into()))
        } else if check.failing_since.is_some() {
            let reason = check.failure.clone().unwrap_or_default();
            Some(Outcome::Failed(match (&check.failure_host, check.outage) {
                (Some(host), true) => LookupError::Outage {
                    host: host.clone(),
                    reason,
                },
                _ => LookupError::Permanent(reason),
            }))
        } else if let Some(reason) = no_source {
            Some(Outcome::NoSource(reason))
        } else if check.last_success.is_some() {
            Some(Outcome::Checked {
                offers: Vec::new(),
                pending: check.pending.clone(),
                source: check.source.clone(),
                advisories: AdvisoryOutcome::NotAsked,
            })
        } else {
            Some(Outcome::NotChecked("not checked yet".into()))
        };
        let mut report = ComponentReport::new(known, rule, outcome.as_ref(), findings);
        if report.status == Status::Current && !report.findings.is_empty() {
            report.status = Status::Behind;
        }
        if report.source.is_none() {
            report.source = check.source;
        }
        report.checked_at = check.last_success;
        report.advisories = check.advisories;
        report
    }

    fn new(
        known: &crate::store::Known,
        rule: &Effective,
        outcome: Option<&Outcome>,
        findings: Vec<Finding>,
    ) -> Self {
        let component = &known.component;
        let (status, offers, pending, source) = match outcome {
            Some(Outcome::Checked {
                offers,
                pending,
                source,
                ..
            }) => (
                if offers.is_empty() {
                    Status::Current
                } else {
                    Status::Behind
                },
                offers.clone(),
                pending.clone(),
                source.clone(),
            ),
            Some(Outcome::Failed(LookupError::Permanent(reason))) => (
                Status::Unknown {
                    reason: reason.clone(),
                },
                Vec::new(),
                Vec::new(),
                rule.source_repository.clone(),
            ),
            Some(Outcome::Failed(LookupError::Outage { host, reason })) => (
                Status::Unavailable {
                    host: host.clone(),
                    reason: reason.clone(),
                },
                Vec::new(),
                Vec::new(),
                rule.source_repository.clone(),
            ),
            Some(Outcome::NotChecked(reason)) => (
                Status::NotChecked {
                    reason: reason.clone(),
                },
                Vec::new(),
                Vec::new(),
                rule.source_repository.clone(),
            ),
            Some(Outcome::NoSource(reason)) => (
                Status::NoSource {
                    reason: reason.clone(),
                },
                Vec::new(),
                Vec::new(),
                None,
            ),
            None => (
                Status::NotChecked {
                    reason: "the round ended first".into(),
                },
                Vec::new(),
                Vec::new(),
                rule.source_repository.clone(),
            ),
        };
        let digest = match &component.what {
            Deployed::Image { digest, .. } => digest.clone(),
            _ => None,
        };
        ComponentReport {
            id: component.id.clone(),
            stack: component.stack.clone(),
            kind: component.kind(),
            name: component.name().to_owned(),
            installed: component.version().to_owned(),
            digest,
            stale: known
                .stale
                .as_ref()
                .map(|(since, why)| format!("{why} (since {})", crate::clock::rfc3339(*since))),
            status,
            offers,
            pending,
            findings,
            source,
            stateful: rule.stateful,
            group: rule.group.clone(),
            notes: rule.notes.clone(),
            checked_at: None,
            advisories: None,
        }
    }
}

/// Requests of one round to one host.
#[derive(Debug, Clone, Serialize)]
pub struct HostRequests {
    pub host: String,
    pub total: u32,
    /// By method and label: `GET manifest`, `HEAD manifest`, `GET tags`, …
    pub by_kind: BTreeMap<String, u32>,
    /// Requests the host counts against an anonymous limit (Docker Hub: manifest GETs).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counted: Option<u32>,
}

fn requests_between(before: &Counts, after: &Counts) -> Vec<HostRequests> {
    let mut hosts: BTreeMap<String, HostRequests> = BTreeMap::new();
    for ((host, method, label), n) in after {
        let n = n - before
            .get(&(host.clone(), *method, label))
            .copied()
            .unwrap_or(0);
        if n == 0 {
            continue;
        }
        let entry = hosts.entry(host.clone()).or_insert_with(|| HostRequests {
            host: host.clone(),
            total: 0,
            by_kind: BTreeMap::new(),
            counted: (host == DOCKER_HUB).then_some(0),
        });
        entry.total += n;
        *entry
            .by_kind
            .entry(format!("{} {label}", method.as_str()))
            .or_default() += n;
        if host == DOCKER_HUB && *method == Method::Get && *label == "manifest" {
            *entry.counted.get_or_insert(0) += n;
        }
    }
    hosts.into_values().collect()
}
