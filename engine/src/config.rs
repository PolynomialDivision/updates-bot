//! The engine's configuration: the version rules (contract 2, rendered by house-infra from
//! `renovate.json` and `update_all.py`), the platform and optional credentials.
//!
//! Rules apply in order, a later one overriding an earlier one field by field, as Renovate's
//! `packageRules` do. `versioning` and `allowed_versions` are Renovate's strings verbatim; a
//! form this engine does not understand is refused by [`Rules::compile`] (and so by
//! `--check-config`), never ignored.

use std::fmt;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::versions::{AllowedVersions, Policy, Scheme, Series};

/// A value that never appears in a log, an error or a debug print.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The engine's part of the bot's configuration file.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EngineConfig {
    #[serde(default)]
    pub check: CheckConfig,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// Logins for registries that refuse anonymous reads, or to raise their limits.
    #[serde(default)]
    pub registries: Vec<RegistryLogin>,
    /// The Prometheus proxy observed components are read from (contract 3).
    pub prometheus: Option<crate::observed::PrometheusConfig>,
    /// Devices and operating systems (contract 3).
    #[serde(default)]
    pub observed: Vec<crate::observed::ObservedConfig>,
    /// Security advisories (U4b).
    #[serde(default)]
    pub advisories: AdvisorySettings,
}

/// `[advisories]`: the published security advisories of each component's source repository
/// on GitHub.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdvisorySettings {
    /// Read advisories at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How often one repository's list is read again (`1d`): anonymous GitHub allows 60
    /// requests an hour, and a "not modified" counts too.
    #[serde(default = "default_every", deserialize_with = "hours_or_days")]
    pub every: i64,
    /// A confirmed advisory whose fix can be installed is said at once from this severity
    /// on (`low`, `moderate`, `high`, `critical`); below it, in the weekly report.
    #[serde(default = "default_urgent_from")]
    pub urgent_from: crate::store::Severity,
    /// GitHub requests left in the hour that advisories never use: release notes and
    /// followed branches come first.
    #[serde(default = "default_reserve")]
    pub reserve: i64,
}

impl Default for AdvisorySettings {
    fn default() -> Self {
        AdvisorySettings {
            enabled: true,
            every: default_every(),
            urgent_from: default_urgent_from(),
            reserve: default_reserve(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_every() -> i64 {
    86_400
}

fn default_urgent_from() -> crate::store::Severity {
    crate::store::Severity::High
}

fn default_reserve() -> i64 {
    20
}

/// `12h`, `1d`, `7d`: whole hours or days.
fn hours_or_days<'de, D: serde::Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let text = String::deserialize(d)?;
    let seconds = text
        .strip_suffix('h')
        .map(|n| (n, 3600))
        .or_else(|| text.strip_suffix('d').map(|n| (n, 86_400)))
        .and_then(|(n, unit)| n.parse::<i64>().ok().map(|n| n * unit))
        .filter(|s| (3600..=30 * 86_400).contains(s));
    seconds.ok_or_else(|| {
        serde::de::Error::custom(format!(
            "every {text:?}: expected whole hours or days from 1h to 30d (\"1d\")"
        ))
    })
}

/// `[check]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckConfig {
    /// The platform the server runs images for: `os/architecture`.
    #[serde(default = "default_platform")]
    pub platform: String,
    /// Components checked at once.
    #[serde(default = "default_parallel")]
    pub parallel: usize,
    /// A GitHub token (no scopes needed): 5,000 requests an hour instead of 60, and answers
    /// "not modified" that do not count. Optional.
    pub github_token: Option<Secret>,
}

impl Default for CheckConfig {
    fn default() -> Self {
        CheckConfig {
            platform: default_platform(),
            parallel: default_parallel(),
            github_token: None,
        }
    }
}

fn default_platform() -> String {
    "linux/amd64".to_owned()
}

fn default_parallel() -> usize {
    6
}

/// `[[registries]]`: a login for one registry host (`ghcr.io`, `docker.io`, …).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryLogin {
    pub host: String,
    pub username: String,
    pub password: Secret,
}

/// `[[rules]]`, as written.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    /// Names (as the pin writes them), globs (`lscr.io/linuxserver/**`) or `/regex/`.
    #[serde(rename = "match")]
    pub patterns: Vec<String>,
    /// Renovate's versioning: `docker` (the default) or `regex:…`.
    pub versioning: Option<String>,
    /// Renovate's allowedVersions in the `/regex/` form.
    pub allowed_versions: Option<String>,
    /// Where the registry is asked instead (`ghcr.io/linuxserver/{path}`).
    pub lookup_name: Option<String>,
    /// `major` (the default) or `minor`: what a release series is.
    pub series: Option<SeriesName>,
    /// Series are not skipped: the next one is offered besides the newest.
    pub stepwise: Option<bool>,
    /// Migrates data on start (shown, not used by the engine).
    pub stateful: Option<bool>,
    /// Components that move together (shown, not used by the engine).
    pub group: Option<String>,
    /// `false`: not checked, listed as such.
    pub enabled: Option<bool>,
    /// `commit`: compare the deployed commit with a branch of `repository` instead of tags.
    pub follow: Option<FollowKind>,
    /// The GitHub repository `follow = "commit"` reads (`https://github.com/<owner>/{path}`).
    pub repository: Option<String>,
    /// The branch `follow = "commit"` compares with (default `main`).
    pub branch: Option<String>,
    /// Where release notes live when the image names no source.
    pub source_repository: Option<String>,
    /// One sentence for the report.
    pub notes: Option<String>,
    /// Where the security advisories are read instead of the source repository
    /// (`<owner>/<name>` on GitHub), or `none`: not at all.
    pub advisories: Option<String>,
    /// The packages of the advisories that mean this component (`Server`,
    /// `nextcloud:Server` with the ecosystem): for a repository of many products. Without
    /// it, a package named like the repository, or none, is the component.
    pub advisory_package: Option<OneOrMore>,
    /// A regex over a release's notes: a match marks its update "security fixes".
    pub security_notes: Option<String>,
}

/// A string or a list of them.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum OneOrMore {
    One(String),
    More(Vec<String>),
}

impl OneOrMore {
    pub fn items(&self) -> Vec<String> {
        match self {
            OneOrMore::One(one) => vec![one.clone()],
            OneOrMore::More(more) => more.clone(),
        }
    }
}

/// Where a component's advisories come from, as the rules say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisorySource {
    /// Not at all (`advisories = "none"`).
    Off,
    Repository(GitHubRepo),
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SeriesName {
    Major,
    Minor,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FollowKind {
    Commit,
}

/// A refused configuration: which rule, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// A repository on GitHub.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct GitHubRepo {
    pub owner: String,
    pub name: String,
}

impl GitHubRepo {
    /// `https://github.com/<owner>/<name>[.git][/]`
    pub fn parse(url: &str) -> Option<GitHubRepo> {
        let rest = url.strip_prefix("https://github.com/")?;
        let rest = rest.trim_end_matches('/');
        let rest = rest.strip_suffix(".git").unwrap_or(rest);
        let (owner, name) = rest.split_once('/')?;
        let valid = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        (valid(owner) && valid(name)).then(|| GitHubRepo {
            owner: owner.to_owned(),
            name: name.to_owned(),
        })
    }

    pub fn url(&self) -> String {
        format!("https://github.com/{}/{}", self.owner, self.name)
    }
}

/// What a component follows when `follow = "commit"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowCommit {
    pub repository: GitHubRepo,
    pub branch: String,
}

/// The rules that apply to one component, merged.
#[derive(Debug, Clone)]
pub struct Effective {
    pub policy: Policy,
    /// The name the registry is asked under, when it is not the component's.
    pub lookup_name: Option<String>,
    pub enabled: bool,
    pub follow: Option<FollowCommit>,
    pub stateful: bool,
    pub group: Option<String>,
    pub source_repository: Option<String>,
    pub notes: Option<String>,
    /// `advisories`: none means the source repository's, for a component that is no device.
    pub advisories: Option<AdvisorySource>,
    /// `advisory_package`, as written (empty: the repository's own package).
    pub advisory_packages: Vec<String>,
    pub security_notes: Option<Regex>,
}

/// The compiled rules.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    rules: Vec<Compiled>,
}

#[derive(Debug, Clone)]
struct Compiled {
    patterns: Vec<Pattern>,
    spec: RuleConfig,
    scheme: Option<Scheme>,
    allowed: Option<AllowedVersions>,
    security_notes: Option<Regex>,
}

#[derive(Debug, Clone)]
enum Pattern {
    Exact(String),
    /// A glob as a regex, and the literal prefix before a trailing `/**` (for `{path}`).
    Glob(Regex, Option<String>),
    Regex(Regex),
}

impl Pattern {
    fn parse(text: &str) -> Result<Pattern, String> {
        if text.is_empty() {
            return Err("an empty pattern".into());
        }
        if text.starts_with('!') {
            return Err(format!("{text:?}: negated patterns are not supported"));
        }
        if let Some(rest) = text.strip_prefix('/') {
            let (body, flags) = rest
                .rsplit_once('/')
                .ok_or_else(|| format!("{text:?}: a /regex/ without its closing slash"))?;
            if !flags.chars().all(|f| f == 'i') {
                return Err(format!("{text:?}: only the flag i is supported"));
            }
            let regex = regex::RegexBuilder::new(body)
                .case_insensitive(true)
                .build()
                .map_err(|e| format!("{text:?}: not a usable regex: {e}"))?;
            return Ok(Pattern::Regex(regex));
        }
        if !text.contains(['*', '?']) {
            return Ok(Pattern::Exact(text.to_ascii_lowercase()));
        }
        let mut regex = String::from("(?i)^");
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '*' if chars.peek() == Some(&'*') => {
                    chars.next();
                    regex.push_str(".*");
                }
                '*' => regex.push_str("[^/]*"),
                '?' => regex.push_str("[^/]"),
                c => regex.push_str(&regex::escape(&c.to_string())),
            }
        }
        regex.push('$');
        let prefix = text
            .strip_suffix("/**")
            .filter(|p| !p.contains(['*', '?']))
            .map(str::to_ascii_lowercase);
        Ok(Pattern::Glob(
            Regex::new(&regex).map_err(|e| format!("{text:?}: {e}"))?,
            prefix,
        ))
    }

    fn matches(&self, name: &str) -> bool {
        match self {
            Pattern::Exact(exact) => name.eq_ignore_ascii_case(exact),
            Pattern::Glob(regex, _) | Pattern::Regex(regex) => regex.is_match(name),
        }
    }

    /// What `{path}` stands for in a name this pattern matched.
    fn path<'a>(&self, name: &'a str) -> Option<&'a str> {
        match self {
            Pattern::Glob(_, Some(prefix)) => name.get(prefix.len() + 1..),
            _ => None,
        }
    }
}

impl Rules {
    /// Compile and check every rule; every problem is reported, not only the first.
    pub fn compile(rules: &[RuleConfig]) -> Result<Rules, Vec<ConfigError>> {
        let mut errors = Vec::new();
        let mut compiled = Vec::new();
        for (index, spec) in rules.iter().enumerate() {
            let label = format!(
                "rule {} (match {})",
                index + 1,
                spec.patterns
                    .iter()
                    .map(|p| format!("{p:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let mut fail = |why: String| errors.push(ConfigError(format!("{label}: {why}")));
            if spec.patterns.is_empty() {
                fail("match is empty".into());
            }
            let mut patterns = Vec::new();
            for text in &spec.patterns {
                match Pattern::parse(text) {
                    Ok(p) => patterns.push(p),
                    Err(why) => fail(why),
                }
            }
            let scheme = match spec
                .versioning
                .as_deref()
                .map(|v| Scheme::from_config(Some(v)))
            {
                Some(Ok(s)) => Some(s),
                Some(Err(e)) => {
                    fail(e.0);
                    None
                }
                None => None,
            };
            let allowed = match spec
                .allowed_versions
                .as_deref()
                .map(AllowedVersions::from_config)
            {
                Some(Ok(a)) => Some(a),
                Some(Err(e)) => {
                    fail(e.0);
                    None
                }
                None => None,
            };
            for (field, value) in [
                ("lookup_name", &spec.lookup_name),
                ("repository", &spec.repository),
                ("source_repository", &spec.source_repository),
            ] {
                let Some(value) = value else { continue };
                if let Err(why) = check_template(value, &patterns) {
                    fail(format!("{field} {value:?}: {why}"));
                }
            }
            match (spec.follow, &spec.repository) {
                (Some(FollowKind::Commit), None) => {
                    fail("follow = \"commit\" needs a repository".into())
                }
                (_, Some(repository))
                    if GitHubRepo::parse(
                        &repository.replace("{path}", "x").replace("{name}", "x"),
                    )
                    .is_none() =>
                {
                    fail(format!(
                        "repository {repository:?}: only https://github.com/<owner>/<name> is supported"
                    ))
                }
                _ => {}
            }
            if spec.branch.is_some() && spec.follow.is_none() {
                fail("branch only goes with follow = \"commit\"".into());
            }
            if let Some(source) = &spec.source_repository {
                let shape = source
                    .strip_prefix("https://")
                    .map(|rest| rest.split('/').count());
                if shape != Some(3) {
                    fail(format!(
                        "source_repository {source:?}: expected https://<host>/<owner>/<name>"
                    ));
                }
            }
            if let Some(advisories) = &spec.advisories {
                if advisories != "none"
                    && GitHubRepo::parse(&format!("https://github.com/{advisories}")).is_none()
                {
                    fail(format!(
                        "advisories {advisories:?}: expected <owner>/<name> on GitHub, or none"
                    ));
                }
            }
            if let Some(packages) = &spec.advisory_package {
                let items = packages.items();
                if items.is_empty() {
                    fail("advisory_package is empty".into());
                }
                for item in items {
                    if item.trim().is_empty() || item.len() > 200 {
                        fail(format!("advisory_package {item:?}: a package name"));
                    }
                }
            }
            let security_notes = match spec.security_notes.as_deref().map(|p| {
                regex::RegexBuilder::new(p)
                    .multi_line(true)
                    .size_limit(1 << 20)
                    .build()
            }) {
                Some(Ok(regex)) => Some(regex),
                Some(Err(e)) => {
                    fail(format!("security_notes: {e}"));
                    None
                }
                None => None,
            };
            compiled.push(Compiled {
                patterns,
                spec: spec.clone(),
                scheme,
                allowed,
                security_notes,
            });
        }
        if errors.is_empty() {
            Ok(Rules { rules: compiled })
        } else {
            Err(errors)
        }
    }

    /// The merged rules for a component named `name` (an image or package name as the pin
    /// writes it, or a source's repository URL).
    pub fn resolve(&self, name: &str) -> Effective {
        let mut policy = Policy::default();
        let mut effective = Effective {
            policy: Policy::default(),
            lookup_name: None,
            enabled: true,
            follow: None,
            stateful: false,
            group: None,
            source_repository: None,
            notes: None,
            advisories: None,
            advisory_packages: Vec::new(),
            security_notes: None,
        };
        let mut follow = None;
        let mut repository = None;
        let mut branch = None;
        for rule in &self.rules {
            let Some(pattern) = rule.patterns.iter().find(|p| p.matches(name)) else {
                continue;
            };
            let fill = |template: &str| {
                let mut out = template.replace("{name}", name);
                if let Some(path) = pattern.path(name) {
                    out = out.replace("{path}", path);
                }
                out
            };
            let spec = &rule.spec;
            if let Some(scheme) = &rule.scheme {
                policy.scheme = scheme.clone();
            }
            if let Some(allowed) = &rule.allowed {
                policy.allowed = Some(allowed.clone());
            }
            if let Some(series) = spec.series {
                policy.series = match series {
                    SeriesName::Major => Series::Major,
                    SeriesName::Minor => Series::Minor,
                };
            }
            if let Some(stepwise) = spec.stepwise {
                policy.stepwise = stepwise;
            }
            if let Some(lookup) = &spec.lookup_name {
                effective.lookup_name = Some(fill(lookup));
            }
            if let Some(enabled) = spec.enabled {
                effective.enabled = enabled;
            }
            if let Some(kind) = spec.follow {
                follow = Some(kind);
            }
            if let Some(repo) = &spec.repository {
                repository = Some(fill(repo));
            }
            if let Some(b) = &spec.branch {
                branch = Some(b.clone());
            }
            if let Some(stateful) = spec.stateful {
                effective.stateful = stateful;
            }
            if let Some(group) = &spec.group {
                effective.group = Some(group.clone());
            }
            if let Some(source) = &spec.source_repository {
                effective.source_repository = Some(fill(source));
            }
            if let Some(notes) = &spec.notes {
                effective.notes = Some(notes.clone());
            }
            if let Some(advisories) = &spec.advisories {
                effective.advisories = Some(if advisories == "none" {
                    AdvisorySource::Off
                } else {
                    match GitHubRepo::parse(&format!("https://github.com/{advisories}")) {
                        Some(repo) => AdvisorySource::Repository(repo),
                        None => AdvisorySource::Off,
                    }
                });
            }
            if let Some(packages) = &spec.advisory_package {
                effective.advisory_packages = packages.items();
            }
            if let Some(regex) = &rule.security_notes {
                effective.security_notes = Some(regex.clone());
            }
        }
        if follow == Some(FollowKind::Commit) {
            effective.follow =
                repository
                    .as_deref()
                    .and_then(GitHubRepo::parse)
                    .map(|repository| FollowCommit {
                        repository,
                        branch: branch.unwrap_or_else(|| "main".to_owned()),
                    });
        }
        effective.policy = policy;
        effective
    }
}

/// `{name}` anywhere; `{path}` only when every pattern of the rule ends in a literal `/**`.
fn check_template(value: &str, patterns: &[Pattern]) -> Result<(), String> {
    let mut rest = value;
    while let Some(start) = rest.find('{') {
        let end = rest[start..]
            .find('}')
            .ok_or_else(|| "an unclosed {".to_owned())?;
        let placeholder = &rest[start + 1..start + end];
        match placeholder {
            "name" => {}
            "path" => {
                if !patterns
                    .iter()
                    .all(|p| matches!(p, Pattern::Glob(_, Some(_))))
                {
                    return Err(
                        "{path} needs every pattern of the rule to end in a literal /**".into(),
                    );
                }
            }
            other => {
                return Err(format!(
                    "unknown placeholder {{{other}}} (known: name, path)"
                ))
            }
        }
        rest = &rest[start + end + 1..];
    }
    Ok(())
}

/// A rule error as the configuration has it: an observed entry by its id, a `[[rules]]`
/// by its own number.
fn renumber(error: &str, own: usize, observed: &[crate::observed::ObservedConfig]) -> String {
    let Some(rest) = error.strip_prefix("rule ") else {
        return error.to_owned();
    };
    let Some((number, tail)) = rest.split_once(' ') else {
        return error.to_owned();
    };
    let Ok(number) = number.parse::<usize>() else {
        return error.to_owned();
    };
    if number <= own {
        let id = observed.get(number - 1).map_or("", |o| o.id.as_str());
        let why = tail.split_once(": ").map_or(tail, |(_, why)| why);
        format!("observed {number} (id {id:?}): {why}")
    } else {
        format!("rule {} {tail}", number - own)
    }
}

/// Where and what, without the line itself: it may hold a token.
fn toml_error(text: &str, error: &toml::de::Error) -> ConfigError {
    let line = error
        .span()
        .map(|span| text[..span.start.min(text.len())].matches('\n').count() + 1);
    let message = error.message().trim();
    ConfigError(match line {
        Some(line) => format!("line {line}: {message}"),
        None => message.to_owned(),
    })
}

impl EngineConfig {
    /// Read the configuration and compile its rules.
    pub fn from_toml(text: &str) -> Result<(EngineConfig, Rules), Vec<ConfigError>> {
        let config: EngineConfig = toml::from_str(text).map_err(|e| vec![toml_error(text, &e)])?;
        config.compile()
    }

    /// Check the settings and compile the rules of a configuration read elsewhere (the bot's
    /// file, whose other sections are the bot's).
    pub fn compile(self) -> Result<(EngineConfig, Rules), Vec<ConfigError>> {
        let config = self;
        let mut errors = Vec::new();
        if config.check.platform.split('/').count() != 2
            || config.check.platform.split('/').any(str::is_empty)
        {
            errors.push(ConfigError(format!(
                "check.platform {:?}: expected os/architecture (linux/amd64)",
                config.check.platform
            )));
        }
        if config.advisories.urgent_from == crate::store::Severity::Unknown {
            errors.push(ConfigError(
                "advisories.urgent_from: low, moderate, high or critical".into(),
            ));
        }
        if config.advisories.reserve < 0 {
            errors.push(ConfigError("advisories.reserve: 0 or more".into()));
        }
        if config.check.parallel == 0 || config.check.parallel > 32 {
            errors.push(ConfigError(format!(
                "check.parallel {}: expected 1 to 32",
                config.check.parallel
            )));
        }
        // an observed entry's settings are a rule on its components, before the [[rules]]
        let mut all_rules =
            match crate::observed::compile(config.prometheus.as_ref(), &config.observed) {
                Ok((_, rules)) => rules,
                Err(mut more) => {
                    errors.append(&mut more);
                    Vec::new()
                }
            };
        let own = all_rules.len();
        all_rules.extend(config.rules.iter().cloned());
        let rules = match Rules::compile(&all_rules) {
            Ok(rules) => rules,
            // the entries' rules are numbered after the [[rules]] they come before
            Err(mut more) if own > 0 => {
                for error in &mut more {
                    error.0 = renumber(&error.0, own, &config.observed);
                }
                errors.append(&mut more);
                Rules::default()
            }
            Err(mut more) => {
                errors.append(&mut more);
                Rules::default()
            }
        };
        if errors.is_empty() {
            Ok((config, rules))
        } else {
            Err(errors)
        }
    }
}
