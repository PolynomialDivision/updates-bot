//! Observed components (contract 3): devices and operating systems that are in no software
//! directory. Their installed version comes from a named query at the Prometheus proxy
//! (`GET <url>/named/<name>`, answered like Prometheus' `/api/v1/query`), or is written into
//! the configuration (`installed`). What is newest comes from one of four places:
//!
//! - `unraid-releases`: Unraid's release endpoint (undocumented: anything unexpected is
//!   "unknown", never "current");
//! - `github-tags:<owner>/<repo>`: the repository's tags under the entry's versioning, a
//!   hotfix counter (the regex group `build`, `26.7.10_2`) compared only when both sides
//!   have one;
//! - `flag:<query>`: a named query whose value per device is 1 (an update is there, its
//!   version unknown) or 0;
//! - `none`: not checked, for the reason in `notes`.
//!
//! The components are `host/<id>`, or `host/<id>/<value of each>` with `each`. A query that
//! fails leaves its components as they were (the check fails, nothing ends); a component
//! missing from a successful answer is away, like a stack without its file, and forgotten
//! after [`ABSENT_KEPT`](crate::store::ABSENT_KEPT).

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use regex::Regex;
use serde::Deserialize;

use crate::{
    config::{ConfigError, GitHubRepo, RuleConfig, SeriesName},
    http::{host_of, Http, Request},
    inventory::{Component, Deployed},
    lookup::{LookupError, Memo},
    registry::fetch_error,
};

/// The part of every observed component's id before the first `/`.
pub const HOST: &str = "host";

/// A named query's answer larger than this is refused (a few dozen devices).
const MAX_QUERY: usize = 1024 * 1024;
/// Unraid's answer is a few hundred bytes.
const MAX_RELEASE: usize = 64 * 1024;
/// The most characters of an `each` value in a component's id.
const MAX_KEY: usize = 64;

/// `[prometheus]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrometheusConfig {
    /// The proxy; only `<url>/named/<name>` is asked.
    pub url: String,
}

/// `[[observed]]`, as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedConfig {
    /// `[a-z0-9_-]`: the component is `host/<id>`.
    pub id: String,
    /// The name people read; `{label}` is filled from the query's series.
    pub name: String,
    /// The named query that gives the installed version.
    pub query: Option<String>,
    /// The installed version, for what cannot be queried.
    pub installed: Option<String>,
    /// The label that tells devices apart: one component per value.
    pub each: Option<String>,
    /// The label that carries the version.
    #[serde(default = "default_version_label")]
    pub version_label: String,
    /// `unraid-releases`, `github-tags:<owner>/<repo>`, `flag:<query>` or `none`.
    pub latest: String,
    pub versioning: Option<String>,
    pub allowed_versions: Option<String>,
    pub series: Option<SeriesName>,
    pub stepwise: Option<bool>,
    pub notes: Option<String>,
}

fn default_version_label() -> String {
    "version".to_owned()
}

/// Where the newest version comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Latest {
    UnraidReleases,
    GitHubTags(GitHubRepo),
    Flag(String),
    None,
}

/// Where the installed version comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installed {
    Query(String),
    Fixed(String),
}

/// One `[[observed]]` entry, checked.
#[derive(Debug, Clone)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub installed: Installed,
    pub each: Option<String>,
    pub version_label: String,
    pub latest: Latest,
    pub notes: Option<String>,
}

impl Entry {
    /// Why a `latest = "none"` entry is not checked.
    pub fn no_source(&self) -> Option<String> {
        (self.latest == Latest::None).then(|| {
            self.notes
                .clone()
                .unwrap_or_else(|| "no source for the newest version".to_owned())
        })
    }
}

/// The checked entries, and the rules their settings become (contract 3: `versioning`,
/// `series`, `stepwise`, `notes` as in contract 2; `[[rules]]` after them may override).
pub fn compile(
    prometheus: Option<&PrometheusConfig>,
    observed: &[ObservedConfig],
) -> Result<(Vec<Entry>, Vec<RuleConfig>), Vec<ConfigError>> {
    let mut errors = Vec::new();
    let mut entries = Vec::new();
    let mut rules = Vec::new();
    if let Some(p) = prometheus {
        if !(p.url.starts_with("http://") || p.url.starts_with("https://")) {
            errors.push(ConfigError(format!(
                "prometheus.url {:?}: expected http:// or https://",
                p.url
            )));
        }
    }
    let id_shape = Regex::new("^[a-z0-9][a-z0-9_-]{0,31}$").expect("a valid regex");
    let mut seen = std::collections::HashSet::new();
    for (index, spec) in observed.iter().enumerate() {
        let label = format!("observed {} (id {:?})", index + 1, spec.id);
        let mut fail = |why: String| errors.push(ConfigError(format!("{label}: {why}")));
        if !id_shape.is_match(&spec.id) {
            fail(
                "id: expected 1 to 32 of a-z, 0-9, - and _, starting with a letter or digit".into(),
            );
        } else if !seen.insert(spec.id.clone()) {
            fail("the id is used twice".into());
        }
        if spec.name.trim().is_empty() {
            fail("name is empty".into());
        }
        let installed = match (&spec.query, &spec.installed) {
            (Some(query), None) => {
                if !is_query_name(query) {
                    fail(format!(
                        "query {query:?}: expected 1 to 64 of a-z, 0-9 and _"
                    ));
                }
                Some(Installed::Query(query.clone()))
            }
            (None, Some(version)) => {
                if version.trim().is_empty() || version.chars().any(char::is_control) {
                    fail(format!("installed {version:?}: not a version"));
                }
                Some(Installed::Fixed(version.trim().to_owned()))
            }
            _ => {
                fail("needs exactly one of query and installed".into());
                None
            }
        };
        let queried = matches!(installed, Some(Installed::Query(_)));
        match placeholders(&spec.name) {
            Ok(names) if !queried && !names.is_empty() => {
                fail("name: {label} needs a query to fill it".into())
            }
            Ok(_) => {}
            Err(why) => fail(format!("name {:?}: {why}", spec.name)),
        }
        if spec.each.is_some() && !queried {
            fail("each needs a query".into());
        }
        for (field, value) in [
            ("each", spec.each.as_deref()),
            ("version_label", Some(spec.version_label.as_str())),
        ] {
            if let Some(value) = value.filter(|v| !is_label_name(v)) {
                fail(format!("{field} {value:?}: not a label name"));
            }
        }
        let latest = match parse_latest(&spec.latest) {
            Ok(latest) => Some(latest),
            Err(why) => {
                fail(format!("latest {:?}: {why}", spec.latest));
                None
            }
        };
        let needs_prometheus = queried || matches!(latest, Some(Latest::Flag(_)));
        if needs_prometheus && prometheus.is_none() {
            fail("a query needs [prometheus]".into());
        }
        let (Some(installed), Some(latest)) = (installed, latest) else {
            continue;
        };
        let id = format!("{HOST}/{}", spec.id);
        rules.push(RuleConfig {
            patterns: vec![id.clone(), format!("{id}/**")],
            versioning: spec.versioning.clone(),
            allowed_versions: spec.allowed_versions.clone(),
            series: spec.series,
            stepwise: spec.stepwise,
            notes: spec.notes.clone(),
            ..RuleConfig::default()
        });
        entries.push(Entry {
            id: spec.id.clone(),
            name: spec.name.clone(),
            installed,
            each: spec.each.clone(),
            version_label: spec.version_label.clone(),
            latest,
            notes: spec.notes.clone(),
        });
    }
    if errors.is_empty() {
        Ok((entries, rules))
    } else {
        Err(errors)
    }
}

fn parse_latest(text: &str) -> Result<Latest, String> {
    match text {
        "unraid-releases" => return Ok(Latest::UnraidReleases),
        "none" => return Ok(Latest::None),
        _ => {}
    }
    if let Some(repo) = text.strip_prefix("github-tags:") {
        return GitHubRepo::parse(&format!("https://github.com/{repo}"))
            .filter(|r| repo == format!("{}/{}", r.owner, r.name))
            .map(Latest::GitHubTags)
            .ok_or_else(|| "expected github-tags:<owner>/<repo>".to_owned());
    }
    if let Some(query) = text.strip_prefix("flag:") {
        return if is_query_name(query) {
            Ok(Latest::Flag(query.to_owned()))
        } else {
            Err("expected flag:<query>, the query 1 to 64 of a-z, 0-9 and _".to_owned())
        };
    }
    Err("expected unraid-releases, github-tags:<owner>/<repo>, flag:<query> or none".to_owned())
}

/// The proxy's names: `[a-z0-9_]{1,64}`.
fn is_query_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A Prometheus label name.
fn is_label_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The `{label}`s of a name.
fn placeholders(template: &str) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let end = rest[start..]
            .find('}')
            .ok_or_else(|| "an unclosed {".to_owned())?;
        let name = &rest[start + 1..start + end];
        if !is_label_name(name) {
            return Err(format!("{{{name}}} is not a label name"));
        }
        names.push(name.to_owned());
        rest = &rest[start + end + 1..];
    }
    if rest.contains('}') {
        return Err("a } without its {".to_owned());
    }
    Ok(names)
}

/// A name with its `{label}`s filled from `labels`.
fn fill(
    template: &str,
    labels: &BTreeMap<String, String>,
    query: &str,
) -> Result<String, LookupError> {
    let mut out = template.to_owned();
    for name in placeholders(template).map_err(LookupError::permanent)? {
        let value = labels.get(&name).ok_or_else(|| {
            LookupError::permanent(format!("a series of {query} has no label {name}"))
        })?;
        out = out.replace(&format!("{{{name}}}"), &clean(value));
    }
    Ok(out)
}

/// A value from outside without control characters, trimmed.
fn clean(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

/// The part of a component's id an `each` value becomes: no `/`, no blanks, no control
/// characters, at most [`MAX_KEY`] characters.
pub fn key_of(value: &str) -> String {
    clean(value)
        .chars()
        .map(|c| {
            if c.is_whitespace() || c == '/' {
                '-'
            } else {
                c
            }
        })
        .take(MAX_KEY)
        .collect()
}

/// The component an entry's id and `each` value make.
pub fn component_id(entry: &str, each: Option<&str>) -> String {
    match each {
        Some(key) => format!("{HOST}/{entry}/{key}"),
        None => format!("{HOST}/{entry}"),
    }
}

/// One series of a query's answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Series {
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

/// The Prometheus proxy, asked once per name and round.
pub struct Prometheus {
    http: Http,
    url: String,
    answers: Memo<String, Result<Arc<Vec<Series>>, LookupError>>,
}

impl Prometheus {
    pub fn new(http: Http, url: &str) -> Prometheus {
        Prometheus {
            http,
            url: url.trim_end_matches('/').to_owned(),
            answers: Memo::default(),
        }
    }

    pub fn host(&self) -> String {
        host_of(&self.url)
    }

    /// The series of the named query `name`.
    pub async fn query(&self, name: &str) -> Result<Arc<Vec<Series>>, LookupError> {
        self.answers
            .get(name.to_owned(), || async {
                let host = self.host();
                let request = Request::get(format!("{}/named/{name}", self.url))
                    .header("accept", "application/json")
                    .max_bytes(MAX_QUERY)
                    .label("named query");
                let response = self
                    .http
                    .send(request)
                    .await
                    .map_err(|e| fetch_error(&host, e))?;
                match response.status {
                    200 => parse_vector(&response.body, name).map(Arc::new),
                    404 => Err(LookupError::permanent(format!(
                        "the proxy does not know the query {name}"
                    ))),
                    status @ (502..=504 | 500) => {
                        let why = String::from_utf8_lossy(&response.body);
                        let why = clean(why.lines().next().unwrap_or_default());
                        let why: String = why.chars().take(120).collect();
                        Err(LookupError::outage(
                            &host,
                            if why.is_empty() {
                                format!("{name}: HTTP {status}")
                            } else {
                                format!("{name}: HTTP {status}, {why}")
                            },
                        ))
                    }
                    status => Err(LookupError::permanent(format!(
                        "{host}: {name}: HTTP {status}"
                    ))),
                }
            })
            .await
    }
}

/// Prometheus' instant-query answer: `{"status":"success","data":{"resultType":"vector",
/// "result":[{"metric":{…},"value":[<time>,"<value>"]}]}}`.
fn parse_vector(body: &[u8], name: &str) -> Result<Vec<Series>, LookupError> {
    #[derive(Deserialize)]
    struct Answer {
        status: String,
        data: Option<Data>,
    }
    #[derive(Deserialize)]
    struct Data {
        #[serde(rename = "resultType")]
        result_type: String,
        result: Vec<Row>,
    }
    #[derive(Deserialize)]
    struct Row {
        #[serde(default)]
        metric: BTreeMap<String, String>,
        value: (serde_json::Value, String),
    }
    let unusable = |why: String| LookupError::permanent(format!("{name}: {why}"));
    let answer: Answer = serde_json::from_slice(body)
        .map_err(|e| unusable(format!("not a Prometheus answer: {e}")))?;
    if answer.status != "success" {
        return Err(unusable(format!("status {:?}", clean(&answer.status))));
    }
    let data = answer.data.ok_or_else(|| unusable("no data".into()))?;
    if data.result_type != "vector" {
        return Err(unusable(format!(
            "a {:?} instead of a vector",
            clean(&data.result_type)
        )));
    }
    data.result
        .into_iter()
        .map(|row| {
            let value = row
                .value
                .1
                .parse::<f64>()
                .map_err(|_| unusable(format!("the value {:?}", clean(&row.value.1))))?;
            Ok(Series {
                labels: row.metric,
                value,
            })
        })
        .collect()
}

/// The components an entry sees now: from its query, or the one it names.
pub async fn observe(
    prometheus: Option<&Prometheus>,
    entry: &Entry,
) -> Result<Vec<Component>, LookupError> {
    let query = match &entry.installed {
        Installed::Fixed(version) => {
            return Ok(vec![observed(
                entry,
                None,
                entry.name.clone(),
                version.clone(),
            )]);
        }
        Installed::Query(query) => query,
    };
    let prometheus =
        prometheus.ok_or_else(|| LookupError::permanent("no [prometheus] is configured"))?;
    let series = prometheus.query(query).await?;
    if series.is_empty() {
        return Err(LookupError::outage(
            &prometheus.host(),
            format!("{query} returned nothing"),
        ));
    }
    let mut seen: BTreeMap<Option<String>, Component> = BTreeMap::new();
    for one in series.iter() {
        let version = one
            .labels
            .get(&entry.version_label)
            .map(|v| clean(v))
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                LookupError::permanent(format!(
                    "a series of {query} has no label {}",
                    entry.version_label
                ))
            })?;
        let key = match &entry.each {
            Some(label) => Some(
                one.labels
                    .get(label)
                    .map(|v| key_of(v))
                    .filter(|k| !k.is_empty())
                    .ok_or_else(|| {
                        LookupError::permanent(format!("a series of {query} has no label {label}"))
                    })?,
            ),
            None => None,
        };
        let name = fill(&entry.name, &one.labels, query)?;
        let component = observed(entry, key.as_deref(), name, version);
        match seen.get(&key) {
            // two versions at once: an update in progress, or two devices with one name
            Some(before) if before.version() != component.version() => {
                return Err(LookupError::outage(
                    &prometheus.host(),
                    format!(
                        "{query} names two versions for {}: {} and {}",
                        component.id,
                        before.version(),
                        component.version()
                    ),
                ));
            }
            Some(_) => {}
            None => {
                seen.insert(key, component);
            }
        }
    }
    Ok(seen.into_values().collect())
}

fn observed(entry: &Entry, key: Option<&str>, name: String, version: String) -> Component {
    Component {
        id: component_id(&entry.id, key),
        stack: HOST.to_owned(),
        what: Deployed::Observed {
            entry: entry.id.clone(),
            name,
            version,
        },
    }
}

/// A flag query's answer for one component: Some(true) when an update is there.
pub async fn flag(
    prometheus: Option<&Prometheus>,
    query: &str,
    entry: &Entry,
    component: &Component,
) -> Result<bool, LookupError> {
    let prometheus =
        prometheus.ok_or_else(|| LookupError::permanent("no [prometheus] is configured"))?;
    let series = prometheus.query(query).await?;
    let own_key = component.id.rsplit('/').next().unwrap_or_default();
    let mine: Vec<&Series> = series
        .iter()
        .filter(|s| match &entry.each {
            Some(label) => s.labels.get(label).is_some_and(|v| key_of(v) == own_key),
            None => true,
        })
        .collect();
    let values: Vec<f64> = {
        let mut v: Vec<f64> = mine.iter().map(|s| s.value).collect();
        v.dedup();
        v
    };
    match values.as_slice() {
        [] => Err(LookupError::outage(
            &prometheus.host(),
            format!("{query} has nothing for {}", component.id),
        )),
        [one] if *one == 1.0 => Ok(true),
        [one] if *one == 0.0 => Ok(false),
        [one] => Err(LookupError::permanent(format!(
            "{query}: the value {one} for {} (expected 0 or 1)",
            component.id
        ))),
        _ => Err(LookupError::outage(
            &prometheus.host(),
            format!("{query} has several values for {}", component.id),
        )),
    }
}

/// What Unraid's release endpoint says about the installed version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnraidRelease {
    /// The newest stable version.
    pub version: String,
    /// Whether the endpoint calls it newer than the installed one.
    pub newer: bool,
    /// The release notes (https only).
    pub notes: Option<String>,
}

/// The endpoint the Unraid web interface asks (not documented).
pub const UNRAID_RELEASES: &str = "https://releases.unraid.net/os";

/// Ask Unraid's release endpoint about `installed`. Any answer that is not the shape seen
/// so far is an error: the version stays unknown rather than current.
pub async fn unraid_release(http: &Http, installed: &str) -> Result<UnraidRelease, LookupError> {
    #[derive(Deserialize)]
    struct Answer {
        version: Option<serde_json::Value>,
        #[serde(rename = "isNewer")]
        is_newer: Option<serde_json::Value>,
        changelog: Option<serde_json::Value>,
        #[serde(rename = "changelogPretty")]
        changelog_pretty: Option<serde_json::Value>,
    }
    let url = format!(
        "{UNRAID_RELEASES}?branch=stable&current_version={}",
        encode_query(installed)
    );
    let host = host_of(&url);
    let response = http
        .send(
            Request::get(url)
                .header("accept", "application/json")
                .max_bytes(MAX_RELEASE)
                .label("release"),
        )
        .await
        .map_err(|e| fetch_error(&host, e))?;
    match response.status {
        200 => {}
        429 => return Err(LookupError::outage(&host, "rate limit spent")),
        status @ 500..=599 => return Err(LookupError::outage(&host, format!("HTTP {status}"))),
        status => {
            return Err(LookupError::permanent(format!(
                "{host}: HTTP {status} (the endpoint is not documented)"
            )))
        }
    }
    let unexpected =
        |why: &str| LookupError::permanent(format!("{host}: an unexpected answer ({why})"));
    let answer: Answer =
        serde_json::from_slice(&response.body).map_err(|_| unexpected("not JSON"))?;
    let version = match answer.version {
        Some(serde_json::Value::String(v)) if !clean(&v).is_empty() => clean(&v),
        _ => return Err(unexpected("no version")),
    };
    let newer = match answer.is_newer {
        Some(serde_json::Value::Bool(newer)) => newer,
        _ => return Err(unexpected("no isNewer")),
    };
    let link = |value: Option<serde_json::Value>| match value {
        Some(serde_json::Value::String(url)) if url.starts_with("https://") => Some(url),
        _ => None,
    };
    let notes = link(answer.changelog_pretty).or_else(|| link(answer.changelog));
    Ok(UnraidRelease {
        version,
        newer,
        notes,
    })
}

/// A query value: unreserved characters stay, the rest is escaped.
fn encode_query(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// The entries by id, for the round.
pub fn by_id(entries: &[Entry]) -> HashMap<String, Arc<Entry>> {
    entries
        .iter()
        .map(|e| (e.id.clone(), Arc::new(e.clone())))
        .collect()
}
