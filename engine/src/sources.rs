//! Sources beside the registries: GitHub (releases, tags, the head of a branch), Forgejo
//! releases and npm. Each kind of release list is one [`Datasource`] behind
//! [`Sources::releases`]; a package's versions and the release notes of an image come from
//! the same call.
//!
//! For images a release never makes an update (installable is what is in the registry); it only
//! adds the link to its notes and its date. GitHub and npm answers are asked for with the
//! `ETag` of the last answer: an unchanged answer costs no download, and with a token no part of
//! GitHub's hourly budget.

use std::sync::Arc;

use serde::Deserialize;

use crate::config::{GitHubRepo, Secret};
use crate::http::{Http, Request};
use crate::lookup::{LookupError, Memo};
use crate::registry::fetch_error;
use crate::store::Store;

const GITHUB_API: &str = "https://api.github.com";
/// Pages of 100 tags or releases read at most.
const MAX_PAGES: usize = 10;
const MAX_LIST: usize = 8 * 1024 * 1024;
/// A comparison lists files and patches besides the counts it is asked for.
const MAX_COMPARE: usize = 16 * 1024 * 1024;
const MAX_NPM: usize = 16 * 1024 * 1024;

/// Where a list of releases comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Datasource {
    GitHubTags(GitHubRepo),
    GitHubReleases(GitHubRepo),
    /// A Forgejo or Gitea host (Codeberg).
    ForgejoReleases {
        host: String,
        owner: String,
        name: String,
    },
    Npm(String),
}

impl Datasource {
    /// A package's `datasource` and `name` as Renovate's managers write them.
    pub fn for_package(datasource: &str, name: &str) -> Result<Datasource, String> {
        let github = || {
            GitHubRepo::parse(&format!("https://github.com/{name}"))
                .ok_or_else(|| format!("{name:?} is not <owner>/<repository>"))
        };
        match datasource {
            "github-tags" => Ok(Datasource::GitHubTags(github()?)),
            "github-releases" => Ok(Datasource::GitHubReleases(github()?)),
            "npm" if !name.is_empty() && !name.contains(['?', '#', ' ']) => {
                Ok(Datasource::Npm(name.to_owned()))
            }
            "forgejo-releases" | "gitea-releases" => {
                let parts: Vec<&str> = name.split('/').collect();
                match parts.as_slice() {
                    [host, owner, repo]
                        if !host.is_empty() && !owner.is_empty() && !repo.is_empty() =>
                    {
                        Ok(Datasource::ForgejoReleases {
                            host: (*host).to_owned(),
                            owner: (*owner).to_owned(),
                            name: (*repo).to_owned(),
                        })
                    }
                    _ => Err(format!("{name:?} is not <host>/<owner>/<repository>")),
                }
            }
            other => Err(format!("the datasource {other:?} is not supported")),
        }
    }

    /// The release notes of a source repository (`https://github.com/o/r`,
    /// `https://codeberg.org/o/r`): GitHub's releases, else the host's Forgejo API.
    pub fn for_repository(url: &str) -> Option<Datasource> {
        if let Some(repo) = GitHubRepo::parse(url) {
            return Some(Datasource::GitHubReleases(repo));
        }
        let rest = url.strip_prefix("https://")?.trim_end_matches('/');
        let rest = rest.strip_suffix(".git").unwrap_or(rest);
        let parts: Vec<&str> = rest.split('/').collect();
        match parts.as_slice() {
            [host, owner, name] if !owner.is_empty() && !name.is_empty() => {
                Some(Datasource::ForgejoReleases {
                    host: (*host).to_owned(),
                    owner: (*owner).to_owned(),
                    name: (*name).to_owned(),
                })
            }
            _ => None,
        }
    }
}

/// One release or version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// The tag or version as the source names it.
    pub version: String,
    /// Its notes, when the source has a page for it.
    pub url: Option<String>,
    /// RFC 3339
    pub published: Option<String>,
    /// The notes' text, where the list carries it (GitHub and Forgejo releases).
    pub body: Option<String>,
}

/// A source's releases, and the version it calls the latest (npm's dist-tag).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Releases {
    pub releases: Vec<Release>,
    pub latest: Option<String>,
}

impl Releases {
    /// The release of `tag`, also when one side writes a leading `v` and the other not, or the
    /// source prefixes its tags (`version/2026.8.7`).
    pub fn find(&self, tag: &str) -> Option<&Release> {
        let bare = |s: &str| {
            let last = s.rsplit('/').next().unwrap_or(s);
            last.strip_prefix('v').unwrap_or(last).to_owned()
        };
        self.releases
            .iter()
            .find(|r| r.version == tag)
            .or_else(|| self.releases.iter().find(|r| bare(&r.version) == bare(tag)))
    }
}

/// How a deployed commit relates to the head of a branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    /// `ahead`, `behind`, `identical` or `diverged`, as GitHub says it (seen from the deployed
    /// commit to the head: `ahead` means the branch has commits the deployment lacks).
    pub status: String,
    pub ahead_by: u64,
    pub behind_by: u64,
}

/// The sources of one round.
pub struct Sources {
    http: Http,
    store: Arc<Store>,
    github_token: Option<Secret>,
    lists: Memo<Datasource, Result<Arc<Releases>, LookupError>>,
    heads: Memo<(GitHubRepo, String), Result<String, LookupError>>,
    comparisons: Memo<(GitHubRepo, String, String), Result<Comparison, LookupError>>,
}

impl Sources {
    pub fn new(http: Http, store: Arc<Store>, github_token: Option<Secret>) -> Self {
        Sources {
            http,
            store,
            github_token,
            lists: Memo::default(),
            heads: Memo::default(),
            comparisons: Memo::default(),
        }
    }

    pub async fn releases(&self, source: &Datasource) -> Result<Arc<Releases>, LookupError> {
        self.lists
            .get(source.clone(), || async {
                match source {
                    Datasource::GitHubTags(repo) => self.github_tags(repo).await,
                    Datasource::GitHubReleases(repo) => self.github_releases(repo).await,
                    Datasource::ForgejoReleases { host, owner, name } => {
                        self.forgejo_releases(host, owner, name).await
                    }
                    Datasource::Npm(name) => self.npm(name).await,
                }
                .map(Arc::new)
            })
            .await
    }

    /// The commit at the head of `branch`.
    pub async fn branch_head(
        &self,
        repo: &GitHubRepo,
        branch: &str,
    ) -> Result<String, LookupError> {
        self.heads
            .get((repo.clone(), branch.to_owned()), || async {
                let url = format!(
                    "{GITHUB_API}/repos/{}/{}/commits/{}",
                    repo.owner,
                    repo.name,
                    encode(branch)
                );
                let (body, _) = self
                    .conditional(&url, "application/vnd.github.sha", 1024, true)
                    .await
                    .map_err(|e| not_found(e, &format!("{}: branch {branch}", repo.url())))?;
                let sha = String::from_utf8_lossy(&body).trim().to_owned();
                if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(LookupError::outage(
                        "api.github.com",
                        "an invalid commit id",
                    ));
                }
                Ok(sha.to_ascii_lowercase())
            })
            .await
    }

    /// How `base` (the deployed commit) relates to `head`.
    pub async fn compare(
        &self,
        repo: &GitHubRepo,
        base: &str,
        head: &str,
    ) -> Result<Comparison, LookupError> {
        self.comparisons
            .get((repo.clone(), base.to_owned(), head.to_owned()), || async {
                #[derive(Deserialize)]
                struct Answer {
                    status: String,
                    ahead_by: u64,
                    behind_by: u64,
                }
                let url = format!(
                    "{GITHUB_API}/repos/{}/{}/compare/{base}...{head}?per_page=1",
                    repo.owner, repo.name
                );
                let (body, _) = self
                    .conditional(&url, "application/vnd.github+json", MAX_COMPARE, true)
                    .await
                    .map_err(|e| {
                        not_found(e, &format!("{}: the deployed commit {base}", repo.url()))
                    })?;
                let answer: Answer = serde_json::from_slice(&body).map_err(|e| {
                    LookupError::outage("api.github.com", format!("an invalid comparison: {e}"))
                })?;
                Ok(Comparison {
                    status: answer.status,
                    ahead_by: answer.ahead_by,
                    behind_by: answer.behind_by,
                })
            })
            .await
    }

    async fn github_tags(&self, repo: &GitHubRepo) -> Result<Releases, LookupError> {
        #[derive(Deserialize)]
        struct Tag {
            name: String,
        }
        let first = format!(
            "{GITHUB_API}/repos/{}/{}/tags?per_page=100",
            repo.owner, repo.name
        );
        let mut releases = Vec::new();
        for page in self.github_pages(&first, &repo.url()).await? {
            let tags: Vec<Tag> = serde_json::from_slice(&page).map_err(|e| {
                LookupError::outage("api.github.com", format!("an invalid tag list: {e}"))
            })?;
            releases.extend(tags.into_iter().map(|t| Release {
                url: Some(format!("{}/releases/tag/{}", repo.url(), t.name)),
                version: t.name,
                published: None,
                body: None,
            }));
        }
        Ok(Releases {
            releases,
            latest: None,
        })
    }

    async fn github_releases(&self, repo: &GitHubRepo) -> Result<Releases, LookupError> {
        #[derive(Deserialize)]
        struct GitHubRelease {
            tag_name: String,
            html_url: Option<String>,
            published_at: Option<String>,
            #[serde(default)]
            draft: bool,
            #[serde(default)]
            body: Option<String>,
        }
        let first = format!(
            "{GITHUB_API}/repos/{}/{}/releases?per_page=100",
            repo.owner, repo.name
        );
        // the newest releases are on the first page; that is all the notes need
        let (page, _) = self
            .conditional(&first, "application/vnd.github+json", MAX_LIST, true)
            .await
            .map_err(|e| not_found(e, &repo.url()))?;
        let list: Vec<GitHubRelease> = serde_json::from_slice(&page).map_err(|e| {
            LookupError::outage("api.github.com", format!("an invalid release list: {e}"))
        })?;
        Ok(Releases {
            releases: list
                .into_iter()
                .filter(|r| !r.draft)
                .map(|r| Release {
                    version: r.tag_name,
                    url: r.html_url,
                    published: r.published_at,
                    body: r.body,
                })
                .collect(),
            latest: None,
        })
    }

    async fn forgejo_releases(
        &self,
        host: &str,
        owner: &str,
        name: &str,
    ) -> Result<Releases, LookupError> {
        #[derive(Deserialize)]
        struct ForgejoRelease {
            tag_name: String,
            html_url: Option<String>,
            published_at: Option<String>,
            #[serde(default)]
            draft: bool,
            #[serde(default)]
            body: Option<String>,
        }
        let url = format!("https://{host}/api/v1/repos/{owner}/{name}/releases?limit=50");
        let (body, _) = self
            .conditional(&url, "application/json", MAX_LIST, false)
            .await
            .map_err(|e| not_found(e, &format!("https://{host}/{owner}/{name}")))?;
        let list: Vec<ForgejoRelease> = serde_json::from_slice(&body)
            .map_err(|e| LookupError::outage(host, format!("an invalid release list: {e}")))?;
        Ok(Releases {
            releases: list
                .into_iter()
                .filter(|r| !r.draft)
                .map(|r| Release {
                    version: r.tag_name,
                    url: r.html_url,
                    published: r.published_at,
                    body: r.body,
                })
                .collect(),
            latest: None,
        })
    }

    async fn npm(&self, name: &str) -> Result<Releases, LookupError> {
        #[derive(Deserialize)]
        struct Packument {
            #[serde(rename = "dist-tags", default)]
            dist_tags: std::collections::HashMap<String, String>,
            #[serde(default)]
            versions: serde_json::Map<String, serde_json::Value>,
        }
        let url = format!("https://registry.npmjs.org/{}", name.replace('/', "%2F"));
        // the abbreviated document: versions and dist-tags, without readmes
        let (body, _) = self
            .conditional(&url, "application/vnd.npm.install-v1+json", MAX_NPM, false)
            .await
            .map_err(|e| not_found(e, &format!("npm package {name}")))?;
        let packument: Packument = serde_json::from_slice(&body).map_err(|e| {
            LookupError::outage(
                "registry.npmjs.org",
                format!("an invalid package document: {e}"),
            )
        })?;
        Ok(Releases {
            releases: packument
                .versions
                .keys()
                .map(|v| Release {
                    version: v.clone(),
                    url: Some(format!("https://www.npmjs.com/package/{name}/v/{v}")),
                    published: None,
                    body: None,
                })
                .collect(),
            latest: packument.dist_tags.get("latest").cloned(),
        })
    }

    /// The published security advisories of a repository, every page (a hundred each;
    /// Nextcloud's had three on 2026-12-05). Withdrawn ones are not in it.
    pub async fn advisories(&self, repo: &GitHubRepo) -> Result<Vec<Vec<u8>>, LookupError> {
        let url = format!(
            "{GITHUB_API}/repos/{}/{}/security-advisories?state=published&per_page=100",
            repo.owner, repo.name
        );
        self.github_pages(&url, &format!("{}/security", repo.url()))
            .await
    }

    /// A release's notes where the release only links to them: Forgejo's releases say "See
    /// https://codeberg.org/forgejo/forgejo/src/branch/forgejo/release-notes-published/17.0.2.md"
    /// (2026-12-05), the file on the same host as the release. Its raw text, at most 1 MiB.
    pub async fn linked_notes(&self, release_url: &str, body: &str) -> Option<String> {
        let host = crate::http::host_of(release_url);
        let link = body
            .split_whitespace()
            .find(|w| w.starts_with(&format!("https://{host}/")) && w.ends_with(".md"))?;
        let raw = link.replacen("/src/", "/raw/", 1);
        match self
            .conditional(&raw, "text/plain", 1024 * 1024, false)
            .await
        {
            Ok((text, _)) => String::from_utf8(text).ok(),
            Err(e) => {
                tracing::debug!(%raw, "release notes not read: {e}");
                None
            }
        }
    }

    /// Every page of a GitHub list, following `Link: rel="next"` on api.github.com.
    async fn github_pages(&self, first: &str, what: &str) -> Result<Vec<Vec<u8>>, LookupError> {
        let mut pages = Vec::new();
        let mut url = first.to_owned();
        for _ in 0..MAX_PAGES {
            let (body, link) = self
                .conditional(&url, "application/vnd.github+json", MAX_LIST, true)
                .await
                .map_err(|e| not_found(e, what))?;
            pages.push(body);
            match link.as_deref().and_then(next_github_link) {
                Some(next) => url = next,
                None => return Ok(pages),
            }
        }
        // a cut list could hide the newest version: no answer rather than a wrong one
        Err(LookupError::permanent(format!(
            "{what}: more than {MAX_PAGES} pages"
        )))
    }

    /// GET with the `ETag` of the last answer; a 304 returns that answer's body. The body and
    /// its `Link` header.
    async fn conditional(
        &self,
        url: &str,
        accept: &str,
        max_bytes: usize,
        github: bool,
    ) -> Result<(Vec<u8>, Option<String>), LookupError> {
        let host = crate::http::host_of(url);
        let store_error =
            |e: crate::store::StoreError| LookupError::permanent(format!("store: {e}"));
        let cached = self.store.etag(url).map_err(store_error)?;
        let mut request = Request::get(url)
            .header("accept", accept)
            .max_bytes(max_bytes)
            .label(if github { "github" } else { "release" });
        if github {
            request = request.header("x-github-api-version", "2022-11-28");
            if let Some(token) = &self.github_token {
                request = request.authorization(Secret::new(format!("Bearer {}", token.expose())));
            }
        }
        if let Some(cached) = &cached {
            request = request.header("if-none-match", cached.etag.clone());
        }
        let response = self
            .http
            .send(request)
            .await
            .map_err(|e| fetch_error(&host, e))?;
        let link = response.header("link").map(str::to_owned);
        match response.status {
            304 => match cached {
                Some(cached) => Ok((cached.body, cached.link)),
                None => Err(LookupError::outage(
                    &host,
                    "not modified, but nothing is kept",
                )),
            },
            200 => {
                if let Some(etag) = response.header("etag") {
                    self.store
                        .put_etag(url, etag, link.as_deref(), &response.body)
                        .map_err(store_error)?;
                }
                Ok((response.body, link))
            }
            403 | 429
                if response.status == 429
                    || response.header("x-ratelimit-remaining") == Some("0") =>
            {
                Err(LookupError::outage(&host, "rate limit spent"))
            }
            401 => Err(LookupError::permanent(format!(
                "{host}: the token was refused"
            ))),
            // GitHub answers 404 for a private repository too
            404 if github && self.github_token.is_none() => Err(LookupError::permanent(
                "not found (or private: no GitHub token is configured)",
            )),
            404 => Err(LookupError::permanent("not found")),
            status @ 500..=599 => Err(LookupError::outage(&host, format!("HTTP {status}"))),
            status => Err(LookupError::permanent(format!("{host}: HTTP {status}"))),
        }
    }
}

/// A 404 with what was not found.
fn not_found(error: LookupError, what: &str) -> LookupError {
    match error {
        LookupError::Permanent(reason) if reason.starts_with("not found") => {
            LookupError::permanent(format!("{what}: {reason}"))
        }
        other => other,
    }
}

fn next_github_link(header: &str) -> Option<String> {
    header.split(',').find_map(|link| {
        let (url, rel) = link.split_once(';')?;
        (rel.trim() == "rel=\"next\"")
            .then(|| {
                url.trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_owned()
            })
            .filter(|u| u.starts_with(GITHUB_API))
    })
}

/// A branch name in a path: `/` stays (GitHub reads `feature/x`), the rest is escaped.
fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'/' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}
