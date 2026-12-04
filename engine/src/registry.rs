//! An OCI distribution client, only what a check needs: tag lists, manifest digests, manifests
//! and image configurations; anonymous by default, with a login where one is configured.
//!
//! - **Tokens** come from the realm the registry names in its `WWW-Authenticate` challenge
//!   (Docker Hub, GHCR, Codeberg, dock.mau.dev); Quay answers without one. A token is only
//!   ever sent to the registry it was issued for.
//! - **Tag lists** follow `Link: <…>; rel="next"` on the same host. GHCR's next link says
//!   `n=0` when the first request named no `n`; it is set back to the page size here.
//! - **Digests** come from a HEAD with all four manifest types accepted. Docker Hub counts
//!   GETs of manifests against its pull limit, not HEADs. A registry that sends no
//!   `Docker-Content-Digest` gets a GET, and the digest is the SHA-256 of the raw bytes.
//! - **Immutable answers** (a manifest by digest, an image configuration by digest) are kept
//!   in the store for good and never asked for again.
//! - The pin is usually the digest of an index (all platforms, attestations): an index that
//!   changes is a new build only when its image for the configured platform changed.

use std::{collections::HashMap, sync::Arc, sync::Mutex};

use oci_spec::image::{ImageConfiguration, ImageIndex, ImageManifest};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::config::{RegistryLogin, Secret};
use crate::http::{FetchError, Http, Request, Response};
use crate::lookup::{LookupError, Memo};
use crate::store::{ImageInfo, Store};

/// Every manifest type a HEAD or GET accepts.
const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
                      application/vnd.docker.distribution.manifest.list.v2+json, \
                      application/vnd.oci.image.manifest.v1+json, \
                      application/vnd.docker.distribution.manifest.v2+json";

/// Tags asked for per page (GHCR gives at most 1,000).
const PAGE: usize = 1000;
/// The most pages of one tag list. immich-app's ML image had 233 pages on 2026-12-04 (most of
/// them commit and pull request builds), 305 pages for all of GHCR in one round; Renovate
/// allows 1,000. A longer list is "unknown" with this limit as the reason, never cut short.
pub const MAX_PAGES: usize = 400;
/// Caps on what a registry may send.
const MAX_TAGS_PAGE: usize = 4 * 1024 * 1024;
const MAX_MANIFEST: usize = 4 * 1024 * 1024;
const MAX_CONFIG: usize = 8 * 1024 * 1024;
const MAX_TOKEN: usize = 64 * 1024;

/// A repository on a registry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageName {
    /// The host the API answers on (`registry-1.docker.io` for Docker Hub).
    pub registry: String,
    /// `library/postgres`, `linuxserver/nextcloud`
    pub repository: String,
}

impl ImageName {
    /// A name as a pin writes it (`mongo`, `prom/prometheus`, `ghcr.io/org/app`), as Docker
    /// reads it: a first part with a dot, a colon or `localhost` is a registry.
    pub fn parse(name: &str) -> Result<ImageName, String> {
        let valid = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-/:".contains(&b))
            && !name.contains("//")
            && !name.starts_with('/')
            && !name.ends_with('/');
        if !valid {
            return Err(format!("{name:?} is not an image name"));
        }
        let (first, rest) = name.split_once('/').unwrap_or(("", name));
        let (registry, repository) =
            if !first.is_empty() && (first.contains(['.', ':']) || first == "localhost") {
                (first.to_owned(), rest.to_owned())
            } else {
                ("docker.io".to_owned(), name.to_owned())
            };
        if repository.contains(':') {
            return Err(format!("{name:?} is not an image name"));
        }
        let (registry, repository) = match registry.as_str() {
            "docker.io" | "index.docker.io" | "registry-1.docker.io" => (
                "registry-1.docker.io".to_owned(),
                if repository.contains('/') {
                    repository
                } else {
                    format!("library/{repository}")
                },
            ),
            _ => (registry, repository),
        };
        Ok(ImageName {
            registry,
            repository,
        })
    }

    fn api(&self) -> String {
        format!("https://{}/v2/{}", self.registry, self.repository)
    }
}

impl std::fmt::Display for ImageName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)
    }
}

/// What a HEAD said about a reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub digest: String,
    pub media_type: Option<String>,
}

/// A manifest by digest.
#[derive(Debug, Clone)]
pub enum Manifest {
    /// An index or manifest list: one image per platform (and attestations).
    Index(Box<ImageIndex>),
    /// One image.
    Image(Box<ImageManifest>),
}

/// The platform images are checked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
}

impl Platform {
    pub fn parse(text: &str) -> Option<Platform> {
        let (os, architecture) = text.split_once('/')?;
        Some(Platform {
            os: os.to_owned(),
            architecture: architecture.to_owned(),
        })
    }
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)
    }
}

impl Manifest {
    /// The digest of the image for `platform`: an index's entry for it, attestations
    /// skipped. None when the index has none. A single image answers for itself: whether it
    /// is for the platform says its configuration ([`Registry::platform_image`]).
    pub fn child_for(&self, platform: &Platform) -> Option<String> {
        let Manifest::Index(index) = self else {
            return None;
        };
        index
            .manifests()
            .iter()
            .filter(|d| {
                d.annotations()
                    .as_ref()
                    .is_none_or(|a| !a.contains_key("vnd.docker.reference.type"))
            })
            .find(|d| {
                d.platform().as_ref().is_some_and(|p| {
                    p.os().to_string() == platform.os
                        && p.architecture().to_string() == platform.architecture
                })
            })
            .map(|d| d.digest().to_string())
    }
}

/// A token for one repository on one registry.
#[derive(Clone)]
struct Token {
    value: Secret,
    expires: i64,
}

/// The registry client of one round: tag lists and HEADs are asked for once per round,
/// tokens kept while they last.
pub struct Registry {
    http: Http,
    store: Arc<Store>,
    logins: HashMap<String, (String, Secret)>,
    tokens: Mutex<HashMap<ImageName, Token>>,
    tag_lists: Memo<ImageName, Result<Arc<Vec<String>>, LookupError>>,
    heads: Memo<(ImageName, String), Result<Head, LookupError>>,
    manifests: Memo<String, Result<Arc<Manifest>, LookupError>>,
    configs: Memo<String, Result<ImageInfo, LookupError>>,
}

impl Registry {
    pub fn new(http: Http, store: Arc<Store>, logins: &[RegistryLogin]) -> Self {
        let logins = logins
            .iter()
            .map(|l| {
                let host = ImageName::parse(&format!("{}/x/y", l.host))
                    .map(|n| n.registry)
                    .unwrap_or_else(|_| l.host.clone());
                (host, (l.username.clone(), l.password.clone()))
            })
            .collect();
        Registry {
            http,
            store,
            logins,
            tokens: Mutex::default(),
            tag_lists: Memo::default(),
            heads: Memo::default(),
            manifests: Memo::default(),
            configs: Memo::default(),
        }
    }

    /// Every tag of the repository, in the registry's order.
    pub async fn tags(&self, image: &ImageName) -> Result<Arc<Vec<String>>, LookupError> {
        self.tag_lists
            .get(image.clone(), || self.fetch_tags(image))
            .await
    }

    async fn fetch_tags(&self, image: &ImageName) -> Result<Arc<Vec<String>>, LookupError> {
        #[derive(Deserialize)]
        struct TagList {
            tags: Option<Vec<String>>,
        }
        let mut url = format!("{}/tags/list?n={PAGE}", image.api());
        let mut tags = Vec::new();
        for _ in 0..MAX_PAGES {
            let response = self
                .get(
                    image,
                    Request::get(&url)
                        .header("accept", "application/json")
                        .max_bytes(MAX_TAGS_PAGE)
                        .label("tags"),
                )
                .await?;
            let page: TagList = serde_json::from_slice(&response.body).map_err(|e| {
                LookupError::outage(&image.registry, format!("an invalid tag list: {e}"))
            })?;
            tags.extend(page.tags.unwrap_or_default());
            // a next page that cannot be followed is an incomplete list, not a short one
            match next_link(&response, &url, &image.registry)
                .map_err(|why| LookupError::permanent(format!("{image}: {why}")))?
            {
                Some(next) => url = next,
                None => return Ok(Arc::new(tags)),
            }
        }
        Err(LookupError::permanent(format!(
            "{image}: the tag list is longer than {MAX_PAGES} pages, the limit per image"
        )))
    }

    /// The digest `reference` (a tag) points at now.
    pub async fn head(&self, image: &ImageName, reference: &str) -> Result<Head, LookupError> {
        self.heads
            .get((image.clone(), reference.to_owned()), || {
                self.fetch_head(image, reference)
            })
            .await
    }

    async fn fetch_head(&self, image: &ImageName, reference: &str) -> Result<Head, LookupError> {
        let url = format!("{}/manifests/{reference}", image.api());
        let response = self
            .get(
                image,
                Request::head(&url)
                    .header("accept", ACCEPT)
                    .label("manifest"),
            )
            .await?;
        let media_type = response.header("content-type").map(str::to_owned);
        if let Some(digest) = response.header("docker-content-digest") {
            if !crate::inventory::is_digest(digest) {
                return Err(LookupError::outage(
                    &image.registry,
                    format!("{image}:{reference}: an invalid digest {digest:?}"),
                ));
            }
            return Ok(Head {
                digest: digest.to_owned(),
                media_type,
            });
        }
        // No digest header: the manifest itself, hashed as it came (a counted GET on Docker Hub).
        let response = self
            .get(
                image,
                Request::get(&url)
                    .header("accept", ACCEPT)
                    .max_bytes(MAX_MANIFEST)
                    .label("manifest"),
            )
            .await?;
        let digest = sha256(&response.body);
        let media_type = response.header("content-type").map(str::to_owned);
        parse_manifest(&response.body, &image.registry)?;
        self.store
            .put_manifest(&digest, media_type.as_deref().unwrap_or(""), &response.body)
            .map_err(|e| LookupError::permanent(format!("store: {e}")))?;
        Ok(Head { digest, media_type })
    }

    /// The manifest with `digest`: from the store, or fetched, checked against the digest
    /// and stored for good.
    pub async fn manifest(
        &self,
        image: &ImageName,
        digest: &str,
    ) -> Result<Arc<Manifest>, LookupError> {
        self.manifests
            .get(digest.to_owned(), || self.fetch_manifest(image, digest))
            .await
    }

    async fn fetch_manifest(
        &self,
        image: &ImageName,
        digest: &str,
    ) -> Result<Arc<Manifest>, LookupError> {
        if let Some((_, body)) = self
            .store
            .manifest(digest)
            .map_err(|e| LookupError::permanent(format!("store: {e}")))?
        {
            return parse_manifest(&body, &image.registry).map(Arc::new);
        }
        let url = format!("{}/manifests/{digest}", image.api());
        let response = self
            .get(
                image,
                Request::get(&url)
                    .header("accept", ACCEPT)
                    .max_bytes(MAX_MANIFEST)
                    .label("manifest"),
            )
            .await?;
        if sha256(&response.body) != digest {
            return Err(LookupError::outage(
                &image.registry,
                format!("{image}@{digest}: the manifest does not match its digest"),
            ));
        }
        let manifest = parse_manifest(&response.body, &image.registry)?;
        let media_type = response.header("content-type").unwrap_or("");
        self.store
            .put_manifest(digest, media_type, &response.body)
            .map_err(|e| LookupError::permanent(format!("store: {e}")))?;
        Ok(Arc::new(manifest))
    }

    /// The image of `digest` for `platform`: an index's entry for it, or a single image whose
    /// configuration says it is for the platform. None: there is no image for the platform.
    pub async fn platform_image(
        &self,
        image: &ImageName,
        digest: &str,
        platform: &Platform,
    ) -> Result<Option<String>, LookupError> {
        match &*self.manifest(image, digest).await? {
            index @ Manifest::Index(_) => Ok(index.child_for(platform)),
            Manifest::Image(_) => {
                let info = self.image_info(image, digest).await?;
                Ok((info.os.as_deref() == Some(platform.os.as_str())
                    && info.architecture.as_deref() == Some(platform.architecture.as_str()))
                .then(|| digest.to_owned()))
            }
        }
    }

    /// The configuration of the single image `digest`: platform and labels.
    pub async fn image_info(
        &self,
        image: &ImageName,
        digest: &str,
    ) -> Result<ImageInfo, LookupError> {
        let manifest = self.manifest(image, digest).await?;
        let Manifest::Image(single) = &*manifest else {
            return Err(LookupError::permanent(format!(
                "{image}@{digest} is an index, not an image"
            )));
        };
        let config = single.config().digest().to_string();
        self.configs
            .get(config.clone(), || self.fetch_config(image, config.clone()))
            .await
    }

    async fn fetch_config(
        &self,
        image: &ImageName,
        digest: String,
    ) -> Result<ImageInfo, LookupError> {
        if let Some(info) = self
            .store
            .image_info(&digest)
            .map_err(|e| LookupError::permanent(format!("store: {e}")))?
        {
            return Ok(info);
        }
        let url = format!("{}/blobs/{digest}", image.api());
        // Blobs are served from a CDN: the one place a redirect is followed (without the
        // registry's token, which Http keeps to the registry's own host).
        let response = self
            .get(
                image,
                Request::get(&url)
                    .max_bytes(MAX_CONFIG)
                    .follow_redirects()
                    .label("blob"),
            )
            .await?;
        if sha256(&response.body) != digest {
            return Err(LookupError::outage(
                &image.registry,
                format!("{image} blob {digest}: the content does not match its digest"),
            ));
        }
        let config: ImageConfiguration = serde_json::from_slice(&response.body).map_err(|e| {
            LookupError::outage(
                &image.registry,
                format!("an invalid image configuration: {e}"),
            )
        })?;
        let label = |name: &str| {
            config
                .config()
                .as_ref()
                .and_then(|c| c.labels().as_ref())
                .and_then(|labels| labels.get(name))
                .filter(|v| !v.is_empty())
                .cloned()
        };
        let info = ImageInfo {
            os: Some(config.os().to_string()),
            architecture: Some(config.architecture().to_string()),
            source: label("org.opencontainers.image.source"),
            revision: label("org.opencontainers.image.revision"),
            version: label("org.opencontainers.image.version"),
        };
        self.store
            .put_image_info(&digest, &info)
            .map_err(|e| LookupError::permanent(format!("store: {e}")))?;
        Ok(info)
    }

    /// A request with the repository's token, fetching one when the registry asks for it.
    async fn get(&self, image: &ImageName, request: Request) -> Result<Response, LookupError> {
        let token = self.token(image);
        let first = self
            .http
            .send(with_token(request.clone(), token.as_ref()))
            .await
            .map_err(|e| fetch_error(&image.registry, e))?;
        let response = if first.status == 401 {
            let Some(challenge) = first.header("www-authenticate") else {
                return Err(LookupError::permanent(format!(
                    "{image}: access refused without a challenge"
                )));
            };
            let authorization = self.authorize(image, challenge).await?;
            self.http
                .send(request.authorization(authorization))
                .await
                .map_err(|e| fetch_error(&image.registry, e))?
        } else {
            first
        };
        check_status(image, response)
    }

    fn token(&self, image: &ImageName) -> Option<Secret> {
        let tokens = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        tokens
            .get(image)
            .filter(|t| t.expires > self.http.clock().now())
            .map(|t| t.value.clone())
    }

    /// The `Authorization` the challenge asks for: a bearer token from its realm, or the
    /// configured login for a registry that asks for Basic.
    async fn authorize(&self, image: &ImageName, challenge: &str) -> Result<Secret, LookupError> {
        let login = self.logins.get(&image.registry);
        let (scheme, params) = parse_challenge(challenge);
        if scheme.eq_ignore_ascii_case("basic") {
            let Some((user, password)) = login else {
                return Err(LookupError::permanent(format!(
                    "{image}: the registry asks for a login (none configured)"
                )));
            };
            return Ok(Secret::new(format!(
                "Basic {}",
                base64(format!("{user}:{}", password.expose()).as_bytes())
            )));
        }
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(LookupError::permanent(format!(
                "{image}: an authentication scheme this client does not speak ({scheme})"
            )));
        }
        let Some(realm) = params.get("realm") else {
            return Err(LookupError::permanent(format!(
                "{image}: a token challenge without a realm"
            )));
        };
        if !realm.starts_with("https://") {
            return Err(LookupError::permanent(format!(
                "{image}: the token realm {realm} is not https"
            )));
        }
        let mut url = reqwest::Url::parse(realm)
            .map_err(|e| LookupError::permanent(format!("{image}: token realm {realm}: {e}")))?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(service) = params.get("service") {
                query.append_pair("service", service);
            }
            let scope = params
                .get("scope")
                .cloned()
                .unwrap_or_else(|| format!("repository:{}:pull", image.repository));
            query.append_pair("scope", &scope);
        }
        let mut request = Request::get(url.as_str())
            .max_bytes(MAX_TOKEN)
            .label("token");
        if let Some((user, password)) = login {
            request = request.authorization(Secret::new(format!(
                "Basic {}",
                base64(format!("{user}:{}", password.expose()).as_bytes())
            )));
        }
        let realm_host = crate::http::host_of(realm);
        let response = self
            .http
            .send(request)
            .await
            .map_err(|e| fetch_error(&realm_host, e))?;
        match response.status {
            200 => {}
            401 | 403 => {
                return Err(LookupError::permanent(format!(
                    "{image}: the token service refused (HTTP {})",
                    response.status
                )))
            }
            429 | 500..=599 => {
                return Err(LookupError::outage(
                    &realm_host,
                    format!("token service HTTP {}", response.status),
                ))
            }
            status => {
                return Err(LookupError::permanent(format!(
                    "{image}: token service HTTP {status}"
                )))
            }
        }
        #[derive(Deserialize)]
        struct TokenAnswer {
            token: Option<String>,
            access_token: Option<String>,
            expires_in: Option<i64>,
        }
        let answer: TokenAnswer = serde_json::from_slice(&response.body)
            .map_err(|_| LookupError::outage(&realm_host, "an invalid token answer"))?;
        let Some(token) = answer
            .token
            .or(answer.access_token)
            .filter(|t| !t.is_empty())
        else {
            return Err(LookupError::outage(
                &realm_host,
                "a token answer without a token",
            ));
        };
        // the spec's default lifetime is 60 s; a little early, never negative
        let lifetime = answer.expires_in.unwrap_or(60).clamp(10, 3600) - 5;
        let value = Secret::new(format!("Bearer {token}"));
        self.tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                image.clone(),
                Token {
                    value: value.clone(),
                    expires: self.http.clock().now() + lifetime,
                },
            );
        Ok(value)
    }
}

fn with_token(request: Request, token: Option<&Secret>) -> Request {
    match token {
        Some(token) => request.authorization(token.clone()),
        None => request,
    }
}

/// A status as a lookup result: a success passes, the rest is an outage or permanent.
fn check_status(image: &ImageName, response: Response) -> Result<Response, LookupError> {
    match response.status {
        200..=299 => Ok(response),
        401 | 403 => Err(LookupError::permanent(format!(
            "{image}: access denied (HTTP {})",
            response.status
        ))),
        404 => Err(LookupError::permanent(format!(
            "{image}: not found ({})",
            response.url.rsplit('/').next().unwrap_or_default()
        ))),
        429 => Err(LookupError::outage(
            &image.registry,
            "rate limited (HTTP 429)",
        )),
        500..=599 => Err(LookupError::outage(
            &image.registry,
            format!("HTTP {}", response.status),
        )),
        status => Err(LookupError::permanent(format!("{image}: HTTP {status}"))),
    }
}

pub(crate) fn fetch_error(host: &str, error: FetchError) -> LookupError {
    match error {
        FetchError::Refused(why) => LookupError::permanent(why),
        FetchError::TooLarge(cap) => {
            LookupError::permanent(format!("{host}: an answer larger than {cap} bytes"))
        }
        other => LookupError::outage(host, other.to_string()),
    }
}

/// The next page of a tag list: the `rel="next"` link, on the same host, with GHCR's `n=0`
/// set back to the page size. None on the last page; an error when there is a next page
/// this client will not follow.
fn next_link(response: &Response, current: &str, registry: &str) -> Result<Option<String>, String> {
    let Some(header) = response.header("link") else {
        return Ok(None);
    };
    let target = header.split(',').find_map(|link| {
        let (url, params) = link.split_once(';')?;
        params
            .split(';')
            .any(|p| p.trim().replace(' ', "") == "rel=\"next\"" || p.trim() == "rel=next")
            .then(|| {
                url.trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_owned()
            })
    });
    let Some(target) = target else {
        return Ok(None);
    };
    let mut next = reqwest::Url::parse(current)
        .and_then(|base| base.join(&target))
        .map_err(|e| format!("an unusable next-page link {target:?}: {e}"))?;
    if next.host_str() != Some(registry) {
        return Err(format!("the next page of tags is on another host ({next})"));
    }
    let pairs: Vec<(String, String)> = next
        .query_pairs()
        .map(|(k, v)| {
            let v = if k == "n" && v == "0" {
                PAGE.to_string()
            } else {
                v.into_owned()
            };
            (k.into_owned(), v)
        })
        .collect();
    next.query_pairs_mut().clear().extend_pairs(pairs);
    Ok(Some(next.to_string()))
}

/// `Bearer realm="…",service="…",scope="…"` → ("Bearer", {realm, service, scope}).
fn parse_challenge(header: &str) -> (String, HashMap<String, String>) {
    let header = header.trim();
    let (scheme, rest) = header.split_once(' ').unwrap_or((header, ""));
    let mut params = HashMap::new();
    let mut rest = rest.trim();
    while !rest.is_empty() {
        let Some((key, after)) = rest.split_once('=') else {
            break;
        };
        let key = key
            .trim()
            .trim_start_matches(',')
            .trim()
            .to_ascii_lowercase();
        let after = after.trim_start();
        let (value, remainder) = if let Some(quoted) = after.strip_prefix('"') {
            match quoted.find('"') {
                Some(end) => (&quoted[..end], &quoted[end + 1..]),
                None => (quoted, ""),
            }
        } else {
            after.split_once(',').unwrap_or((after, ""))
        };
        params.insert(key, value.to_owned());
        rest = remainder.trim_start_matches([',', ' ']);
    }
    (scheme.to_owned(), params)
}

fn parse_manifest(body: &[u8], registry: &str) -> Result<Manifest, LookupError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Shape {
        schema_version: Option<u32>,
        manifests: Option<serde_json::Value>,
        config: Option<serde_json::Value>,
    }
    let shape: Shape = serde_json::from_slice(body)
        .map_err(|e| LookupError::outage(registry, format!("an invalid manifest: {e}")))?;
    if shape.schema_version != Some(2) {
        return Err(LookupError::permanent(format!(
            "a manifest of schema {} (only schema 2 is read)",
            shape
                .schema_version
                .map_or("none".to_owned(), |v| v.to_string())
        )));
    }
    let invalid =
        |e: serde_json::Error| LookupError::outage(registry, format!("an invalid manifest: {e}"));
    match (shape.manifests, shape.config) {
        (Some(_), _) => Ok(Manifest::Index(
            serde_json::from_slice(body).map_err(invalid)?,
        )),
        (None, Some(_)) => Ok(Manifest::Image(
            serde_json::from_slice(body).map_err(invalid)?,
        )),
        (None, None) => Err(LookupError::outage(
            registry,
            "a manifest that is neither an index nor an image",
        )),
    }
}

/// The digest of `bytes` as registries write it (`sha256:<hex>`).
pub fn sha256(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for b in hash {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_read_as_docker_reads_them() {
        let n = |s: &str| {
            let n = ImageName::parse(s).unwrap();
            format!("{} {}", n.registry, n.repository)
        };
        assert_eq!(n("mongo"), "registry-1.docker.io library/mongo");
        assert_eq!(n("prom/prometheus"), "registry-1.docker.io prom/prometheus");
        assert_eq!(
            n("docker.io/library/postgres"),
            "registry-1.docker.io library/postgres"
        );
        assert_eq!(
            n("docker.io/valkey/valkey"),
            "registry-1.docker.io valkey/valkey"
        );
        assert_eq!(
            n("ghcr.io/linuxserver/nextcloud"),
            "ghcr.io linuxserver/nextcloud"
        );
        assert_eq!(n("localhost:5000/app"), "localhost:5000 app");
        assert!(ImageName::parse("Mongo").is_err());
        assert!(ImageName::parse("mongo:9.0").is_err());
        assert!(ImageName::parse("").is_err());
    }

    #[test]
    fn challenges_are_parsed() {
        let (scheme, params) = parse_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/mongo:pull""#,
        );
        assert_eq!(scheme, "Bearer");
        assert_eq!(params["realm"], "https://auth.docker.io/token");
        assert_eq!(params["service"], "registry.docker.io");
        assert_eq!(params["scope"], "repository:library/mongo:pull");
        let (scheme, params) = parse_challenge(r#"Basic realm="Registry Realm""#);
        assert_eq!(
            (scheme.as_str(), params["realm"].as_str()),
            ("Basic", "Registry Realm")
        );
    }

    #[test]
    fn base64_as_rfc_4648() {
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b"ab"), "YWI=");
    }
}
